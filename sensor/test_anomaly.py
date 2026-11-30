"""ML-7 devamı: autoencoder yorumlayıcısı (autoencoder_model) ve Detector'a bağlanışı."""

import io
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import detect
from autoencoder_model import AutoencoderModel
from features import FEATURES
from rules import ANOMALY_ONLY_MAX, Detector, detect as detect_rows
from test_rules import row


def toy_ae_dict(threshold=1800.0, weights=None, biases=None):
    """Ağırlıkları/sapmaları sıfır: gizli katman hep 0, çıktı (identity) hep 0. Hata, yalnızca
    girdinin (ölçeklenmemiş: mean=0, std=1, log yok) kendi karelerinin ortalaması olur - elle
    hesaplanabilir, ama gerçek bir `AutoencoderModel`'in forward/scale kodundan geçer."""
    w = weights if weights is not None else [[[0.0] for _ in FEATURES], [[0.0] * len(FEATURES)]]
    b = biases if biases is not None else [[0.0], [0.0] * len(FEATURES)]
    return {"features": FEATURES, "log_features": [], "mean": [0.0] * len(FEATURES),
            "std": [1.0] * len(FEATURES), "weights": w, "biases": b, "threshold": threshold,
            "quantile": 0.99, "seed": 0}


def toy_ae(**kw):
    d = toy_ae_dict(**kw)
    return AutoencoderModel(d["features"], d["log_features"], d["mean"], d["std"], d["weights"],
                            d["biases"], d["threshold"], d["quantile"], d["seed"])


def expected_error(r):
    """toy_ae() için beklenen hata: ölçekleme yok, ağ hep 0 üretiyor -> ortalama kare = girdinin kendisi."""
    return sum(float(r[f]) ** 2 for f in FEATURES) / len(FEATURES)


def quiet_row(**kw):
    return row(**kw)  # varsayılanlar (conns=5, ports=2, fail=0.0, share=0.5) küçük hata verir


def loud_row(start=1000, src="10.0.0.9", **kw):
    """Kuralların da tetiklendiği büyük bir pencere: hatası quiet_row'dan çok daha yüksek."""
    return row(src=src, start=start, conns=60, ports=50, fail=1.0, share=0.03, **kw)


def anomaly_only_row(start=1000, src="10.0.0.9", **kw):
    """Kuralları TETİKLEMEYEN ama yine de yüksek hata veren pencere (çok az bağlantı, çok yüksek
    fail_ratio tek başına kural eşiklerinin altında kalır; hatayı yükselten mean_duration/top_port_share
    kombinasyonu değil, burada basitçe n_dst_hosts'u büyütüyoruz - kurallar n_dst_hosts'a bakmaz)."""
    return row(src=src, start=start, conns=3, ports=1, fail=0.0, share=1.0, **kw) | {"n_dst_hosts": 60}


class ForwardPassTests(unittest.TestCase):
    def test_zero_network_reconstructs_zero(self):
        ae = toy_ae()
        r = quiet_row()
        self.assertAlmostEqual(ae.error(r), expected_error(r), places=9)

    def test_error_grows_with_input_magnitude(self):
        ae = toy_ae()
        self.assertGreater(ae.error(loud_row()), ae.error(quiet_row()))

    def test_tanh_applied_only_on_hidden_layer(self):
        # Girdi: tek özellik 1.0, gerisi 0. Gizli katman: w=1 -> tanh(1). Çıktı: w=1 -> tanh(1) (identity, tanh YOK).
        n = len(FEATURES)
        w1 = [[1.0] if i == 0 else [0.0] for i in range(n)]
        w2 = [[1.0] + [0.0] * (n - 1)]
        ae = toy_ae(weights=[w1, w2], biases=[[0.0], [0.0] * n])
        r = row(conns=1, ports=0, fail=0.0, share=0.0) | {"n_dst_hosts": 0, "mean_duration": 0.0, "mean_bytes": 0.0}
        # x = [1,0,0,0,0,0,0] (n_conns=1, gerisi 0); hidden = tanh(1); çıktı[0] = tanh(1), gerisi 0.
        want_y0 = math.tanh(1.0)
        want_err = ((1.0 - want_y0) ** 2 + 0.0) / n
        self.assertAlmostEqual(ae.error(r), want_err, places=9)

    def test_log_features_are_log1p_transformed(self):
        d = toy_ae_dict()
        ae = AutoencoderModel(d["features"], ["n_conns"], d["mean"], d["std"], d["weights"], d["biases"],
                              d["threshold"], d["quantile"], d["seed"])
        r = row(conns=99)  # log1p(99) != 99: hatayı etkilemeli
        want = (math.log1p(99) ** 2 + 2 ** 2 + 1 + 0 + 1 + 10000 + 0.25) / len(FEATURES)
        self.assertAlmostEqual(ae.error(r), want, places=9)

    def test_feature_order_mismatch_is_rejected(self):
        d = toy_ae_dict()
        with self.assertRaises(ValueError):
            AutoencoderModel(list(reversed(d["features"])), d["log_features"], d["mean"], d["std"],
                             d["weights"], d["biases"], d["threshold"])

    def test_mismatched_mean_length_is_rejected(self):
        d = toy_ae_dict()
        with self.assertRaises(ValueError):
            AutoencoderModel(d["features"], d["log_features"], d["mean"][:-1], d["std"], d["weights"],
                             d["biases"], d["threshold"])

    def test_mismatched_weight_bias_count_is_rejected(self):
        d = toy_ae_dict()
        with self.assertRaises(ValueError):
            AutoencoderModel(d["features"], d["log_features"], d["mean"], d["std"], d["weights"],
                             d["biases"][:1], d["threshold"])

    def test_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ae.json"
            path.write_text(json.dumps(toy_ae_dict()), encoding="utf-8")
            ae = AutoencoderModel.load(path)
        r = quiet_row()
        self.assertAlmostEqual(ae.error(r), expected_error(r), places=9)

    def test_is_anomaly_follows_threshold(self):
        ae = toy_ae(threshold=expected_error(quiet_row()) + 1.0)
        self.assertFalse(ae.is_anomaly(quiet_row()))
        self.assertTrue(ae.is_anomaly(loud_row()))


class DetectorWithAutoencoderTests(unittest.TestCase):
    def test_without_autoencoder_behaviour_is_unchanged(self):
        self.assertIsNone(Detector().feed(anomaly_only_row()))

    def test_anomaly_only_detection_when_rules_and_model_are_silent(self):
        det = Detector(autoencoder=toy_ae()).feed(anomaly_only_row())
        self.assertIsNotNone(det)
        self.assertEqual(det.attack_type, "anomali")
        self.assertEqual(det.detected_by, "anomaly")
        self.assertIn("yalnızca otomatik kodlayıcı", det.reasons[0])
        self.assertGreater(det.anomaly_score, 0.5)
        self.assertGreater(det.risk_score, 0.4)
        self.assertLessEqual(det.risk_score, ANOMALY_ONLY_MAX + 1e-9)

    def test_quiet_window_gives_no_detection(self):
        self.assertIsNone(Detector(autoencoder=toy_ae()).feed(quiet_row()))

    def test_anomaly_only_never_reaches_high(self):
        ae = toy_ae(threshold=1.0)  # çok düşük eşik: her pencere "anormal"
        det = Detector(autoencoder=ae)
        scores = [det.feed(anomaly_only_row(start=1000 + 10 * i)).risk_score for i in range(8)]
        self.assertEqual(max(scores), ANOMALY_ONLY_MAX)
        self.assertLess(ANOMALY_ONLY_MAX, 0.9)

    def test_score_grows_with_reconstruction_error(self):
        weak = toy_ae(threshold=expected_error(anomaly_only_row()) - 1.0)
        strong = toy_ae(threshold=expected_error(anomaly_only_row()) / 3)
        a = Detector(autoencoder=weak).feed(anomaly_only_row())
        b = Detector(autoencoder=strong).feed(anomaly_only_row())
        self.assertLess(a.risk_score, b.risk_score)

    def test_persistence_bonus_applies_to_anomaly_hits(self):
        # Eşik, skoru hemen tavana (ANOMALY_ONLY_MAX) vurdurmayacak kadar "ölçülü" seçildi (oran 1,2):
        # ısrar bonusunun skoru GERÇEKTEN yükselttiği görülsün diye (bkz. test_model.py'deki benzer "weak" model).
        thr = expected_error(anomaly_only_row()) / 1.2
        det = Detector(autoencoder=toy_ae(threshold=thr))
        first = det.feed(anomaly_only_row(start=1000))
        second = det.feed(anomaly_only_row(start=1010))
        self.assertGreater(second.risk_score, first.risk_score)
        self.assertIn("2. pencerede", second.reasons[-1])

    def test_gap_breaks_the_persistence_chain(self):
        # Varsayılan eşik (1800), quiet_row (~1433) ile anomaly_only_row (~1945) arasında: biri
        # eşiği aşar, diğeri aşmaz - zincirin gerçekten kırıldığını görebilmek için.
        det = Detector(autoencoder=toy_ae())
        det.feed(anomaly_only_row(start=1000))
        det.feed(quiet_row(start=1010))  # eşik altı: zincir kırılır
        third = det.feed(anomaly_only_row(start=1020))
        self.assertNotIn("ısrar", " ".join(third.reasons))
        self.assertNotIn("2. pencerede", " ".join(third.reasons))

    def test_sources_are_tracked_separately(self):
        det = Detector(autoencoder=toy_ae(threshold=1.0))
        det.feed(anomaly_only_row(src="10.0.0.1", start=1000))
        other = det.feed(anomaly_only_row(src="10.0.0.2", start=1010))
        self.assertNotIn("ısrar", " ".join(other.reasons))

    def test_rule_decision_wins_and_anomaly_is_noted(self):
        without = Detector().feed(loud_row())
        with_ae = Detector(autoencoder=toy_ae()).feed(loud_row())
        self.assertEqual(with_ae.attack_type, without.attack_type)
        self.assertEqual(with_ae.risk_score, without.risk_score)  # skor değişmez
        self.assertIn("otomatik kodlayıcı da", with_ae.reasons[-1])
        self.assertEqual(with_ae.detected_by, "rules")  # yalnızca not eklenir, kaynak değişmez

    def test_quiet_rule_detection_still_records_a_normal_autoencoder_opinion(self):
        # kural tetiklenir ama hata eşiğin altındadır: ae_score yine de yazılır, not eklenmez
        det = Detector(autoencoder=toy_ae(threshold=1e9)).feed(loud_row())
        self.assertEqual(det.detected_by, "rules")
        self.assertIsNotNone(det.anomaly_score)
        self.assertLess(det.anomaly_score, 0.5)
        self.assertNotIn("otomatik kodlayıcı", " ".join(det.reasons))

    def test_anomaly_alongside_model_only_detection_is_noted(self):
        from test_model import toy_model

        # Kuralların tetiklenmediği ama (toy) modelin saldırı gördüğü satır (bkz. test_model.scan_like).
        r = row(conns=60, ports=3, top_port=80, share=0.4)
        det = Detector(model=toy_model(), autoencoder=toy_ae()).feed(r)
        self.assertEqual(det.detected_by, "model")  # model karar kaynağı kalır
        self.assertIsNotNone(det.anomaly_score)

    def test_anomaly_only_detection_also_carries_model_opinion_when_model_is_silent(self):
        from test_model import toy_model

        det = Detector(model=toy_model(), autoencoder=toy_ae(threshold=1.0)).feed(anomaly_only_row())
        self.assertEqual(det.detected_by, "anomaly")
        self.assertEqual(det.model_label, "normal")  # model sessiz kaldı ama görüşü yine kaydedildi
        self.assertIn("ve model", det.reasons[0])

    def test_invalid_model_threshold_still_validated_with_autoencoder_present(self):
        with self.assertRaises(ValueError):
            Detector(autoencoder=toy_ae(), model_threshold=1.5)

    def test_detect_function_passes_the_autoencoder_through(self):
        rows = [anomaly_only_row(start=1000), anomaly_only_row(start=1010)]
        self.assertEqual(detect_rows(rows), [])
        self.assertEqual(len(detect_rows(rows, autoencoder=toy_ae(threshold=1.0))), 2)


class DetectionPayloadTests(unittest.TestCase):
    def test_event_payload_carries_ae_score(self):
        from client import build_event

        det = Detector(autoencoder=toy_ae(threshold=1.0)).feed(anomaly_only_row())
        body = build_event(det)
        self.assertEqual(body["features"]["detected_by"], "anomaly")
        self.assertIn("ae_score", body)
        self.assertGreater(body["ae_score"], 0.5)

    def test_event_payload_without_autoencoder_has_no_ae_score(self):
        from client import build_event

        body = build_event(Detector().feed(loud_row()))
        self.assertNotIn("ae_score", body)


class DetectCommandAutoencoderTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            try:
                code = detect.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_missing_autoencoder_file_is_reported(self):
        code, _, err = self.run_main("x.log", "--autoencoder", "/yok/ae.json")
        self.assertEqual(code, 1)
        self.assertIn("autoencoder yüklenemedi", err)

    def test_broken_autoencoder_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "ae.json"
            bad.write_text("{bozuk", encoding="utf-8")
            code, _, err = self.run_main("x.log", "--autoencoder", str(bad))
        self.assertEqual(code, 1)
        self.assertIn("autoencoder yüklenemedi", err)

    def test_autoencoder_flows_into_batch_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "ae.json").write_text(json.dumps(toy_ae_dict(threshold=1.0)), encoding="utf-8")
            from test_follow import HEADER, line
            # Kuralların göremeyeceği az sayıda bağlantı ama (toy ağırlıklarla) yüksek hata üreten pencere.
            (tmp / "conn.log").write_text(
                HEADER + "".join(line(1000 + i * 0.1, src="10.0.0.9", port=80) for i in range(3)),
                encoding="utf-8")
            plain = self.run_main(str(tmp / "conn.log"), "--no-ssh")
            with_ae = self.run_main(str(tmp / "conn.log"), "--no-ssh", "--autoencoder", str(tmp / "ae.json"))
        self.assertIn("0 tespit", plain[1])
        self.assertIn("1 tespit", with_ae[1])
        self.assertIn("yalnızca otomatik kodlayıcı", with_ae[1])


if __name__ == "__main__":
    unittest.main()
