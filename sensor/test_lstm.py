"""ML-7 devamı: LSTM yorumlayıcısı (lstm_model) ve Detector'a dördüncü sinyal olarak bağlanışı."""

import io
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import detect
from features import FEATURES
from lstm_model import LstmModel
from rules import LSTM_ONLY_MAX, Detector, detect as detect_rows
from test_rules import row

CLASSES = ["normal", "port_scan", "brute_force"]
FAIL_RATIO_COL = 1 + FEATURES.index("fail_ratio")  # concat = [h (1 boyut)] + [x (FEATURES sırası)]


def toy_lstm_dict(seq_len=3, fail_coef=4.0, class_weight=20.0):
    """Hidden=1, tek özelliğe (fail_ratio) bakan elle kurulmuş bir LSTM.

    Unutma/girdi/çıktı kapıları sapması çok büyük (+30) -> sigmoid ≈ 1: hücre durumu basitçe her
    adımın aday değerini (g_t) BİRİKTİRİR (f=i=o=1 olduğundan c_t = c_(t-1) + g_t, h_t = tanh(c_t)).
    Aday kapısı yalnızca fail_ratio'ya bakar (gerisi 0 ağırlık): g_t = tanh(fail_coef * fail_ratio_t).
    fail_ratio=0 olan pencereler g≈0 üretir (toplam ≈0, h_T≈0, tüm sınıflar eşit -> "normal" kazanır,
    ilk sınıf olduğu için). fail_ratio=1 olan pencereler g≈tanh(fail_coef) üretir; seq_len adım
    boyunca birikince h_T≈1'e doyar, Wy'deki class_weight ile çarpılınca port_scan'in olasılığı
    ezici çoğunlukla kazanır.
    """
    n = len(FEATURES)
    big = 30.0
    W = [
        [0.0] * (1 + n),                    # unutma kapısı: ağırlık 0 (sapma ile zaten ≈1)
        [0.0] * (1 + n),                    # girdi kapısı: ağırlık 0 (sapma ile zaten ≈1)
        [0.0] * (1 + n),                    # çıktı kapısı: ağırlık 0 (sapma ile zaten ≈1)
        [0.0] * (1 + n),                    # aday kapısı: aşağıda yalnızca fail_ratio sütunu set edilir
    ]
    W[3][FAIL_RATIO_COL] = fail_coef
    b = [big, big, big, 0.0]
    return {
        "features": FEATURES, "log_features": [], "mean": [0.0] * n, "std": [1.0] * n,
        "classes": CLASSES, "hidden": 1, "seq_len": seq_len,
        "weights": W, "bias": b,
        "out_weights": [[0.0], [class_weight], [0.0]], "out_bias": [0.0, 0.0, 0.0],
        "seed": 0,
    }


def toy_lstm(**kw):
    d = toy_lstm_dict(**kw)
    return LstmModel(d["features"], d["log_features"], d["mean"], d["std"], d["classes"], d["hidden"],
                      d["seq_len"], d["weights"], d["bias"], d["out_weights"], d["out_bias"], d["seed"])


def quiet_row(**kw):
    return row(fail=0.0, **kw)  # g_t ≈ 0: dizi "normal" tahmin ettirir


def loud_row(start=1000, src="10.0.0.9", **kw):
    """fail_ratio=1.0: dizi birikince "port_scan" sınıfını ezici olasılıkla tahmin ettirir."""
    return row(src=src, start=start, fail=1.0, **kw)


def feed_sequence(detector, rows):
    """Bir satır listesini sırayla besler, SON satırın Detection'ını (ya da None) döndürür."""
    det = None
    for r in rows:
        det = detector.feed(r)
    return det


class LstmModelTests(unittest.TestCase):
    def test_quiet_sequence_predicts_normal(self):
        m = toy_lstm()
        proba = m.predict_proba([quiet_row(start=1000 + 10 * i) for i in range(3)])
        self.assertEqual(max(proba, key=proba.get), "normal")
        self.assertAlmostEqual(sum(proba.values()), 1.0, places=9)

    def test_loud_sequence_predicts_port_scan_with_high_confidence(self):
        m = toy_lstm()
        proba = m.predict_proba([loud_row(start=1000 + 10 * i) for i in range(3)])
        self.assertEqual(max(proba, key=proba.get), "port_scan")
        self.assertGreater(proba["port_scan"], 0.9)

    def test_wrong_sequence_length_is_rejected(self):
        m = toy_lstm(seq_len=5)
        with self.assertRaises(ValueError):
            m.predict_proba([quiet_row(start=1000 + 10 * i) for i in range(3)])

    def test_feature_order_mismatch_is_rejected(self):
        d = toy_lstm_dict()
        with self.assertRaises(ValueError):
            LstmModel(list(reversed(d["features"])), d["log_features"], d["mean"], d["std"], d["classes"],
                      d["hidden"], d["seq_len"], d["weights"], d["bias"], d["out_weights"], d["out_bias"])

    def test_weight_shape_mismatch_is_rejected(self):
        d = toy_lstm_dict()
        with self.assertRaises(ValueError):
            LstmModel(d["features"], d["log_features"], d["mean"], d["std"], d["classes"], d["hidden"],
                      d["seq_len"], d["weights"][:-1], d["bias"], d["out_weights"], d["out_bias"])

    def test_load_roundtrip(self):
        d = toy_lstm_dict()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lstm.json"
            path.write_text(json.dumps(d), encoding="utf-8")
            loaded = LstmModel.load(path)
        want = toy_lstm().predict_proba([loud_row(start=1000 + 10 * i) for i in range(3)])
        got = loaded.predict_proba([loud_row(start=1000 + 10 * i) for i in range(3)])
        self.assertEqual(want, got)


class DetectorWithLstmTests(unittest.TestCase):
    def test_without_lstm_behaviour_is_unchanged(self):
        rows = [loud_row(start=1000 + 10 * i) for i in range(5)]
        self.assertIsNone(feed_sequence(Detector(), rows))

    def test_no_opinion_until_the_sequence_fills_up(self):
        # seq_len=3: ilk iki pencerede LSTM'in HENÜZ görüşü yok (sessiz kalmak değil).
        det = Detector(lstm=toy_lstm(seq_len=3))
        self.assertIsNone(det.feed(loud_row(start=1000)))
        self.assertIsNone(det.feed(loud_row(start=1010)))
        third = det.feed(loud_row(start=1020))
        self.assertIsNotNone(third)
        self.assertEqual(third.detected_by, "lstm")

    def test_lstm_only_detection_when_rules_and_model_are_silent(self):
        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        det = feed_sequence(Detector(lstm=toy_lstm()), rows)
        self.assertIsNotNone(det)
        self.assertEqual(det.attack_type, "port_scan")
        self.assertEqual(det.detected_by, "lstm")
        self.assertIn("yalnızca LSTM", det.reasons[0])
        self.assertGreater(det.lstm_score, 0.9)
        self.assertGreater(det.risk_score, 0.4)
        self.assertLessEqual(det.risk_score, LSTM_ONLY_MAX + 1e-9)

    def test_quiet_sequence_gives_no_detection(self):
        rows = [quiet_row(start=1000 + 10 * i) for i in range(3)]
        self.assertIsNone(feed_sequence(Detector(lstm=toy_lstm()), rows))

    def test_lstm_only_never_exceeds_its_cap(self):
        det = Detector(lstm=toy_lstm(class_weight=40.0))  # çok yüksek olasılık (≈1,0)
        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        d = feed_sequence(det, rows)
        self.assertLessEqual(d.risk_score, LSTM_ONLY_MAX + 1e-9)

    def test_gap_resets_the_buffered_sequence(self):
        det = Detector(lstm=toy_lstm(seq_len=3))
        det.feed(loud_row(start=1000))
        det.feed(loud_row(start=1010))
        det.feed(loud_row(start=1030))  # 1020 atlandı: boşluk var, dizi burada kesilir
        third = det.feed(loud_row(start=1040))
        self.assertIsNone(third)  # yalnızca 2 ardışık pencere birikti (1030, 1040)

    def test_sources_are_tracked_separately(self):
        det = Detector(lstm=toy_lstm(seq_len=2))
        det.feed(loud_row(src="10.0.0.1", start=1000))
        first_ip = det.feed(loud_row(src="10.0.0.1", start=1010))
        self.assertIsNotNone(first_ip)
        # İkinci kaynağın kendi dizisi henüz başlıyor, ilkinkiyle karışmaz.
        self.assertIsNone(det.feed(loud_row(src="10.0.0.2", start=1010)))

    def test_persistence_bonus_applies_to_lstm_hits(self):
        det = Detector(lstm=toy_lstm(seq_len=2, class_weight=12.0))  # tavana hemen vurmayacak kadar ölçülü
        first = feed_sequence(det, [loud_row(start=1000), loud_row(start=1010)])
        second = det.feed(loud_row(start=1020))
        self.assertGreater(second.risk_score, first.risk_score)
        self.assertIn("2. pencerede", second.reasons[-1])

    def test_not_auth_port_brute_force_signal_is_ignored(self):
        # LSTM'in "brute_force" dediği ama kimlik doğrulama portu olmayan bir dizi sinyal sayılmaz
        # (model/_is_signal ile aynı istisna).
        d = toy_lstm_dict(class_weight=0.0)
        d["out_weights"] = [[0.0], [0.0], [20.0]]  # brute_force'a yönlendir
        m = LstmModel(d["features"], d["log_features"], d["mean"], d["std"], d["classes"], d["hidden"],
                      d["seq_len"], d["weights"], d["bias"], d["out_weights"], d["out_bias"])
        rows = [loud_row(start=1000 + 10 * i, top_port=53) for i in range(3)]  # DNS, kimlik doğrulama değil
        self.assertIsNone(feed_sequence(Detector(lstm=m), rows))

    def test_rule_decision_wins_and_lstm_is_noted(self):
        loud = [row(start=1000 + 10 * i, conns=60, ports=50, fail=1.0, share=0.03) for i in range(3)]
        without = feed_sequence(Detector(), loud)
        with_lstm = feed_sequence(Detector(lstm=toy_lstm()), loud)
        self.assertEqual(with_lstm.attack_type, without.attack_type)
        self.assertEqual(with_lstm.risk_score, without.risk_score)  # skor değişmez
        self.assertIn("LSTM de", with_lstm.reasons[-1])
        self.assertEqual(with_lstm.detected_by, "rules")

    def test_lstm_only_detection_also_carries_model_opinion_when_model_is_silent(self):
        from test_model import toy_model

        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        det = feed_sequence(Detector(model=toy_model(), lstm=toy_lstm()), rows)
        self.assertEqual(det.detected_by, "lstm")
        self.assertEqual(det.model_label, "normal")  # model sessiz kaldı ama görüşü yine kaydedildi

    def test_invalid_lstm_threshold_is_rejected(self):
        with self.assertRaises(ValueError):
            Detector(lstm=toy_lstm(), lstm_threshold=1.5)

    def test_detect_function_passes_the_lstm_through(self):
        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        self.assertEqual(detect_rows(rows), [])
        self.assertEqual(len(detect_rows(rows, lstm=toy_lstm())), 1)

    def test_lstm_sequence_is_none_without_lstm(self):
        rows = [row(start=1000 + 10 * i, conns=60, ports=50, fail=1.0, share=0.03) for i in range(3)]
        det = feed_sequence(Detector(), rows)
        self.assertIsNone(det.lstm_sequence)

    def test_lstm_sequence_carries_the_exact_buffered_windows(self):
        """det.lstm_sequence, LSTM'in tahminine giden dizinin kendisi (pencere sayısı = seq_len,
        sırayla eskiden yeniye) olmalı — Açıklanabilir Yapay Zekâ'nın backend'de aynı tahmini
        yeniden üretebilmesi için (bkz. client.py::build_event)."""
        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        det = feed_sequence(Detector(lstm=toy_lstm(seq_len=3)), rows)
        self.assertEqual(len(det.lstm_sequence), 3)
        self.assertEqual([w["window_start"] for w in det.lstm_sequence], [1000, 1010, 1020])

    def test_lstm_sequence_reflects_max_seq_len_window_even_after_a_longer_run(self):
        # seq_len=2: tamponda her zaman yalnızca SON 2 pencere tutulur.
        rows = [loud_row(start=1000 + 10 * i) for i in range(5)]
        det = feed_sequence(Detector(lstm=toy_lstm(seq_len=2)), rows)
        self.assertEqual(len(det.lstm_sequence), 2)
        self.assertEqual([w["window_start"] for w in det.lstm_sequence], [1030, 1040])


class DetectionPayloadTests(unittest.TestCase):
    def test_event_payload_carries_lstm_score(self):
        from client import build_event

        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        det = feed_sequence(Detector(lstm=toy_lstm()), rows)
        body = build_event(det)
        self.assertEqual(body["features"]["detected_by"], "lstm")
        self.assertIn("lstm_score", body)
        self.assertGreater(body["lstm_score"], 0.9)

    def test_event_payload_carries_full_lstm_sequence(self):
        """Açıklanabilir Yapay Zekâ'nın (backend core/explain.py::lstm_window_sensitivity) backend'de
        LSTM'i yeniden çalıştırabilmesi için, tahmine giden TAM pencere dizisi (seq_len uzunlukta,
        yalnızca FEATURES alanları) de gönderilmeli."""
        from client import build_event
        from features import FEATURES

        rows = [loud_row(start=1000 + 10 * i) for i in range(3)]
        det = feed_sequence(Detector(lstm=toy_lstm(seq_len=3)), rows)
        body = build_event(det)
        self.assertIn("lstm_sequence", body)
        self.assertEqual(len(body["lstm_sequence"]), 3)
        for window in body["lstm_sequence"]:
            self.assertEqual(set(window.keys()), set(FEATURES))

    def test_no_lstm_sequence_key_when_lstm_not_used(self):
        from client import build_event

        rows = [row(start=1000 + 10 * i, conns=60, ports=50, fail=1.0, share=0.03) for i in range(3)]
        det = feed_sequence(Detector(), rows)
        self.assertNotIn("lstm_sequence", build_event(det))

    def test_event_payload_without_lstm_has_no_lstm_score(self):
        from client import build_event

        loud = [row(start=1000 + 10 * i, conns=60, ports=50, fail=1.0, share=0.03) for i in range(3)]
        body = build_event(feed_sequence(Detector(), loud))
        self.assertNotIn("lstm_score", body)


class DetectCommandLstmTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = detect.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_missing_lstm_file_is_reported(self):
        code, _, err = self.run_main("sample/conn.log", "--lstm", "/no/such/file.json", "--no-ssh")
        self.assertEqual(code, 1)
        self.assertIn("lstm", err.lower())

    def test_broken_lstm_file_is_reported(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        try:
            code, _, err = self.run_main("sample/conn.log", "--lstm", path, "--no-ssh")
            self.assertEqual(code, 1)
            self.assertIn("lstm", err.lower())
        finally:
            Path(path).unlink()

    def test_lstm_flows_into_batch_detection(self):
        d = toy_lstm_dict(seq_len=1)  # tek pencerelik dizi: gerçek örnek dosyada hemen devreye girer
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(d, fh)
            path = fh.name
        try:
            code, out, _ = self.run_main("sample/conn.log", "--lstm", path, "--no-ssh")
            self.assertEqual(code, 0)
            self.assertIn("lstm yüklendi", out)
        finally:
            Path(path).unlink()


if __name__ == "__main__":
    unittest.main()
