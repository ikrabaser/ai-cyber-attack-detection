"""core.ml_explain_models testleri: backend'in kendi (sensor/*_model.py'den bağımsız, ama birebir
aynı matematiği uygulayan) model yorumlayıcıları. Bu testler yalnızca backend/core/ml_models/
altındaki KOMİT EDİLMİŞ JSON dosyalarını kullanır — sensor/ klasörüne erişim GEREKTİRMEZ (docker
container'ında da çalışsın diye kasıtlı olarak böyle; bkz. ml_explain_models.py modül docstring'i).
"""

from django.test import SimpleTestCase

from . import ml_explain_models as em

ROW_PORT_SCAN = {
    "n_conns": 50, "n_dst_ports": 40, "n_dst_hosts": 1, "fail_ratio": 0.9,
    "mean_duration": 0.1, "mean_bytes": 60, "top_port_share": 0.05,
}
ROW_NORMAL = {
    "n_conns": 3, "n_dst_ports": 1, "n_dst_hosts": 1, "fail_ratio": 0.0,
    "mean_duration": 2.0, "mean_bytes": 500, "top_port_share": 1.0,
}
ROW_BRUTE_FORCE = {
    "n_conns": 20, "n_dst_ports": 1, "n_dst_hosts": 1, "fail_ratio": 0.8,
    "mean_duration": 0.05, "mean_bytes": 80, "top_port_share": 1.0,
}


class LoadersTests(SimpleTestCase):
    def test_load_xgb_returns_tree_model(self):
        model = em.load_xgb()
        self.assertIsNotNone(model)
        self.assertEqual(model.classes, ["normal", "port_scan", "brute_force"])
        self.assertEqual(model.features, em.FEATURES)

    def test_load_is_cached(self):
        self.assertIs(em.load_xgb(), em.load_xgb())
        self.assertIs(em.load_autoencoder(), em.load_autoencoder())
        self.assertIs(em.load_lstm(), em.load_lstm())


class TreeModelTests(SimpleTestCase):
    def setUp(self):
        self.model = em.load_xgb()

    def test_predict_proba_sums_to_one(self):
        for row in (ROW_PORT_SCAN, ROW_NORMAL, ROW_BRUTE_FORCE):
            proba = self.model.predict_proba(row)
            self.assertAlmostEqual(sum(proba.values()), 1.0, places=9)

    def test_obvious_port_scan_row_is_classified_port_scan(self):
        proba = self.model.predict_proba(ROW_PORT_SCAN)
        self.assertEqual(max(proba, key=proba.get), "port_scan")

    def test_missing_feature_as_nan_still_yields_valid_distribution(self):
        """Eksik (NaN) bir özellik, ağacın kaydedilmiş varsayılan dalından yürütülür (bkz.
        ml_explain_models.TreeModel._leaf) — hata fırlatmaz, geçerli bir olasılık dağılımı döner."""
        row = dict(ROW_PORT_SCAN, fail_ratio=float("nan"))
        proba = self.model.predict_proba(row)
        self.assertAlmostEqual(sum(proba.values()), 1.0, places=9)

    def test_regression_known_margins_for_committed_model(self):
        """Komit edilmiş xgb.json için sabit bir girdinin ürettiği olasılıklar — model dosyası
        sessizce değişirse (yeniden eğitilip güncellenmeden) bu test kırılır."""
        proba = self.model.predict_proba(ROW_NORMAL)
        self.assertAlmostEqual(proba["normal"], 0.9999901865829997, places=6)


class AutoencoderModelTests(SimpleTestCase):
    def setUp(self):
        self.model = em.load_autoencoder()

    def test_scaled_length_matches_features(self):
        self.assertEqual(len(self.model.scaled(ROW_NORMAL)), len(em.FEATURES))

    def test_error_is_nonnegative(self):
        for row in (ROW_PORT_SCAN, ROW_NORMAL, ROW_BRUTE_FORCE):
            self.assertGreaterEqual(self.model.error(row), 0.0)

    def test_port_scan_row_has_higher_error_than_normal_row(self):
        self.assertGreater(self.model.error(ROW_PORT_SCAN), self.model.error(ROW_NORMAL))

    def test_regression_known_error_for_committed_model(self):
        self.assertAlmostEqual(self.model.error(ROW_NORMAL), 0.006392536147291262, places=6)


class LstmModelTests(SimpleTestCase):
    def setUp(self):
        self.model = em.load_lstm()

    def test_requires_exact_seq_len(self):
        with self.assertRaises(ValueError):
            self.model.predict_proba([ROW_NORMAL])

    def test_predict_proba_sums_to_one(self):
        seq = [ROW_PORT_SCAN, ROW_NORMAL, ROW_BRUTE_FORCE][: self.model.seq_len]
        seq = (seq * self.model.seq_len)[: self.model.seq_len]
        proba = self.model.predict_proba(seq)
        self.assertAlmostEqual(sum(proba.values()), 1.0, places=9)
