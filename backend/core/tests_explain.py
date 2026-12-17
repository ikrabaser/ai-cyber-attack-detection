"""core.explain testleri: Açıklanabilir Yapay Zekâ (XAI) modülü. Komit edilmiş
backend/core/ml_models/*.json dosyalarını kullanır (bkz. explain.py / ml_explain_models.py
modül docstring'leri) — sensor/ klasörüne erişim gerektirmez."""

from django.test import SimpleTestCase

from . import explain

ROW_PORT_SCAN = {
    "n_conns": 50, "n_dst_ports": 40, "n_dst_hosts": 1, "fail_ratio": 0.9,
    "mean_duration": 0.1, "mean_bytes": 60, "top_port_share": 0.05,
}
ROW_NORMAL = {
    "n_conns": 3, "n_dst_ports": 1, "n_dst_hosts": 1, "fail_ratio": 0.0,
    "mean_duration": 2.0, "mean_bytes": 500, "top_port_share": 1.0,
}


class XgbShapValuesTests(SimpleTestCase):
    def test_missing_feature_returns_error(self):
        row = dict(ROW_PORT_SCAN)
        del row["n_conns"]
        result = explain.xgb_shap_values(row)
        self.assertIn("error", result)

    def test_non_numeric_feature_returns_error(self):
        row = dict(ROW_PORT_SCAN, n_conns="elli")
        result = explain.xgb_shap_values(row)
        self.assertIn("error", result)

    def test_predicted_class_matches_argmax_of_full_margin(self):
        result = explain.xgb_shap_values(ROW_PORT_SCAN)
        best = max(result["full_margin"], key=result["full_margin"].get)
        self.assertEqual(result["predicted_class"], best)
        self.assertEqual(result["predicted_class"], "port_scan")

    def test_efficiency_property_holds_for_every_class(self):
        """Shapley değerlerinin TEMEL özelliği (efficiency): taban değer + tüm özelliklerin SHAP
        değerleri toplamı, TAM (hiçbir şey eksik olmayan) margin'e eşit olmalı — her 3 sınıf için."""
        result = explain.xgb_shap_values(ROW_PORT_SCAN)
        for cls in result["classes"]:
            total = result["base_value"][cls] + sum(r["value"] for r in result["shap_values"][cls])
            self.assertAlmostEqual(total, result["full_margin"][cls], places=6)

    def test_shap_values_sorted_by_descending_absolute_value(self):
        result = explain.xgb_shap_values(ROW_PORT_SCAN)
        for cls in result["classes"]:
            values = [abs(r["value"]) for r in result["shap_values"][cls]]
            self.assertEqual(values, sorted(values, reverse=True))

    def test_all_seven_features_present_in_every_class_breakdown(self):
        result = explain.xgb_shap_values(ROW_PORT_SCAN)
        for cls in result["classes"]:
            names = {r["feature"] for r in result["shap_values"][cls]}
            self.assertEqual(names, set(explain.em.FEATURES))

    def test_different_rows_yield_different_shap_breakdowns(self):
        a = explain.xgb_shap_values(ROW_PORT_SCAN)
        b = explain.xgb_shap_values(ROW_NORMAL)
        self.assertNotEqual(a["shap_values"]["port_scan"], b["shap_values"]["port_scan"])

    def test_feature_values_echoed_back(self):
        result = explain.xgb_shap_values(ROW_PORT_SCAN)
        self.assertEqual(result["feature_values"], {k: float(v) for k, v in ROW_PORT_SCAN.items()})


class AutoencoderErrorBreakdownTests(SimpleTestCase):
    def test_missing_feature_returns_error(self):
        row = dict(ROW_PORT_SCAN)
        del row["mean_bytes"]
        self.assertIn("error", explain.autoencoder_error_breakdown(row))

    def test_total_error_matches_model_error_exactly(self):
        """explain.py'nin 'total_error'ı, ml_explain_models.AutoencoderModel.error ile TAM aynı
        sayıyı vermeli — ikisi de aynı tanımı (ortalama kare hata) hesaplıyor."""
        model = explain.em.load_autoencoder()
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        self.assertAlmostEqual(result["total_error"], model.error(ROW_PORT_SCAN), places=9)

    def test_breakdown_shares_sum_to_one(self):
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        total_share = sum(r["share"] for r in result["breakdown"])
        self.assertAlmostEqual(total_share, 1.0, places=9)

    def test_breakdown_squared_errors_sum_to_total_times_feature_count(self):
        """breakdown'daki tek tek kare hatalar TOPLAMI, total_error (ORTALAMA) ile özellik
        sayısının çarpımına eşit olmalı (bkz. explain.py docstring'i — tam ayrıştırma)."""
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        n = len(result["breakdown"])
        self.assertAlmostEqual(
            sum(r["squared_error"] for r in result["breakdown"]), result["total_error"] * n, places=9
        )

    def test_breakdown_sorted_descending(self):
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        errors = [r["squared_error"] for r in result["breakdown"]]
        self.assertEqual(errors, sorted(errors, reverse=True))

    def test_is_anomaly_matches_threshold_comparison(self):
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        self.assertEqual(result["is_anomaly"], result["total_error"] > result["threshold"])

    def test_port_scan_row_is_flagged_anomalous(self):
        result = explain.autoencoder_error_breakdown(ROW_PORT_SCAN)
        self.assertTrue(result["is_anomaly"])
        result_normal = explain.autoencoder_error_breakdown(ROW_NORMAL)
        self.assertFalse(result_normal["is_anomaly"])


class LstmWindowSensitivityTests(SimpleTestCase):
    def test_none_sequence_returns_error(self):
        self.assertIn("error", explain.lstm_window_sensitivity(None))

    def test_empty_sequence_returns_error(self):
        self.assertIn("error", explain.lstm_window_sensitivity([]))

    def test_wrong_length_sequence_returns_error(self):
        seq_len = explain.em.load_lstm().seq_len
        result = explain.lstm_window_sensitivity([ROW_NORMAL] * (seq_len - 1))
        self.assertIn("error", result)

    def test_all_port_scan_sequence_predicts_port_scan(self):
        seq_len = explain.em.load_lstm().seq_len
        result = explain.lstm_window_sensitivity([ROW_PORT_SCAN] * seq_len)
        self.assertEqual(result["predicted_class"], "port_scan")
        self.assertGreater(result["full_probability"], 0.9)

    def test_window_sensitivity_covers_every_window_exactly_once(self):
        seq_len = explain.em.load_lstm().seq_len
        result = explain.lstm_window_sensitivity([ROW_PORT_SCAN] * seq_len)
        indices = sorted(r["window_index"] for r in result["window_sensitivity"])
        self.assertEqual(indices, list(range(seq_len)))

    def test_window_sensitivity_sorted_by_descending_probability_drop(self):
        seq_len = explain.em.load_lstm().seq_len
        result = explain.lstm_window_sensitivity([ROW_PORT_SCAN] * seq_len)
        drops = [r["probability_drop"] for r in result["window_sensitivity"]]
        self.assertEqual(drops, sorted(drops, reverse=True))

    def test_regression_last_window_is_most_sensitive_for_committed_model(self):
        """Komit edilmiş lstm.json için: tüm pencereler aynıyken, EN SON pencereyi nötrleştirmek
        (LSTM'in son gizli duruma doğrudan beslenen son adımı olduğu için) en büyük olasılık
        düşüşüne yol açar. Model dosyası sessizce değişirse bu test kırılır."""
        seq_len = explain.em.load_lstm().seq_len
        result = explain.lstm_window_sensitivity([ROW_PORT_SCAN] * seq_len)
        self.assertEqual(result["window_sensitivity"][0]["window_index"], seq_len - 1)
        self.assertGreater(result["window_sensitivity"][0]["probability_drop"], 0.9)
