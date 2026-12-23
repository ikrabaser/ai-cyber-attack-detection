import csv
import tempfile
import unittest
from pathlib import Path

import retrain_with_feedback as rwf
from dataset import CLASSES
from lycos_windows import COLUMNS

try:
    import xgboost  # noqa: F401
    import sklearn  # noqa: F401
    HAVE_ML = True
except ImportError:  # pragma: no cover
    HAVE_ML = False

try:
    import matplotlib  # noqa: F401
    HAVE_MPL = True
except ImportError:  # pragma: no cover
    HAVE_MPL = False

FEEDBACK_FIELDS = [
    "event_id", "incident_id", "attack_type", "attck_id", "attck_tactic",
    "n_conns", "n_dst_ports", "n_dst_hosts", "fail_ratio", "mean_duration", "mean_bytes",
    "top_port_share", "xgb_score", "ae_score", "lstm_score", "risk_score", "risk_level",
    "label", "decided_at",
]


def window_row(label, ws, day="Friday", src="10.0.0.1", share=1.0, **kw):
    """lycos_windows.COLUMNS biçiminde tek bir pencere satırı (bkz. test_ml2.py:row — orijinal
    pencere CSV'sinin minimal, test amaçlı hâli)."""
    r = {"day": day, "src_ip": src, "window_start": ws, "n_conns": 1, "n_dst_ports": 1,
         "n_dst_hosts": 1, "fail_ratio": 0.0, "mean_duration": 1.0, "mean_bytes": 100.0,
         "top_port_share": 1.0, "top_port": 80, "top_dst_host": "10.0.0.9", "label": label,
         "label_share": share, "n_flows": 1}
    r.update(kw)
    return r


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def toy_train_csv(path, n=100):
    """Ayrışabilir oyuncak eğitim verisi — test_train_xgb.toy_rows'la AYNI mantık, ama CSV olarak.
    window_start 10 sn aralıklarla (test_ml2.py'deki gibi): assign_split'in %60/gap/test kesimi
    sonrasında test bölmesinde de pencere kalsın diye (ardışık i ile 1'er artış gap'i yutuyor)."""
    rows = []
    for i in range(n):
        rows.append(window_row("benign", 1000 + i * 10, n_conns=1 + i % 3, mean_bytes=500.0 + i))
        rows.append(window_row("portscan", 2000 + i * 10, src="172.16.0.1", n_conns=40 + i,
                               n_dst_ports=30 + i, fail_ratio=1.0, top_port_share=0.05, mean_bytes=0.0))
        rows.append(window_row("ssh_patator", 3000 + i * 10, src="172.16.0.1", n_conns=12 + i % 5,
                               mean_duration=5.0, mean_bytes=300.0))
    write_csv(path, rows, COLUMNS)


def feedback_row(label, attack_type="port_scan", **kw):
    r = {
        "event_id": 1, "incident_id": 1, "attack_type": attack_type, "attck_id": "", "attck_tactic": "",
        "n_conns": 45, "n_dst_ports": 35, "n_dst_hosts": 5, "fail_ratio": 1.0, "mean_duration": 0.1,
        "mean_bytes": 0.0, "top_port_share": 0.04, "xgb_score": 0.9, "ae_score": None, "lstm_score": None,
        "risk_score": 0.9, "risk_level": "high", "label": label, "decided_at": "2026-12-01T00:00:00+00:00",
    }
    r.update(kw)
    return r


class LoadFeedbackTests(unittest.TestCase):
    def write(self, rows):
        tmp = tempfile.NamedTemporaryFile(suffix=".csv", delete=False, mode="w", newline="", encoding="utf-8")
        write_csv(tmp.name, rows, FEEDBACK_FIELDS)
        return tmp.name

    def test_attack_label_maps_to_its_attack_type(self):
        path = self.write([feedback_row("attack", attack_type="brute_force")])
        rows, skipped = rwf.load_feedback(path)
        self.assertEqual(rows[0]["cls"], "brute_force")
        self.assertEqual(skipped, {})

    def test_false_positive_maps_to_normal(self):
        path = self.write([feedback_row("false_positive")])
        rows, skipped = rwf.load_feedback(path)
        self.assertEqual(rows[0]["cls"], "normal")

    def test_unknown_attack_type_is_skipped_and_counted(self):
        path = self.write([feedback_row("attack", attack_type="sql_injection")])
        rows, skipped = rwf.load_feedback(path)
        self.assertEqual(rows, [])
        self.assertEqual(skipped["bilinmeyen saldırı türü (sql_injection)"], 1)

    def test_unlabeled_rows_are_skipped(self):
        path = self.write([feedback_row("unlabeled")])
        rows, skipped = rwf.load_feedback(path)
        self.assertEqual(rows, [])
        self.assertEqual(sum(skipped.values()), 1)

    def test_missing_numeric_feature_is_skipped(self):
        path = self.write([feedback_row("attack", n_conns="")])
        rows, skipped = rwf.load_feedback(path)
        self.assertEqual(rows, [])
        self.assertEqual(skipped["sayısal özellik eksik/bozuk"], 1)

    def test_feature_values_carried_through_as_floats(self):
        path = self.write([feedback_row("attack", n_conns="45")])
        rows, _ = rwf.load_feedback(path)
        self.assertEqual(rows[0]["n_conns"], 45.0)


@unittest.skipUnless(HAVE_ML, "xgboost / scikit-learn yok")
class MainIntegrationTests(unittest.TestCase):
    def run_main(self, feedback_rows, extra_args=()):
        with tempfile.TemporaryDirectory() as tmp:
            train_csv = str(Path(tmp) / "windows.csv")
            feedback_csv = str(Path(tmp) / "feedback.csv")
            toy_train_csv(train_csv)
            write_csv(feedback_csv, feedback_rows, FEEDBACK_FIELDS)
            out = []
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = rwf.main([train_csv, feedback_csv, *extra_args])
            return code, buf.getvalue(), tmp

    def test_runs_end_to_end_with_feedback(self):
        feedback = [feedback_row("attack", attack_type="port_scan", n_conns=50, fail_ratio=1.0,
                                 top_port_share=0.04, mean_bytes=0.0)
                    for _ in range(5)] + [feedback_row("false_positive", n_conns=2, fail_ratio=0.0,
                                                       mean_bytes=400.0, top_port_share=1.0)
                                          for _ in range(5)]
        code, text, _ = self.run_main(feedback)
        self.assertEqual(code, 0)
        self.assertIn("ESKİ MODEL - orijinal test", text)
        self.assertIn("ESKİ MODEL - panel geri bildirimi", text)
        self.assertIn("YENİ MODEL (orijinal + feedback) - orijinal test", text)
        self.assertIn("sınıf dağılımı: normal=5, port_scan=5, brute_force=0", text)

    def test_no_usable_feedback_skips_retraining_gracefully(self):
        feedback = [feedback_row("attack", attack_type="sql_injection")]  # tek satır, tamamen atlanır
        code, text, _ = self.run_main(feedback)
        self.assertEqual(code, 0)
        self.assertIn("feedback: 0 kullanılabilir olay", text)
        self.assertIn("panel geri bildirimi yok, bu karşılaştırma atlandı", text)
        self.assertIn("feedback verisi olmadan yeniden eğitim yapılmadı", text)
        self.assertNotIn("YENİ MODEL", text)

    def test_save_writes_a_new_model_file(self):
        feedback = [feedback_row("attack", attack_type="port_scan") for _ in range(3)]
        with tempfile.TemporaryDirectory() as tmp:
            save_path = str(Path(tmp) / "xgb_v2.json")
            train_csv = str(Path(tmp) / "windows.csv")
            feedback_csv = str(Path(tmp) / "feedback.csv")
            toy_train_csv(train_csv)
            write_csv(feedback_csv, feedback, FEEDBACK_FIELDS)
            rwf.main([train_csv, feedback_csv, "--save", save_path])
            self.assertTrue(Path(save_path).exists())

    @unittest.skipUnless(HAVE_MPL, "matplotlib yok")
    def test_chart_is_skipped_without_feedback_and_written_with_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            train_csv = str(Path(tmp) / "windows.csv")
            empty_feedback_csv = str(Path(tmp) / "empty.csv")
            toy_train_csv(train_csv)
            write_csv(empty_feedback_csv, [], FEEDBACK_FIELDS)
            chart_dir = str(Path(tmp) / "figures")

            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rwf.main([train_csv, empty_feedback_csv, "--chart", chart_dir])
            self.assertIn("feedback verisi olmadığı için --chart atlandı", buf.getvalue())
            self.assertFalse((Path(chart_dir) / "retrain_f1_comparison.png").exists())

            feedback_csv = str(Path(tmp) / "feedback.csv")
            write_csv(feedback_csv, [feedback_row("attack", attack_type="port_scan") for _ in range(3)],
                      FEEDBACK_FIELDS)
            rwf.main([train_csv, feedback_csv, "--chart", chart_dir])
            self.assertTrue((Path(chart_dir) / "retrain_f1_comparison.png").exists())


if __name__ == "__main__":
    unittest.main()
