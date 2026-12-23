import json
import tempfile
import unittest
from pathlib import Path

import export_report
from test_retrain_with_feedback import FEEDBACK_FIELDS, feedback_row
from test_retrain_with_feedback import write_csv as write_feedback_csv

CSV = Path(__file__).resolve().parent / "data" / "windows_lycos.csv"


@unittest.skipUnless(CSV.exists(), "windows_lycos.csv yok")
class ExtrasOnlyTests(unittest.TestCase):
    """--extras-only: mevcut rapora yalnızca H1, etiket gürültüsü ve xgboost sürümü eklenir."""

    def test_extras_only_keeps_every_other_section_untouched(self):
        existing = {"generated": "2000-01-01", "xgb": {"macro_f1": 0.5}, "lab": {"runs": 1}, "autoencoder": {"seeds": 5}}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            out.write_text(json.dumps(existing), encoding="utf-8")
            export_report.main([str(CSV), "--out", str(out), "--extras-only"])
            report = json.loads(out.read_text(encoding="utf-8"))
        for key, value in existing.items():
            self.assertEqual(report[key], value, key)
        self.assertIn("equal_fpr", report)
        self.assertIn("label_noise", report)
        self.assertRegex(report["xgboost_version"], r"^\d+\.\d+")
        self.assertEqual(set(report["equal_fpr"]["variants"]), {"all", "clean"})
        self.assertGreater(report["label_noise"]["profile"]["suspects"], 0)

    def test_extras_only_needs_an_existing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                export_report.main([str(CSV), "--out", str(Path(tmp) / "yok.json"), "--extras-only"])


@unittest.skipUnless(CSV.exists(), "windows_lycos.csv yok")
class RetrainFeedbackSectionTests(unittest.TestCase):
    """--feedback: ML-13'ün eski-vs-yeni karşılaştırmasını rapora ekler (ML-14)."""

    def _run(self, feedback_rows, extra_args=()):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            feedback_csv = Path(tmp) / "feedback.csv"
            write_feedback_csv(str(feedback_csv), feedback_rows, FEEDBACK_FIELDS)
            if "--extras-only" in extra_args:
                out.write_text(json.dumps({"generated": "2000-01-01"}), encoding="utf-8")
            export_report.main([str(CSV), "--out", str(out), "--no-ae", "--feedback", str(feedback_csv), *extra_args])
            return json.loads(out.read_text(encoding="utf-8"))

    def test_with_usable_rows_adds_old_on_feedback_and_new(self):
        rows = [feedback_row("attack", attack_type="brute_force") for _ in range(5)] + \
               [feedback_row("false_positive") for _ in range(2)]
        rf = self._run(rows)["retrain_feedback"]
        self.assertEqual(rf["n_feedback"], 7)
        self.assertEqual(rf["n_skipped"], 0)
        self.assertEqual(rf["class_counts"]["brute_force"], 5)
        self.assertEqual(rf["class_counts"]["normal"], 2)
        for key in ("old", "old_on_feedback", "new"):
            self.assertIn("macro_f1", rf[key], key)
            self.assertIn("matrix", rf[key], key)

    def test_without_usable_rows_only_has_old_section(self):
        # Tek satır var ama attack_type CLASSES'ta değil -> atlanır, kullanılabilir feedback kalmaz.
        rows = [feedback_row("attack", attack_type="sql_injection")]
        rf = self._run(rows)["retrain_feedback"]
        self.assertEqual(rf["n_feedback"], 0)
        self.assertEqual(rf["n_skipped"], 1)
        self.assertIn("old", rf)
        self.assertNotIn("old_on_feedback", rf)
        self.assertNotIn("new", rf)

    def test_extras_only_also_honors_the_feedback_flag(self):
        rows = [feedback_row("attack", attack_type="port_scan")]
        report = self._run(rows, extra_args=("--extras-only",))
        self.assertIn("retrain_feedback", report)
        self.assertIn("equal_fpr", report)  # --extras-only'nin kendi işi de yapıldı


if __name__ == "__main__":
    unittest.main()
