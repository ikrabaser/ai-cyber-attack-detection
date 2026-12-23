"""export_ml_features komutu: etiketli incident'lerin altındaki olayların HAM sayısal
özelliklerini dışa aktarır (bkz. core/management/commands/export_ml_features.py docstring'i —
export_decisions'tan farkı). Etiket mantığının export_decisions'la AYNI kaynaktan (core.decision_export)
geldiğini de burada ayrıca doğruluyoruz (bkz. test_label_matches_export_decisions_for_the_same_incident).
"""

import csv
import io
import json
import os
import tempfile

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from . import incidents
from .models import Event, Incident
from .tests_checks_export import make_incident

User = get_user_model()

FULL_FEATURES = {
    "n_conns": 40, "n_dst_ports": 12, "n_dst_hosts": 3, "fail_ratio": 0.9,
    "mean_duration": 1.2, "mean_bytes": 512, "top_port_share": 0.7,
}


class ExportMlFeaturesTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ops", password="x", is_staff=True)

    def export(self, *args):
        out = io.StringIO()
        call_command("export_ml_features", *args, stdout=out, stderr=io.StringIO())
        return out.getvalue()

    def csv_rows(self, *args):
        return list(csv.DictReader(io.StringIO(self.export(*args))))

    def jsonl_rows(self, *args):
        return [json.loads(line) for line in self.export(*args, "--format", "jsonl").splitlines()]

    def test_confirmed_incident_events_are_labeled_attack(self):
        inc = make_incident("203.0.113.1", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        rows = self.csv_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "attack")
        self.assertEqual(rows[0]["incident_id"], str(inc.pk))

    def test_false_positive_incident_events_are_labeled_false_positive(self):
        inc = make_incident("203.0.113.2", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "false_positive")
        rows = self.csv_rows()
        self.assertEqual(rows[0]["label"], "false_positive")

    def test_resolve_alone_is_excluded_unless_asked(self):
        inc = make_incident("203.0.113.3", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "resolve")
        self.assertEqual(self.csv_rows(), [])
        rows = self.csv_rows("--include-unlabeled")
        self.assertEqual(rows[0]["label"], "unlabeled")

    def test_events_missing_numeric_features_are_skipped(self):
        # make_incident'in VARSAYILAN olayları (core/tests_checks_export.py) 7 özelliğin hepsini
        # içermiyor (port_scan'de yalnızca n_conns/fail_ratio var, ssh_bruteforce'ta hiç yok) —
        # ikisi de burada atlanmalı, uydurma değerle doldurulmamalı.
        inc = make_incident("203.0.113.4")
        incidents.decide(inc.pk, self.user, "confirm")
        self.assertEqual(self.csv_rows(), [])

    def test_skip_count_is_reported_on_stderr(self):
        inc = make_incident("203.0.113.5")  # iki olay da eksik özellikli
        incidents.decide(inc.pk, self.user, "confirm")
        err = io.StringIO()
        call_command("export_ml_features", stdout=io.StringIO(), stderr=err)
        self.assertIn("2 olay sayısal özellik eksikliği nedeniyle atlandı", err.getvalue())

    def test_known_attack_type_gets_mitre_technique_id(self):
        inc = make_incident("203.0.113.6", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        rows = self.csv_rows()
        self.assertEqual(rows[0]["attck_id"], "T1046")
        self.assertEqual(rows[0]["attck_tactic"], "Discovery")

    def test_unknown_attack_type_has_empty_technique_fields(self):
        inc = make_incident("203.0.113.7", events=(("sql_injection", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        rows = self.csv_rows()
        self.assertEqual(rows[0]["attck_id"], "")
        self.assertEqual(rows[0]["attck_tactic"], "")

    def test_no_ip_in_output(self):
        inc = make_incident("203.0.113.8", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        text = self.export()
        self.assertNotIn("203.0.113.8", text)
        self.assertNotIn(f"user:{self.user.pk}", text)

    def test_csv_and_jsonl_agree_on_label(self):
        inc = make_incident("203.0.113.9", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        self.assertEqual(self.csv_rows()[0]["label"], self.jsonl_rows()[0]["label"])

    def test_writes_file_and_reports_count(self):
        inc = make_incident("203.0.113.10", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.csv")
            out = io.StringIO()
            call_command("export_ml_features", "--out", path, stdout=out)
            self.assertIn("1 olay", out.getvalue())
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(len(fh.read().splitlines()), 2)  # başlık + 1 satır

    def test_bad_path_is_a_command_error(self):
        with self.assertRaises(CommandError):
            call_command("export_ml_features", "--out", "/nonexistent-dir/x.csv", stdout=io.StringIO())

    def test_bad_since_date_is_a_command_error(self):
        with self.assertRaises(CommandError):
            call_command("export_ml_features", "--since", "not-a-date", stdout=io.StringIO())

    def test_empty_store_exports_only_the_csv_header(self):
        # export_decisions'tan FARKLI olarak CSV başlığı sütun kümesi sabittir (FIELDS) — satır
        # olmasa da yazılır, böylece indirilen dosya her zaman aynı şemaya sahip olur.
        self.assertEqual(self.export().strip(), ",".join(
            ["event_id", "incident_id", "attack_type", "attck_id", "attck_tactic", "n_conns",
             "n_dst_ports", "n_dst_hosts", "fail_ratio", "mean_duration", "mean_bytes",
             "top_port_share", "xgb_score", "ae_score", "lstm_score", "risk_score", "risk_level",
             "label", "decided_at"]
        ))

    def test_empty_store_exports_nothing_in_jsonl(self):
        self.assertEqual(self.export("--format", "jsonl"), "")

    def test_label_matches_export_decisions_for_the_same_incident(self):
        # İki komutun da AYNI kaynaktan (core.decision_export) etiketlediğini doğrudan doğrular —
        # bu testin asıl amacı, refactor sonrası iki komutun birbirinden SAPMADIĞINI garanti etmek.
        inc = make_incident("203.0.113.11", events=(("port_scan", FULL_FEATURES),))
        incidents.decide(inc.pk, self.user, "confirm")
        ml_label = self.csv_rows()[0]["label"]

        out = io.StringIO()
        call_command("export_decisions", "--format", "csv", stdout=out)
        decisions_rows = list(csv.DictReader(io.StringIO(out.getvalue())))
        self.assertEqual(ml_label, decisions_rows[0]["label"])
