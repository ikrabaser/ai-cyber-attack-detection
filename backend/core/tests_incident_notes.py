import json

from django.test import TestCase

from . import incident_detail, incident_printout, rbac
from .ingest import ingest_event
from .models import AuditLog, IncidentNote
from .testing import make_operator

URL = "/panel/api/incident/notes/"


def _incident(ip="203.0.113.7", replay=False):
    return ingest_event({"source_ip": ip, "target_host": "db-01", "attack_type": "brute_force",
                         "risk_score": 0.9}, replay=replay).incident_id


class IncidentNoteTests(TestCase):
    def _post(self, body):
        return self.client.post(URL, json.dumps(body), content_type="application/json")

    def test_analyst_adds_a_note_that_shows_in_detail_audit_and_report(self):
        inc = _incident()
        user = make_operator("ayse", roles=[rbac.ANALYST])
        self.client.force_login(user)
        resp = self._post({"incident_id": inc, "text": "  Lab saldırısı,   sunucu sahibine\n\n\n\nhaber verildi. "})
        self.assertEqual(resp.status_code, 201)
        note = resp.json()["note"]
        self.assertEqual(note["author"], "ayse")
        self.assertEqual(note["text"], "Lab saldırısı, sunucu sahibine\n\nhaber verildi.")
        self.assertEqual([n["text"] for n in incident_detail.build_incident(str(inc))["notes"]], [note["text"]])
        log = AuditLog.objects.get(verb="incident_note_added")
        self.assertEqual(log.actor, f"user:{user.pk}")
        self.assertEqual(log.detail["text"], note["text"])
        self.assertEqual(incident_printout.build_report(str(inc), user)["notes"][0]["author"], "ayse")
        self.assertIn("Analist notları", self.client.get(f"/panel/incident/{inc}/report/").content.decode())

    def test_viewer_can_read_but_not_write_and_bad_input_is_refused(self):
        inc = _incident()
        self.client.force_login(make_operator("izleyici", roles=[rbac.VIEWER]))
        self.assertEqual(self._post({"incident_id": inc, "text": "deneme"}).status_code, 403)
        self.assertEqual(self.client.get(f"/panel/api/incident/?id={inc}").json()["notes"], [])
        self.client.force_login(make_operator("ops"))
        self.assertEqual(self._post({"incident_id": inc, "text": "   "}).status_code, 400)
        self.assertEqual(self._post({"incident_id": inc, "text": "x" * 1001}).status_code, 400)
        self.assertEqual(self._post({"incident_id": 999999, "text": "deneme"}).status_code, 404)
        self.assertEqual(self._post({"text": "deneme"}).status_code, 400)
        self.assertFalse(IncidentNote.objects.exists())

    def test_notes_on_replays_are_flagged_and_csrf_is_enforced(self):
        inc = _incident("10.77.0.20", replay=True)
        user = make_operator("ops")
        self.client.force_login(user)
        self.assertEqual(self._post({"incident_id": inc, "text": "tekrar"}).status_code, 201)
        self.assertTrue(AuditLog.objects.get(verb="incident_note_added").detail["replay"])
        strict = self.client_class(enforce_csrf_checks=True)
        strict.force_login(user)
        self.assertEqual(strict.post(URL, json.dumps({"incident_id": inc, "text": "x"}), content_type="application/json").status_code, 403)

    def test_panel_has_the_notes_form(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="incd-note-form"', html)
        self.assertIn("function renderNotes(notes)", html)
