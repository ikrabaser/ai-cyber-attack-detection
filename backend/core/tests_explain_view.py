"""panel/api/explain/ view testleri: core.agent_tools.explain_event_classification'ın (bkz.
tests_agent_tools.py — hesaplamanın kendisi orada ayrıntılı test edildi) salt-okunur, staff'a
özel bir HTTP uç noktasına doğru kablolandığını doğrular (bkz. tests_source.py/tests_incident_panel.py
ile aynı desen)."""

from django.contrib.auth import get_user_model
from django.test import TestCase

from .ingest import ingest_event

User = get_user_model()

IP = "203.0.113.7"

ROW_PORT_SCAN = {
    "n_conns": 50, "n_dst_ports": 40, "n_dst_hosts": 1, "fail_ratio": 0.9,
    "mean_duration": 0.1, "mean_bytes": 60, "top_port_share": 0.05,
}


class ExplainViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("guest", password="x")

    def test_requires_staff_and_returns_json_403(self):
        event = ingest_event({"source_ip": IP, "risk_score": 0.9, "attack_type": "port_scan"})
        resp = self.client.get("/panel/api/explain/", {"id": event.pk})
        self.assertEqual((resp.status_code, resp.json()), (403, {"error": "yetkisiz"}))
        self.client.force_login(self.plain)
        self.assertEqual(self.client.get("/panel/api/explain/", {"id": event.pk}).status_code, 403)

    def test_bad_or_missing_id_gives_400_json(self):
        self.client.force_login(self.staff)
        for params in ({}, {"id": "abc"}):
            resp = self.client.get("/panel/api/explain/", params)
            self.assertEqual(resp.status_code, 400, params)
            self.assertIn("error", resp.json())

    def test_unknown_event_gives_404_json(self):
        self.client.force_login(self.staff)
        resp = self.client.get("/panel/api/explain/", {"id": 999999})
        self.assertEqual(resp.status_code, 404)
        self.assertIn("error", resp.json())

    def test_staff_gets_the_explanation_without_caching(self):
        self.client.force_login(self.staff)
        event = ingest_event({
            "source_ip": IP, "risk_score": 0.9, "attack_type": "port_scan",
            "xgb_label": "port_scan", "xgb_score": 0.98,
            "features": dict(ROW_PORT_SCAN, window_start=1000, top_port=80),
        })
        resp = self.client.get("/panel/api/explain/", {"id": event.pk})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Cache-Control"], "no-store")
        data = resp.json()
        self.assertEqual(data["event_id"], event.pk)
        self.assertEqual(data["xgb_shap"]["predicted_class"], "port_scan")
        self.assertIsNone(data["autoencoder_breakdown"])
        self.assertIsNone(data["lstm_window_sensitivity"])

    def test_post_is_not_allowed(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.post("/panel/api/explain/").status_code, 405)

    def test_panel_config_exposes_explain_url(self):
        self.client.force_login(self.staff)
        self.assertIn("/panel/api/explain/", self.client.get("/panel/").content.decode())
