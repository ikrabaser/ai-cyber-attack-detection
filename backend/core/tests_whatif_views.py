"""/panel/api/topology/ ve /panel/api/whatif/ testleri: Senaryo Analizi panelinin yapılandırılmış
form akışı (bkz. core/views_panel.py:topology_view/whatif_view). core.whatif'in kendi mantığı
core.tests_whatif'te ayrıntılı test edildi; burada yalnızca HTTP katmanını (yetki, doğrulama,
dispatch, denetim kaydı) doğruluyoruz."""

import json

from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import AuditLog, Dependency, Device, Event, FirewallRule

User = get_user_model()


class TopologyViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("guest", password="x")

    def test_requires_staff(self):
        self.assertEqual(self.client.get("/panel/api/topology/").status_code, 403)
        self.client.force_login(self.plain)
        self.assertEqual(self.client.get("/panel/api/topology/").status_code, 403)

    def test_lists_devices_and_rules(self):
        Device.objects.create(name="web-sunucu", ip_address="10.0.0.10", role="web")
        FirewallRule.objects.create(
            name="allow-db", source="10.0.0.10", destination="10.0.0.20", port=5432,
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        self.client.force_login(self.staff)
        resp = self.client.get("/panel/api/topology/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(len(data["devices"]), 1)
        self.assertEqual(data["devices"][0]["name"], "web-sunucu")
        self.assertEqual(len(data["firewall_rules"]), 1)
        self.assertEqual(data["firewall_rules"][0]["name"], "allow-db")


class WhatIfViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")
        self.client.force_login(self.staff)

    def post(self, body):
        return self.client.post(
            "/panel/api/whatif/", data=json.dumps(body), content_type="application/json"
        )

    def test_requires_staff(self):
        self.client.logout()
        resp = self.post({"scenario": "close_port", "device": "veritabani", "port": 5432})
        self.assertEqual(resp.status_code, 403)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get("/panel/api/whatif/").status_code, 405)

    def test_invalid_json_returns_400(self):
        resp = self.client.post(
            "/panel/api/whatif/", data="not json", content_type="application/json"
        )
        self.assertEqual(resp.status_code, 400)

    def test_unknown_scenario_returns_400(self):
        resp = self.post({"scenario": "wormhole_the_firewall"})
        self.assertEqual(resp.status_code, 400)

    def test_close_port_scenario(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        resp = self.post({"scenario": "close_port", "device": "veritabani", "port": 5432})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["verdict"]["level"], "high")

    def test_close_port_unknown_device_returns_400(self):
        resp = self.post({"scenario": "close_port", "device": "yok-boyle-bir-cihaz", "port": 80})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.json())

    def test_isolate_host_scenario(self):
        resp = self.post({"scenario": "isolate_host", "device": "web-sunucu"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["scenario"], "isolate_host")

    def test_firewall_rule_change_scenario(self):
        rule = FirewallRule.objects.create(
            name="allow-db", source="10.0.0.10", destination="10.0.0.20", port=5432,
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        resp = self.post({"scenario": "firewall_rule_change", "rule_id": rule.pk, "new_action": "deny"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["scenario"], "change_firewall_rule")

    def test_vulnerability_risk_scenario(self):
        resp = self.post({"scenario": "vulnerability_risk", "cve_id": "CVE-2099-1"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["scenario"], "vulnerability_risk")

    def test_false_positive_safety_scenario(self):
        event = Event.objects.create(
            source_ip="203.0.113.5", target_host="10.0.0.10", attack_type="port_scan",
            risk_score=0.2, risk_level=Event.Level.LOW,
        )
        resp = self.post({"scenario": "false_positive_safety", "event_id": event.pk})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["scenario"], "false_positive_safety")

    def test_false_positive_safety_unknown_event_returns_400(self):
        resp = self.post({"scenario": "false_positive_safety", "event_id": 99999})
        self.assertEqual(resp.status_code, 400)

    def test_successful_scenario_is_audited(self):
        self.post({"scenario": "isolate_host", "device": "web-sunucu"})
        entry = AuditLog.objects.get(verb="whatif_analysis")
        self.assertEqual(entry.target, "isolate_host")
        self.assertEqual(entry.detail["device"], "web-sunucu")
        self.assertEqual(entry.actor, f"user:{self.staff.pk}")

    def test_failed_scenario_is_not_audited(self):
        self.post({"scenario": "isolate_host", "device": "yok"})
        self.assertFalse(AuditLog.objects.filter(verb="whatif_analysis").exists())
