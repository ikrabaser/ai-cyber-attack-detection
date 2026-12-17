"""/panel/api/topology/ ve /panel/api/whatif/ testleri: Senaryo Analizi panelinin yapılandırılmış
form akışı (bkz. core/views_panel.py:topology_view/whatif_view). core.whatif'in kendi mantığı
core.tests_whatif'te ayrıntılı test edildi; burada yalnızca HTTP katmanını (yetki, doğrulama,
dispatch, denetim kaydı) doğruluyoruz."""

import json

from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import AuditLog, Dependency, Device, DeviceService, Event, FirewallRule, ScenarioRun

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


class TopologyGraphViewTests(TestCase):
    """/panel/api/topology/graph/ (core/topology.py:full_graph): Scenario Lab'daki "Ağ haritası"
    bölümünün verisi — whatif_view'ın aksine girdi almaz, her zaman ağdaki TÜM cihaz/bağımlılığı
    döner (bkz. core/topology.py:full_graph docstring'i)."""

    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("guest", password="x")

    def test_requires_staff(self):
        self.assertEqual(self.client.get("/panel/api/topology/graph/").status_code, 403)
        self.client.force_login(self.plain)
        self.assertEqual(self.client.get("/panel/api/topology/graph/").status_code, 403)

    def test_empty_network_returns_empty_graph(self):
        self.client.force_login(self.staff)
        resp = self.client.get("/panel/api/topology/graph/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"nodes": [], "edges": []})

    def test_returns_all_devices_and_dependencies_unfiltered(self):
        web = Device.objects.create(name="web", ip_address="10.0.0.10", criticality=Device.Criticality.HIGH)
        db = Device.objects.create(name="db", ip_address="10.0.0.20", criticality=Device.Criticality.CRITICAL)
        # Bu senaryolarla (close_port/isolate_host) hiç ilgisi olmayan, bağımsız bir cihaz da var —
        # full_graph HİÇBİR filtre uygulamadığı için o da dönmeli.
        Device.objects.create(name="mon", ip_address="10.0.0.30", criticality=Device.Criticality.LOW)
        Dependency.objects.create(
            source_device=web, target_device=db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        self.client.force_login(self.staff)
        resp = self.client.get("/panel/api/topology/graph/")
        data = resp.json()
        self.assertEqual(len(data["nodes"]), 3)
        self.assertEqual(len(data["edges"]), 1)
        edge = data["edges"][0]
        self.assertEqual(edge["source"], web.pk)
        self.assertEqual(edge["target"], db.pk)
        self.assertEqual(edge["criticality"], "hard")
        self.assertEqual(edge["dependency_source"], "manual")
        self.assertEqual(edge["port"], 5432)
        node_crit = {n["id"]: n["criticality"] for n in data["nodes"]}
        self.assertEqual(node_crit[web.pk], "high")
        self.assertEqual(node_crit[db.pk], "critical")
        self.assertEqual(node_crit[Device.objects.get(name="mon").pk], "low")

    def test_post_not_allowed(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.post("/panel/api/topology/graph/").status_code, 405)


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

    def test_lateral_movement_risk_scenario(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        resp = self.post({"scenario": "lateral_movement_risk", "device": "web-sunucu"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["scenario"], "lateral_movement_risk")
        self.assertEqual(resp.json()["reached_count"], 1)

    def test_lateral_movement_risk_unknown_device_returns_400(self):
        resp = self.post({"scenario": "lateral_movement_risk", "device": "yok"})
        self.assertEqual(resp.status_code, 400)


class WhatIfStatsViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_requires_staff(self):
        self.client.logout()
        self.assertEqual(self.client.get("/panel/api/whatif/stats/").status_code, 403)

    def test_counts_devices_dependencies_and_real_scenarios_only(self):
        web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")
        Dependency.objects.create(source_device=web, target_device=db, target_port=5432, protocol="tcp")
        ScenarioRun.objects.create(scenario="isolate_host", impact_level="high", operational_risk_score=90, is_demo=False)
        ScenarioRun.objects.create(scenario="isolate_host", impact_level="low", operational_risk_score=10, is_demo=False)
        ScenarioRun.objects.create(scenario="isolate_host", impact_level="high", operational_risk_score=95, is_demo=True)  # demo, sayılmamalı

        resp = self.client.get("/panel/api/whatif/stats/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["network_assets"], 2)
        self.assertEqual(data["dependencies"], 1)
        self.assertEqual(data["saved_scenarios"], 2)
        self.assertEqual(data["high_risk_scenarios"], 1)


class WhatIfSaveViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD,
        )
        self.client.force_login(self.staff)

    def save(self, body):
        return self.client.post(
            "/panel/api/whatif/save/", data=json.dumps(body), content_type="application/json"
        )

    def test_requires_staff(self):
        self.client.logout()
        resp = self.save({"scenario": "isolate_host", "device": "web-sunucu"})
        self.assertEqual(resp.status_code, 403)

    def test_recomputes_rather_than_trusting_client_result(self):
        """İstemci sahte bir sonuç gönderse bile (ör. "result": {...}) bu YOK SAYILIR —
        sunucu senaryoyu kendi core.whatif'iyle yeniden çalıştırır."""
        resp = self.save({
            "scenario": "isolate_host", "device": "web-sunucu",
            "result": {"verdict": {"level": "low"}, "operational_risk_score": 1},  # sahte, yok sayılmalı
        })
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["impact_level"], data["result"]["verdict"]["level"])
        self.assertNotEqual(data["operational_risk_score"], 1)
        run = ScenarioRun.objects.get(pk=data["id"])
        self.assertEqual(run.result["scenario"], "isolate_host")

    def test_auto_generates_label_when_blank(self):
        resp = self.save({"scenario": "isolate_host", "device": "web-sunucu"})
        self.assertIn("web-sunucu", resp.json()["label"])

    def test_uses_provided_label(self):
        resp = self.save({"scenario": "isolate_host", "device": "web-sunucu", "label": "Haftalık kontrol"})
        self.assertEqual(resp.json()["label"], "Haftalık kontrol")

    def test_invalid_scenario_returns_400_and_saves_nothing(self):
        resp = self.save({"scenario": "isolate_host", "device": "yok-boyle-cihaz"})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(ScenarioRun.objects.exists())

    def test_is_demo_defaults_false(self):
        resp = self.save({"scenario": "isolate_host", "device": "web-sunucu"})
        self.assertFalse(ScenarioRun.objects.get(pk=resp.json()["id"]).is_demo)

    def test_save_lateral_movement_risk_scenario(self):
        resp = self.save({"scenario": "lateral_movement_risk", "device": "web-sunucu"})
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["result"]["scenario"], "lateral_movement_risk")
        self.assertIn("web-sunucu", data["label"])


class WhatIfHistoryViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)
        self.run1 = ScenarioRun.objects.create(
            scenario="isolate_host", label="eski", impact_level="low", operational_risk_score=20,
            params={"device": "a"}, result={"verdict": {"level": "low"}},
        )
        self.run2 = ScenarioRun.objects.create(
            scenario="close_port", label="yeni", impact_level="high", operational_risk_score=90,
            params={"device": "b"}, result={"verdict": {"level": "high"}},
        )
        self.demo_run = ScenarioRun.objects.create(scenario="isolate_host", is_demo=True)

    def test_requires_staff(self):
        self.client.logout()
        self.assertEqual(self.client.get("/panel/api/whatif/history/").status_code, 403)

    def test_lists_real_runs_newest_first_excluding_demo(self):
        resp = self.client.get("/panel/api/whatif/history/")
        results = resp.json()["results"]
        self.assertEqual([r["id"] for r in results], [self.run2.pk, self.run1.pk])

    def test_is_demo_filter(self):
        resp = self.client.get("/panel/api/whatif/history/?is_demo=true")
        results = resp.json()["results"]
        self.assertEqual([r["id"] for r in results], [self.demo_run.pk])

    def test_detail_includes_params_and_result(self):
        resp = self.client.get(f"/panel/api/whatif/history/{self.run1.pk}/")
        data = resp.json()
        self.assertEqual(data["params"], {"device": "a"})
        self.assertEqual(data["result"], {"verdict": {"level": "low"}})

    def test_detail_missing_returns_404(self):
        self.assertEqual(self.client.get("/panel/api/whatif/history/99999/").status_code, 404)

    def test_delete_removes_run(self):
        resp = self.client.delete(f"/panel/api/whatif/history/{self.run1.pk}/")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(ScenarioRun.objects.filter(pk=self.run1.pk).exists())

    def test_delete_missing_returns_404(self):
        self.assertEqual(self.client.delete("/panel/api/whatif/history/99999/").status_code, 404)


class DeviceCrudViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_requires_staff(self):
        self.client.logout()
        self.assertEqual(self.client.get("/panel/api/topology/devices/").status_code, 403)

    def test_create_list_and_detail(self):
        resp = self.client.post(
            "/panel/api/topology/devices/",
            data=json.dumps({"name": "web-sunucu", "ip_address": "10.0.0.10", "criticality": "high"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        device_id = resp.json()["id"]

        resp = self.client.get("/panel/api/topology/devices/")
        self.assertEqual(len(resp.json()["results"]), 1)

        resp = self.client.get(f"/panel/api/topology/devices/{device_id}/")
        self.assertEqual(resp.json()["name"], "web-sunucu")
        self.assertEqual(resp.json()["criticality"], "high")

    def test_create_missing_name_returns_400(self):
        resp = self.client.post(
            "/panel/api/topology/devices/",
            data=json.dumps({"ip_address": "10.0.0.10"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_create_duplicate_ip_returns_400(self):
        Device.objects.create(name="a", ip_address="10.0.0.10")
        resp = self.client.post(
            "/panel/api/topology/devices/",
            data=json.dumps({"name": "b", "ip_address": "10.0.0.10"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_update_device(self):
        device = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        resp = self.client.patch(
            f"/panel/api/topology/devices/{device.pk}/",
            data=json.dumps({"role": "web"}), content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        device.refresh_from_db()
        self.assertEqual(device.role, "web")

    def test_delete_device(self):
        device = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        resp = self.client.delete(f"/panel/api/topology/devices/{device.pk}/")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Device.objects.filter(pk=device.pk).exists())

    def test_detail_missing_returns_404(self):
        self.assertEqual(self.client.get("/panel/api/topology/devices/99999/").status_code, 404)


class DeviceServiceCrudViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)
        self.device = Device.objects.create(name="veritabani", ip_address="10.0.0.20")

    def test_create_and_delete_service(self):
        resp = self.client.post(
            f"/panel/api/topology/devices/{self.device.pk}/services/",
            data=json.dumps({"port": 5432, "protocol": "tcp", "name": "postgres"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        service_id = resp.json()["id"]
        self.assertTrue(DeviceService.objects.filter(pk=service_id, device=self.device).exists())

        resp = self.client.delete(f"/panel/api/topology/devices/{self.device.pk}/services/{service_id}/")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(DeviceService.objects.filter(pk=service_id).exists())

    def test_invalid_port_returns_400(self):
        resp = self.client.post(
            f"/panel/api/topology/devices/{self.device.pk}/services/",
            data=json.dumps({"port": "yok", "protocol": "tcp"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_device_not_found_returns_404(self):
        resp = self.client.post(
            "/panel/api/topology/devices/99999/services/",
            data=json.dumps({"port": 22, "protocol": "tcp"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 404)


class DependencyCrudViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")

    def test_create_is_always_manual_source(self):
        resp = self.client.post(
            "/panel/api/topology/dependencies/",
            data=json.dumps({
                "source_device": "web-sunucu", "target_device": "veritabani",
                "target_port": 5432, "protocol": "tcp", "criticality": "hard",
            }),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["source"], Dependency.Source.MANUAL)
        self.assertEqual(data["criticality"], "hard")

    def test_create_unknown_device_returns_400(self):
        resp = self.client.post(
            "/panel/api/topology/dependencies/",
            data=json.dumps({"source_device": "yok", "target_device": "veritabani"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_list_and_delete(self):
        dep = Dependency.objects.create(source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp")
        resp = self.client.get("/panel/api/topology/dependencies/")
        self.assertEqual(len(resp.json()["results"]), 1)

        resp = self.client.delete(f"/panel/api/topology/dependencies/{dep.pk}/")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Dependency.objects.filter(pk=dep.pk).exists())


class FirewallRuleCrudViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_create_list_update_delete(self):
        resp = self.client.post(
            "/panel/api/topology/firewall-rules/",
            data=json.dumps({
                "name": "allow-db", "source": "10.0.0.10", "destination": "10.0.0.20",
                "port": 5432, "protocol": "tcp", "action": "allow", "priority": 10,
            }),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        rule_id = resp.json()["id"]

        resp = self.client.get("/panel/api/topology/firewall-rules/")
        self.assertEqual(len(resp.json()["results"]), 1)

        resp = self.client.patch(
            f"/panel/api/topology/firewall-rules/{rule_id}/",
            data=json.dumps({"enabled": False, "action": "deny"}), content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["action"], "deny")
        self.assertFalse(resp.json()["enabled"])

        resp = self.client.delete(f"/panel/api/topology/firewall-rules/{rule_id}/")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(FirewallRule.objects.filter(pk=rule_id).exists())

    def test_create_missing_name_returns_400(self):
        resp = self.client.post(
            "/panel/api/topology/firewall-rules/",
            data=json.dumps({"source": "any"}), content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
