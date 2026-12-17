"""core.whatif testleri: topoloji/bağımlılık/firewall kuralı grafiği üzerinde saf, deterministik
senaryo hesaplamaları. Hiçbiri LLM çağırmaz — burada test edilen tamamen Python mantığı."""

from django.test import TestCase

from . import whatif
from .models import (
    Dependency, Device, DeviceService, Event, FirewallRule, Incident, KnownExploitedVulnerability,
)


class EffectiveActionForFlowTests(TestCase):
    def test_no_rules_defaults_to_deny(self):
        """Whitelist modeli: eşleşen kural yoksa varsayılan DENY — bu, bir ALLOW kuralının
        devre dışı bırakılmasının gerçekten bir bağlantıyı 'kesebilmesi' için gereklidir."""
        action, rule = whatif.effective_action_for_flow("10.0.0.1", "10.0.0.2", 80, "tcp", rules=[])
        self.assertEqual(action, FirewallRule.Action.DENY)
        self.assertIsNone(rule)

    def test_matching_deny_rule_wins(self):
        deny = FirewallRule.objects.create(
            name="deny-db", source="any", destination="10.0.0.2", port=5432, protocol="tcp",
            action=FirewallRule.Action.DENY, priority=10,
        )
        action, rule = whatif.effective_action_for_flow("10.0.0.1", "10.0.0.2", 5432, "tcp")
        self.assertEqual(action, FirewallRule.Action.DENY)
        self.assertEqual(rule, deny)

    def test_lower_priority_number_wins_over_higher(self):
        FirewallRule.objects.create(
            name="allow-all", source="any", destination="any", port=None, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=200,
        )
        FirewallRule.objects.create(
            name="deny-specific", source="any", destination="10.0.0.2", port=5432, protocol="tcp",
            action=FirewallRule.Action.DENY, priority=10,
        )
        action, _ = whatif.effective_action_for_flow("10.0.0.1", "10.0.0.2", 5432, "tcp")
        self.assertEqual(action, FirewallRule.Action.DENY)

    def test_cidr_source_matches(self):
        FirewallRule.objects.create(
            name="allow-all", source="any", destination="any", port=None, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=200,
        )
        FirewallRule.objects.create(
            name="deny-subnet", source="10.0.1.0/24", destination="any", port=None, protocol="tcp",
            action=FirewallRule.Action.DENY, priority=10,
        )
        action, _ = whatif.effective_action_for_flow("10.0.1.55", "10.0.0.2", 80, "tcp")
        self.assertEqual(action, FirewallRule.Action.DENY)
        # Alt ağın dışındaki bir kaynak deny-subnet'e hiç uğramaz, daha düşük öncelikli
        # allow-all'a düşer.
        action2, _ = whatif.effective_action_for_flow("10.0.2.55", "10.0.0.2", 80, "tcp")
        self.assertEqual(action2, FirewallRule.Action.ALLOW)

    def test_disabled_rule_is_ignored(self):
        FirewallRule.objects.create(
            name="allow-all", source="any", destination="any", port=None, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=200,
        )
        FirewallRule.objects.create(
            name="deny-db", source="any", destination="10.0.0.2", port=5432, protocol="tcp",
            action=FirewallRule.Action.DENY, priority=10, enabled=False,
        )
        action, _ = whatif.effective_action_for_flow("10.0.0.1", "10.0.0.2", 5432, "tcp")
        self.assertEqual(action, FirewallRule.Action.ALLOW)

    def test_protocol_mismatch_is_ignored(self):
        FirewallRule.objects.create(
            name="allow-all", source="any", destination="any", port=None, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=200,
        )
        FirewallRule.objects.create(
            name="deny-udp", source="any", destination="10.0.0.2", port=53, protocol="udp",
            action=FirewallRule.Action.DENY, priority=10,
        )
        action, _ = whatif.effective_action_for_flow("10.0.0.1", "10.0.0.2", 53, "tcp")
        self.assertEqual(action, FirewallRule.Action.ALLOW)


class RiskScoringTests(TestCase):
    """_risk_score_from_level ve _port_exposure: açıklanabilir, deterministik yardımcılar."""

    def test_unknown_level_returns_none_not_a_fabricated_number(self):
        self.assertIsNone(whatif._risk_score_from_level("unknown"))

    def test_bands_are_ordered_and_bounded(self):
        low = whatif._risk_score_from_level("low")
        medium = whatif._risk_score_from_level("medium")
        high = whatif._risk_score_from_level("high")
        self.assertLess(low, medium)
        self.assertLess(medium, high)
        self.assertLessEqual(high, 100)

    def test_hard_count_nudges_score_up_within_bound(self):
        base = whatif._risk_score_from_level("high")
        bumped = whatif._risk_score_from_level("high", hard_count=10)
        self.assertGreaterEqual(bumped, base)
        self.assertLessEqual(bumped, 100)

    def test_port_exposure_broad_when_any_source_allows(self):
        device = Device.objects.create(name="web", ip_address="10.0.0.10")
        FirewallRule.objects.create(
            name="allow-web", source="any", destination="10.0.0.10", port=443, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        self.assertEqual(whatif._port_exposure(device, 443, "tcp"), "broad")

    def test_port_exposure_narrow_when_only_specific_source_allows(self):
        device = Device.objects.create(name="db", ip_address="10.0.0.20")
        FirewallRule.objects.create(
            name="allow-app", source="10.0.0.10", destination="10.0.0.20", port=5432, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        self.assertEqual(whatif._port_exposure(device, 5432, "tcp"), "narrow")

    def test_port_exposure_none_when_no_allow_rule(self):
        device = Device.objects.create(name="db", ip_address="10.0.0.20")
        self.assertEqual(whatif._port_exposure(device, 5432, "tcp"), "none")


class ClosePortTests(TestCase):
    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")
        DeviceService.objects.create(device=self.db, port=5432, protocol="tcp", name="postgres")

    def test_unknown_device_returns_error(self):
        result = whatif.close_port("yok-boyle-bir-cihaz", 5432)
        self.assertIn("error", result)

    def test_invalid_port_returns_error(self):
        result = whatif.close_port("veritabani", "bes-bin-dort-yuz-otuz-iki")
        self.assertIn("error", result)

    def test_no_dependents_is_low_risk(self):
        result = whatif.close_port("veritabani", 5432)
        self.assertEqual(result["affected_count"], 0)
        self.assertEqual(result["verdict"]["level"], "low")
        self.assertEqual(result["service_name"], "postgres")

    def test_hard_dependency_is_high_risk(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.close_port("10.0.0.20", 5432, "tcp")
        self.assertEqual(result["affected_count"], 1)
        self.assertEqual(result["hard_dependents_count"], 1)
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertEqual(result["affected_manual"][0]["device"], "web-sunucu")
        self.assertGreaterEqual(result["operational_risk_score"], 80)
        self.assertIn(result["security_benefit"]["level"], ("low", "medium", "high"))
        graph = result["graph"]
        target_node = next(n for n in graph["nodes"] if n["name"] == "veritabani")
        self.assertEqual(target_node["status"], "target")
        source_node = next(n for n in graph["nodes"] if n["name"] == "web-sunucu")
        self.assertEqual(source_node["status"], "affected")
        self.assertEqual(len(graph["edges"]), 1)

    def test_broadly_allowed_port_has_high_security_benefit(self):
        FirewallRule.objects.create(
            name="allow-db-any", source="any", destination="10.0.0.20", port=5432, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        result = whatif.close_port("veritabani", 5432)
        self.assertEqual(result["security_benefit"]["level"], "high")

    def test_soft_dependency_is_medium_risk(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.close_port("veritabani", 5432)
        self.assertEqual(result["verdict"]["level"], "medium")

    def test_observed_dependency_is_reported_separately(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.OBSERVED,
            observation_count=4,
        )
        result = whatif.close_port("veritabani", 5432)
        self.assertEqual(result["affected_manual"], [])
        self.assertEqual(len(result["affected_observed"]), 1)
        self.assertEqual(result["affected_observed"][0]["observation_count"], 4)

    def test_different_port_on_same_device_is_unaffected(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.close_port("veritabani", 22)
        self.assertEqual(result["affected_count"], 0)


class IsolateHostTests(TestCase):
    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(
            name="veritabani", ip_address="10.0.0.20", criticality=Device.Criticality.CRITICAL,
        )
        self.backup = Device.objects.create(name="yedekleme", ip_address="10.0.0.30")

    def test_unknown_device_returns_error(self):
        self.assertIn("error", whatif.isolate_host("yok"))

    def test_no_dependencies_is_low_risk(self):
        result = whatif.isolate_host("yedekleme")
        self.assertEqual(result["verdict"]["level"], "low")

    def test_incoming_hard_dependency_is_high_risk(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.isolate_host("veritabani")
        self.assertEqual(result["hard_dependents_count"], 1)
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertEqual(result["depends_on_this"]["manual"][0]["device"], "web-sunucu")
        self.assertIsNotNone(result["operational_risk_score"])
        self.assertEqual(result["security_benefit"]["level"], "unknown")  # kayıtlı servis yok
        graph = result["graph"]
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "veritabani")["status"], "target")
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "web-sunucu")["status"], "affected")

    def test_broadly_exposed_service_has_high_security_benefit(self):
        DeviceService.objects.create(device=self.db, port=5432, protocol="tcp", name="postgres")
        FirewallRule.objects.create(
            name="allow-any", source="any", destination="10.0.0.20", port=5432, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        result = whatif.isolate_host("veritabani")
        self.assertEqual(result["security_benefit"]["level"], "high")

    def test_outgoing_dependency_is_reported_too(self):
        Dependency.objects.create(
            source_device=self.db, target_device=self.backup, target_port=22,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.isolate_host("veritabani")
        self.assertEqual(result["this_depends_on"]["manual"][0]["device"], "yedekleme")
        self.assertEqual(result["this_depends_on"]["manual"][0]["port"], 22)


class ChangeFirewallRuleTests(TestCase):
    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")
        self.rule = FirewallRule.objects.create(
            name="allow-db", source="10.0.0.10", destination="10.0.0.20", port=5432, protocol="tcp",
            action=FirewallRule.Action.ALLOW, priority=10,
        )

    def test_unknown_rule_returns_error(self):
        self.assertIn("error", whatif.change_firewall_rule(99999, new_action="deny"))

    def test_missing_change_spec_returns_error(self):
        self.assertIn("error", whatif.change_firewall_rule(self.rule.pk))

    def test_invalid_new_action_returns_error(self):
        self.assertIn("error", whatif.change_firewall_rule(self.rule.pk, new_action="maybe"))

    def test_denying_allow_rule_cuts_hard_dependency(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.change_firewall_rule(self.rule.pk, new_action="deny")
        self.assertEqual(len(result["connections_cut"]), 1)
        self.assertEqual(result["connections_cut"][0]["target_device"], "veritabani")
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertGreaterEqual(result["operational_risk_score"], 80)
        self.assertEqual(result["security_benefit"]["level"], "medium")  # kural "any" değil, 10.0.0.10'a özel
        self.assertEqual(len(result["graph"]["edges"]), 1)
        self.assertEqual(result["graph"]["edges"][0]["status"], "cut")

    def test_loosening_a_rule_has_no_security_benefit(self):
        deny_rule = FirewallRule.objects.create(
            name="deny-db", source="any", destination="10.0.0.20", port=5432, protocol="tcp",
            action=FirewallRule.Action.DENY, priority=5,
        )
        result = whatif.change_firewall_rule(deny_rule.pk, new_action="allow")
        self.assertEqual(result["security_benefit"]["level"], "none")

    def test_disabling_rule_with_no_other_allow_cuts_connection(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.change_firewall_rule(self.rule.pk, disable=True)
        self.assertEqual(len(result["connections_cut"]), 1)
        self.assertEqual(result["verdict"]["level"], "medium")

    def test_unrelated_dependency_is_not_reported_as_cut(self):
        other = Device.objects.create(name="baska-cihaz", ip_address="10.0.0.40")
        Dependency.objects.create(
            source_device=self.web, target_device=other, target_port=22, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.change_firewall_rule(self.rule.pk, new_action="deny")
        self.assertEqual(result["connections_cut"], [])

    def test_dependency_without_port_is_counted_as_skipped_not_evaluated(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=None, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.change_firewall_rule(self.rule.pk, new_action="deny")
        self.assertEqual(result["connections_cut"], [])
        self.assertEqual(result["edges_without_port_info_skipped"], 1)

    def test_allowing_a_deny_rule_reports_newly_opened(self):
        self.rule.action = FirewallRule.Action.DENY
        self.rule.save(update_fields=["action"])
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.change_firewall_rule(self.rule.pk, new_action="allow")
        self.assertEqual(len(result["connections_opened"]), 1)
        self.assertEqual(result["connections_cut"], [])


class VulnerabilityRiskTests(TestCase):
    def setUp(self):
        self.device = Device.objects.create(
            name="web-sunucu", ip_address="10.0.0.10", criticality=Device.Criticality.CRITICAL,
        )

    def test_unknown_cve_is_unknown_level(self):
        result = whatif.vulnerability_risk("CVE-2099-99999")
        self.assertFalse(result["known_exploited"])
        self.assertEqual(result["verdict"]["level"], "unknown")
        self.assertIsNone(result["operational_risk_score"])  # veri yetersiz, sayı uydurulmaz
        self.assertEqual(result["security_benefit"]["level"], "unknown")

    def test_known_exploited_cve_is_high_level(self):
        KnownExploitedVulnerability.objects.create(
            cve_id="CVE-2024-12345", vendor_project="Acme", product="Widget",
            known_ransomware_use=True,
        )
        result = whatif.vulnerability_risk("cve-2024-12345")
        self.assertTrue(result["known_exploited"])
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertIn("fidye", result["verdict"]["note"])
        self.assertGreaterEqual(result["operational_risk_score"], 80)
        self.assertEqual(result["security_benefit"]["level"], "high")
        self.assertTrue(result["graph"]["not_applicable"])

    def test_device_dependents_are_included_when_device_given(self):
        other = Device.objects.create(name="istemci", ip_address="10.0.0.11")
        Dependency.objects.create(
            source_device=other, target_device=self.device, target_port=443,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        KnownExploitedVulnerability.objects.create(cve_id="CVE-2024-1", vendor_project="A", product="B")
        result = whatif.vulnerability_risk("CVE-2024-1", "web-sunucu")
        self.assertEqual(result["dependents_count"], 1)
        self.assertEqual(result["device_criticality"], "critical")


class FalsePositiveSafetyTests(TestCase):
    def setUp(self):
        self.device = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")

    def make_event(self, source_ip="203.0.113.5", target_host="10.0.0.10", risk=0.3, level=Event.Level.LOW):
        return Event.objects.create(
            source_ip=source_ip, target_host=target_host, attack_type="port_scan",
            risk_score=risk, risk_level=level,
        )

    def test_unknown_event_returns_error(self):
        self.assertIn("error", whatif.false_positive_safety(99999))

    def test_low_risk_isolated_event_is_safe_to_mark_false_positive(self):
        event = self.make_event()
        result = whatif.false_positive_safety(event.pk)
        self.assertEqual(result["verdict"]["level"], "low")
        self.assertEqual(result["security_benefit"]["level"], "none")  # bu bir eylem değil
        self.assertTrue(result["graph"]["not_applicable"])

    def test_high_risk_event_is_unsafe(self):
        event = self.make_event(risk=0.95, level=Event.Level.HIGH)
        result = whatif.false_positive_safety(event.pk)
        self.assertEqual(result["verdict"]["level"], "high")

    def test_prior_confirmed_incident_from_same_source_is_unsafe(self):
        event = self.make_event()
        Incident.objects.create(
            source_ip=event.source_ip, status=Incident.Status.CONFIRMED,
            risk_level=Event.Level.HIGH, max_risk=0.9, event_count=1,
            first_seen=event.created_at, last_seen=event.created_at,
        )
        result = whatif.false_positive_safety(event.pk)
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertEqual(result["confirmed_incidents_from_same_source"], 1)

    def test_critical_target_device_is_medium_risk(self):
        self.device.criticality = Device.Criticality.CRITICAL
        self.device.save(update_fields=["criticality"])
        event = self.make_event()
        result = whatif.false_positive_safety(event.pk)
        self.assertEqual(result["verdict"]["level"], "medium")
        self.assertEqual(result["target_device"], "web-sunucu")

    def test_many_repeat_events_from_same_source_is_medium_risk(self):
        event = self.make_event()
        for _ in range(whatif.HIGH_REPEAT_EVENT_THRESHOLD):
            self.make_event()
        result = whatif.false_positive_safety(event.pk)
        self.assertEqual(result["verdict"]["level"], "medium")


class LateralMovementRiskTests(TestCase):
    """Dijital ikiz — yanal hareket simülasyonu: Dependency.source_device -> target_device
    yönünü (ele geçirilen cihazın ZATEN GİDEN bağlantısı) izleyen BFS."""

    def setUp(self):
        self.web = Device.objects.create(name="web-01", ip_address="10.0.0.10")
        self.app = Device.objects.create(name="app-01", ip_address="10.0.0.11")
        self.db = Device.objects.create(
            name="db-01", ip_address="10.0.0.20", criticality=Device.Criticality.CRITICAL,
        )
        self.isolated = Device.objects.create(name="yedekleme", ip_address="10.0.0.30")

    def test_unknown_device_returns_error(self):
        self.assertIn("error", whatif.lateral_movement_risk("yok"))

    def test_no_outgoing_dependency_is_low_risk_with_empty_reachable(self):
        result = whatif.lateral_movement_risk("yedekleme")
        self.assertEqual(result["verdict"]["level"], "low")
        self.assertEqual(result["reachable"], [])
        self.assertEqual(result["reached_count"], 0)

    def test_incoming_only_dependency_does_not_count_as_reachable(self):
        """Başka bir cihazın BUNA bağımlı olması (gelen bağımlılık) bir sıçrama imkânı değildir —
        yalnızca GİDEN (source_device=bu cihaz) bağımlılıklar izlenir."""
        Dependency.objects.create(
            source_device=self.web, target_device=self.isolated, target_port=22,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("yedekleme")
        self.assertEqual(result["reachable"], [])

    def test_direct_dependency_to_critical_device_is_high_risk_at_one_hop(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("web-01")
        self.assertEqual(result["verdict"]["level"], "high")
        self.assertEqual(result["reached_count"], 1)
        self.assertEqual(result["reachable"][0]["device"], "db-01")
        self.assertEqual(result["reachable"][0]["hops"], 1)
        self.assertEqual(result["reachable"][0]["via"], "web-01")
        self.assertIsNotNone(result["operational_risk_score"])
        graph = result["graph"]
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "web-01")["status"], "target")
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "db-01")["status"], "affected")

    def test_two_hop_chain_reports_correct_hop_count_and_indirect_status(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.app, target_port=8080,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        Dependency.objects.create(
            source_device=self.app, target_device=self.db, target_port=5432,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("web-01")
        self.assertEqual(result["reached_count"], 2)
        by_name = {r["device"]: r for r in result["reachable"]}
        self.assertEqual(by_name["app-01"]["hops"], 1)
        self.assertEqual(by_name["db-01"]["hops"], 2)
        self.assertEqual(by_name["db-01"]["via"], "app-01")
        self.assertEqual(result["verdict"]["level"], "high")  # db-01 kritik, 2 adımda ulaşılıyor
        graph = result["graph"]
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "db-01")["status"], "indirect")
        self.assertEqual(next(n for n in graph["nodes"] if n["name"] == "app-01")["status"], "affected")

    def test_max_hops_limits_traversal(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.app, target_port=8080,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        Dependency.objects.create(
            source_device=self.app, target_device=self.db, target_port=5432,
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("web-01", max_hops=1)
        names = {r["device"] for r in result["reachable"]}
        self.assertEqual(names, {"app-01"})
        self.assertNotIn("db-01", names)

    def test_dependency_cycle_does_not_loop_forever_and_excludes_origin(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.app, target_port=8080,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        Dependency.objects.create(
            source_device=self.app, target_device=self.web, target_port=22,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("web-01")
        names = {r["device"] for r in result["reachable"]}
        self.assertEqual(names, {"app-01"})  # döngü var ama web-01 kendi listesinde değil

    def test_only_medium_criticality_reachable_is_medium_risk(self):
        self.app.criticality = Device.Criticality.HIGH
        self.app.save(update_fields=["criticality"])
        Dependency.objects.create(
            source_device=self.web, target_device=self.app, target_port=8080,
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.MANUAL,
        )
        result = whatif.lateral_movement_risk("web-01")
        self.assertEqual(result["verdict"]["level"], "medium")
