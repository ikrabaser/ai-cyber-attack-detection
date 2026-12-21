from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from . import attck, realtime
from .attck import attck_for
from .models import Event, Incident
from .tests import make_event

User = get_user_model()
URL = "/panel/api/attck-matrix/"


class AttckMappingTests(TestCase):
    def test_known_attack_types_map_to_a_technique(self):
        self.assertEqual(attck_for("port_scan"), {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"})
        self.assertEqual(attck_for("brute_force"), {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"})

    def test_unknown_attack_type_has_no_mapping(self):
        self.assertIsNone(attck_for("ssh_bruteforce"))
        self.assertIsNone(attck_for("unknown"))
        self.assertIsNone(attck_for(""))
        self.assertIsNone(attck_for(None))


class AttckInPayloadsTests(TestCase):
    def test_event_payload_carries_the_mapping(self):
        event = make_event()
        event.attack_type = "port_scan"
        event.save()
        self.assertEqual(realtime.event_payload(event)["attck"], attck_for("port_scan"))

    def test_event_payload_is_none_for_unmapped_attack_type(self):
        event = make_event()  # attack_type="ssh_bruteforce" varsayılanı, eşlemesiz
        self.assertIsNone(realtime.event_payload(event)["attck"])

    def test_incident_payload_carries_the_mapping(self):
        now = timezone.now()
        incident = Incident.objects.create(
            source_ip="203.0.113.7", attack_type="brute_force", risk_level="high",
            max_risk=0.9, first_seen=now, last_seen=now,
        )
        self.assertEqual(realtime.incident_payload(incident)["attck"], attck_for("brute_force"))


def _incident(ip, attack_type, when=None):
    when = when or timezone.now()
    return Incident.objects.create(
        source_ip=ip, risk_level=Event.Level.HIGH, max_risk=0.9,
        attack_type=attack_type, first_seen=when, last_seen=when,
    )


class CoverageMatrixTests(TestCase):
    def test_tactic_order_is_the_standard_14_and_all_present(self):
        result = attck.coverage_matrix()
        self.assertEqual([t["tactic"] for t in result["tactics"]], attck.TACTIC_ORDER)
        self.assertEqual(len(result["tactics"]), 14)

    def test_no_incidents_means_nothing_is_covered(self):
        result = attck.coverage_matrix()
        for tactic in result["tactics"]:
            for tech in tactic["techniques"]:
                self.assertFalse(tech["covered"])
                self.assertEqual(tech["incident_count"], 0)
                self.assertIsNone(tech["last_seen"])
        self.assertEqual(result["covered_technique_count"], 0)
        self.assertEqual(result["coverage_ratio"], 0.0)

    def test_known_technique_with_an_incident_is_covered(self):
        _incident("203.0.113.1", "port_scan")
        result = attck.coverage_matrix()
        discovery = next(t for t in result["tactics"] if t["tactic"] == "Discovery")
        self.assertEqual(len(discovery["techniques"]), 1)
        tech = discovery["techniques"][0]
        self.assertEqual(tech["attack_type"], "port_scan")
        self.assertEqual(tech["id"], "T1046")
        self.assertEqual(tech["name"], "Network Service Discovery")
        self.assertTrue(tech["covered"])
        self.assertEqual(tech["incident_count"], 1)

    def test_unmapped_attack_type_is_ignored(self):
        _incident("203.0.113.1", "unknown")
        result = attck.coverage_matrix()
        self.assertEqual(result["covered_technique_count"], 0)

    def test_incident_count_counts_all_incidents_for_that_attack_type(self):
        _incident("203.0.113.1", "brute_force")
        _incident("203.0.113.2", "brute_force")
        result = attck.coverage_matrix()
        cred_access = next(t for t in result["tactics"] if t["tactic"] == "Credential Access")
        self.assertEqual(cred_access["techniques"][0]["incident_count"], 2)

    def test_last_seen_is_the_most_recent_incident(self):
        older = timezone.now() - timedelta(days=5)
        newer = timezone.now() - timedelta(hours=1)
        _incident("203.0.113.1", "port_scan", when=older)
        _incident("203.0.113.2", "port_scan", when=newer)
        result = attck.coverage_matrix()
        discovery = next(t for t in result["tactics"] if t["tactic"] == "Discovery")
        self.assertEqual(discovery["techniques"][0]["last_seen"], newer.isoformat())

    def test_tactic_with_no_known_technique_has_an_empty_list(self):
        result = attck.coverage_matrix()
        exfil = next(t for t in result["tactics"] if t["tactic"] == "Exfiltration")
        self.assertEqual(exfil["techniques"], [])

    def test_coverage_ratio_is_a_fraction_of_known_techniques_not_the_full_mitre_matrix(self):
        _incident("203.0.113.1", "port_scan")  # yalnızca 1/2 bilinen teknik kapsanıyor
        result = attck.coverage_matrix()
        self.assertEqual(result["known_technique_count"], 2)
        self.assertEqual(result["covered_technique_count"], 1)
        self.assertEqual(result["coverage_ratio"], 0.5)


class AttckMatrixViewAuthTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("user", password="x")

    def test_anonymous_and_non_staff_get_403_json(self):
        self.assertEqual(self.client.get(URL).status_code, 403)
        self.client.force_login(self.plain)
        resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp["Content-Type"], "application/json")

    def test_post_is_rejected(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.post(URL).status_code, 405)

    def test_response_is_not_cached(self):
        self.client.force_login(self.staff)
        resp = self.client.get(URL)
        self.assertEqual(resp["Cache-Control"], "no-store")


class AttckMatrixViewContentTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_matches_coverage_matrix(self):
        _incident("203.0.113.1", "port_scan")
        resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), attck.coverage_matrix())
