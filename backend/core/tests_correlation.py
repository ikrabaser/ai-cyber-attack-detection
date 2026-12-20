from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from . import correlation
from .ingest import ingest_event
from .models import Event, Incident


def send(ip, target, attack="brute_force", risk=0.92):
    return ingest_event(
        {"source_ip": ip, "target_host": target, "risk_score": risk, "attack_type": attack}
    )


@mock.patch("core.ingest.enqueue_investigation")
@mock.patch("core.realtime.publish")
class RelatedIncidentsTests(TestCase):
    def test_no_events_means_no_target_and_no_matches(self, *_mocks):
        incident = Incident.objects.create(
            source_ip="203.0.113.1",
            risk_level=Event.Level.HIGH,
            max_risk=0.9,
            attack_type="brute_force",
            first_seen=timezone.now(),
            last_seen=timezone.now(),
        )
        self.assertEqual(correlation.related_incidents(incident), [])

    def test_same_target_different_source_within_window_is_related(self, *_mocks):
        send("203.0.113.1", "web-01", attack="port_scan")
        send("203.0.113.2", "web-01", attack="brute_force")
        a = Incident.objects.get(source_ip="203.0.113.1")
        b = Incident.objects.get(source_ip="203.0.113.2")

        related = correlation.related_incidents(a)

        self.assertEqual(len(related), 1)
        self.assertEqual(related[0]["incident_id"], b.pk)
        self.assertEqual(related[0]["source_ip"], "203.0.113.2")
        self.assertEqual(related[0]["shared_target"], "web-01")
        self.assertEqual(related[0]["attck"]["id"], "T1110")
        # a önce tarama (Discovery) yaptı, b sonra kimlik bilgisi denemesi (Credential Access):
        # bu sırayla bilinen tek zincir, farklı IP'lerde de işaretlenmeli.
        self.assertEqual(related[0]["chain"], "Discovery → Credential Access")

    def test_same_source_is_never_its_own_match(self, *_mocks):
        send("203.0.113.1", "web-01")
        incident = Incident.objects.get(source_ip="203.0.113.1")
        self.assertEqual(correlation.related_incidents(incident), [])

    def test_different_target_is_not_related(self, *_mocks):
        send("203.0.113.1", "web-01")
        send("203.0.113.2", "db-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        self.assertEqual(correlation.related_incidents(a), [])

    def test_outside_time_window_is_not_related(self, *_mocks):
        send("203.0.113.1", "web-01")
        send("203.0.113.2", "web-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        b = Incident.objects.get(source_ip="203.0.113.2")
        far_past = timezone.now() - timezone.timedelta(hours=5)
        Incident.objects.filter(pk=b.pk).update(first_seen=far_past, last_seen=far_past)

        self.assertEqual(correlation.related_incidents(a, window_seconds=900), [])

    @override_settings(CORRELATION_WINDOW_SECONDS=60)
    def test_default_window_comes_from_settings(self, *_mocks):
        send("203.0.113.1", "web-01")
        send("203.0.113.2", "web-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        b = Incident.objects.get(source_ip="203.0.113.2")
        far_past = timezone.now() - timezone.timedelta(hours=1)
        Incident.objects.filter(pk=b.pk).update(first_seen=far_past, last_seen=far_past)

        self.assertEqual(correlation.related_incidents(a), [])

    def test_unmapped_attack_type_gives_none_attck_not_an_error(self, *_mocks):
        send("203.0.113.1", "web-01", attack="totally_unknown_type")
        send("203.0.113.2", "web-01", attack="totally_unknown_type")
        a = Incident.objects.get(source_ip="203.0.113.1")

        related = correlation.related_incidents(a)

        self.assertEqual(len(related), 1)
        self.assertIsNone(related[0]["attck"])
        self.assertIsNone(related[0]["chain"])

    def test_chain_is_none_in_reverse_order(self, *_mocks):
        # Önce kimlik bilgisi denemesi, SONRA tarama: gerçek bir zincir değil (ters yön), None olmalı.
        send("203.0.113.1", "web-01", attack="brute_force")
        send("203.0.113.2", "web-01", attack="port_scan")
        a = Incident.objects.get(source_ip="203.0.113.1")

        related = correlation.related_incidents(a)

        self.assertEqual(len(related), 1)
        self.assertIsNone(related[0]["chain"])

    def test_chain_is_none_for_same_tactic(self, *_mocks):
        send("203.0.113.1", "web-01", attack="port_scan")
        send("203.0.113.2", "web-01", attack="port_scan")
        a = Incident.objects.get(source_ip="203.0.113.1")

        related = correlation.related_incidents(a)

        self.assertEqual(len(related), 1)
        self.assertIsNone(related[0]["chain"])

    def test_uses_most_recent_event_target_when_source_touched_several_hosts(self, *_mocks):
        send("203.0.113.1", "mail-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        # Aynı kaynaktan, aynı (açık) incident'e ikinci bir olay — farklı hedef.
        ingest_event(
            {
                "source_ip": "203.0.113.1",
                "target_host": "web-01",
                "risk_score": 0.9,
                "attack_type": "brute_force",
            }
        )
        send("203.0.113.2", "web-01")

        related = correlation.related_incidents(a)

        self.assertEqual(related[0]["shared_target"], "web-01")


@mock.patch("core.ingest.enqueue_investigation")
@mock.patch("core.realtime.publish")
class RelatedIncidentsJsonTests(TestCase):
    """related_incidents_json: agent_tools.get_related_incidents ve incident_detail.build_incident
    (panelin "İlişkili incident'ler" bölümü) bunu kullanır — tek, JSON'a yazılabilir kaynak."""

    def test_timestamps_are_iso_strings_not_datetimes(self, *_mocks):
        send("203.0.113.1", "web-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        send("203.0.113.2", "web-01")

        related = correlation.related_incidents_json(a)

        self.assertEqual(len(related), 1)
        self.assertIsInstance(related[0]["first_seen"], str)
        self.assertIsInstance(related[0]["last_seen"], str)

    def test_matches_related_incidents_otherwise(self, *_mocks):
        send("203.0.113.1", "web-01")
        a = Incident.objects.get(source_ip="203.0.113.1")
        send("203.0.113.2", "web-01")

        plain = correlation.related_incidents(a)
        as_json = correlation.related_incidents_json(a)

        self.assertEqual(as_json[0]["incident_id"], plain[0]["incident_id"])
        self.assertEqual(as_json[0]["first_seen"], plain[0]["first_seen"].isoformat())
