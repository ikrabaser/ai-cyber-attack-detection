"""core.topology testleri: Device çözümleme ve Event geçmişinden OBSERVED Dependency çıkarımı."""

from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from . import topology
from .models import Dependency, Device, Event


def make_event(source_ip, target_host, created_at=None, risk=0.9):
    event = Event.objects.create(
        source_ip=source_ip, target_host=target_host, attack_type="port_scan",
        risk_score=risk, risk_level=Event.Level.HIGH if risk >= 0.9 else Event.Level.LOW,
    )
    if created_at is not None:
        Event.objects.filter(pk=event.pk).update(created_at=created_at)
        event.refresh_from_db()
    return event


class ResolveDeviceTests(TestCase):
    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")

    def test_resolves_by_ip(self):
        self.assertEqual(topology.resolve_device("10.0.0.10"), self.web)

    def test_resolves_by_name_case_insensitive(self):
        self.assertEqual(topology.resolve_device("WEB-sunucu"), self.web)

    def test_unknown_identifier_returns_none(self):
        self.assertIsNone(topology.resolve_device("10.0.0.99"))
        self.assertIsNone(topology.resolve_device("yok-öyle-bir-cihaz"))

    def test_empty_or_none_returns_none(self):
        self.assertIsNone(topology.resolve_device(""))
        self.assertIsNone(topology.resolve_device(None))
        self.assertIsNone(topology.resolve_device("   "))


class RefreshObservedDependenciesTests(TestCase):
    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")

    def test_no_devices_clears_observed_and_returns_zero(self):
        Device.objects.all().delete()
        self.assertEqual(topology.refresh_observed_dependencies(), 0)

    def test_creates_edge_when_both_ends_are_known_devices(self):
        make_event("10.0.0.10", "10.0.0.20")
        created = topology.refresh_observed_dependencies()
        self.assertEqual(created, 1)
        dep = Dependency.objects.get(source=Dependency.Source.OBSERVED)
        self.assertEqual(dep.source_device, self.web)
        self.assertEqual(dep.target_device, self.db)
        self.assertEqual(dep.observation_count, 1)
        self.assertEqual(dep.criticality, Dependency.Criticality.SOFT)

    def test_counts_repeated_observations(self):
        make_event("10.0.0.10", "10.0.0.20")
        make_event("10.0.0.10", "10.0.0.20")
        make_event("10.0.0.10", "10.0.0.20")
        topology.refresh_observed_dependencies()
        dep = Dependency.objects.get(source=Dependency.Source.OBSERVED)
        self.assertEqual(dep.observation_count, 3)

    def test_last_observed_at_is_the_most_recent_event(self):
        older = timezone.now() - timedelta(days=2)
        newer = timezone.now() - timedelta(hours=1)
        make_event("10.0.0.10", "10.0.0.20", created_at=older)
        make_event("10.0.0.10", "10.0.0.20", created_at=newer)
        topology.refresh_observed_dependencies()
        dep = Dependency.objects.get(source=Dependency.Source.OBSERVED)
        self.assertAlmostEqual(dep.last_observed_at.timestamp(), newer.timestamp(), delta=1)

    def test_ignores_events_with_unknown_endpoint(self):
        """Saldırganın IP'si Device envanterinde yoksa (dış saldırgan) kenar oluşturulmaz —
        bu, bir servis bağımlılığı değil, salt dış saldırı telemetrisidir."""
        make_event("203.0.113.50", "10.0.0.20")  # bilinmeyen kaynak
        make_event("10.0.0.10", "203.0.113.50")   # bilinmeyen hedef
        self.assertEqual(topology.refresh_observed_dependencies(), 0)
        self.assertFalse(Dependency.objects.exists())

    def test_ignores_self_loops(self):
        make_event("10.0.0.10", "10.0.0.10")
        self.assertEqual(topology.refresh_observed_dependencies(), 0)

    def test_respects_window_days(self):
        old = timezone.now() - timedelta(days=90)
        make_event("10.0.0.10", "10.0.0.20", created_at=old)
        self.assertEqual(topology.refresh_observed_dependencies(window_days=30), 0)
        self.assertEqual(topology.refresh_observed_dependencies(window_days=120), 1)

    def test_idempotent_rerun_does_not_duplicate(self):
        make_event("10.0.0.10", "10.0.0.20")
        topology.refresh_observed_dependencies()
        topology.refresh_observed_dependencies()
        self.assertEqual(Dependency.objects.filter(source=Dependency.Source.OBSERVED).count(), 1)

    def test_never_touches_manual_dependencies(self):
        manual = Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432,
            source=Dependency.Source.MANUAL, criticality=Dependency.Criticality.HARD,
        )
        make_event("10.0.0.20", "10.0.0.10")  # ters yönde bir OBSERVED kenar
        topology.refresh_observed_dependencies()
        manual.refresh_from_db()
        self.assertEqual(manual.source, Dependency.Source.MANUAL)
        self.assertEqual(Dependency.objects.count(), 2)

    def test_stale_observed_edge_is_removed_when_no_longer_seen(self):
        make_event("10.0.0.10", "10.0.0.20")
        topology.refresh_observed_dependencies()
        self.assertEqual(Dependency.objects.filter(source=Dependency.Source.OBSERVED).count(), 1)
        Event.objects.all().delete()
        topology.refresh_observed_dependencies()
        self.assertEqual(Dependency.objects.filter(source=Dependency.Source.OBSERVED).count(), 0)


class FullGraphTests(TestCase):
    """topology.full_graph(): Scenario Lab'daki "Ağ haritası" — whatif.py'deki senaryo
    grafiklerinin aksine HİÇBİR filtre uygulamaz, ağdaki tüm Device + Dependency'yi döner."""

    def test_empty_network(self):
        self.assertEqual(topology.full_graph(), {"nodes": [], "edges": []})

    def test_devices_with_no_dependencies_still_appear(self):
        Device.objects.create(name="lone", ip_address="10.0.0.5", criticality=Device.Criticality.LOW)
        graph = topology.full_graph()
        self.assertEqual(len(graph["nodes"]), 1)
        self.assertEqual(graph["nodes"][0]["criticality"], "low")
        self.assertEqual(graph["edges"], [])

    def test_dependency_edge_shape(self):
        web = Device.objects.create(name="web", ip_address="10.0.0.10")
        db = Device.objects.create(name="db", ip_address="10.0.0.20")
        Dependency.objects.create(
            source_device=web, target_device=db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.SOFT, source=Dependency.Source.OBSERVED,
        )
        graph = topology.full_graph()
        self.assertEqual(len(graph["edges"]), 1)
        edge = graph["edges"][0]
        self.assertEqual(edge["source"], web.pk)
        self.assertEqual(edge["target"], db.pk)
        self.assertEqual(edge["criticality"], "soft")
        self.assertEqual(edge["dependency_source"], "observed")
        self.assertEqual(edge["port"], 5432)
        self.assertEqual(edge["protocol"], "tcp")

    def test_dependency_without_port_omits_port_key(self):
        web = Device.objects.create(name="web", ip_address="10.0.0.10")
        host = Device.objects.create(name="host", ip_address="10.0.0.30")
        Dependency.objects.create(source_device=web, target_device=host)
        edge = topology.full_graph()["edges"][0]
        self.assertNotIn("port", edge)
