from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from . import hunting
from .models import Event, Incident


def _incident(ip, first_seen, status=Incident.Status.RESOLVED):
    # Varsayılan RESOLVED: aynı IP için birden fazla incident oluşturulduğunda
    # "IP başına en fazla bir AÇIK incident" kısıtına takılmasın (bkz. models.Incident.Meta).
    return Incident.objects.create(
        source_ip=ip,
        status=status,
        risk_level=Event.Level.HIGH,
        max_risk=0.9,
        attack_type="brute_force",
        first_seen=first_seen,
        last_seen=first_seen,
    )


def _local_today():
    return timezone.localtime(timezone.now())


def _event(ip, hour, days_ago=0, target="web-01", attack="port_scan"):
    """`hour`: YEREL saat (0-23). `days_ago`: bugünden kaç gün önce (olay-penceresi testleri için)."""
    event = Event.objects.create(
        source_ip=ip, target_host=target, attack_type=attack,
        risk_score=0.8, risk_level=Event.Level.HIGH,
    )
    local_dt = (_local_today() - timedelta(days=days_ago)).replace(
        hour=hour, minute=0, second=0, microsecond=0
    )
    # created_at auto_now_add'dır, save() onu geçersiz kılar; .update() SQL'e doğrudan yazar.
    Event.objects.filter(pk=event.pk).update(created_at=local_dt)
    return event


class FirstSeenSourcesTests(TestCase):
    def test_new_ip_within_window_is_included(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=2))
        rows = hunting.first_seen_sources(days=7)
        self.assertEqual([r["source_ip"] for r in rows], ["203.0.113.1"])

    def test_ip_first_seen_before_window_is_excluded_even_with_a_recent_incident(self):
        # Bu IP aslında eskiden beri biliniyor (ilk incident'i 30 gün önce); pencere içinde
        # YENİ bir incident'i olsa bile "ilk kez görülen" sayılmamalı.
        _incident("203.0.113.9", timezone.now() - timedelta(days=30))
        _incident("203.0.113.9", timezone.now() - timedelta(days=1))
        self.assertEqual(hunting.first_seen_sources(days=7), [])

    def test_incident_count_is_all_time_not_just_in_window(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=3))
        _incident("203.0.113.1", timezone.now() - timedelta(hours=1))
        rows = hunting.first_seen_sources(days=7)
        self.assertEqual(rows[0]["incident_count"], 2)

    def test_outside_window_is_excluded(self):
        _incident("203.0.113.5", timezone.now() - timedelta(days=10))
        self.assertEqual(hunting.first_seen_sources(days=7), [])

    def test_ordered_most_recently_first_seen_first(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=5))
        _incident("203.0.113.2", timezone.now() - timedelta(days=1))
        rows = hunting.first_seen_sources(days=7)
        self.assertEqual([r["source_ip"] for r in rows], ["203.0.113.2", "203.0.113.1"])

    def test_first_seen_is_an_iso_string(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=1))
        rows = hunting.first_seen_sources(days=7)
        self.assertIsInstance(rows[0]["first_seen"], str)

    def test_days_is_clamped_to_at_least_one(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=5))
        self.assertEqual(hunting.first_seen_sources(days=0), [])

    def test_days_is_clamped_to_the_module_maximum(self):
        _incident("203.0.113.1", timezone.now() - timedelta(days=5))
        self.assertEqual(len(hunting.first_seen_sources(days=100000)), 1)


class NightHourEventsTests(TestCase):
    def test_includes_event_within_a_simple_range(self):
        _event("203.0.113.1", hour=3)
        rows = hunting.night_hour_events(1, 5, days=7)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["local_hour"], 3)

    def test_excludes_event_outside_a_simple_range(self):
        _event("203.0.113.1", hour=12)
        self.assertEqual(hunting.night_hour_events(1, 5, days=7), [])

    def test_wraparound_range_includes_both_sides_of_midnight(self):
        _event("203.0.113.1", hour=22)  # start_hour'a eşit: dahil
        _event("203.0.113.2", hour=2)   # gece yarısından sonra: dahil
        _event("203.0.113.3", hour=10)  # aralık dışında: hariç
        rows = hunting.night_hour_events(22, 6, days=7)
        self.assertEqual({r["source_ip"] for r in rows}, {"203.0.113.1", "203.0.113.2"})

    def test_wraparound_range_end_hour_is_exclusive(self):
        _event("203.0.113.1", hour=6)
        self.assertEqual(hunting.night_hour_events(22, 6, days=7), [])

    def test_start_equals_end_includes_all_hours(self):
        _event("203.0.113.1", hour=14)
        rows = hunting.night_hour_events(9, 9, days=7)
        self.assertEqual(len(rows), 1)

    def test_events_outside_the_day_window_are_excluded(self):
        _event("203.0.113.1", hour=12, days_ago=10)
        self.assertEqual(hunting.night_hour_events(0, 0, days=7), [])

    def test_hours_are_clamped_to_0_23(self):
        _event("203.0.113.1", hour=12)
        rows = hunting.night_hour_events(-5, 999, days=7)
        self.assertEqual(len(rows), 1)

    def test_days_is_clamped_to_at_least_one(self):
        _event("203.0.113.1", hour=12, days_ago=3)
        self.assertEqual(hunting.night_hour_events(0, 0, days=0), [])

    def test_result_shape_and_ordering_most_recent_first(self):
        older = _event("203.0.113.1", hour=1, days_ago=1)
        newer = _event("203.0.113.2", hour=2, days_ago=1)
        rows = hunting.night_hour_events(0, 5, days=365)
        self.assertEqual([r["event_id"] for r in rows], [newer.pk, older.pk])
        row = rows[0]
        self.assertEqual(
            set(row),
            {"event_id", "source_ip", "target_host", "attack_type", "risk_level", "created_at", "local_hour"},
        )
