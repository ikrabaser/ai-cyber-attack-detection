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


def _incident_with_targets(
    ip, targets, attack_type="port_scan", risk_level=Event.Level.HIGH,
    when=None, status=Incident.Status.RESOLVED,
):
    when = when or timezone.now()
    incident = Incident.objects.create(
        source_ip=ip, status=status, risk_level=risk_level, max_risk=0.9,
        attack_type=attack_type, first_seen=when, last_seen=when,
    )
    for target in targets:
        Event.objects.create(
            source_ip=ip, target_host=target, attack_type=attack_type,
            risk_score=0.8, risk_level=risk_level, incident=incident,
        )
    return incident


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


class SimilarSourcesTests(TestCase):
    def test_same_attack_and_full_target_overlap_scores_highest(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.2", ["web-01"], attack_type="port_scan")

        rows = hunting.similar_sources("203.0.113.1", days=30)

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["source_ip"], "203.0.113.2")
        self.assertEqual(row["shared_attack_type"], "port_scan")
        self.assertEqual(row["shared_targets"], ["web-01"])
        self.assertEqual(row["target_overlap_ratio"], 1.0)
        self.assertTrue(row["same_risk_level"])
        self.assertEqual(row["score"], 2.25)  # 1.0 + 1.0 + 0.25

    def test_no_shared_target_and_different_attack_type_is_excluded(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.9", ["db-01"], attack_type="brute_force")

        self.assertEqual(hunting.similar_sources("203.0.113.1", days=30), [])

    def test_same_attack_type_alone_without_shared_target_is_included(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.3", ["db-02"], attack_type="port_scan")

        rows = hunting.similar_sources("203.0.113.1", days=30)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_ip"], "203.0.113.3")
        self.assertEqual(rows[0]["shared_attack_type"], "port_scan")
        self.assertEqual(rows[0]["shared_targets"], [])
        self.assertEqual(rows[0]["target_overlap_ratio"], 0.0)

    def test_shared_target_alone_without_same_attack_type_is_included(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.4", ["web-01"], attack_type="brute_force")

        rows = hunting.similar_sources("203.0.113.1", days=30)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_ip"], "203.0.113.4")
        self.assertIsNone(rows[0]["shared_attack_type"])
        self.assertEqual(rows[0]["shared_targets"], ["web-01"])
        self.assertEqual(rows[0]["target_overlap_ratio"], 1.0)

    def test_unknown_source_ip_returns_empty_list(self):
        _incident_with_targets("203.0.113.1", ["web-01"])
        self.assertEqual(hunting.similar_sources("203.0.113.254", days=30), [])

    def test_lone_source_has_no_similar_candidates(self):
        _incident_with_targets("203.0.113.1", ["web-01"])
        self.assertEqual(hunting.similar_sources("203.0.113.1", days=30), [])

    def test_sorted_by_score_descending(self):
        _incident_with_targets("203.0.113.1", ["web-01", "web-02"], attack_type="port_scan")
        # Tam örtüşme + aynı tür + aynı risk -> en yüksek skor.
        _incident_with_targets("203.0.113.2", ["web-01", "web-02"], attack_type="port_scan")
        # Yalnızca kısmi hedef örtüşmesi, farklı tür -> orta skor.
        _incident_with_targets("203.0.113.3", ["web-01"], attack_type="brute_force")

        rows = hunting.similar_sources("203.0.113.1", days=30)

        self.assertEqual([r["source_ip"] for r in rows], ["203.0.113.2", "203.0.113.3"])
        self.assertGreater(rows[0]["score"], rows[1]["score"])

    def test_days_window_excludes_old_incidents(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets(
            "203.0.113.2", ["web-01"], attack_type="port_scan",
            when=timezone.now() - timedelta(days=60),
        )

        self.assertEqual(hunting.similar_sources("203.0.113.1", days=30), [])

    def test_limit_caps_results(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        for i in range(2, 5):
            _incident_with_targets(f"203.0.113.{i}", ["web-01"], attack_type="port_scan")

        rows = hunting.similar_sources("203.0.113.1", days=30, limit=2)
        self.assertEqual(len(rows), 2)

    def test_days_is_clamped_to_at_least_one(self):
        when = timezone.now() - timedelta(days=2)
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan", when=when)
        _incident_with_targets("203.0.113.2", ["web-01"], attack_type="port_scan", when=when)
        # days=0 -> en az 1 güne sabitlenir; 2 gün önceki incident'ler pencereye girmez, bu
        # yüzden kaynak IP'nin kendisi bile "pencerede görülmedi" sayılır.
        self.assertEqual(hunting.similar_sources("203.0.113.1", days=0), [])

    def test_days_and_limit_are_clamped_to_the_module_maximum(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.2", ["web-01"], attack_type="port_scan")
        self.assertEqual(len(hunting.similar_sources("203.0.113.1", days=100000, limit=0)), 1)

    def test_result_shape(self):
        _incident_with_targets("203.0.113.1", ["web-01"], attack_type="port_scan")
        _incident_with_targets("203.0.113.2", ["web-01"], attack_type="port_scan")

        row = hunting.similar_sources("203.0.113.1", days=30)[0]

        self.assertEqual(
            set(row),
            {
                "source_ip", "shared_attack_type", "shared_targets",
                "target_overlap_ratio", "same_risk_level", "score",
            },
        )
