from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from . import response_times, stats
from .ingest import ingest_event
from .models import Action, Event
from .testing import make_operator


def _event(ip, lag_seconds, replay=False, attack="brute_force"):
    e = ingest_event({"source_ip": ip, "target_host": "db-01", "attack_type": attack, "risk_score": 0.9,
                      "features": {"window_start": timezone.now().timestamp() - lag_seconds}}, replay=replay)
    return Event.objects.get(pk=e.pk)


def _action(event, propose_after, decide_after=None, user=None):
    a = Action.objects.create(event=event, kind="block_ip", target=event.source_ip, status="executed")
    created = event.created_at + timedelta(seconds=propose_after)
    fields = {"created_at": created}
    if decide_after is not None:
        fields.update(decided_at=created + timedelta(seconds=decide_after), decided_by=user)
    Action.objects.filter(pk=a.pk).update(**fields)
    return a


class ResponseTimeTests(TestCase):
    def test_median_and_p90_from_real_incidents(self):
        user = make_operator("ops")
        for i, (lag, propose, decide) in enumerate([(4, 20, 60), (6, 30, 120), (12, 40, 600)]):
            e = _event(f"203.0.113.{i + 1}", lag)
            _action(e, propose, decide, user)
        r = response_times.response_times(timezone.now() - timedelta(hours=1))
        self.assertEqual(r["detect"]["n"], 3)
        self.assertAlmostEqual(r["detect"]["median"], 6, delta=1)
        self.assertAlmostEqual(r["detect"]["p90"], 12, delta=1)
        self.assertEqual(r["propose"], {"median": 30.0, "p90": 40.0, "n": 3})
        self.assertEqual(r["decide"], {"median": 120.0, "p90": 600.0, "n": 3})

    def test_replays_undecided_actions_and_nonsense_clocks_are_left_out(self):
        _event("10.77.0.20", 3, replay=True)               # tekrar
        e = _event("203.0.113.9", 60 * 60 * 24 * 30)       # eski kayıt: tespit süresi anlamsız
        _action(e, 10)                                      # kimse karar vermedi (süresi doldu ya da bekliyor)
        r = response_times.response_times(timezone.now() - timedelta(hours=1))
        self.assertEqual(r["detect"]["n"], 0)
        self.assertEqual(r["propose"]["n"], 1)
        self.assertEqual(r["decide"], {"median": None, "p90": None, "n": 0})

    def test_stats_endpoint_carries_the_numbers(self):
        _event("203.0.113.5", 5)
        self.assertEqual(stats.build_stats("24h")["response"]["detect"]["n"], 1)
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="rt-grid"', html)
        self.assertIn("function renderResponseTimes(r, rr)", html)

    def test_replays_are_measured_separately_without_detection(self):
        user = make_operator("ops2")
        e = _event("10.77.0.20", 3, replay=True)
        _action(e, 15, 45, user)
        since = timezone.now() - timedelta(hours=1)
        real, rep = response_times.response_times(since), response_times.response_times(since, replay=True)
        self.assertEqual(real["propose"]["n"], 0)
        self.assertEqual(rep["detect"]["n"], 0)
        self.assertEqual(rep["propose"], {"median": 15.0, "p90": 15.0, "n": 1})
        self.assertEqual(rep["decide"], {"median": 45.0, "p90": 45.0, "n": 1})
        self.assertIn("response_replay", stats.build_stats("24h"))
