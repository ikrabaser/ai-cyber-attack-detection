"""Saldırı tekrarı (core/replay.py): kayıtlı lab trafiğini panelden gerçek hattan oynatma."""

from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from . import actions, ingest, rbac, replay
from .models import Action, AuditLog, Event, Incident, ReplayRun
from .testing import make_operator

SAMPLE = "lab-2026-12-24"


def _sync_spawn(target, *args):
    """Testte oynatma arka planda değil, hemen ve beklemeden koşar."""
    target(*args, sleep=lambda _s: None)


def _payload(ip="10.77.0.20", risk=0.9):
    return {"source_ip": ip, "target_host": "10.77.0.10", "attack_type": "brute_force", "risk_score": risk,
            "summary": "test", "features": {}}


class ReplayEngineTests(TestCase):
    def setUp(self):
        self.user = make_operator("ops")
        replay._stop_requested.clear()

    def test_preview_uses_the_sensor_pipeline_and_models(self):
        with_models = replay.preview(SAMPLE, use_models=True, speed=10)
        rules_only = replay.preview(SAMPLE, use_models=False, speed=10)
        # Modeller (XGBoost + Autoencoder + LSTM) kurallara ek tespit getirir.
        self.assertGreater(len(with_models["detections"]), len(rules_only["detections"]))
        first = with_models["detections"][0]
        self.assertEqual((first["source_ip"], first["offset"], first["at"]), ("10.77.0.20", 0, 0.0))
        # ×30 aynı kaydı ×10'dan daha kısa oynatır; hiçbir bekleme MAX_GAP_SECONDS'ı aşmaz.
        fast = replay.preview(SAMPLE, use_models=True, speed=30)
        self.assertLess(fast["duration_seconds"], with_models["duration_seconds"])
        slow = replay.preview(SAMPLE, use_models=True, speed=1)
        gaps = [b["at"] - a["at"] for a, b in zip(slow["detections"], slow["detections"][1:])]
        self.assertLessEqual(max(gaps), replay.MAX_GAP_SECONDS + 0.01)
        self.assertFalse(Event.objects.exists())  # önizleme hiçbir şey yazmaz

    def test_unknown_sample_and_speed_are_refused(self):
        with self.assertRaises(replay.ReplayError):
            replay.preview("../etc", speed=10)
        with self.assertRaises(replay.ReplayError):
            replay.preview(SAMPLE, speed=7)

    @mock.patch.object(replay, "_spawn", _sync_spawn)
    def test_play_ingests_marked_events_into_a_separate_incident(self):
        real = ingest.ingest_event(_payload())  # aynı IP için açık, GERÇEK bir incident
        run = replay.start(self.user, SAMPLE, speed=10, use_models=True)
        run.refresh_from_db()
        self.assertEqual(run.status, ReplayRun.Status.DONE)
        self.assertEqual(run.sent, run.total)
        events = Event.objects.filter(is_replay=True)
        self.assertEqual(events.count(), len(run.event_ids))
        self.assertTrue(events.exists())
        incidents = set(events.values_list("incident_id", flat=True))
        self.assertEqual(len(incidents), 1)
        self.assertNotIn(real.incident_id, incidents)
        self.assertTrue(Incident.objects.get(pk=incidents.pop()).is_replay)
        self.assertFalse(Incident.objects.get(pk=real.incident_id).is_replay)
        self.assertTrue(AuditLog.objects.filter(verb="ingest_event", actor="replay").exists())
        self.assertTrue(AuditLog.objects.filter(verb="replay_started").exists())
        self.assertTrue(AuditLog.objects.filter(verb="replay_finished", outcome="done").exists())

    @mock.patch.object(replay, "_spawn", _sync_spawn)
    def test_stop_before_first_step_sends_nothing(self):
        with mock.patch.object(replay, "_spawn", lambda target, *args: None):
            run = replay.start(self.user, SAMPLE, speed=10)
        replay._stop_requested.add(run.pk)
        replay._play(run.pk, replay.detections(SAMPLE), sleep=lambda _s: None)
        run.refresh_from_db()
        self.assertEqual((run.status, run.sent), (ReplayRun.Status.STOPPED, 0))

    def test_only_one_replay_at_a_time_and_stale_runs_are_released(self):
        with mock.patch.object(replay, "_spawn", lambda target, *args: None):
            replay.start(self.user, SAMPLE, speed=10)
            with self.assertRaises(replay.ReplayError) as ctx:
                replay.start(self.user, SAMPLE, speed=10)
            self.assertEqual(ctx.exception.status, 409)
            # Sunucu yeniden başladıysa yarım kalan koşu bir süre sonra serbest kalır.
            ReplayRun.objects.update(heartbeat=timezone.now() - timedelta(minutes=5))
            replay.start(self.user, SAMPLE, speed=10)
        self.assertEqual(ReplayRun.objects.filter(status=ReplayRun.Status.INTERRUPTED).count(), 1)

    @mock.patch.object(replay, "_spawn", _sync_spawn)
    def test_clear_removes_only_replay_records(self):
        real = ingest.ingest_event(_payload(ip="203.0.113.9"))
        replay.start(self.user, SAMPLE, speed=10)
        event = Event.objects.filter(is_replay=True).first()
        actions.propose_action(event, Action.Kind.BLOCK_IP, event.source_ip, proposed_by="rule-agent")
        removed = replay.clear(self.user)
        self.assertGreater(removed["events"], 0)
        self.assertEqual((removed["incidents"], removed["actions"]), (1, 1))
        self.assertEqual(replay.counts(), {"events": 0, "incidents": 0, "actions": 0})
        self.assertTrue(Event.objects.filter(pk=real.pk).exists())
        self.assertTrue(Incident.objects.filter(pk=real.incident_id).exists())


class ReplaySafetyTests(TestCase):
    """Tekrarın eylemleri hiçbir kademede güvenlik duvarına dokunmaz."""

    def setUp(self):
        self.user = make_operator("ops")
        self.event = ingest.ingest_event(_payload(), replay=True)

    def _no_firewall(self):
        backend = mock.Mock()
        backend.block_ip.side_effect = AssertionError("tekrar güvenlik duvarına dokundu")
        return mock.patch.object(actions, "get_backend", return_value=backend)

    @override_settings(AUTO_REMEDIATION_MODE="enforce")
    def test_enforce_auto_block_is_only_a_dry_run(self):
        with self._no_firewall(), mock.patch.object(actions.notify, "notify_action") as notify:
            with self.captureOnCommitCallbacks(execute=True):
                action = actions.propose_action(self.event, Action.Kind.BLOCK_IP, self.event.source_ip,
                                                proposed_by="rule-agent")
        self.assertEqual(action.status, Action.Status.DRY_RUN)
        self.assertTrue(action.result["replay"])
        notify.assert_not_called()

    @override_settings(AUTO_REMEDIATION_MODE="advise")
    def test_human_approval_of_a_replay_action_is_also_a_dry_run(self):
        action = actions.propose_action(self.event, Action.Kind.BLOCK_IP, self.event.source_ip,
                                        proposed_by="rule-agent")
        self.assertEqual(action.status, Action.Status.PENDING_APPROVAL)
        with self._no_firewall():
            action = actions.approve_action(action.pk, self.user)
        self.assertEqual(action.status, Action.Status.DRY_RUN)
        self.assertTrue(AuditLog.objects.filter(verb="execute_block_ip", detail__replay=True).exists())

    @override_settings(AUTO_REMEDIATION_MODE="enforce")
    def test_real_events_still_follow_the_mode(self):
        real = ingest.ingest_event(_payload(ip="203.0.113.9"))
        backend = mock.Mock()
        backend.block_ip.return_value = {"ok": True}
        with mock.patch.object(actions, "get_backend", return_value=backend):
            action = actions.propose_action(real, Action.Kind.BLOCK_IP, real.source_ip, proposed_by="rule-agent")
        self.assertEqual(action.status, Action.Status.EXECUTED)
        backend.block_ip.assert_called_once()


class ReplayApiTests(TestCase):
    def setUp(self):
        replay._stop_requested.clear()

    def test_state_and_preview_are_readable_by_panel_roles(self):
        self.client.force_login(make_operator("viewer", roles=[rbac.VIEWER]))
        d = self.client.get("/panel/api/replay/").json()
        self.assertEqual([s["id"] for s in d["samples"]], ["lab-2026-11-17", "lab-2026-12-24"])
        self.assertEqual((d["speeds"], d["run"]), ([1, 10, 30], None))
        p = self.client.get(f"/panel/api/replay/preview/?sample={SAMPLE}&speed=10&models=1").json()
        self.assertTrue(p["detections"])
        bad = self.client.get("/panel/api/replay/preview/?sample=nope&speed=10")
        self.assertEqual(bad.status_code, 400)

    def test_playing_needs_the_decide_action_permission(self):
        self.client.force_login(make_operator("analyst", roles=[rbac.ANALYST]))
        for path in ("start", "stop", "clear"):
            r = self.client.post(f"/panel/api/replay/{path}/", {"sample": SAMPLE}, content_type="application/json")
            self.assertEqual(r.status_code, 403, path)
        self.assertFalse(ReplayRun.objects.exists())

    @mock.patch.object(replay, "_spawn", _sync_spawn)
    def test_responder_plays_and_clears(self):
        self.client.force_login(make_operator("resp", roles=[rbac.RESPONDER]))
        r = self.client.post("/panel/api/replay/start/", {"sample": SAMPLE, "speed": 30, "models": True},
                             content_type="application/json")
        self.assertEqual(r.status_code, 201)
        state = self.client.get("/panel/api/replay/").json()
        self.assertEqual(state["run"]["status"], "done")
        self.assertEqual(state["run"]["sent"], state["run"]["total"])
        self.assertIsNotNone(state["run"]["incident_id"])
        self.assertGreater(state["counts"]["events"], 0)
        self.assertEqual(self.client.post("/panel/api/replay/stop/").status_code, 409)  # oynatılan yok
        cleared = self.client.post("/panel/api/replay/clear/").json()
        self.assertEqual(cleared["counts"], {"events": 0, "incidents": 0, "actions": 0})

    def test_replay_flag_reaches_the_live_payloads(self):
        from . import realtime

        event = ingest.ingest_event(_payload(), replay=True)
        self.assertTrue(realtime.event_payload(event)["is_replay"])
        self.assertTrue(realtime.incident_payload(event.incident)["is_replay"])


class ReplayKeptOutOfRealFiguresTests(TestCase):
    """Tekrar kayıtları "gerçek trafikte görüldü" diyen hiçbir sayıma girmez."""

    def setUp(self):
        self.user = make_operator("ops")
        self.replayed = ingest.ingest_event(_payload(), replay=True)  # brute_force, 10.77.0.20

    def test_attck_coverage_and_stats_ignore_replays(self):
        from . import attck, stats

        matrix = attck.coverage_matrix()
        self.assertEqual(matrix["covered_technique_count"], 0)
        self.assertEqual(stats.build_stats()["totals"]["events"], 0)
        ingest.ingest_event(_payload(ip="203.0.113.9"))
        self.assertEqual(attck.coverage_matrix()["covered_technique_count"], 1)
        self.assertEqual(stats.build_stats()["totals"]["events"], 1)

    def test_replay_decisions_are_not_ml_labels(self):
        from . import decision_export, incidents

        incidents.decide(self.replayed.incident_id, self.user, "confirm")
        self.assertEqual(decision_export.label_map(), {})
        real = ingest.ingest_event(_payload(ip="203.0.113.9"))
        incidents.decide(real.incident_id, self.user, "confirm")
        self.assertEqual(list(decision_export.label_map()), [real.incident_id])

    def test_triage_history_and_correlation_stay_apart(self):
        from . import correlation, incidents, triage

        incidents.decide(self.replayed.incident_id, self.user, "confirm")
        incidents.decide(self.replayed.incident_id, self.user, "resolve")
        real = ingest.ingest_event(_payload())  # aynı IP, aynı hedef, gerçek
        history = triage._history(real.incident)
        self.assertEqual((history["total"], history["confirmed"]), (0, 0))
        other_replay = ingest.ingest_event(_payload(ip="10.77.0.30"), replay=True)  # aynı hedefe başka tekrar
        other_real = ingest.ingest_event(_payload(ip="10.77.0.40"))  # aynı hedefe başka gerçek saldırı
        related = [r["incident_id"] for r in correlation.related_incidents(real.incident)]
        self.assertEqual(related, [other_real.incident_id])
        self.assertNotIn(other_replay.incident_id, related)

    def test_observed_topology_ignores_replays(self):
        from . import topology
        from .models import Dependency, Device

        Device.objects.create(name="saldirgan", ip_address="10.77.0.20")
        Device.objects.create(name="hedef", ip_address="10.77.0.10")
        self.assertEqual(topology.refresh_observed_dependencies(), 0)
        self.assertFalse(Dependency.objects.filter(source=Dependency.Source.OBSERVED).exists())
        ingest.ingest_event(_payload())  # aynı trafik gerçek olsaydı haritaya girerdi
        self.assertEqual(topology.refresh_observed_dependencies(), 1)
