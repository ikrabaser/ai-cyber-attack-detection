"""Yapay zekâ ekibi (core/ai_team.py): dört ajan sırayla, her biri yalnızca kendi araçlarıyla."""

from django.test import TestCase, override_settings

from . import tasks
from .ai_team import TeamAgent, triage_decision
from .models import Action, AnalysisRun, AuditLog, Event
from .tests import make_event
from .tests_claude_agent import fake_client, response, text_block, tool_use_block


def team_responses(triage_last_line="KARAR: ARAŞTIR"):
    return [
        response([text_block(f"Kaba kuvvet denemesi gibi görünüyor.\n{triage_last_line}")], "end_turn"),
        response([tool_use_block("t1", "get_source_history", {"ip": "203.0.113.9"})], "tool_use"),
        response([text_block("- Kaynak daha önce de denemiş (get_source_history).")], "end_turn"),
        response([tool_use_block("t2", "propose_action", {"kind": "block_ip", "target": "203.0.113.9"})], "tool_use"),
        response([text_block("Kaynak IP için süreli engel önerdim.")], "end_turn"),
        response([text_block("SSH kaba kuvvet; engel önerildi, onayını bekliyor.")], "end_turn"),
    ]


class TriageDecisionTests(TestCase):
    def test_parses_last_decision_line(self):
        self.assertEqual(triage_decision("x\nKARAR: İZLE"), "monitor")
        self.assertEqual(triage_decision("KARAR: ARAŞTIR"), "investigate")
        self.assertEqual(triage_decision("karar: izle\nKARAR: ARASTIR"), "investigate")
        self.assertIsNone(triage_decision("karar yok"))


@override_settings(AUTO_REMEDIATION_MODE="advise")
class TeamAgentTests(TestCase):
    def test_four_agents_hand_off_and_only_responder_proposes(self):
        event = make_event(ip="203.0.113.9", risk=0.95, level=Event.Level.HIGH)
        client = fake_client(*team_responses())
        agent = TeamAgent(client=client)
        summary = agent.investigate(event)
        self.assertEqual(summary, "SSH kaba kuvvet; engel önerildi, onayını bekliyor.")
        self.assertEqual([r["agent"] for r in agent.last_team], ["triage", "investigator", "responder", "reporter"])
        self.assertEqual(agent.last_team[0]["decision"], "investigate")
        action = Action.objects.get()
        self.assertEqual(action.proposed_by, "ai-team:responder")
        # Her ajana yalnızca kendi araçları gider; raporlayıcının aracı yok.
        calls = client.messages.create.call_args_list
        tool_names = [sorted(t["name"] for t in c.kwargs["tools"]) for c in calls]
        self.assertNotIn("propose_action", tool_names[0])
        self.assertNotIn("propose_action", tool_names[1])
        self.assertIn("propose_action", tool_names[3])
        self.assertEqual(tool_names[5], [])
        # Sonraki ajan öncekilerin notlarını <ekip_notlari> içinde alır.
        self.assertIn("<ekip_notlari>", calls[5].kwargs["messages"][0]["content"])
        self.assertIn("[Müdahale] Kaynak IP için süreli engel önerdim.", calls[5].kwargs["messages"][0]["content"])
        verbs = list(AuditLog.objects.filter(verb__startswith="team_").values_list("verb", flat=True))
        self.assertEqual(sorted(verbs), ["team_investigator", "team_reporter", "team_responder", "team_triage"])

    def test_monitor_decision_skips_expensive_agents_for_low_risk(self):
        event = make_event(ip="203.0.113.10", risk=0.5, level=Event.Level.LOW)
        client = fake_client(
            response([text_block("Tek bir bağlantı, zararsız görünüyor.\nKARAR: İZLE")], "end_turn"),
            response([text_block("Düşük riskli tek bağlantı; izlemeye devam.")], "end_turn"),
        )
        agent = TeamAgent(client=client)
        agent.investigate(event)
        statuses = {r["agent"]: r["status"] for r in agent.last_team}
        self.assertEqual(statuses, {"triage": "done", "investigator": "skipped", "responder": "skipped", "reporter": "done"})
        self.assertEqual(client.messages.create.call_count, 2)
        self.assertEqual(Action.objects.count(), 0)

    def test_high_risk_runs_full_team_even_if_triage_says_monitor(self):
        event = make_event(ip="203.0.113.9", risk=0.95, level=Event.Level.HIGH)
        agent = TeamAgent(client=fake_client(*team_responses("KARAR: İZLE")))
        agent.investigate(event)
        self.assertNotIn("skipped", [r["status"] for r in agent.last_team])

    def test_agent_cannot_call_a_tool_it_does_not_have(self):
        event = make_event(ip="203.0.113.11", risk=0.5, level=Event.Level.LOW)
        client = fake_client(
            response([tool_use_block("x", "propose_action", {"kind": "block_ip", "target": "203.0.113.11"})], "tool_use"),
            response([text_block("Araç yokmuş.\nKARAR: İZLE")], "end_turn"),
            response([text_block("İzlemeye devam.")], "end_turn"),
        )
        agent = TeamAgent(client=client)
        agent.investigate(event)
        self.assertEqual(Action.objects.count(), 0)
        self.assertIn("böyle bir aracı yok", agent.last_team[0]["tool_calls"][0]["result"])

    @override_settings(AGENT_BACKEND="core.ai_team.TeamAgent", ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_without_keys_falls_back_to_rules_and_task_stores_team(self):
        from .agent import RuleAgent, get_agent

        with self.assertLogs("core.agent", "WARNING"):
            self.assertIsInstance(get_agent(), RuleAgent)

    def test_task_stores_team_detail_for_the_panel(self):
        event = make_event(ip="203.0.113.9", risk=0.95, level=Event.Level.HIGH)
        agent = TeamAgent(client=fake_client(*team_responses()))
        with self.settings(AGENT_BACKEND="core.ai_team.TeamAgent"):
            from unittest import mock
            with mock.patch("core.tasks.get_agent", return_value=agent):
                tasks.investigate_event(event.pk)
        run = AnalysisRun.objects.get()
        self.assertEqual(run.agent, "ai-team")
        self.assertEqual(len(run.detail["team"]), 4)
        self.assertEqual(run.detail["team"][3]["text"], "SSH kaba kuvvet; engel önerildi, onayını bekliyor.")
