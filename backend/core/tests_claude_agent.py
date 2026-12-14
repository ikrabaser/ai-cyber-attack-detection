"""ClaudeAgent testleri: gerçek API'ye hiç bağlanmaz, sahte bir istemciyle deterministik çalışır
(bkz. core.agent modül docstring'i — neden düz `anthropic` + elle yazılmış araç döngüsü).
"""

from types import SimpleNamespace
from unittest import mock

from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase, override_settings

from .agent import MAX_TOOL_TURNS, ClaudeAgent
from .models import Action, Event
from .tests import make_event


def text_block(text):
    return SimpleNamespace(type="text", text=text)


def tool_use_block(tool_id, name, tool_input):
    return SimpleNamespace(type="tool_use", id=tool_id, name=name, input=tool_input)


def response(content, stop_reason):
    return SimpleNamespace(content=content, stop_reason=stop_reason)


def fake_client(*responses):
    client = mock.Mock()
    client.messages.create = mock.Mock(side_effect=list(responses))
    return client


class ClaudeAgentConstructionTests(TestCase):
    @override_settings(ANTHROPIC_API_KEY="")
    def test_missing_api_key_raises(self):
        with self.assertRaises(ImproperlyConfigured):
            ClaudeAgent()

    def test_injected_client_skips_key_check(self):
        # client verilince ANTHROPIC_API_KEY boş olsa bile kurucu patlamaz (test izolasyonu için).
        with override_settings(ANTHROPIC_API_KEY=""):
            ClaudeAgent(client=fake_client())


class ClaudeAgentInvestigateTests(TestCase):
    def test_text_only_response_is_returned_verbatim(self):
        client = fake_client(response([text_block("Düşük riskli, izlemeye devam.")], "end_turn"))
        agent = ClaudeAgent(client=client)
        summary = agent.investigate(make_event(risk=0.55, level=Event.Level.LOW))
        self.assertEqual(summary, "Düşük riskli, izlemeye devam.")
        self.assertEqual(Action.objects.count(), 0)
        self.assertEqual(client.messages.create.call_count, 1)

    def test_read_only_tool_then_final_text(self):
        first = response(
            [tool_use_block("t1", "lookup_cve", {"cve_id": "CVE-2024-0001"})], "tool_use"
        )
        second = response([text_block("CVE'de kayıt yok, düşük öncelik.")], "end_turn")
        client = fake_client(first, second)
        agent = ClaudeAgent(client=client)
        summary = agent.investigate(make_event())
        self.assertEqual(summary, "CVE'de kayıt yok, düşük öncelik.")
        self.assertEqual(client.messages.create.call_count, 2)
        # İkinci çağrıya giden mesajlarda tool_result var mı?
        second_call_messages = client.messages.create.call_args_list[1].kwargs["messages"]
        tool_result_msg = second_call_messages[-1]
        self.assertEqual(tool_result_msg["content"][0]["type"], "tool_result")
        self.assertEqual(tool_result_msg["content"][0]["tool_use_id"], "t1")

    def test_propose_action_tool_creates_action(self):
        event = make_event(ip="203.0.113.9")
        first = response(
            [tool_use_block("t1", "propose_action", {"kind": "block_ip", "target": "203.0.113.9"})],
            "tool_use",
        )
        second = response([text_block("Kaynak IP engellendi önerisi yapıldı.")], "end_turn")
        agent = ClaudeAgent(client=fake_client(first, second))
        summary = agent.investigate(event)
        action = Action.objects.get(event=event, kind=Action.Kind.BLOCK_IP)
        self.assertEqual(action.proposed_by, "claude-agent")
        self.assertIn("engellendi", summary)

    def test_propose_action_wrong_target_is_reported_not_raised(self):
        event = make_event(ip="203.0.113.9")
        first = response(
            [tool_use_block("t1", "propose_action", {"kind": "block_ip", "target": "198.51.100.1"})],
            "tool_use",
        )
        second = response([text_block("Hedef reddedildi, öneri yapmadım.")], "end_turn")
        agent = ClaudeAgent(client=fake_client(first, second))
        summary = agent.investigate(event)
        self.assertEqual(Action.objects.count(), 0)  # reddedilen öneri hiç Action yaratmaz
        self.assertEqual(summary, "Hedef reddedildi, öneri yapmadım.")
        second_call_messages = agent._client.messages.create.call_args_list[1].kwargs["messages"]
        self.assertIn("error", second_call_messages[-1]["content"][0]["content"])

    def test_tool_turn_limit_stops_and_returns_fallback_text(self):
        # Model hep araç çağırmaya devam etseydi bile döngü MAX_TOOL_TURNS'te durur.
        always_tool_use = response(
            [tool_use_block("t1", "get_open_incidents", {})], "tool_use"
        )
        client = fake_client(*([always_tool_use] * MAX_TOOL_TURNS))
        agent = ClaudeAgent(client=client)
        summary = agent.investigate(make_event())
        self.assertIn("araç turu sınırına ulaşıldı", summary)
        self.assertEqual(client.messages.create.call_count, MAX_TOOL_TURNS)

    def test_api_failure_falls_back_to_rule_agent(self):
        client = mock.Mock()
        client.messages.create = mock.Mock(side_effect=RuntimeError("API çöktü"))
        agent = ClaudeAgent(client=client)
        event = make_event()  # yüksek risk -> RuleAgent engel önerir
        summary = agent.investigate(event)
        self.assertEqual(Action.objects.filter(event=event, kind="block_ip").count(), 1)
        self.assertIn("Öneri", summary)  # RuleAgent'ın kendi cümle kalıbı
