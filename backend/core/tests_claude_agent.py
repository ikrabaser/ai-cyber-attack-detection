"""ClaudeAgent testleri: gerçek API'ye hiç bağlanmaz, sahte bir istemciyle deterministik çalışır
(bkz. core.agent modül docstring'i — neden düz `anthropic` + elle yazılmış araç döngüsü).
"""

from types import SimpleNamespace
from unittest import mock

from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase, override_settings
from django.utils import timezone

from . import tasks
from .agent import MAX_TOOL_TURNS, ClaudeAgent
from .models import Action, AnalysisRun, Event, Incident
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
        self.assertEqual(agent.last_trace, [{"type": "text", "text": summary}])

    def test_initial_data_block_includes_mitre_technique_mapping(self):
        # core/attck.py'deki statik eşleme, modelin incelemeye BAŞLARKEN gördüğü ilk <olay_verisi>
        # bloğunda da olmalı — get_event/get_incident aracıyla tekrar sorması gerekmesin diye
        # (agent_tools.get_event zaten bunu taşıyordu, bkz. realtime.event_payload; burası eksikti).
        event = make_event()
        event.attack_type = "port_scan"
        event.save(update_fields=["attack_type"])
        client = fake_client(response([text_block("İzlemeye devam.")], "end_turn"))
        agent = ClaudeAgent(client=client)
        agent.investigate(event)
        first_call_messages = client.messages.create.call_args_list[0].kwargs["messages"]
        data_block = first_call_messages[0]["content"]
        self.assertIn('"id": "T1046"', data_block)
        self.assertIn('"tactic": "Discovery"', data_block)

    def test_initial_data_block_has_null_mapping_for_unknown_attack_type(self):
        client = fake_client(response([text_block("İzlemeye devam.")], "end_turn"))
        agent = ClaudeAgent(client=client)
        agent.investigate(make_event())  # "ssh_bruteforce": attck.py'de eşlemesi yok
        first_call_messages = client.messages.create.call_args_list[0].kwargs["messages"]
        data_block = first_call_messages[0]["content"]
        self.assertIn('"attck": null', data_block)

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
        # trace: önce araç çağrısı, sonra modelin son metni (panelde gösterilecek sıra)
        self.assertEqual(len(agent.last_trace), 2)
        self.assertEqual(agent.last_trace[0]["type"], "tool_call")
        self.assertEqual(agent.last_trace[0]["name"], "lookup_cve")
        self.assertEqual(agent.last_trace[1], {"type": "text", "text": summary})

    def test_explain_event_classification_tool_is_dispatched(self):
        event = make_event()
        first = response(
            [tool_use_block("t1", "explain_event_classification", {"event_id": event.pk})], "tool_use"
        )
        second = response([text_block("Bu olayda hiçbir model kullanılmamış.")], "end_turn")
        client = fake_client(first, second)
        agent = ClaudeAgent(client=client)
        summary = agent.investigate(event)
        self.assertEqual(summary, "Bu olayda hiçbir model kullanılmamış.")
        self.assertEqual(agent.last_trace[0]["name"], "explain_event_classification")

    def test_get_related_incidents_tool_is_dispatched(self):
        event = make_event()
        incident = Incident.objects.create(
            source_ip="203.0.113.50",
            risk_level=Event.Level.HIGH,
            max_risk=0.9,
            attack_type="port_scan",
            first_seen=timezone.now(),
            last_seen=timezone.now(),
        )
        first = response(
            [tool_use_block("t1", "get_related_incidents", {"incident_id": incident.pk})], "tool_use"
        )
        second = response([text_block("İlişkili incident yok.")], "end_turn")
        client = fake_client(first, second)
        agent = ClaudeAgent(client=client)
        summary = agent.investigate(event)
        self.assertEqual(summary, "İlişkili incident yok.")
        self.assertEqual(agent.last_trace[0]["name"], "get_related_incidents")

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
        tool_calls = [t for t in agent.last_trace if t["type"] == "tool_call"]
        self.assertEqual(tool_calls[0]["name"], "propose_action")
        self.assertIn(str(action.pk), tool_calls[0]["result"])  # sonuç panelde görünecek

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
        self.assertEqual(len(agent.last_trace), MAX_TOOL_TURNS)  # her turdan bir tool_call, metin yok

    def test_api_failure_falls_back_to_rule_agent(self):
        client = mock.Mock()
        client.messages.create = mock.Mock(side_effect=RuntimeError("API çöktü"))
        agent = ClaudeAgent(client=client)
        event = make_event()  # yüksek risk -> RuleAgent engel önerir
        summary = agent.investigate(event)
        self.assertEqual(Action.objects.filter(event=event, kind="block_ip").count(), 1)
        self.assertIn("Öneri", summary)  # RuleAgent'ın kendi cümle kalıbı
        # düşülme şeffaf: panelde neden ClaudeAgent'ın kendi izinin olmadığı görülebilsin
        self.assertEqual(len(agent.last_trace), 1)
        self.assertEqual(agent.last_trace[0]["type"], "note")
        self.assertIn("RuleAgent", agent.last_trace[0]["text"])


@mock.patch("core.realtime.publish")  # gerçek Centrifugo'ya ağ çağrısı yapmasın (bkz. tests_pipeline.py)
class ClaudeAgentTracePersistenceTests(TestCase):
    """investigate_event, ClaudeAgent'ın last_trace'ini AnalysisRun.detail'a taşır mı?"""

    def test_trace_is_saved_on_analysis_run(self, pub):
        event = make_event()
        fake_agent = mock.Mock()
        fake_agent.name = "claude-agent"
        fake_agent.investigate.return_value = "Özet metni."
        fake_agent.last_trace = [{"type": "text", "text": "Özet metni."}]
        with mock.patch("core.tasks.get_agent", return_value=fake_agent):
            tasks.investigate_event(event.pk)
        run = AnalysisRun.objects.get(event=event)
        self.assertEqual(run.detail["trace"], fake_agent.last_trace)

    def test_no_trace_attribute_leaves_detail_empty(self, pub):
        # RuleAgent'ta last_trace yok — spec ile Mock'tan da kaldırıyoruz (getattr varsayılanı None dönsün).
        event = make_event()
        fake_agent = mock.Mock(spec=["name", "investigate"])
        fake_agent.name = "rule-agent"
        fake_agent.investigate.return_value = "Özet metni."
        with mock.patch("core.tasks.get_agent", return_value=fake_agent):
            tasks.investigate_event(event.pk)
        run = AnalysisRun.objects.get(event=event)
        self.assertEqual(run.detail, {})
