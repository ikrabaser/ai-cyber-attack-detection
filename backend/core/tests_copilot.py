"""CopilotAgent ve /panel/api/copilot/ testleri: gerçek API'ye hiç bağlanmaz, sahte bir
istemciyle deterministik çalışır (bkz. core.copilot modül docstring'i).
"""

import json
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, TestCase, override_settings

from . import copilot
from .copilot import COPILOT_TOOLS, CopilotAgent
from .models import Action

User = get_user_model()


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


class CopilotAgentConstructionTests(TestCase):
    @override_settings(ANTHROPIC_API_KEY="")
    def test_missing_api_key_raises(self):
        with self.assertRaises(ImproperlyConfigured):
            CopilotAgent()

    def test_injected_client_skips_key_check(self):
        with override_settings(ANTHROPIC_API_KEY=""):
            CopilotAgent(client=fake_client())


class CopilotToolsTests(TestCase):
    def test_propose_action_is_not_offered(self):
        """Sohbetin tek yazma yetkisi olmamalı (bkz. copilot.py modül docstring'i)."""
        names = {t["name"] for t in COPILOT_TOOLS}
        self.assertNotIn("propose_action", names)
        self.assertIn("get_open_incidents", names)
        self.assertIn("get_source_history", names)
        self.assertIn("lookup_cve", names)

    def test_report_anomaly_and_history_tools_are_offered(self):
        """Raporlama/anomali/geçmiş araçları yalnızca CyberGuard'da — bkz. CYBERGUARD_ONLY_TOOLS."""
        names = {t["name"] for t in COPILOT_TOOLS}
        self.assertIn("get_security_report", names)
        self.assertIn("get_traffic_anomalies", names)
        self.assertIn("search_incident_history", names)


class CopilotAgentReplyTests(TestCase):
    def test_text_only_reply(self):
        client = fake_client(response([text_block("Şu anda açık bir olay yok.")], "end_turn"))
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Sistemime şu anda saldırı var mı?")
        self.assertEqual(reply, "Şu anda açık bir olay yok.")
        self.assertEqual(trace, [])
        self.assertEqual(client.messages.create.call_count, 1)

    def test_tool_call_then_text(self):
        first = response([tool_use_block("t1", "get_open_incidents", {})], "tool_use")
        second = response([text_block("Açık bir olay var.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Açık olay var mı?")
        self.assertEqual(reply, "Açık bir olay var.")
        self.assertEqual(len(trace), 1)
        self.assertEqual(trace[0]["type"], "tool_call")
        self.assertEqual(trace[0]["name"], "get_open_incidents")

    def test_propose_action_tool_use_is_rejected_gracefully(self):
        """Model yine de propose_action çağırmaya kalkarsa, araç yok sayılır ve HİÇBİR eylem
        oluşmaz — tek savunma satırı değil (COPILOT_TOOLS'ta da yok), çift kontrol."""
        first = response(
            [tool_use_block("t1", "propose_action", {"kind": "block_ip", "target": "203.0.113.9"})],
            "tool_use",
        )
        second = response([text_block("Öneri oluşturamam, yalnızca bilgi verebilirim.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Bu IP'yi hemen engelle")
        self.assertEqual(reply, "Öneri oluşturamam, yalnızca bilgi verebilirim.")
        self.assertIn("izinsiz araç", trace[0]["result"])
        self.assertEqual(Action.objects.count(), 0)

    def test_history_is_sent_to_model_before_new_message(self):
        client = fake_client(response([text_block("Evet, hatırlıyorum.")], "end_turn"))
        agent = CopilotAgent(client=client)
        history = [
            {"role": "user", "content": "203.0.113.7 şüpheli mi?"},
            {"role": "assistant", "content": "Evet, üç kez tetiklenmiş."},
        ]
        agent.reply(history, "Peki şimdi durumu ne?")
        sent = client.messages.create.call_args.kwargs["messages"]
        self.assertEqual(sent[0], history[0])
        self.assertEqual(sent[1], history[1])
        self.assertEqual(sent[2]["content"], "Peki şimdi durumu ne?")

    def test_tool_turn_limit_stops_and_returns_fallback_text(self):
        responses = [
            response([tool_use_block(f"t{i}", "get_open_incidents", {})], "tool_use")
            for i in range(copilot.MAX_TOOL_TURNS)
        ]
        client = fake_client(*responses)
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Sürekli araç çağır")
        self.assertIn("üretemedim", reply)
        self.assertEqual(len(trace), copilot.MAX_TOOL_TURNS)


class CopilotViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("guest", password="x")

    def post(self, body):
        return self.client.post(
            "/panel/api/copilot/", data=json.dumps(body), content_type="application/json"
        )

    def test_requires_login(self):
        self.assertEqual(self.post({"message": "merhaba"}).status_code, 403)

    def test_requires_staff(self):
        self.client.force_login(self.plain)
        self.assertEqual(self.post({"message": "merhaba"}).status_code, 403)

    def test_get_is_not_allowed(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get("/panel/api/copilot/").status_code, 405)

    def test_empty_message_is_rejected(self):
        self.client.force_login(self.staff)
        resp = self.post({"message": "   "})
        self.assertEqual(resp.status_code, 400)

    def test_oversized_message_is_rejected(self):
        self.client.force_login(self.staff)
        resp = self.post({"message": "x" * 2001})
        self.assertEqual(resp.status_code, 400)

    def test_successful_reply_round_trip(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply.return_value = ("Açık olay yok.", [])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "Saldırı var mı?", "history": []})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["reply"], "Açık olay yok.")
        self.assertEqual(data["trace"], [])
        fake_agent.reply.assert_called_once_with([], "Saldırı var mı?")

    def test_malformed_history_items_are_dropped_not_errored(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply.return_value = ("tamam", [])
        bad_history = [
            {"role": "user", "content": "geçerli"},
            {"role": "system", "content": "rol izinli değil"},
            "düz metin, sözlük değil",
            {"role": "assistant"},  # content yok
        ]
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            self.post({"message": "devam", "history": bad_history})
        sent_history = fake_agent.reply.call_args[0][0]
        self.assertEqual(sent_history, [{"role": "user", "content": "geçerli"}])

    def test_missing_api_key_returns_503(self):
        self.client.force_login(self.staff)
        with mock.patch(
            "core.views_panel.copilot.get_copilot",
            side_effect=ImproperlyConfigured("ANTHROPIC_API_KEY tanımlı olmalı"),
        ):
            resp = self.post({"message": "merhaba"})
        self.assertEqual(resp.status_code, 503)

    def test_agent_failure_returns_502_not_500(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply.side_effect = RuntimeError("API çöktü")
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "merhaba"})
        self.assertEqual(resp.status_code, 502)

    def test_csrf_is_enforced(self):
        """Gerçek CSRF kontrolünü doğrulamak için enforce_csrf_checks=True'lu ayrı bir client."""
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.staff)
        resp = strict.post(
            "/panel/api/copilot/", data=json.dumps({"message": "merhaba"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 403)

    def test_panel_page_includes_copilot_widget_and_csrf_token(self):
        self.client.force_login(self.staff)
        body = self.client.get("/panel/").content.decode()
        self.assertIn("id=\"cg-fab\"", body)
        self.assertIn("id=\"cg-panel\"", body)
        self.assertIn("csrfmiddlewaretoken", body)
