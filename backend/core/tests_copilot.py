"""CopilotAgent ve /panel/api/copilot/ testleri: gerçek API'ye hiç bağlanmaz, sahte bir
istemciyle deterministik çalışır (bkz. core.copilot modül docstring'i).
"""

import json
from types import SimpleNamespace
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from . import rbac
from .testing import make_operator
from . import copilot
from .copilot import COPILOT_TOOLS, CopilotAgent
from .models import Action, AuditLog, Dependency, Device, Event, FirewallRule, Incident

User = get_user_model()


def make_event(ip="203.0.113.9", risk=0.92):
    return Event.objects.create(
        source_ip=ip, attack_type="port_scan", risk_score=risk,
        risk_level=Event.Level.HIGH if risk >= 0.9 else Event.Level.LOW,
    )


def text_block(text):
    return SimpleNamespace(type="text", text=text)


def tool_use_block(tool_id, name, tool_input):
    return SimpleNamespace(type="tool_use", id=tool_id, name=name, input=tool_input)


def response(content, stop_reason):
    return SimpleNamespace(content=content, stop_reason=stop_reason)


class _FakeMessageStream:
    """anthropic'in gerçek MessageStream'inin test için yeterli bir sahte sürümü: yalnızca
    CopilotAgent._run_turns'ün kullandığı iki şeyi destekler — text_stream ve
    get_final_message()."""

    def __init__(self, resp):
        self._resp = resp

    @property
    def text_stream(self):
        for block in self._resp.content:
            if block.type == "text":
                yield block.text

    def get_final_message(self):
        return self._resp


class _FakeMessageStreamManager:
    def __init__(self, resp):
        self._resp = resp

    def __enter__(self):
        return _FakeMessageStream(self._resp)

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def fake_client(*responses):
    """client.messages.stream(...) çağrısını (gerçek SDK'daki context-manager akışıyla aynı
    şekilde) sahteler; her çağrıda sıradaki `responses` elemanını, text_stream'i üzerinden akıtan
    bir _FakeMessageStream olarak döner. Testler aynı response(...)/text_block(...) yardımcılarını
    kullanmaya devam eder — yalnızca akışın NASIL tüketildiği değişti."""
    client = mock.Mock()
    response_iter = iter(responses)
    client.messages.stream = mock.Mock(
        side_effect=lambda **kwargs: _FakeMessageStreamManager(next(response_iter))
    )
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

    def test_what_if_tools_are_offered(self):
        """What-If Analizi araçları (bkz. core/whatif.py) salt okunur modlarda sunulur."""
        names = {t["name"] for t in COPILOT_TOOLS}
        self.assertIn("simulate_what_if_close_port", names)
        self.assertIn("simulate_what_if_isolate_host", names)
        self.assertIn("simulate_what_if_firewall_rule_change", names)
        self.assertIn("assess_what_if_vulnerability_risk", names)
        self.assertIn("assess_what_if_false_positive_safety", names)
        self.assertIn("simulate_what_if_lateral_movement_risk", names)

    def test_explain_tool_is_offered(self):
        """Açıklanabilir Yapay Zekâ aracı (bkz. core/explain.py) salt okunur modlarda sunulur."""
        names = {t["name"] for t in COPILOT_TOOLS}
        self.assertIn("explain_event_classification", names)

    def test_correlation_tool_is_offered(self):
        """Korelasyon aracı (bkz. core/correlation.py) salt okunur modlarda sunulur."""
        names = {t["name"] for t in COPILOT_TOOLS}
        self.assertIn("get_related_incidents", names)

    def test_no_tool_in_any_mode_grants_shell_or_raw_db_access(self):
        """Kilitli kapı: hiçbir modda (gelecekte de) shell/SQL benzeri bir araç eklenmemeli.
        Bu test kırılırsa, eklenen aracın bilinçli bir güvenlik incelemesinden geçtiğinden
        emin ol — bkz. modül docstring'i ve actions.py'nin politika katmanı notları."""
        all_names = {
            t["name"]
            for mode in (copilot.Mode.ADVISOR, copilot.Mode.ANALYST, copilot.Mode.RESPONSE)
            for t in copilot.tools_for_mode(mode)
        }
        dangerous_markers = ("shell", "exec", "sql", "command", "eval", "subprocess", "run_")
        for name in all_names:
            for marker in dangerous_markers:
                self.assertNotIn(marker, name.lower(), f"{name} tehlikeli görünüyor")
        # Tek yazma yolu: propose_action — politika katmanından geçer, doğrudan uygulama yok.
        readonly_names = {t["name"] for t in copilot.tools_for_mode(copilot.Mode.ANALYST)}
        write_tools = all_names - readonly_names
        self.assertEqual(write_tools, {"propose_action"})


class CopilotModeTests(TestCase):
    """Üç mod (Danışman/Analist/Müdahale) için araç gating'i — bkz. copilot.tools_for_mode."""

    def test_advisor_mode_has_no_tools(self):
        self.assertEqual(copilot.tools_for_mode(copilot.Mode.ADVISOR), [])

    def test_analyst_mode_has_readonly_tools_only(self):
        names = {t["name"] for t in copilot.tools_for_mode(copilot.Mode.ANALYST)}
        self.assertIn("get_open_incidents", names)
        self.assertNotIn("propose_action", names)

    def test_response_mode_adds_propose_action(self):
        names = {t["name"] for t in copilot.tools_for_mode(copilot.Mode.RESPONSE)}
        self.assertIn("get_open_incidents", names)
        self.assertIn("propose_action", names)

    def test_unknown_mode_falls_back_to_analyst_tools(self):
        self.assertEqual(
            copilot.tools_for_mode("bilinmeyen"), copilot.tools_for_mode(copilot.Mode.ANALYST)
        )

    def test_user_without_permission_cannot_use_response_mode(self):
        user = make_operator("plain-staff", roles=[rbac.ANALYST])
        self.assertFalse(copilot.user_can_use_response_mode(user))

    def test_user_with_permission_can_use_response_mode(self):
        user = make_operator("responder")
        user.user_permissions.add(Permission.objects.get(codename="use_cyberguard_response"))
        user = User.objects.get(pk=user.pk)  # izin önbelleğini temizle
        self.assertTrue(copilot.user_can_use_response_mode(user))

    def test_none_user_cannot_use_response_mode(self):
        self.assertFalse(copilot.user_can_use_response_mode(None))


class CopilotResponseModeTests(TestCase):
    """Müdahale modunda propose_action'ın gerçek akışı: her zaman onay bekler, politika
    katmanından geçer, dispatch katmanında mod tekrar doğrulanır (defense in depth)."""

    def setUp(self):
        self.user = make_operator("responder")
        self.user.user_permissions.add(Permission.objects.get(codename="use_cyberguard_response"))
        self.user = User.objects.get(pk=self.user.pk)

    @override_settings(AUTO_REMEDIATION_MODE="enforce")
    def test_propose_action_always_requires_approval_even_in_enforce_mode(self):
        """Kademe 'enforce' olsa bile CyberGuard'dan gelen öneri otomatik uygulanmaz — bkz.
        actions.CYBERGUARD_PROPOSER."""
        event = make_event()
        first = response(
            [tool_use_block("t1", "propose_action", {
                "event_id": event.pk, "kind": "block_ip", "target": event.source_ip,
                "ttl_seconds": 600,
            })],
            "tool_use",
        )
        second = response([text_block("Öneri oluşturuldu, onay bekliyor.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Bu IP'yi engelle", mode="response", user=self.user)
        action = Action.objects.get()
        self.assertEqual(action.status, Action.Status.PENDING_APPROVAL)
        self.assertTrue(action.requires_approval)
        self.assertEqual(action.proposed_by, "cyberguard")
        self.assertIn("action_id", trace[0]["result"])

    def test_propose_action_without_event_id_returns_error_not_exception(self):
        first = response(
            [tool_use_block("t1", "propose_action", {"kind": "block_ip", "target": "203.0.113.9"})],
            "tool_use",
        )
        second = response([text_block("event_id gerekli.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        agent.reply([], "Engelle", mode="response", user=self.user)
        self.assertEqual(Action.objects.count(), 0)

    def test_unknown_event_id_returns_error(self):
        first = response(
            [tool_use_block("t1", "propose_action", {
                "event_id": 999999, "kind": "block_ip", "target": "203.0.113.9",
            })],
            "tool_use",
        )
        second = response([text_block("Olay bulunamadı.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        agent.reply([], "Engelle", mode="response", user=self.user)
        self.assertEqual(Action.objects.count(), 0)

    def test_agent_level_fails_closed_when_user_lacks_permission(self):
        """view katmanı atlanıp doğrudan CopilotAgent.reply çağrılsa bile (ör. ileride başka bir
        çağıran), izinsiz kullanıcı Müdahale moduna YÜKSELTİLEMEZ — Analist'e düşülür."""
        plain = make_operator("plain-staff", roles=[rbac.ANALYST])
        first = response([text_block("Açık olay yok.")], "end_turn")
        client = fake_client(first)
        agent = CopilotAgent(client=client)
        agent.reply([], "merhaba", mode="response", user=plain)
        sent_tools = client.messages.stream.call_args.kwargs["tools"]
        names = {t["name"] for t in sent_tools}
        self.assertNotIn("propose_action", names)  # Analist'e düşüldü


class CopilotWhatIfToolDispatchTests(TestCase):
    """_run_readonly_tool -> core.whatif kablolaması; gerçek DB fixture'larıyla uçtan uca
    (whatif.py'nin kendi mantığı core.tests_whatif'te zaten ayrıntılı test edildi, burada yalnızca
    doğru fonksiyona doğru argümanlarla yönlendiğini doğruluyoruz)."""

    def setUp(self):
        self.web = Device.objects.create(name="web-sunucu", ip_address="10.0.0.10")
        self.db = Device.objects.create(name="veritabani", ip_address="10.0.0.20")

    def test_simulate_what_if_close_port(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = copilot._run_readonly_tool(
            "simulate_what_if_close_port", {"device": "veritabani", "port": 5432}
        )
        self.assertEqual(result["scenario"], "close_port")
        self.assertEqual(result["verdict"]["level"], "high")

    def test_simulate_what_if_isolate_host(self):
        result = copilot._run_readonly_tool("simulate_what_if_isolate_host", {"device": "web-sunucu"})
        self.assertEqual(result["scenario"], "isolate_host")

    def test_simulate_what_if_firewall_rule_change(self):
        rule = FirewallRule.objects.create(
            name="allow-db", source="10.0.0.10", destination="10.0.0.20", port=5432,
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        result = copilot._run_readonly_tool(
            "simulate_what_if_firewall_rule_change", {"rule_id": rule.pk, "new_action": "deny"}
        )
        self.assertEqual(result["scenario"], "change_firewall_rule")

    def test_simulate_what_if_firewall_rule_change_with_disable(self):
        rule = FirewallRule.objects.create(
            name="allow-db", source="10.0.0.10", destination="10.0.0.20", port=5432,
            action=FirewallRule.Action.ALLOW, priority=10,
        )
        result = copilot._run_readonly_tool(
            "simulate_what_if_firewall_rule_change", {"rule_id": rule.pk, "disable": True}
        )
        self.assertEqual(result["scenario"], "change_firewall_rule")

    def test_assess_what_if_vulnerability_risk(self):
        result = copilot._run_readonly_tool(
            "assess_what_if_vulnerability_risk", {"cve_id": "CVE-2099-1", "device": "web-sunucu"}
        )
        self.assertEqual(result["scenario"], "vulnerability_risk")

    def test_assess_what_if_false_positive_safety(self):
        event = Event.objects.create(
            source_ip="203.0.113.5", target_host="10.0.0.10", attack_type="port_scan",
            risk_score=0.2, risk_level=Event.Level.LOW,
        )
        result = copilot._run_readonly_tool(
            "assess_what_if_false_positive_safety", {"event_id": event.pk}
        )
        self.assertEqual(result["scenario"], "false_positive_safety")

    def test_simulate_what_if_lateral_movement_risk(self):
        Dependency.objects.create(
            source_device=self.web, target_device=self.db, target_port=5432, protocol="tcp",
            criticality=Dependency.Criticality.HARD, source=Dependency.Source.MANUAL,
        )
        result = copilot._run_readonly_tool(
            "simulate_what_if_lateral_movement_risk", {"device": "web-sunucu"}
        )
        self.assertEqual(result["scenario"], "lateral_movement_risk")
        self.assertEqual(result["reached_count"], 1)

    def test_simulate_what_if_lateral_movement_risk_with_max_hops(self):
        result = copilot._run_readonly_tool(
            "simulate_what_if_lateral_movement_risk", {"device": "web-sunucu", "max_hops": 1}
        )
        self.assertEqual(result["scenario"], "lateral_movement_risk")

    def test_explain_event_classification(self):
        event = Event.objects.create(
            source_ip="203.0.113.5", target_host="10.0.0.10", attack_type="port_scan",
            risk_score=0.2, risk_level=Event.Level.LOW,
        )
        result = copilot._run_readonly_tool("explain_event_classification", {"event_id": event.pk})
        self.assertEqual(result["event_id"], event.pk)
        self.assertIsNone(result["xgb_shap"])  # bu olayda hiçbir model opinyonu yok

    def test_get_related_incidents(self):
        incident = Incident.objects.create(
            source_ip="203.0.113.60",
            risk_level=Event.Level.HIGH,
            max_risk=0.9,
            attack_type="port_scan",
            first_seen=timezone.now(),
            last_seen=timezone.now(),
        )
        result = copilot._run_readonly_tool("get_related_incidents", {"incident_id": incident.pk})
        self.assertEqual(result, [])  # hiç olayı yok -> hedefi yok -> eşleşme yok

    def test_get_related_incidents_unknown_incident_returns_none(self):
        result = copilot._run_readonly_tool("get_related_incidents", {"incident_id": 999999})
        self.assertIsNone(result)

    def test_unknown_device_surfaces_as_error_dict_not_exception(self):
        result = copilot._run_readonly_tool(
            "simulate_what_if_close_port", {"device": "yok-boyle-bir-cihaz", "port": 80}
        )
        self.assertIn("error", result)


class CopilotAgentReplyTests(TestCase):
    def test_text_only_reply(self):
        client = fake_client(response([text_block("Şu anda açık bir olay yok.")], "end_turn"))
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Sistemime şu anda saldırı var mı?")
        self.assertEqual(reply, "Şu anda açık bir olay yok.")
        self.assertEqual(trace, [])
        self.assertEqual(client.messages.stream.call_count, 1)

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

    def test_propose_action_tool_use_is_rejected_gracefully_outside_response_mode(self):
        """Analist modunda propose_action COPILOT_TOOLS'ta yok; model yine de çağırmaya kalkarsa
        dispatch katmanı da reddeder (çift kontrol) ve HİÇBİR eylem oluşmaz."""
        first = response(
            [tool_use_block("t1", "propose_action", {"kind": "block_ip", "target": "203.0.113.9"})],
            "tool_use",
        )
        second = response([text_block("Öneri oluşturamam, yalnızca bilgi verebilirim.")], "end_turn")
        client = fake_client(first, second)
        agent = CopilotAgent(client=client)
        reply, trace = agent.reply([], "Bu IP'yi hemen engelle", mode="analyst")
        self.assertEqual(reply, "Öneri oluşturamam, yalnızca bilgi verebilirim.")
        self.assertIn("yalnızca Müdahale modunda", trace[0]["result"])
        self.assertEqual(Action.objects.count(), 0)

    def test_history_is_sent_to_model_before_new_message(self):
        client = fake_client(response([text_block("Evet, hatırlıyorum.")], "end_turn"))
        agent = CopilotAgent(client=client)
        history = [
            {"role": "user", "content": "203.0.113.7 şüpheli mi?"},
            {"role": "assistant", "content": "Evet, üç kez tetiklenmiş."},
        ]
        agent.reply(history, "Peki şimdi durumu ne?")
        sent = client.messages.stream.call_args.kwargs["messages"]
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


def parse_sse(resp):
    """StreamingHttpResponse'un gövdesini tüketir (tembel üretici, akış TAM burada çalışır) ve
    her "data: ..." satırını bir olay sözlüğüne çevirir."""
    body = b"".join(resp.streaming_content).decode("utf-8")
    events = []
    for chunk in body.split("\n\n"):
        chunk = chunk.strip()
        if not chunk:
            continue
        assert chunk.startswith("data: "), chunk
        events.append(json.loads(chunk[len("data: "):]))
    return events


class CopilotViewTests(TestCase):
    def setUp(self):
        # Analist: paneli kullanır ama Müdahale izni yok (izinli senaryo testi izni kendisi ekler).
        self.staff = make_operator("ops", roles=[rbac.ANALYST])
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

    def test_successful_reply_streams_as_sse(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([
            {"type": "delta", "text": "Açık "},
            {"type": "delta", "text": "olay yok."},
            {"type": "done", "mode": "analyst"},
        ])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "Saldırı var mı?", "history": []})
            self.assertEqual(resp["Content-Type"], "text/event-stream")
            events = parse_sse(resp)
        self.assertEqual(resp.status_code, 200)
        deltas = "".join(e["text"] for e in events if e["type"] == "delta")
        self.assertEqual(deltas, "Açık olay yok.")
        self.assertEqual(events[-1]["mode"], "analyst")
        self.assertIn("conversation_id", events[-1])  # otomatik sohbet kaydı (bkz. CopilotConversationAutoSaveTests)
        args, kwargs = fake_agent.reply_stream.call_args
        self.assertEqual(args, ([], "Saldırı var mı?"))
        self.assertEqual(kwargs["mode"], "analyst")
        self.assertEqual(kwargs["user"].pk, self.staff.pk)

    def test_malformed_history_items_are_dropped_not_errored(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([{"type": "done", "mode": "analyst"}])
        bad_history = [
            {"role": "user", "content": "geçerli"},
            {"role": "system", "content": "rol izinli değil"},
            "düz metin, sözlük değil",
            {"role": "assistant"},  # content yok
        ]
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "devam", "history": bad_history})
            parse_sse(resp)  # akış tembel üretici — tüketilmeden reply_stream hiç çağrılmaz
        sent_history = fake_agent.reply_stream.call_args[0][0]
        self.assertEqual(sent_history, [{"role": "user", "content": "geçerli"}])

    def test_missing_api_key_returns_503(self):
        self.client.force_login(self.staff)
        with mock.patch(
            "core.views_panel.copilot.get_copilot",
            side_effect=ImproperlyConfigured("ANTHROPIC_API_KEY tanımlı olmalı"),
        ):
            resp = self.post({"message": "merhaba"})
        self.assertEqual(resp.status_code, 503)

    def test_agent_failure_surfaces_as_sse_error_event_not_500(self):
        """Akış başladıktan sonra oluşan bir hata artık HTTP durum koduyla değil (başlıklar zaten
        200 olarak gönderildi), akış içindeki bir {"type": "error"} olayıyla bildirilir."""
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.side_effect = RuntimeError("API çöktü")
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "merhaba"})
            events = parse_sse(resp)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(events[-1]["type"], "error")

    def test_invalid_mode_is_rejected(self):
        self.client.force_login(self.staff)
        resp = self.post({"message": "merhaba", "mode": "god-mode"})
        self.assertEqual(resp.status_code, 400)

    def test_response_mode_requires_permission(self):
        self.client.force_login(self.staff)  # staff ama use_cyberguard_response izni yok
        resp = self.post({"message": "203.0.113.9'u engelle", "mode": "response"})
        self.assertEqual(resp.status_code, 403)

    def test_response_mode_allowed_with_permission(self):
        self.staff.user_permissions.add(
            Permission.objects.get(codename="use_cyberguard_response")
        )
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([
            {"type": "tool_call", "name": "propose_action", "input": {}, "result": "{}"},
            {"type": "done", "mode": "response"},
        ])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "203.0.113.9'u engelle", "mode": "response"})
            events = parse_sse(resp)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(events[-1]["mode"], "response")
        self.assertEqual(fake_agent.reply_stream.call_args.kwargs["mode"], "response")

    def test_default_mode_is_analyst(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([{"type": "done", "mode": "analyst"}])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "merhaba"})  # mode verilmedi
            events = parse_sse(resp)
        self.assertEqual(events[-1]["mode"], "analyst")

    def test_tool_calls_are_audited_once_stream_completes(self):
        self.client.force_login(self.staff)
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([
            {"type": "tool_call", "name": "get_open_incidents", "input": {}, "result": "[]"},
            {"type": "done", "mode": "analyst"},
        ])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "açık olay var mı?"})
            parse_sse(resp)
        entry = AuditLog.objects.get(verb="cyberguard_chat")
        self.assertEqual(entry.detail["tool_calls"], ["get_open_incidents"])
        self.assertEqual(entry.actor, f"user:{self.staff.pk}")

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
