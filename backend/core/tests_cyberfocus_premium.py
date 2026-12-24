"""CyberFocus AI sohbet sayfasının premium özellikleri: canlı adımlar (tool_start), sohbette onay
kartı (action_id), adımların ve önerilerin sohbet kaydında saklanması, "yeniden üret", bağlamla sor."""

import json
from unittest import mock

from django.contrib.auth.models import Permission
from django.test import TestCase

from . import copilot_conversations, rbac
from .copilot import CopilotAgent
from .models import Action, CopilotConversation
from .testing import make_operator
from .tests_copilot import fake_client, make_event, parse_sse, response, text_block, tool_use_block


class StreamEventsTests(TestCase):
    def setUp(self):
        self.user = make_operator("responder")
        self.user.user_permissions.add(Permission.objects.get(codename="use_cyberguard_response"))

    def _events(self, *responses, mode="analyst", user=None):
        agent = CopilotAgent(client=fake_client(*responses))
        return list(agent.reply_stream([], "soru", mode=mode, user=user))

    def test_tool_start_comes_before_the_tool_result(self):
        events = self._events(response([tool_use_block("t1", "get_open_incidents", {})], "tool_use"),
                              response([text_block("Yok.")], "end_turn"))
        kinds = [e["type"] for e in events]
        self.assertEqual(kinds[:2], ["tool_start", "tool_call"])
        self.assertEqual(events[0]["name"], "get_open_incidents")

    def test_proposal_carries_its_action_id_for_the_card(self):
        event = make_event()
        events = self._events(
            response([tool_use_block("t1", "propose_action", {"event_id": event.pk, "kind": "block_ip",
                                                              "target": event.source_ip})], "tool_use"),
            response([text_block("Öneri hazır.")], "end_turn"), mode="response", user=self.user)
        call = next(e for e in events if e["type"] == "tool_call")
        self.assertEqual(call["action_id"], Action.objects.get().pk)


class ConversationStorageTests(TestCase):
    def setUp(self):
        self.staff = make_operator("resp", roles=[rbac.RESPONDER])
        self.client.force_login(self.staff)
        event = make_event()
        self.action = Action.objects.create(event=event, kind="block_ip", target=event.source_ip,
                                            status=Action.Status.PENDING_APPROVAL)

    def _post(self, body, events):
        agent = mock.Mock()
        agent.reply_stream.return_value = iter(events)
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=agent):
            resp = self.client.post("/panel/api/copilot/", data=json.dumps(body), content_type="application/json")
            return parse_sse(resp), agent

    def _turn(self, text, **extra):
        return [
            {"type": "tool_start", "name": "get_source_history", "input": {"ip": "203.0.113.9"}},
            {"type": "tool_call", "name": "get_source_history", "input": {"ip": "203.0.113.9"}, "result": "{}"},
            {"type": "tool_call", "name": "propose_action", "input": {"kind": "block_ip"}, "result": "{}",
             "action_id": self.action.pk},
            {"type": "delta", "text": text},
            {"type": "done", "mode": "response", **extra},
        ]

    def test_steps_and_actions_are_saved_but_not_sent_back_to_the_model(self):
        events, _ = self._post({"message": "engelle"}, self._turn("Tamam."))
        conv = CopilotConversation.objects.get(pk=events[-1]["conversation_id"])
        bot = conv.messages[-1]
        self.assertEqual(bot["actions"], [self.action.pk])
        self.assertEqual([s["name"] for s in bot["steps"]], ["get_source_history", "propose_action"])
        self.assertEqual(bot["steps"][0]["input"], {"ip": "203.0.113.9"})
        # Geçmiş modele yalnızca rol ve metinle gider.
        _, agent = self._post({"message": "devam", "conversation_id": conv.pk,
                               "history": conv.messages}, self._turn("Devam."))
        sent_history = agent.reply_stream.call_args.args[0]
        self.assertTrue(all(set(m) == {"role", "content"} for m in sent_history))

    def test_regenerate_replaces_the_last_turn(self):
        events, _ = self._post({"message": "durum ne?"}, self._turn("İlk yanıt."))
        conv_id = events[-1]["conversation_id"]
        self._post({"message": "durum ne?", "conversation_id": conv_id, "regenerate": True}, self._turn("İkinci."))
        messages = CopilotConversation.objects.get(pk=conv_id).messages
        self.assertEqual([m["content"] for m in messages], ["durum ne?", "İkinci."])

    def test_regenerate_never_drops_a_different_question(self):
        conv = copilot_conversations.append_turn(None, user_message="a", assistant_text="1", mode="", created_by="x")
        copilot_conversations.append_turn(conv.pk, user_message="b", assistant_text="2", mode="", created_by="x",
                                          replace_last=True)
        self.assertEqual([m["content"] for m in CopilotConversation.objects.get(pk=conv.pk).messages],
                         ["a", "1", "b", "2"])


class PanelMarkupTests(TestCase):
    def test_premium_chat_pieces_are_on_the_page(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        for marker in ("function cgRich(", "function cgSteps(", "function cgActionCard(", "function cgFollowUps(",
                       "function cgAskAbout(", "function cgRegenerate(", "renderCgActionCards();",
                       "function cgRenameInPlace(", "function cgConvDelete(", "cls: 'cg-conv-more'"):
            self.assertIn(marker, html)
        # Zengin yanıt HTML ayrıştırmaz: innerHTML kullanılmaz (bkz. tests.PanelTests).
        self.assertNotIn("innerHTML", html)


class ShiftSummaryTests(TestCase):
    def _send(self, ip, risk, replay=False):
        from .ingest import ingest_event

        return ingest_event({"source_ip": ip, "target_host": "db-01", "attack_type": "brute_force",
                             "risk_score": risk}, replay=replay)

    def test_counts_real_traffic_and_keeps_replays_apart(self):
        from datetime import timedelta

        from django.utils import timezone

        from . import ai_overview

        self._send("203.0.113.1", 0.62)
        top = self._send("203.0.113.2", 0.95)
        self._send("10.77.0.20", 0.99, replay=True)
        Action.objects.create(event=top, kind="block_ip", target="203.0.113.2", status=Action.Status.PENDING_APPROVAL,
                              approval_deadline=timezone.now() + timedelta(minutes=10))
        Action.objects.create(event=top, kind="block_ip", target="203.0.113.2", status=Action.Status.PENDING_APPROVAL,
                              approval_deadline=timezone.now() - timedelta(minutes=1))  # süresi geçmiş
        d = ai_overview.shift_summary()
        self.assertEqual((d["hours"], d["incidents_opened"], d["events"], d["replay_events"], d["pending_actions"]),
                         (8, 2, 2, 1, 1))
        self.assertEqual(d["top_source"]["source_ip"], "203.0.113.2")  # tekrar (0.99) en riskli sayılmaz

    def test_endpoint_and_markup(self):
        self.client.force_login(make_operator("ops"))
        d = self.client.get("/panel/api/ai/shift/").json()
        self.assertEqual((d["incidents_opened"], d["top_source"]), (0, None))
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="ai-shift"', html)
        self.assertIn('"aiShiftUrl": "/panel/api/ai/shift/"', html)
        # Ctrl+K hızlı soru kutusu
        self.assertIn('id="cg-quick"', html)
        self.assertIn("function initCgQuick()", html)


class IncidentPrintoutTests(TestCase):
    def _send(self, ip, attack, replay=False):
        from .ingest import ingest_event

        return ingest_event({"source_ip": ip, "target_host": "db-01", "attack_type": attack, "risk_score": 0.9,
                             "summary": "8 başarısız SSH parola denemesi"}, replay=replay)

    def test_report_page_shows_the_incident_and_is_audited(self):
        from .models import AuditLog

        e = self._send("203.0.113.7", "port_scan")
        self._send("203.0.113.7", "brute_force")
        self.client.force_login(make_operator("ops"))
        resp = self.client.get(f"/panel/incident/{e.incident_id}/report/?print=1")
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        for text in (f"Incident #{e.incident_id} · 203.0.113.7", "Saldırı yaşam döngüsü", "Keşif", "Kimlik bilgisi erişimi",
                     "8 başarısız SSH parola denemesi", "window.print()"):
            self.assertIn(text, html)
        self.assertIn("nonce-", resp["Content-Security-Policy"])
        self.assertTrue(AuditLog.objects.filter(verb="incident_report_viewed").exists())

    def test_replay_incidents_are_flagged_and_access_is_checked(self):
        e = self._send("10.77.0.20", "brute_force", replay=True)
        url = f"/panel/incident/{e.incident_id}/report/"
        self.assertEqual(self.client.get(url).status_code, 302)  # giriş yok → giriş sayfası
        self.client.force_login(make_operator("ops"))
        self.assertIn("saldırı tekrarından geldi", self.client.get(url).content.decode())
        self.assertEqual(self.client.get("/panel/incident/999999/report/").status_code, 404)

    def test_panel_offers_the_report_from_the_incident_detail(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn("Raporu PDF olarak kaydet", html)
        self.assertIn("/report/?print=1", html)


class HighRiskNotificationMarkupTests(TestCase):
    def test_header_has_the_switch_and_the_panel_filters_what_it_notifies(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="soc-notify-btn"', html)
        self.assertIn('aria-pressed="false"', html)
        # yalnızca yüksek risk, saldırı tekrarı değil, panel arka plandayken ve izin verildiyse
        for marker in ("e.risk_level !== 'high' || e.is_replay", "document.hidden", "Notification.permission !== 'granted'",
                       "Notification.requestPermission()", "SOC_NOTIFY_QUIET_MS"):
            self.assertIn(marker, html)


class LocationKeptOnLanguageSwitchTests(TestCase):
    def test_panel_keeps_its_place_in_the_address_and_the_language_form(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        for marker in ("function socRestoreFromHash()", "history.replaceState", "form.elements.next.value = location.pathname",
                       "'#incidents/' + incidentId", "initSocLangKeep();"):
            self.assertIn(marker, html)

    def test_set_language_redirects_back_to_the_same_tab(self):
        resp = self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/#incidents/4"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/panel/#incidents/4")


class LiveIndicatorTests(TestCase):
    def test_header_indicator_explains_itself_and_shows_the_last_event(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        for marker in ('id="conn-detail"', "CONN_HINT", "Intl.RelativeTimeFormat", "gettext('son olay %(t)s')",
                       "@keyframes conn-halo", "prefers-reduced-motion: reduce) { header.top #conn.ok .dot::after"):
            self.assertIn(marker, html)
