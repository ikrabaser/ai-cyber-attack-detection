"""CopilotConversation (CyberGuard "Sohbetler") için testler: otomatik kayıt (copilot_view'ın
sohbeti her tur sonunda saklaması) ve /panel/api/copilot/conversations/ CRUD'u."""

import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase

from . import copilot_conversations
from .models import CopilotConversation
from .tests_copilot import parse_sse

User = get_user_model()


class AppendTurnTests(TestCase):
    """copilot_conversations.append_turn — views_panel.copilot_view'dan bağımsız, saf veri katmanı."""

    def test_no_conversation_id_creates_new(self):
        conv = copilot_conversations.append_turn(
            None, user_message="merhaba", assistant_text="selam", mode="analyst", created_by="user:1",
        )
        self.assertIsNotNone(conv.pk)
        self.assertEqual(conv.messages, [
            {"role": "user", "content": "merhaba"},
            {"role": "assistant", "content": "selam"},
        ])
        self.assertEqual(conv.mode, "analyst")
        self.assertEqual(conv.title, "merhaba")

    def test_existing_conversation_id_appends(self):
        conv = copilot_conversations.append_turn(
            None, user_message="ilk soru", assistant_text="ilk yanıt", mode="analyst", created_by="",
        )
        conv2 = copilot_conversations.append_turn(
            conv.pk, user_message="ikinci soru", assistant_text="ikinci yanıt",
            mode="analyst", created_by="",
        )
        self.assertEqual(conv2.pk, conv.pk)
        self.assertEqual(len(conv2.messages), 4)
        self.assertEqual(conv2.messages[2], {"role": "user", "content": "ikinci soru"})
        # Başlık İLK mesajdan üretilmiş kalır, ikinciyle değişmez.
        self.assertEqual(conv2.title, "ilk soru")

    def test_unknown_conversation_id_falls_back_to_new(self):
        """İstemcinin bildiği bir id artık yoksa (silinmiş), hata vermek yerine yeni bir sohbet
        açar — veri sessizce kaybolmaz."""
        conv = copilot_conversations.append_turn(
            999999, user_message="soru", assistant_text="yanıt", mode="advisor", created_by="",
        )
        self.assertNotEqual(conv.pk, 999999)
        self.assertEqual(CopilotConversation.objects.count(), 1)

    def test_long_title_is_truncated(self):
        long_msg = "x" * 200
        conv = copilot_conversations.append_turn(
            None, user_message=long_msg, assistant_text="y", mode="analyst", created_by="",
        )
        self.assertTrue(conv.title.endswith("…"))
        self.assertLessEqual(len(conv.title), copilot_conversations.MAX_TITLE_CHARS + 1)

    def test_serialize_brief_falls_back_to_auto_title_without_persisting(self):
        conv = CopilotConversation.objects.create(
            messages=[{"role": "user", "content": "DB-SERVER-01 izole edilsin mi?"}]
        )
        brief = copilot_conversations.serialize_brief(conv)
        self.assertEqual(brief["title"], "DB-SERVER-01 izole edilsin mi?")
        self.assertEqual(brief["message_count"], 1)

    def test_serialize_brief_empty_conversation_has_placeholder_title(self):
        conv = CopilotConversation.objects.create()
        self.assertEqual(copilot_conversations.serialize_brief(conv)["title"], "(adsız sohbet)")


class CopilotViewAutoSaveTests(TestCase):
    """copilot_view'ın her tur sonunda sohbeti otomatik kaydettiğini uçtan uca doğrular."""

    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def post(self, body):
        return self.client.post(
            "/panel/api/copilot/", data=json.dumps(body), content_type="application/json"
        )

    def test_first_message_creates_conversation(self):
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([
            {"type": "delta", "text": "Yanıt."},
            {"type": "done", "mode": "analyst"},
        ])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            resp = self.post({"message": "ilk mesaj"})
            events = parse_sse(resp)
        conv_id = events[-1]["conversation_id"]
        conv = CopilotConversation.objects.get(pk=conv_id)
        self.assertEqual(conv.messages, [
            {"role": "user", "content": "ilk mesaj"},
            {"role": "assistant", "content": "Yanıt."},
        ])

    def test_second_message_with_conversation_id_appends_to_same_conversation(self):
        fake_agent = mock.Mock()
        # return_value tek bir iterator nesnesi olurdu (ikinci .post() çağrısında tükenmiş bulunur);
        # her çağrıda TAZE bir iterator döndürsün diye side_effect kullanılır.
        fake_agent.reply_stream.side_effect = lambda *a, **k: iter([{"type": "done", "mode": "analyst"}])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent):
            events1 = parse_sse(self.post({"message": "birinci"}))
            conv_id = events1[-1]["conversation_id"]
            events2 = parse_sse(self.post({"message": "ikinci", "conversation_id": conv_id}))
        self.assertEqual(events2[-1]["conversation_id"], conv_id)
        conv = CopilotConversation.objects.get(pk=conv_id)
        self.assertEqual(len(conv.messages), 4)

    def test_save_failure_does_not_break_chat_stream(self):
        """Kayıt sırasında bir hata olursa (ör. DB sorunu), sohbet akışı yine de "done" ile biter —
        kullanıcı yanıtı görür, yalnızca sohbet geçmişi o tur için saklanmamış olur."""
        fake_agent = mock.Mock()
        fake_agent.reply_stream.return_value = iter([
            {"type": "delta", "text": "Yanıt."},
            {"type": "done", "mode": "analyst"},
        ])
        with mock.patch("core.views_panel.copilot.get_copilot", return_value=fake_agent), \
             mock.patch("core.views_panel.copilot_conversations.append_turn", side_effect=RuntimeError("db patladı")):
            resp = self.post({"message": "merhaba"})
            events = parse_sse(resp)
        self.assertEqual(events[-1]["type"], "done")
        self.assertNotIn("conversation_id", events[-1])


class CopilotConversationsViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("guest", password="x")

    def test_requires_staff(self):
        self.client.force_login(self.plain)
        self.assertEqual(self.client.get("/panel/api/copilot/conversations/").status_code, 403)

    def test_list_orders_by_most_recently_updated(self):
        older = CopilotConversation.objects.create(messages=[{"role": "user", "content": "eski"}])
        newer = CopilotConversation.objects.create(messages=[{"role": "user", "content": "yeni"}])
        self.client.force_login(self.staff)
        resp = self.client.get("/panel/api/copilot/conversations/")
        ids = [r["id"] for r in resp.json()["results"]]
        self.assertEqual(ids, [newer.pk, older.pk])

    def test_post_creates_empty_conversation(self):
        self.client.force_login(self.staff)
        resp = self.client.post("/panel/api/copilot/conversations/")
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["messages"], [])
        self.assertTrue(CopilotConversation.objects.filter(pk=resp.json()["id"]).exists())


class CopilotConversationDetailViewTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)
        self.conv = CopilotConversation.objects.create(
            messages=[
                {"role": "user", "content": "DB sunucusu izole edilsin mi?"},
                {"role": "assistant", "content": "Evet, bağımlılık yok."},
            ]
        )

    def url(self, conv_id=None):
        return f"/panel/api/copilot/conversations/{conv_id if conv_id is not None else self.conv.pk}/"

    def test_get_returns_full_messages(self):
        resp = self.client.get(self.url())
        self.assertEqual(len(resp.json()["messages"]), 2)

    def test_get_missing_conversation_is_404(self):
        resp = self.client.get(self.url(999999))
        self.assertEqual(resp.status_code, 404)

    def test_patch_renames_title(self):
        resp = self.client.patch(
            self.url(), data=json.dumps({"title": "Özel ad"}), content_type="application/json"
        )
        self.assertEqual(resp.status_code, 200)
        self.conv.refresh_from_db()
        self.assertEqual(self.conv.title, "Özel ad")

    def test_delete_removes_conversation(self):
        resp = self.client.delete(self.url())
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(CopilotConversation.objects.filter(pk=self.conv.pk).exists())
