"""CyberGuard sohbet panelindeki "Sohbetler" listesi için veri katmanı — bkz. core/models.py:
CopilotConversation. Panel her tur (kullanıcı mesajı + asistan yanıtı) sonunda burayı otomatik
oluşturur/günceller (append_turn, views_panel.copilot_view'dan çağrılır); elle bir "kaydet" adımı
yoktur — tasarım gereği, sohbetler kaybolmasın diye."""

from .models import CopilotConversation

MAX_TITLE_CHARS = 60


def _auto_title(messages):
    """Başlık boşsa, ilk kullanıcı mesajından kısa bir etiket üretir (icat edilmiş bir özet değil,
    mesajın kendisinin kısaltılmış hâli)."""
    for m in messages:
        if m.get("role") == "user":
            text = str(m.get("content", "")).strip()
            if text:
                return text[:MAX_TITLE_CHARS] + ("…" if len(text) > MAX_TITLE_CHARS else "")
    return ""


def serialize_brief(conv):
    return {
        "id": conv.pk,
        "title": conv.title or _auto_title(conv.messages) or "(adsız sohbet)",
        "mode": conv.mode,
        "created_at": conv.created_at.isoformat(),
        "updated_at": conv.updated_at.isoformat(),
        "message_count": len(conv.messages),
    }


def serialize_full(conv):
    row = serialize_brief(conv)
    row["messages"] = conv.messages
    row["created_by"] = conv.created_by
    return row


def append_turn(conversation_id, *, user_message, assistant_text, mode, created_by, steps=None,
                action_ids=None, replace_last=False):
    """Bir CyberGuard turunu (kullanıcı mesajı + asistan yanıtı) kaydeder. `conversation_id`
    verilmemişse ya da artık bulunamıyorsa (ör. silinmiş), YENİ bir CopilotConversation açar —
    bu yüzden ilk mesajdan itibaren her sohbet otomatik saklanır, istemci tarafı bir kimlik
    kaybetse bile veri kaybolmaz, yalnızca yeni bir kayıt altında devam eder.
    Döner: kaydedilmiş/güncellenmiş CopilotConversation."""
    conv = None
    if conversation_id:
        conv = CopilotConversation.objects.filter(pk=conversation_id).first()
    if conv is None:
        conv = CopilotConversation(created_by=created_by, messages=[])
    messages = list(conv.messages)
    # "Yeniden üret": aynı soruya verilen son yanıt yenisiyle değişir, sohbete ikinci kez eklenmez.
    if (replace_last and len(messages) >= 2 and messages[-1].get("role") == "assistant"
            and messages[-2].get("role") == "user" and messages[-2].get("content") == user_message):
        messages = messages[:-2]
    assistant = {"role": "assistant", "content": assistant_text}
    # Panelde sohbet yeniden açılınca "nasıl inceledi" adımları ve onay kartları geri gelsin diye.
    # Modele geri giden geçmişe bunlar girmez (views_panel._clean_copilot_history yalnızca rol+metin alır).
    if steps:
        assistant["steps"] = steps[:20]
    if action_ids:
        assistant["actions"] = [int(a) for a in action_ids][:10]
    conv.messages = messages + [{"role": "user", "content": user_message}, assistant]
    if mode:
        conv.mode = mode
    if not conv.title:
        conv.title = _auto_title(conv.messages)
    conv.save()
    return conv
