"""Incident'e analist notu.

Not yazmak incident kararı verebilen rollere açıktır (rbac.TRIAGE_INCIDENT); okumak panel rolü olan
herkese. Notlar düzenlenmez ve panelden silinmez; her not yazanıyla ve metniyle denetim kaydına düşer.
Not metni yapay zekâ ajanlarına ve CyberFocus AI'a gönderilmez: insanlar arası bir kayıttır.
"""

import re

from django.db import transaction
from django.utils.translation import gettext as _

from . import audit, rbac, realtime
from .models import Incident, IncidentNote

MAX_LENGTH = 1000
MAX_NOTES_PER_INCIDENT = 200


class NoteError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def as_json(note):
    return {"id": note.id, "author": note.author_name, "text": note.text, "at": note.created_at.isoformat()}


def for_incident(incident):
    return [as_json(n) for n in incident.notes.all()[:MAX_NOTES_PER_INCIDENT]]


def add(incident_id, user, text):
    if not rbac.can(user, rbac.TRIAGE_INCIDENT):
        raise NoteError(403, _("Not yazma yetkin yok."))
    # Satır sonları kalır; satır içi boşluklar ve üst üste boş satırlar sadeleşir.
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(" ".join(line.split()) for line in str(text or "").splitlines()).strip())
    if not text:
        raise NoteError(400, _("Not boş olamaz."))
    if len(text) > MAX_LENGTH:
        raise NoteError(400, _("Not en fazla %(n)s karakter olabilir.") % {"n": MAX_LENGTH})
    with transaction.atomic():
        incident = Incident.objects.select_for_update().filter(pk=incident_id).first()
        if incident is None:
            raise NoteError(404, _("incident bulunamadı"))
        if incident.notes.count() >= MAX_NOTES_PER_INCIDENT:
            raise NoteError(409, _("Bu incident'in not sınırı doldu."))
        note = IncidentNote.objects.create(incident=incident, author=user, author_name=user.get_username(), text=text)
        audit.record(f"user:{user.pk}", "incident_note_added", incident.source_ip, "ok",
                     incident_id=incident.pk, note_id=note.pk, text=text,
                     **({"replay": True} if incident.is_replay else {}))
        # Ayrıntısı açık olan diğer panellerde de not görünsün: incident yeniden yayınlanır, panel yeniler.
        payload = realtime.incident_payload(incident)
        transaction.on_commit(lambda: realtime.publish(realtime.CHANNEL_INCIDENTS, payload))
    return note
