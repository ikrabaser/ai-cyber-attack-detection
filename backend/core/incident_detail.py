"""Tek bir incident'in ayrıntısı: panelin incident kartı için.

Olayın `features` alanı (saldırgan kontrollü ham veri) hiçbir zaman dışarı çıkmaz; triage yalnızca ondan türetilmiş
sayıları ve sabit metinleri döndürür.
"""

from django.contrib.auth import get_user_model
from django.utils.translation import gettext as _

from . import attck, correlation, incident_notes, realtime, triage
from .models import Action, AnalysisRun, Incident
from .protection import is_protected_ip

MAX_EVENTS = 100
MAX_RUNS = 20
MAX_ACTIONS = 50
RUN_SUMMARY_MAX = 2000


class IncidentError(ValueError):
    """Geçersiz numara (istemciye 400 olarak döner)."""


class IncidentNotFound(LookupError):
    """İstemciye 404 olarak döner."""


def parse_id(raw):
    raw = (raw or "").strip()
    if not raw.isascii() or not raw.isdigit() or len(raw) > 12:
        raise IncidentError(_("geçersiz incident numarası"))
    return int(raw)


def _system_deciders():
    # Request anındaki aktif dile göre çevrilsin diye fonksiyon içinde (modül yüklenirken değil).
    return {"system:idle": _("otomatik (hareketsizlik)")}


def decider_label(decided_by):
    """Kararı verenin panelde gösterilecek adı: kullanıcı adı ya da sistem açıklaması."""
    if not decided_by:
        return ""
    if decided_by.startswith("user:") and decided_by[5:].isdigit():
        User = get_user_model()
        name = User.objects.filter(pk=int(decided_by[5:])).values_list(User.USERNAME_FIELD, flat=True).first()
        return name or _("silinmiş kullanıcı #%(id)s") % {"id": decided_by[5:]}
    return _system_deciders().get(decided_by, _("sistem"))


def _run_item(run):
    return {
        "id": run.pk,
        "agent": run.agent,
        "status": run.status,
        "started_at": run.started_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "summary": run.summary[:RUN_SUMMARY_MAX],
        "event_id": run.event_id,
        # Ajanın araç çağrıları + ara metinleri (bkz. agent.py: ClaudeAgent.last_trace).
        # Yalnızca zaten sanitize edilmiş araç sonuçlarını içerir (agent_tools.py), ham
        # event.features hiçbir zaman buraya girmez.
        "trace": (run.detail or {}).get("trace") or [],
        # Hangi model incelediği ve neden (küçük/büyük iş, bkz. core/llm.py); RuleAgent'ta yok.
        "model": (run.detail or {}).get("model"),
        # Yapay zekâ ekibinin devir zinciri (bkz. core/ai_team.py); tek ajanlı koşularda yok.
        "team": (run.detail or {}).get("team"),
    }


def _action_item(action):
    item = realtime.action_payload(action)
    item["created_at"] = action.created_at.isoformat()
    return item


def build_incident(raw_id):
    pk = parse_id(raw_id)
    try:
        incident = Incident.objects.get(pk=pk)
    except Incident.DoesNotExist:
        raise IncidentNotFound(_("incident bulunamadı"))

    events = list(incident.events.order_by("-created_at", "-id")[:MAX_EVENTS])
    runs = AnalysisRun.objects.filter(incident=incident).order_by("-started_at", "-id")[:MAX_RUNS]
    actions = list(Action.objects.filter(event__incident=incident).select_related("event").order_by("-id")[:MAX_ACTIONS])
    related = correlation.related_incidents(incident)

    return {
        "incident": realtime.incident_payload(incident),
        "protected": is_protected_ip(incident.source_ip),
        "decided_by": incident.decided_by,
        "decided_by_label": decider_label(incident.decided_by),
        "decided_at": incident.decided_at.isoformat() if incident.decided_at else None,
        "events": [realtime.event_payload(e) for e in events],
        "events_truncated": incident.event_count > MAX_EVENTS,
        "runs": [_run_item(r) for r in runs],
        "actions": [_action_item(a) for a in actions],
        "triage": triage.triage(incident, events, actions),
        # Aynı hedefe farklı kaynak IP'den, zaman bakımından örtüşen diğer incident'ler (bkz.
        # core/correlation.py) — kesin bir karar değil, yalnızca bilgilendirici bir sinyal.
        "related_incidents": correlation.as_json(related),
        # Saldırı yaşam döngüsü: bu saldırının ve ilişkili saldırıların MITRE taktikleri, sırayla.
        "lifecycle": attck.lifecycle(incident, related),
        # Analist notları (bkz. core/incident_notes.py): eskiden yeniye.
        "notes": incident_notes.for_incident(incident),
    }
