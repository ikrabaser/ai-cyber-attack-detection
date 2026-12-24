"""Paneldeki "Yapay zekâ" sekmesinin verisi: yapılandırma, ekip, son koşular ve model kullanımı.

Hepsi zaten kaydedilen veriden okunur, ayrıca bir sayaç tutulmaz:
- olay incelemeleri: AnalysisRun.detail ("team" = yapay zekâ ekibi, "model"/"usage" = tek ajan),
- CyberGuard sohbetleri: denetim kaydındaki cyberguard_chat satırları (used_model, tokens_in/out).
Jeton sayıları sağlayıcının yanıtta bildirdiği kullanımdır; ücret hesaplanmaz (fiyatlar değişir).
"""

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone

from . import ai_team, llm
from django.db.models import Q

from .models import Action, AnalysisRun, AuditLog, Event, Incident

RECENT_RUNS = 15
ALLOWED_HOURS = (24, 168)

BACKENDS = {
    "core.ai_team.TeamAgent": "team",
    "core.agent.ClaudeAgent": "single",
    "core.agent.RuleAgent": "rules",
}


def _route(tier):
    try:
        route = llm.pick_route(tier)
    except ImproperlyConfigured:
        return None
    return {"provider": route.provider, "model": route.model}


def config():
    return {
        "agent_backend": BACKENDS.get(settings.AGENT_BACKEND, "other"),
        "providers": llm.available_providers(),
        "routes": {"small": _route(llm.SMALL), "large": _route(llm.LARGE)},
    }


def agents():
    return [
        {"id": agent, "tools": tools,
         "tier": "large" if agent == "responder" else ("risk" if agent == "investigator" else "small")}
        for agent, _label, tools in ai_team.AGENTS
    ]


def _usage_row(rows, provider, model, usage):
    if not model:
        return
    row = rows.setdefault((provider or "", model), {"provider": provider or "", "model": model,
                                                     "calls": 0, "input": 0, "output": 0})
    row["calls"] += 1
    usage = usage if isinstance(usage, dict) else {}
    for key in ("input", "output"):
        value = usage.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            row[key] += value


def overview(hours=24):
    hours = hours if hours in ALLOWED_HOURS else 24
    since = timezone.now() - timedelta(hours=hours)
    runs = list(AnalysisRun.objects.filter(started_at__gte=since).select_related("event").order_by("-started_at"))

    per_agent = {agent: {"done": 0, "skipped": 0, "failed": 0, "duration_ms": 0} for agent, _l, _t in ai_team.AGENTS}
    usage_rows = {}
    kinds = {"team": 0, "single": 0, "rules": 0}
    recent = []
    for run in runs:
        detail = run.detail if isinstance(run.detail, dict) else {}
        team = detail.get("team") if isinstance(detail.get("team"), list) else None
        if team:
            kinds["team"] += 1
            for rec in team:
                stats = per_agent.get(rec.get("agent"))
                if stats is None:
                    continue
                status = rec.get("status", "done")
                if status in stats:
                    stats[status] += 1
                if status == "done" and isinstance(rec.get("duration_ms"), int):
                    stats["duration_ms"] += rec["duration_ms"]
                model = rec.get("model") or {}
                if status != "skipped":
                    _usage_row(usage_rows, model.get("provider"), model.get("model"), rec.get("usage"))
            if len(recent) < RECENT_RUNS:
                recent.append(_recent_item(run, team))
        elif isinstance(detail.get("model"), dict):
            kinds["single"] += 1
            _usage_row(usage_rows, detail["model"].get("provider"), detail["model"].get("model"), detail.get("usage"))
        elif run.agent == "rule-agent":
            kinds["rules"] += 1

    chats = AuditLog.objects.filter(verb="cyberguard_chat", created_at__gte=since)
    chat_count = 0
    for entry in chats:
        chat_count += 1
        d = entry.detail if isinstance(entry.detail, dict) else {}
        _usage_row(usage_rows, d.get("used_provider"), d.get("used_model"),
                   {"input": d.get("tokens_in"), "output": d.get("tokens_out")})

    agent_stats = []
    for agent, _label, _tools in ai_team.AGENTS:
        s = per_agent[agent]
        agent_stats.append({"id": agent, "done": s["done"], "skipped": s["skipped"], "failed": s["failed"],
                            "avg_ms": round(s["duration_ms"] / s["done"]) if s["done"] else None})
    return {
        "hours": hours,
        "config": config(),
        "agents": agents(),
        "agent_stats": agent_stats,
        "counts": {"investigations": kinds, "chats": chat_count},
        "recent_team_runs": recent,
        "usage": sorted(usage_rows.values(), key=lambda r: (-r["calls"], r["model"])),
    }


def _recent_item(run, team):
    by_agent = {rec.get("agent"): rec for rec in team}
    triage = by_agent.get("triage") or {}
    responder = by_agent.get("responder") or {}
    proposed = any(c.get("name") == "propose_action" for c in responder.get("tool_calls") or [])
    return {
        "run_id": run.pk,
        "started_at": run.started_at.isoformat(),
        "incident_id": run.incident_id,
        "event_id": run.event_id,
        "source_ip": run.event.source_ip if run.event_id else "",
        "risk_level": run.event.risk_level if run.event_id else "",
        "decision": triage.get("decision"),
        "proposed": proposed,
        "failed": sum(1 for rec in team if rec.get("status") == "failed"),
        "duration_ms": sum(rec.get("duration_ms") or 0 for rec in team if isinstance(rec.get("duration_ms"), int)),
        "summary": (run.summary or "")[:280],
    }


SHIFT_HOURS = 8


def shift_summary(hours=SHIFT_HOURS, now=None):
    """CyberFocus AI'da yeni sohbetin üstündeki vardiya özeti: son `hours` saatte açılan incident'ler,
    şu an onay bekleyen öneriler, olay sayısı ve en riskli kaynak. Saldırı tekrarları gerçek sayılara
    girmez; varsa ayrıca sayılır ki panelde "tekrar olayı (sayılmadı)" diye görünsün."""
    now = now or timezone.now()
    since = now - timedelta(hours=hours)
    real_events = Event.objects.filter(created_at__gte=since, is_replay=False)
    opened = Incident.objects.filter(first_seen__gte=since, is_replay=False)
    top = (Incident.objects.filter(last_seen__gte=since, is_replay=False)
           .order_by("-max_risk", "-last_seen").first())
    pending = Action.objects.filter(status=Action.Status.PENDING_APPROVAL).filter(
        Q(approval_deadline__isnull=True) | Q(approval_deadline__gt=now))
    return {
        "hours": hours,
        "since": since.isoformat(),
        "incidents_opened": opened.count(),
        "incidents_open_now": Incident.objects.filter(status__in=Incident.OPEN_STATUSES, is_replay=False).count(),
        "pending_actions": pending.count(),
        "events": real_events.count(),
        "high_events": real_events.filter(risk_level=Event.Level.HIGH).count(),
        "replay_events": Event.objects.filter(created_at__gte=since, is_replay=True).count(),
        "top_source": {
            "incident_id": top.pk, "source_ip": top.source_ip, "max_risk": round(top.max_risk, 2),
            "attack_type": top.attack_type, "risk_level": top.risk_level,
        } if top else None,
    }
