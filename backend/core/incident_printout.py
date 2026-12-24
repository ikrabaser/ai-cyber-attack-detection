"""Incident raporu (yazdırılabilir): incident ayrıntısının yazdırılabilir, tek belgelik hâli (panelde "PDF olarak kaydet").

PDF sunucuda üretilmez: rapor sade bir HTML sayfasıdır ve tarayıcının yazdırma penceresi ("PDF olarak
kaydet") ile kaydedilir. Böylece Docker imajına PDF kütüphanesi ya da Türkçe karakterli font eklenmez.
Veri incident ayrıntısıyla AYNI kaynaktan gelir (incident_detail.build_incident); burada yalnızca
okunur hâle getirilir (etiketler arayüz dilinde, zamanlar yerel saatte).
"""

from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _

from . import incident_detail
from .models import Action, AnalysisRun, Incident

RECENT_EVENTS = 12


def _tactic_names():
    return {
        "Reconnaissance": _("Ön keşif"), "Resource Development": _("Kaynak geliştirme"),
        "Initial Access": _("İlk erişim"), "Execution": _("Çalıştırma"), "Persistence": _("Kalıcılık"),
        "Privilege Escalation": _("Yetki yükseltme"), "Defense Evasion": _("Savunmadan kaçınma"),
        "Credential Access": _("Kimlik bilgisi erişimi"), "Discovery": _("Keşif"),
        "Lateral Movement": _("Yanal hareket"), "Collection": _("Toplama"),
        "Command and Control": _("Komuta ve kontrol"), "Exfiltration": _("Veri sızdırma"), "Impact": _("Etki"),
    }


def _labels():
    return {
        "attack": {"port_scan": _("Port taraması"), "brute_force": _("SSH kaba kuvvet"),
                   "ssh_bruteforce": _("SSH kaba kuvvet")},
        "level": {"low": _("Düşük"), "medium": _("Orta"), "high": _("Yüksek")},
        "incident": {"new": _("Yeni"), "investigating": _("İnceleniyor"), "confirmed": _("Saldırı onaylandı"),
                     "false_positive": _("Yanlış alarm"), "resolved": _("Çözüldü")},
        "verdict": {"likely_attack": _("Saldırı olası"), "likely_false_positive": _("Yanlış alarm olası"),
                    "uncertain": _("Belirsiz")},
        "kind": {"block_ip": _("IP engelle"), "isolate_host": _("Host izole et"),
                 "config_fix": _("Yapılandırma düzeltmesi")},
        "action": {"pending_approval": _("Onay bekliyor"), "executed": _("Uygulandı"),
                   "dry_run": _("Kuru çalıştırma (uygulanmadı)"), "rejected": _("Reddedildi"),
                   "refused": _("Korumalı hedef, reddedildi"), "expired": _("Onay süresi doldu"),
                   "rolled_back": _("Geri alındı"), "failed": _("Başarısız")},
        "agent": {"ai-team": _("Yapay zekâ ekibi"), "claude-agent": _("Yapay zekâ ajanı"),
                  "rule-agent": _("Kural ajanı")},
    }


def _dt(value):
    if not value:
        return None
    if isinstance(value, str):
        value = parse_datetime(value)
    return timezone.localtime(value) if value else None


def _ai_report(incident):
    """En son inceleme: ekip koştuysa Raporlayıcı'nın notu, değilse koşunun özeti."""
    run = AnalysisRun.objects.filter(incident=incident).order_by("-started_at", "-id").first()
    if run is None:
        return None
    detail = run.detail or {}
    text = run.summary
    for step in detail.get("team") or []:
        if step.get("agent") == "reporter" and step.get("status") == "done" and step.get("text"):
            text = step["text"]
    model = detail.get("model") or {}
    if not model and detail.get("team"):
        reporter = next((s for s in detail["team"] if s.get("agent") == "reporter"), None)
        model = (reporter or {}).get("model") or {}
    return {"agent": _labels()["agent"].get(run.agent, run.agent), "text": text or "",
            "model": model.get("model") if isinstance(model, dict) else None,
            "at": _dt(run.finished_at or run.started_at)}


def build_report(raw_id, user):
    data = incident_detail.build_incident(raw_id)
    inc = data["incident"]
    incident = Incident.objects.get(pk=inc["id"])
    labels = _labels()
    tactics = _tactic_names()
    attack = lambda t: labels["attack"].get(t, t)  # noqa: E731

    technique = inc.get("attck") or {}
    actions = (Action.objects.filter(event__incident=incident).select_related("decided_by")
               .order_by("created_at", "id"))
    return {
        "incident": inc,
        "is_replay": inc.get("is_replay"),
        "protected": data["protected"],
        "status": labels["incident"].get(inc["status"], inc["status"]),
        "attack": attack(inc["attack_type"]),
        "technique": technique,
        "tactic": tactics.get(technique.get("tactic"), technique.get("tactic")),
        "level": labels["level"].get(inc["risk_level"], inc["risk_level"]),
        "first_seen": _dt(inc["first_seen"]),
        "last_seen": _dt(inc["last_seen"]),
        "decided_by": data["decided_by_label"],
        "decided_at": _dt(data["decided_at"]),
        "ai": _ai_report(incident),
        "triage": {
            "verdict": labels["verdict"].get(data["triage"].get("verdict"), data["triage"].get("verdict")),
            "score": data["triage"].get("score"),
            "confidence": round((data["triage"].get("confidence") or 0) * 100),
            "evidence": data["triage"].get("evidence") or [],
        },
        "lifecycle": [
            {"n": i + 1, "tactic": tactics.get(s["tactic"], s["tactic"]), "technique": s["technique"],
             "this": s["this"], "incident_id": s["incident_id"], "source_ip": s["source_ip"],
             "events": s["events"], "at": _dt(s["first_seen"])}
            for i, s in enumerate(data["lifecycle"]["steps"])
        ],
        "lifecycle_empty_tactics": len(data["lifecycle"]["tactics"]) - len({s["tactic"] for s in data["lifecycle"]["steps"]}),
        "events": [
            {"id": e["id"], "at": _dt(e["created_at"]), "attack": attack(e["attack_type"]), "target": e["target_host"],
             "risk": e["risk_score"], "level": labels["level"].get(e["risk_level"], e["risk_level"]),
             "summary": e["summary"]}
            for e in data["events"][:RECENT_EVENTS]
        ],
        "events_have_summary": any(e["summary"] for e in data["events"][:RECENT_EVENTS]),
        "events_more": max(0, inc["event_count"] - min(RECENT_EVENTS, len(data["events"]))),
        "actions": [
            {"id": a.pk, "kind": labels["kind"].get(a.kind, a.kind), "target": a.target,
             "status": labels["action"].get(a.status, a.status), "proposed_by": a.proposed_by,
             "decided_by": a.decided_by.get_username() if a.decided_by else "",
             "at": _dt(a.decided_at or a.created_at)}
            for a in actions
        ],
        "notes": [{"author": n["author"], "text": n["text"], "at": _dt(n["at"])} for n in data["notes"]],
        "related": [
            {"id": r["incident_id"], "source_ip": r["source_ip"], "attack": attack(r["attack_type"]),
             "chain": r.get("chain"), "at": _dt(r["first_seen"])}
            for r in data["related_incidents"]
        ],
        "generated_at": timezone.localtime(),
        "generated_by": user.get_username(),
    }
