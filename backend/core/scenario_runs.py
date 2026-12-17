"""Senaryo Analizi panelindeki "Senaryoyu kaydet" / "Son simülasyonlar" / "Karşılaştır" için veri
katmanı. Burada YENİDEN HESAPLAMA yapılmaz — core/whatif.py'nin zaten ürettiği sonucu, verdiği gibi
ScenarioRun'a yazar/okur; sayısal/metinsel hiçbir alan burada icat edilmez."""

from .models import ScenarioRun

# Senaryo adı -> core.whatif fonksiyonuna yönlendirme. views_panel.whatif_view'daki ile AYNI
# eşleme — iki yerde birbirinden kopmasın diye buradan import edilip orada da kullanılır.
from . import whatif

SCENARIO_RUNNERS = {
    "close_port": lambda p: whatif.close_port(p.get("device"), p.get("port"), p.get("protocol", "tcp")),
    "isolate_host": lambda p: whatif.isolate_host(p.get("device")),
    "firewall_rule_change": lambda p: whatif.change_firewall_rule(
        p.get("rule_id"), new_action=p.get("new_action"), disable=p.get("disable", False)
    ),
    "vulnerability_risk": lambda p: whatif.vulnerability_risk(p.get("cve_id"), p.get("device")),
    "false_positive_safety": lambda p: whatif.false_positive_safety(p.get("event_id")),
    "lateral_movement_risk": lambda p: whatif.lateral_movement_risk(p.get("device"), p.get("max_hops", 3)),
}


def _auto_label(scenario, params):
    if scenario == "close_port":
        return f"{params.get('device')} · {params.get('port')}/{params.get('protocol', 'tcp')} portunu kapatma"
    if scenario == "isolate_host":
        return f"{params.get('device')} izolasyonu"
    if scenario == "firewall_rule_change":
        return f"Firewall kuralı #{params.get('rule_id')} değişikliği"
    if scenario == "vulnerability_risk":
        return f"{params.get('cve_id')} riski"
    if scenario == "false_positive_safety":
        return f"Olay #{params.get('event_id')} yanlış pozitif kontrolü"
    if scenario == "lateral_movement_risk":
        return f"{params.get('device')} ele geçirilirse yanal hareket riski"
    return scenario


def serialize_brief(run):
    return {
        "id": run.pk,
        "scenario": run.scenario,
        "label": run.label,
        "created_at": run.created_at.isoformat(),
        "impact_level": run.impact_level,
        "operational_risk_score": run.operational_risk_score,
        "is_demo": run.is_demo,
    }


def serialize_full(run):
    row = serialize_brief(run)
    row["params"] = run.params
    row["result"] = run.result
    row["created_by"] = run.created_by
    return row


def run_and_save(scenario, params, *, label=None, created_by=""):
    """scenario+params'ı core.whatif üzerinden GERÇEKTEN çalıştırır (istemciden gelen bir sonucu
    güvenip olduğu gibi kaydetmez) ve sonucu bir ScenarioRun olarak saklar. Hata durumunda
    (bilinmeyen senaryo adı ya da whatif'in döndürdüğü {"error": ...}) ValueError fırlatır —
    çağıran (views_panel.py) bunu 400'e çevirir."""
    runner = SCENARIO_RUNNERS.get(scenario)
    if runner is None:
        raise ValueError(f"geçersiz senaryo: {scenario}")
    result = runner(params)
    if "error" in result:
        raise ValueError(result["error"])
    run = ScenarioRun.objects.create(
        scenario=scenario,
        label=(label or "").strip() or _auto_label(scenario, params),
        params=params,
        result=result,
        impact_level=result["verdict"]["level"],
        operational_risk_score=result.get("operational_risk_score"),
        created_by=created_by,
    )
    return run
