"""What-If Analizi: sistemde GERÇEKTEN bir değişiklik yapmadan önce "bu portu kapatırsam ne olur"
türünden sorulara, topoloji (core/topology.py) + bağımlılık + firewall kuralları üzerinde saf,
deterministik bir hesaplamayla cevap üretir. Hiçbir fonksiyon veritabanını DEĞİŞTİRMEZ (salt okunur)
ve hiçbiri bir LLM çağırmaz — CyberGuard (core/copilot.py) bu modülün ÇIKTISINI bir araç sonucu
olarak alır ve YALNIZCA burada hesaplanan gerçek verileri yorumlar; kendi tahminini üretmez.

Her fonksiyon bir dict döner: bulunamayan/ geçersiz girdi için {"error": "..."}; aksi halde
senaryoya özgü alanlar + ortak bir "verdict" alanı ({"level": "low"|"medium"|"high"|"unknown",
"note": "..."}) — bu, LLM olmadan da (ör. Senaryo Analizi panelinde) doğrudan gösterilebilir.
"""

import ipaddress

from . import agent_tools, topology
from .models import Dependency, Device, Event, FirewallRule, Incident

HIGH_REPEAT_EVENT_THRESHOLD = 5


# ---- ortak yardımcılar ------------------------------------------------------

def _dependency_summary(dep):
    row = {
        "device": dep.source_device.name,
        "ip": dep.source_device.ip_address,
        "criticality": dep.criticality,
        "source": dep.source,
    }
    if dep.description:
        row["description"] = dep.description
    if dep.source == Dependency.Source.OBSERVED:
        row["observation_count"] = dep.observation_count
        row["last_observed_at"] = dep.last_observed_at.isoformat() if dep.last_observed_at else None
    return row


def _reverse_dependency_summary(dep):
    row = {
        "device": dep.target_device.name,
        "ip": dep.target_device.ip_address,
        "port": dep.target_port,
        "criticality": dep.criticality,
        "source": dep.source,
    }
    if dep.description:
        row["description"] = dep.description
    if dep.source == Dependency.Source.OBSERVED:
        row["observation_count"] = dep.observation_count
        row["last_observed_at"] = dep.last_observed_at.isoformat() if dep.last_observed_at else None
    return row


def _matches_endpoint(pattern, ip):
    pattern = (pattern or "any").strip()
    if pattern.lower() == "any":
        return True
    try:
        if "/" in pattern:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False)
        return ip == str(ipaddress.ip_address(pattern))
    except ValueError:
        return pattern == ip  # tanınmayan biçim: olduğu gibi karşılaştır


def effective_action_for_flow(source_ip, destination_ip, port, protocol="tcp", rules=None):
    """Verilen akış için (kaynak, hedef, port, protokol) hangi kuralın geçerli olacağını —
    priority küçükten büyüğe, eşleşen İLK etkin kural kazanır (gerçek firewall'lardaki gibi) —
    hesaplar. Eşleşen kural yoksa varsayılan DENY kabul edilir (whitelist modeli: bir akışa
    yalnızca onu açıkça İZİN VEREN bir kural varsa izin verilir) — bu, bir ALLOW kuralını devre
    dışı bırakmanın/silmenin bağlantıyı GERÇEKTEN kesebilmesi için de gereklidir; aksi halde
    varsayılan zaten ALLOW olurdu ve kuralı kaldırmanın hiçbir etkisi görünmezdi.
    Döner: (FirewallRule.Action, eşleşen kural ya da None)."""
    protocol = (protocol or "tcp").lower()
    if rules is None:
        rules = FirewallRule.objects.filter(enabled=True).order_by("priority", "id")
    for rule in rules:
        if not rule.enabled:
            continue
        if rule.protocol.lower() != protocol:
            continue
        if rule.port is not None and port is not None and rule.port != port:
            continue
        if not _matches_endpoint(rule.source, source_ip):
            continue
        if not _matches_endpoint(rule.destination, destination_ip):
            continue
        return rule.action, rule
    return FirewallRule.Action.DENY, None


# ---- senaryo 1: bu portu kapatırsam hangi servisler etkilenir? -------------

def close_port(device_identifier, port, protocol="tcp"):
    device = topology.resolve_device(device_identifier)
    if device is None:
        return {"error": f"cihaz bulunamadı: {device_identifier}"}
    try:
        port = int(port)
    except (TypeError, ValueError):
        return {"error": f"geçersiz port: {port}"}
    protocol = (protocol or "tcp").lower()

    deps = list(
        Dependency.objects.filter(target_device=device, target_port=port, protocol=protocol)
        .select_related("source_device")
    )
    manual = [_dependency_summary(d) for d in deps if d.source == Dependency.Source.MANUAL]
    observed = [_dependency_summary(d) for d in deps if d.source == Dependency.Source.OBSERVED]
    hard_count = sum(1 for d in deps if d.criticality == Dependency.Criticality.HARD)

    service = device.services.filter(port=port, protocol=protocol).first()

    if hard_count:
        verdict = {"level": "high", "note": f"{hard_count} cihaz bu porta ZORUNLU bağımlı — kapatmak servisleri kesintiye uğratır."}
    elif manual or observed:
        verdict = {"level": "medium", "note": "Yalnızca esnek (alternatifi olan) bağımlılıklar var; kapatmadan önce etkilenen cihazları kontrol et."}
    else:
        verdict = {"level": "low", "note": "Bilinen hiçbir cihaz bu porta bağımlı görünmüyor."}

    return {
        "scenario": "close_port",
        "device": device.name,
        "device_criticality": device.criticality,
        "port": port,
        "protocol": protocol,
        "service_name": service.name if service else None,
        "affected_manual": manual,
        "affected_observed": observed,
        "affected_count": len(manual) + len(observed),
        "hard_dependents_count": hard_count,
        "verdict": verdict,
    }


# ---- senaryo 2: bu cihazı ağdan izole edersem ne olur? ---------------------

def isolate_host(device_identifier):
    device = topology.resolve_device(device_identifier)
    if device is None:
        return {"error": f"cihaz bulunamadı: {device_identifier}"}

    incoming = list(Dependency.objects.filter(target_device=device).select_related("source_device"))
    outgoing = list(Dependency.objects.filter(source_device=device).select_related("target_device"))

    hard_incoming = sum(1 for d in incoming if d.criticality == Dependency.Criticality.HARD)
    hard_outgoing = sum(1 for d in outgoing if d.criticality == Dependency.Criticality.HARD)

    if device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL) and (hard_incoming or hard_outgoing):
        verdict = {"level": "high", "note": "Önem derecesi yüksek/kritik bir cihaz ve zorunlu bağımlılıkları var — izolasyon ciddi kesintiye yol açar."}
    elif hard_incoming or hard_outgoing:
        verdict = {"level": "high", "note": "Zorunlu (alternatifsiz) bağımlılıklar var — izolasyon bu servisleri keser."}
    elif incoming or outgoing:
        verdict = {"level": "medium", "note": "Yalnızca esnek bağımlılıklar var; izolasyon öncesi yine de kontrol et."}
    else:
        verdict = {"level": "low", "note": "Bilinen hiçbir bağımlılık yok."}

    return {
        "scenario": "isolate_host",
        "device": device.name,
        "device_criticality": device.criticality,
        "depends_on_this": {
            "manual": [_dependency_summary(d) for d in incoming if d.source == Dependency.Source.MANUAL],
            "observed": [_dependency_summary(d) for d in incoming if d.source == Dependency.Source.OBSERVED],
        },
        "this_depends_on": {
            "manual": [_reverse_dependency_summary(d) for d in outgoing if d.source == Dependency.Source.MANUAL],
            "observed": [_reverse_dependency_summary(d) for d in outgoing if d.source == Dependency.Source.OBSERVED],
        },
        "hard_dependents_count": hard_incoming,
        "hard_dependencies_count": hard_outgoing,
        "verdict": verdict,
    }


# ---- senaryo 3: bu firewall kuralını değiştirirsem hangi bağlantılar kesilir? --

def change_firewall_rule(rule_id, new_action=None, disable=False):
    try:
        rule = FirewallRule.objects.get(pk=rule_id)
    except (FirewallRule.DoesNotExist, ValueError, TypeError):
        return {"error": f"kural bulunamadı: {rule_id}"}

    if disable:
        requested_change = {"disable": True}
    else:
        new_action = (new_action or "").lower()
        if new_action not in (FirewallRule.Action.ALLOW, FirewallRule.Action.DENY):
            return {"error": "new_action 'allow' ya da 'deny' olmalı, ya da disable=True verilmeli"}
        requested_change = {"new_action": new_action}

    current_rules = list(FirewallRule.objects.filter(enabled=True).order_by("priority", "id"))
    hypothetical_rules = []
    for r in current_rules:
        if r.pk != rule.pk:
            hypothetical_rules.append(r)
            continue
        if disable:
            continue  # devre dışı -> değerlendirme listesinden çıkar
        hypothetical_rules.append(FirewallRule(
            pk=r.pk, name=r.name, source=r.source, destination=r.destination,
            port=r.port, protocol=r.protocol, action=new_action,
            priority=r.priority, enabled=r.enabled,
        ))

    deps_with_port = Dependency.objects.filter(target_port__isnull=False).select_related(
        "source_device", "target_device"
    )
    skipped_without_port = Dependency.objects.filter(target_port__isnull=True).count()

    newly_cut, newly_opened = [], []
    for dep in deps_with_port:
        src_ip, dst_ip = dep.source_device.ip_address, dep.target_device.ip_address
        before, _ = effective_action_for_flow(src_ip, dst_ip, dep.target_port, dep.protocol, rules=current_rules)
        after, _ = effective_action_for_flow(src_ip, dst_ip, dep.target_port, dep.protocol, rules=hypothetical_rules)
        if before == after:
            continue
        entry = {
            "source_device": dep.source_device.name,
            "target_device": dep.target_device.name,
            "port": dep.target_port,
            "protocol": dep.protocol,
            "criticality": dep.criticality,
        }
        (newly_cut if after == FirewallRule.Action.DENY else newly_opened).append(entry)

    hard_cut = sum(1 for e in newly_cut if e["criticality"] == Dependency.Criticality.HARD)
    if hard_cut:
        verdict = {"level": "high", "note": f"{hard_cut} zorunlu bağlantı kesilecek."}
    elif newly_cut:
        verdict = {"level": "medium", "note": "Esnek bağlantılar kesilecek; etkiyi kontrol et."}
    else:
        verdict = {"level": "low", "note": "Bilinen hiçbir bağlantı kesilmeyecek."}

    return {
        "scenario": "change_firewall_rule",
        "rule": {"id": rule.pk, "name": rule.name, "current_action": rule.action},
        "requested_change": requested_change,
        "connections_cut": newly_cut,
        "connections_opened": newly_opened,
        "edges_without_port_info_skipped": skipped_without_port,
        "verdict": verdict,
    }


# ---- senaryo 4: bu güvenlik açığını gidermezsem ne gibi riskler oluşur? ----

def vulnerability_risk(cve_id, device_identifier=None):
    cve = agent_tools.lookup_cve(cve_id)
    device = topology.resolve_device(device_identifier) if device_identifier else None
    dependents_count = Dependency.objects.filter(target_device=device).count() if device else None

    if cve is None:
        verdict = {
            "level": "unknown",
            "note": "CISA KEV'de aktif istismar kaydı yok — bu, güvenli olduğu anlamına gelmez, yalnızca bilinen bir istismar kaydedilmemiş.",
        }
    else:
        note = "CISA KEV'de aktif istismar kaydı var"
        if cve.get("known_ransomware_use"):
            note += " (bilinen fidye yazılımı kullanımıyla)"
        if device is not None and device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL) and dependents_count:
            note += f"; bu cihaz {dependents_count} başka cihaz için bağımlılık kaynağı ve önem derecesi '{device.criticality}' — gidermemek etkiyi büyütür."
        verdict = {"level": "high", "note": note}

    return {
        "scenario": "vulnerability_risk",
        "cve_id": str(cve_id).strip().upper(),
        "known_exploited": cve is not None,
        "cve_detail": cve,
        "device": device.name if device else None,
        "device_criticality": device.criticality if device else None,
        "dependents_count": dependents_count,
        "verdict": verdict,
    }


# ---- senaryo 5: bu alarmı yanlış pozitif işaretlemek güvenli mi? -----------

def false_positive_safety(event_id):
    event = Event.objects.filter(pk=event_id).first()
    if event is None:
        return {"error": f"olay bulunamadı: {event_id}"}

    device = topology.resolve_device(event.target_host)
    dependents_count = Dependency.objects.filter(target_device=device).count() if device else None
    other_events = Event.objects.filter(source_ip=event.source_ip).exclude(pk=event.pk).count()
    confirmed_incidents = Incident.objects.filter(
        source_ip=event.source_ip, status=Incident.Status.CONFIRMED
    ).count()

    if event.risk_level == Event.Level.HIGH:
        verdict = {"level": "high", "note": "Risk düzeyi yüksek — yanlış pozitif olarak işaretlemeden önce dikkatli incele."}
    elif confirmed_incidents:
        verdict = {"level": "high", "note": f"Aynı kaynaktan daha önce {confirmed_incidents} onaylanmış incident var."}
    elif device is not None and device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL):
        verdict = {"level": "medium", "note": f"Hedef cihazın önem derecesi '{device.criticality}' — temkinli ol."}
    elif other_events >= HIGH_REPEAT_EVENT_THRESHOLD:
        verdict = {"level": "medium", "note": f"Aynı kaynaktan {other_events} başka olay daha var — tekrar eden bir örüntü olabilir."}
    else:
        verdict = {"level": "low", "note": "Düşük risk, tekrarlayan bir örüntü ya da kritik hedef görünmüyor; yanlış pozitif işaretlemek makul olabilir."}

    return {
        "scenario": "false_positive_safety",
        "event_id": event.pk,
        "attack_type": event.attack_type,
        "risk_level": event.risk_level,
        "risk_score": round(event.risk_score, 3),
        "source_ip": event.source_ip,
        "other_events_from_same_source": other_events,
        "confirmed_incidents_from_same_source": confirmed_incidents,
        "target_device": device.name if device else None,
        "target_device_criticality": device.criticality if device else None,
        "target_dependents_count": dependents_count,
        "verdict": verdict,
    }
