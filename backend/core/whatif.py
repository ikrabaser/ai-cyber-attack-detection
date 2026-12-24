"""What-If Analizi: sistemde GERÇEKTEN bir değişiklik yapmadan önce "bu portu kapatırsam ne olur"
türünden sorulara, topoloji (core/topology.py) + bağımlılık + firewall kuralları üzerinde saf,
deterministik bir hesaplamayla cevap üretir. Hiçbir fonksiyon veritabanını DEĞİŞTİRMEZ (salt okunur)
ve hiçbiri bir LLM çağırmaz — CyberGuard (core/copilot.py) bu modülün ÇIKTISINI bir araç sonucu
olarak alır ve YALNIZCA burada hesaplanan gerçek verileri yorumlar; kendi tahminini üretmez.

Her fonksiyon bir dict döner: bulunamayan/ geçersiz girdi için {"error": gettext("...")}; aksi halde
senaryoya özgü alanlar + ortak üç alan — bu üçü, LLM olmadan da (ör. Senaryo Analizi panelinde)
doğrudan gösterilebilir ve CyberGuard'a da aynen bu haliyle aktarılır (CyberGuard yeniden
hesaplamaz, yalnızca yorumlar):

- "verdict": {"level": "low"|"medium"|"high"|"unknown", "note": gettext("...")}
- "operational_risk_score": 0-100 tam sayı, _risk_score_from_level() ile verdict.level'den ve
  gerçekten sayılmış zorunlu/etkilenen cihaz sayısından türetilir (bkz. fonksiyon docstring'i).
  Veri yetersizse (level="unknown") None — ASLA uydurulmuş bir sayı değil.
- "security_benefit": {"level": "low"|"medium"|"high"|"none"|"unknown", "note": gettext("...")} — bu eylemi
  YAPMANIN güvenlik kazancı; yalnızca gerçekten sorgulanabilen veriden (ör. mevcut firewall
  kurallarının bu port/cihazı ne kadar geniş açtığı) hesaplanır, bilinmiyorsa "unknown" döner.
"""

import ipaddress

from django.utils.translation import gettext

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


def _risk_score_from_level(level, *, hard_count=0, affected_count=0):
    """verdict.level'i 0-100'lük bir banda oturtur (low->15, medium->50, high->80), sonra gerçekten
    sayılmış zorunlu (hard_count) ya da toplam etkilenen (affected_count) sayısına göre küçük bir
    ekleme yapar — band dışına taşmaz, yalnızca bandın neresinde olduğunu netleştirir. level
    "unknown" ise (veri yetersiz) None döner: hesaplanamayan bir şeye sayı uydurulmaz."""
    if level == "unknown":
        return None
    base = {"low": 15, "medium": 50, "high": 80}[level]
    bonus = min(15, hard_count * 5) if hard_count else min(10, affected_count * 2)
    return min(100, base + bonus)


def _port_exposure(device, port, protocol):
    """Bu cihaz+port+protokole, ETKİN bir firewall kuralı HERHANGİ bir kaynaktan ("any" ya da
    geniş bir CIDR değil, tam olarak "any") izin veriyor mu diye bakar (effective_action_for_flow
    ile aynı öncelik/eşleşme mantığı, ama tek kaynak yerine kuralların kendi `source` alanına
    bakar). "broad": en az bir ETKİN ALLOW kuralı source="any"; "narrow": yalnızca belirli
    IP/CIDR'den izin veren ALLOW kuralı var; "none": hiç eşleşen ALLOW kuralı yok (varsayılan DENY
    altında zaten kapalı)."""
    protocol = (protocol or "tcp").lower()
    rules = FirewallRule.objects.filter(enabled=True, protocol=protocol, action=FirewallRule.Action.ALLOW)
    broad = narrow = False
    for rule in rules:
        if rule.port is not None and port is not None and rule.port != port:
            continue
        if not _matches_endpoint(rule.destination, device.ip_address):
            continue
        if (rule.source or "any").strip().lower() == "any":
            broad = True
        else:
            narrow = True
    if broad:
        return "broad"
    if narrow:
        return "narrow"
    return "none"


_NODE_STATUS_RANK = {"unaffected": 0, "indirect": 1, "affected": 2, "target": 3}

# vulnerability_risk/false_positive_safety: topolojik bir bağımlılık grafiği kavramı burada
# anlamsız (bir CVE'nin ya da bir olayın "ağ komşuları" yok) — uydurma bir grafik yerine panelin
# açıkça "bu senaryoda grafik yok" gösterebilmesi için sabit bir yer tutucu.
NO_GRAPH = {"nodes": [], "edges": [], "not_applicable": True}


def _graph_node(device, status):
    return {"id": device.pk, "name": device.name, "ip": device.ip_address, "status": status, "criticality": device.criticality}


def _graph_edge(source_device, target_device, *, criticality=None, dep_source=None, port=None, protocol=None, status=None):
    edge = {"source": source_device.pk, "target": target_device.pk}
    if criticality is not None:
        edge["criticality"] = criticality
    if dep_source is not None:
        edge["dependency_source"] = dep_source
    if port is not None:
        edge["port"] = port
    if protocol is not None:
        edge["protocol"] = protocol
    if status is not None:
        edge["status"] = status
    return edge


def _add_node(nodes, device, status):
    """Bir düğümü ekler; zaten varsa yalnızca durumunu DAHA CİDDİ olana yükseltir, asla düşürmez
    (bir cihaz birden çok bağımlılıkla göründüğünde en kötü durumunu göstermek için)."""
    existing = nodes.get(device.pk)
    if existing is None or _NODE_STATUS_RANK[status] > _NODE_STATUS_RANK[existing["status"]]:
        nodes[device.pk] = _graph_node(device, status)


def _close_port_graph(device, deps):
    """Kapatılan port + target cihaz altta, ona bağımlı cihazlar üstte — zorunlu bağımlılıklar
    'affected' (kırmızıya yakın), esnek/gözlemlenen 'indirect' (daha soluk) olarak işaretlenir."""
    nodes = {device.pk: _graph_node(device, "target")}
    edges = []
    for dep in deps:
        status = "affected" if dep.criticality == Dependency.Criticality.HARD else "indirect"
        _add_node(nodes, dep.source_device, status)
        edges.append(_graph_edge(
            dep.source_device, device, criticality=dep.criticality, dep_source=dep.source,
            port=dep.target_port, protocol=dep.protocol,
        ))
    return {"nodes": list(nodes.values()), "edges": edges}


def _isolate_host_graph(device, incoming, outgoing):
    nodes = {device.pk: _graph_node(device, "target")}
    edges = []
    for dep in incoming:
        status = "affected" if dep.criticality == Dependency.Criticality.HARD else "indirect"
        _add_node(nodes, dep.source_device, status)
        edges.append(_graph_edge(dep.source_device, device, criticality=dep.criticality, dep_source=dep.source, port=dep.target_port, protocol=dep.protocol))
    for dep in outgoing:
        status = "affected" if dep.criticality == Dependency.Criticality.HARD else "indirect"
        _add_node(nodes, dep.target_device, status)
        edges.append(_graph_edge(device, dep.target_device, criticality=dep.criticality, dep_source=dep.source, port=dep.target_port, protocol=dep.protocol))
    return {"nodes": list(nodes.values()), "edges": edges}


def _firewall_rule_graph(cut_deps, opened_deps):
    """connections_cut/connections_opened'ın hesaplanmasında kullanılan GERÇEK Dependency
    nesnelerinden kurulur (string isimlerden değil) — birden fazla farklı cihaz çifti etkilenmiş
    olabileceğinden (kural bir IP/CIDR'e göre eşleşir, tek bir cihaza değil), tek bir 'target'
    yerine her kesilen/açılan kenar kendi durumuyla ('cut'/'opened') işaretlenir."""
    nodes = {}
    edges = []
    for dep, status in [(d, "cut") for d in cut_deps] + [(d, "opened") for d in opened_deps]:
        node_status = "affected" if status == "cut" and dep.criticality == Dependency.Criticality.HARD else "indirect"
        _add_node(nodes, dep.source_device, node_status)
        _add_node(nodes, dep.target_device, node_status)
        edges.append(_graph_edge(
            dep.source_device, dep.target_device, criticality=dep.criticality, dep_source=dep.source,
            port=dep.target_port, protocol=dep.protocol, status=status,
        ))
    return {"nodes": list(nodes.values()), "edges": edges}


def _lateral_movement_graph(device, visited, hop_deps, devices_by_id):
    """Ele geçirilen cihaz 'target'; 1 adımda ulaşılanlar 'affected', 2+ adımda ulaşılanlar
    'indirect' olarak işaretlenir — mevcut 3 satırlı (indirect/affected/target) grafik şemasıyla
    uyumlu olsun diye böyle sıkıştırılır, panelin AYNI slRenderGraph'ı (ayrı bir renderer
    gerekmeden) kullanabilmesi için."""
    nodes = {device.pk: _graph_node(device, "target")}
    edges = []
    for target_id, hop in visited.items():
        if target_id == device.pk:
            continue
        dep = hop_deps[target_id]
        status = "affected" if hop == 1 else "indirect"
        _add_node(nodes, devices_by_id[target_id], status)
        edges.append(_graph_edge(
            dep.source_device, dep.target_device, criticality=dep.criticality,
            dep_source=dep.source, port=dep.target_port, protocol=dep.protocol,
        ))
    return {"nodes": list(nodes.values()), "edges": edges}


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
        return {"error": gettext("cihaz bulunamadı: %(device)s") % {"device": device_identifier}}
    try:
        port = int(port)
    except (TypeError, ValueError):
        return {"error": gettext("geçersiz port: %(port)s") % {"port": port}}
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
        verdict = {"level": "high", "note": gettext("%(hard_count)s cihaz bu porta ZORUNLU bağımlı — kapatmak servisleri kesintiye uğratır.") % {"hard_count": hard_count}}
    elif manual or observed:
        verdict = {"level": "medium", "note": gettext("Yalnızca esnek (alternatifi olan) bağımlılıklar var; kapatmadan önce etkilenen cihazları kontrol et.")}
    else:
        verdict = {"level": "low", "note": gettext("Bilinen hiçbir cihaz bu porta bağımlı görünmüyor.")}

    exposure = _port_exposure(device, port, protocol)
    if exposure == "broad":
        benefit = {"level": "high", "note": gettext("Bu port şu an HERHANGİ bir kaynaktan erişime açık (source=any izin veren etkin bir kural var) — kapatmak saldırı yüzeyini belirgin azaltır.")}
    elif exposure == "narrow":
        benefit = {"level": "medium", "note": gettext("Bu port yalnızca belirli IP/CIDR'lerden erişime açık — kapatmak sınırlı ama gerçek bir kazanç sağlar.")}
    else:
        benefit = {"level": "low", "note": gettext("Hiçbir etkin kural bu porta izin vermiyor (varsayılan DENY) — kapatmanın ek güvenlik kazancı sınırlı olabilir, zaten dışarıdan erişilemiyor olabilir.")}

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
        "operational_risk_score": _risk_score_from_level(verdict["level"], hard_count=hard_count, affected_count=len(manual) + len(observed)),
        "security_benefit": benefit,
        "graph": _close_port_graph(device, deps),
    }


# ---- senaryo 2: bu cihazı ağdan izole edersem ne olur? ---------------------

def isolate_host(device_identifier):
    device = topology.resolve_device(device_identifier)
    if device is None:
        return {"error": gettext("cihaz bulunamadı: %(device)s") % {"device": device_identifier}}

    incoming = list(Dependency.objects.filter(target_device=device).select_related("source_device"))
    outgoing = list(Dependency.objects.filter(source_device=device).select_related("target_device"))

    hard_incoming = sum(1 for d in incoming if d.criticality == Dependency.Criticality.HARD)
    hard_outgoing = sum(1 for d in outgoing if d.criticality == Dependency.Criticality.HARD)

    if device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL) and (hard_incoming or hard_outgoing):
        verdict = {"level": "high", "note": gettext("Önem derecesi yüksek/kritik bir cihaz ve zorunlu bağımlılıkları var — izolasyon ciddi kesintiye yol açar.")}
    elif hard_incoming or hard_outgoing:
        verdict = {"level": "high", "note": gettext("Zorunlu (alternatifsiz) bağımlılıklar var — izolasyon bu servisleri keser.")}
    elif incoming or outgoing:
        verdict = {"level": "medium", "note": gettext("Yalnızca esnek bağımlılıklar var; izolasyon öncesi yine de kontrol et.")}
    else:
        verdict = {"level": "low", "note": gettext("Bilinen hiçbir bağımlılık yok.")}

    services = list(device.services.all())
    exposed_services = [s for s in services if _port_exposure(device, s.port, s.protocol) == "broad"]
    if exposed_services:
        names = ", ".join(s.name or f"{s.port}/{s.protocol}" for s in exposed_services[:5])
        benefit = {"level": "high", "note": gettext("Bu cihazda HERHANGİ bir kaynaktan erişilebilen %(count)s servis var (%(names)s) — izolasyon bunların tamamını kapatır.") % {"count": len(exposed_services), "names": names}}
    elif services:
        benefit = {"level": "medium", "note": gettext("%(count)s bilinen servisi var ama hiçbiri geniş (source=any) bir kuralla dışarıya açık görünmüyor — izolasyonun ek kazancı sınırlı olabilir.") % {"count": len(services)}}
    else:
        benefit = {"level": "unknown", "note": gettext("Bu cihazda kayıtlı servis yok — maruziyeti değerlendirecek veri yetersiz.")}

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
        "operational_risk_score": _risk_score_from_level(verdict["level"], hard_count=hard_incoming + hard_outgoing, affected_count=len(incoming) + len(outgoing)),
        "security_benefit": benefit,
        "graph": _isolate_host_graph(device, incoming, outgoing),
    }


# ---- senaryo 3: bu firewall kuralını değiştirirsem hangi bağlantılar kesilir? --

def change_firewall_rule(rule_id, new_action=None, disable=False):
    try:
        rule = FirewallRule.objects.get(pk=rule_id)
    except (FirewallRule.DoesNotExist, ValueError, TypeError):
        return {"error": gettext("kural bulunamadı: %(rule)s") % {"rule": rule_id}}

    if disable:
        requested_change = {"disable": True}
    else:
        new_action = (new_action or "").lower()
        if new_action not in (FirewallRule.Action.ALLOW, FirewallRule.Action.DENY):
            return {"error": gettext("new_action 'allow' ya da 'deny' olmalı, ya da disable=True verilmeli")}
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
    cut_deps, opened_deps = [], []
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
        if after == FirewallRule.Action.DENY:
            newly_cut.append(entry)
            cut_deps.append(dep)
        else:
            newly_opened.append(entry)
            opened_deps.append(dep)

    hard_cut = sum(1 for e in newly_cut if e["criticality"] == Dependency.Criticality.HARD)
    if hard_cut:
        verdict = {"level": "high", "note": gettext("%(count)s zorunlu bağlantı kesilecek.") % {"count": hard_cut}}
    elif newly_cut:
        verdict = {"level": "medium", "note": gettext("Esnek bağlantılar kesilecek; etkiyi kontrol et.")}
    else:
        verdict = {"level": "low", "note": gettext("Bilinen hiçbir bağlantı kesilmeyecek.")}

    tightening = disable or requested_change.get("new_action") == FirewallRule.Action.DENY
    was_broad = (rule.source or "any").strip().lower() == "any"
    if not tightening:
        benefit = {"level": "none", "note": gettext("Bu bir kısıtlamayı GEVŞETME — güvenlik kazancı yok, tam tersine saldırı yüzeyini artırabilir.")}
    elif was_broad and newly_cut:
        benefit = {"level": "high", "note": gettext("Kural HERHANGİ bir kaynaktan (source=any) izin veriyordu ve bu değişiklik %(count)s bağlantıyı gerçekten kesiyor — belirgin kazanç.") % {"count": len(newly_cut)}}
    elif newly_cut:
        benefit = {"level": "medium", "note": gettext("Dar kapsamlı bir kuraldı ama yine de %(count)s bağlantıyı kesiyor — gerçek, sınırlı bir kazanç.") % {"count": len(newly_cut)}}
    else:
        benefit = {"level": "low", "note": gettext("Kısıtlayıcı yönde bir değişiklik ama bilinen hiçbir bağlantıyı etkilemiyor (başka bir kural zaten aynı sonucu veriyor olabilir).")}

    return {
        "scenario": "change_firewall_rule",
        "rule": {"id": rule.pk, "name": rule.name, "current_action": rule.action},
        "requested_change": requested_change,
        "connections_cut": newly_cut,
        "connections_opened": newly_opened,
        "edges_without_port_info_skipped": skipped_without_port,
        "verdict": verdict,
        "operational_risk_score": _risk_score_from_level(verdict["level"], hard_count=hard_cut, affected_count=len(newly_cut)),
        "security_benefit": benefit,
        "graph": _firewall_rule_graph(cut_deps, opened_deps),
    }


# ---- senaryo 4: bu güvenlik açığını gidermezsem ne gibi riskler oluşur? ----

def vulnerability_risk(cve_id, device_identifier=None):
    cve = agent_tools.lookup_cve(cve_id)
    device = topology.resolve_device(device_identifier) if device_identifier else None
    dependents_count = Dependency.objects.filter(target_device=device).count() if device else None

    if cve is None:
        verdict = {
            "level": "unknown",
            "note": gettext("CISA KEV'de aktif istismar kaydı yok — bu, güvenli olduğu anlamına gelmez, yalnızca bilinen bir istismar kaydedilmemiş."),
        }
    else:
        note = gettext("CISA KEV'de aktif istismar kaydı var")
        if cve.get("known_ransomware_use"):
            note += gettext(" (bilinen fidye yazılımı kullanımıyla)")
        if device is not None and device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL) and dependents_count:
            note += gettext(
                "; bu cihaz %(dependents)s başka cihaz için bağımlılık kaynağı ve önem derecesi '%(criticality)s' "
                "— gidermemek etkiyi büyütür."
            ) % {"dependents": dependents_count, "criticality": device.criticality}
        verdict = {"level": "high", "note": note}

    if cve is None:
        benefit = {"level": "unknown", "note": gettext("KEV'de kayıt yoksa bu açığı gidermenin önceliği hakkında burada bir veri yok — düşük öncelikli olduğu ANLAMINA GELMEZ.")}
    elif device is not None and device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL) and dependents_count:
        benefit = {"level": "high", "note": gettext("Aktif istismar kaydı olan bir açık, önem derecesi '%(criticality)s' ve %(dependents)s bağımlı cihazı olan bir cihazda — gidermek büyük kazanç sağlar.") % {"criticality": device.criticality, "dependents": dependents_count}}
    else:
        benefit = {"level": "high", "note": gettext("Aktif istismar kaydı olan bir açık — gidermek her zaman güvenlik kazancıdır.")}

    return {
        "scenario": "vulnerability_risk",
        "cve_id": str(cve_id).strip().upper(),
        "known_exploited": cve is not None,
        "cve_detail": cve,
        "device": device.name if device else None,
        "device_criticality": device.criticality if device else None,
        "dependents_count": dependents_count,
        "verdict": verdict,
        "operational_risk_score": _risk_score_from_level(verdict["level"], hard_count=0, affected_count=dependents_count or 0),
        "security_benefit": benefit,
        "graph": NO_GRAPH,
    }


# ---- senaryo 5: bu alarmı yanlış pozitif işaretlemek güvenli mi? -----------

def false_positive_safety(event_id):
    event = Event.objects.filter(pk=event_id).first()
    if event is None:
        return {"error": gettext("olay bulunamadı: %(event)s") % {"event": event_id}}

    device = topology.resolve_device(event.target_host)
    dependents_count = Dependency.objects.filter(target_device=device).count() if device else None
    other_events = (Event.objects.filter(source_ip=event.source_ip, is_replay=event.is_replay)
                    .exclude(pk=event.pk).count())
    confirmed_incidents = Incident.objects.filter(
        source_ip=event.source_ip, status=Incident.Status.CONFIRMED, is_replay=event.is_replay
    ).count()

    if event.risk_level == Event.Level.HIGH:
        verdict = {"level": "high", "note": gettext("Risk düzeyi yüksek — yanlış pozitif olarak işaretlemeden önce dikkatli incele.")}
    elif confirmed_incidents:
        verdict = {"level": "high", "note": gettext("Aynı kaynaktan daha önce %(incidents)s onaylanmış incident var.") % {"incidents": confirmed_incidents}}
    elif device is not None and device.criticality in (Device.Criticality.HIGH, Device.Criticality.CRITICAL):
        verdict = {"level": "medium", "note": gettext("Hedef cihazın önem derecesi '%(criticality)s' — temkinli ol.") % {"criticality": device.criticality}}
    elif other_events >= HIGH_REPEAT_EVENT_THRESHOLD:
        verdict = {"level": "medium", "note": gettext("Aynı kaynaktan %(events)s başka olay daha var — tekrar eden bir örüntü olabilir.") % {"events": other_events}}
    else:
        verdict = {"level": "low", "note": gettext("Düşük risk, tekrarlayan bir örüntü ya da kritik hedef görünmüyor; yanlış pozitif işaretlemek makul olabilir.")}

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
        "operational_risk_score": _risk_score_from_level(verdict["level"], hard_count=0, affected_count=other_events + confirmed_incidents),
        # Bu senaryo bir sıkılaştırma eylemi değil, bir sınıflandırma kararı — "güvenlik kazancı"
        # kavramı burada uygulanmaz (ne kadar uydurmamak için None/none).
        "security_benefit": {"level": "none", "note": gettext("Bu bir eylem değil, bir sınıflandırma kararı — güvenlik kazancı kavramı burada uygulanmaz.")},
        "graph": NO_GRAPH,
    }


# ---- senaryo 6: bu cihaz ele geçirilirse saldırgan nereye sıçrayabilir? ----

def lateral_movement_risk(device_identifier, max_hops=3):
    """Dijital ikiz — yanal hareket (lateral movement) simülasyonu: bir cihaz ele geçirilirse,
    bağımlılık zinciri üzerinden ADIM ADIM hangi cihazlara sıçranabileceğini hesaplar.

    Yön varsayımı: Dependency.source_device, target_device'a ZATEN bağlanıyor/bağımlı demektir
    (ör. web sunucusu veritabanı sunucusuna bağlanıyor). Ele geçirilen bir cihaz bu nedenle
    yalnızca KENDİ GİDEN bağımlılıklarını (isolate_host'taki "this_depends_on" ile aynı yön,
    source_device=bu cihaz olan Dependency'ler) izleyerek sıçrayabilir — saldırgan, cihazın
    ZATEN KURULU olan erişimini/bağlantısını kötüye kullanır. Gelen bağımlılıklar (başka
    cihazların BUNA bağımlı olması) bu yönde bir sıçrama imkânı vermez, hesaba katılmaz.

    Genişlik öncelikli arama (BFS) ile ilk max_hops adımda ulaşılabilen her cihaz, yalnızca EN
    KISA (ilk bulunduğu) adım sayısıyla bir kez raporlanır — zaten ziyaret edilmiş bir cihaz
    tekrar eklenmez. Bu hem tekrarı önler hem de bağımlılık grafiğinde bir döngü varsa (ör. A
    -> B, B -> A) sonsuz döngüye girmeyi engeller. max_hops varsayılanı 3: ne yalnızca doğrudan
    komşularla (1) sınırlı kalacak kadar dar, ne de pratikte anlamsızca uzun bir zincir —
    gerçek bir saldırıda da birkaç sıçramadan sonra tespit/engelleme devreye girmesi beklenir."""
    device = topology.resolve_device(device_identifier)
    if device is None:
        return {"error": gettext("cihaz bulunamadı: %(device)s") % {"device": device_identifier}}

    visited = {device.pk: 0}
    hop_deps = {}
    frontier = [device]
    depth = 0
    while frontier and depth < max_hops:
        depth += 1
        deps = list(
            Dependency.objects.filter(source_device__in=frontier)
            .select_related("source_device", "target_device")
        )
        next_frontier = []
        for dep in deps:
            target_id = dep.target_device_id
            if target_id in visited:
                continue
            visited[target_id] = depth
            hop_deps[target_id] = dep
            next_frontier.append(dep.target_device)
        frontier = next_frontier

    reached_ids = [tid for tid in visited if tid != device.pk]
    devices_by_id = {d.pk: d for d in Device.objects.filter(pk__in=reached_ids)}
    reachable = []
    for tid in sorted(reached_ids, key=lambda i: (visited[i], devices_by_id[i].name)):
        dep = hop_deps[tid]
        target = devices_by_id[tid]
        reachable.append({
            "device": target.name,
            "ip": target.ip_address,
            "criticality": target.criticality,
            "hops": visited[tid],
            "via": dep.source_device.name,
            "dependency_criticality": dep.criticality,
            "dependency_source": dep.source,
        })

    critical_hits = [r for r in reachable if r["criticality"] == Device.Criticality.CRITICAL]
    high_hits = [r for r in reachable if r["criticality"] == Device.Criticality.HIGH]

    if critical_hits:
        nearest = min(r["hops"] for r in critical_hits)
        verdict = {
            "level": "high",
            "note": gettext(
                "%(count)s kritik önem derecesine sahip cihaza en az %(hops)s adımda ulaşılabiliyor "
                "— bu cihaz ele geçirilirse saldırgan oraya sıçrayabilir."
            ) % {"count": len(critical_hits), "hops": nearest},
        }
    elif high_hits:
        nearest = min(r["hops"] for r in high_hits)
        verdict = {
            "level": "medium",
            "note": gettext("%(count)s yüksek önem derecesine sahip cihaza en az %(hops)s adımda ulaşılabiliyor.") % {"count": len(high_hits), "hops": nearest},
        }
    elif reachable:
        verdict = {
            "level": "low",
            "note": gettext("%(count)s cihaza ulaşılabiliyor ama hiçbiri yüksek/kritik önem derecesinde değil.") % {"count": len(reachable)},
        }
    else:
        verdict = {
            "level": "low",
            "note": gettext("Bilinen bağımlılık zinciri üzerinden başka hiçbir cihaza sıçranamıyor."),
        }

    if reachable:
        benefit = {
            "level": "high" if (critical_hits or high_hits) else "medium",
            "note": gettext(
                "Bu zincirdeki gereksiz/aşırı geniş bağımlılıkları kaldırmak ya da ağ segmentasyonu "
                "eklemek, bu cihaz ele geçirildiğinde saldırganın erişebileceği alanı daraltır."
            ),
        }
    else:
        benefit = {"level": "unknown", "note": gettext("Bilinen bağımlılık yok — segmentasyon kazancını değerlendirecek veri yetersiz.")}

    return {
        "scenario": "lateral_movement_risk",
        "device": device.name,
        "device_criticality": device.criticality,
        "max_hops": max_hops,
        "reachable": reachable,
        "reached_count": len(reachable),
        "verdict": verdict,
        "operational_risk_score": _risk_score_from_level(verdict["level"], affected_count=len(reachable)),
        "security_benefit": benefit,
        "graph": _lateral_movement_graph(device, visited, hop_deps, devices_by_id),
    }
