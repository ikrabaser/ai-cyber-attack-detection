"""What-If Analizi'nin veri katmanı: Device'ı ada/IP'ye göre bulma ve Event geçmişinden
OBSERVED Dependency çıkarımı. Saf sorgu/yazma — senaryo mantığının kendisi core/whatif.py'de.

Device/DeviceService/FirewallRule TAMAMEN elle girilir (admin panelinden) — sistemde gerçek bir
ağ keşfi/envanteri yoktur; bu, kullanıcının kendi laboratuvar ağının BİLİNEN gerçeği olarak kabul
edilir. Dependency ise HEM elle girilebilir HEM DE burada, Event geçmişinden otomatik üretilir
(source=observed) — ikisi birbirini tamamlar (bkz. Dependency model docstring'i): MANUAL güvenilir
zemin, OBSERVED ise sensörün fiilen gördüğü ama doğrulanmamış trafiği gösterir.
"""

import ipaddress
from collections import Counter
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.utils import timezone

from .models import Dependency, Device, DeviceService, FirewallRule, Event

DEFAULT_OBSERVATION_WINDOW_DAYS = 30


# ---- Senaryo Analizi panelinden CRUD: cihaz/servis/bağımlılık/firewall kuralı ----------------
# Panel artık (Django admin'e gitmeden) bu kayıtları yönetebiliyor — mantık burada toplanır,
# core/views_panel.py yalnızca HTTP katmanı (ayrıştırma + durum kodu) olarak kalır. Her "create_*"/
# "update_*" fonksiyonu geçersiz girdide ValueError fırlatır (çağıran 400'e çevirir); modelin kendi
# UniqueConstraint/alan doğrulamaları full_clean() ile de tetiklenir (ValidationError -> ValueError).


def _run_full_clean(instance):
    try:
        instance.full_clean()
    except ValidationError as exc:
        raise ValueError("; ".join(f"{f}: {', '.join(m)}" for f, m in exc.message_dict.items())) from exc


def serialize_device(device):
    return {
        "id": device.pk,
        "name": device.name,
        "ip_address": device.ip_address,
        "role": device.role,
        "criticality": device.criticality,
        "description": device.description,
        "services": [serialize_device_service(s) for s in device.services.all()],
    }


def serialize_device_service(service):
    return {"id": service.pk, "device_id": service.device_id, "port": service.port, "protocol": service.protocol, "name": service.name}


def create_device(payload):
    name = str(payload.get("name") or "").strip()
    ip_address = str(payload.get("ip_address") or "").strip()
    if not name:
        raise ValueError("name zorunlu")
    if not ip_address:
        raise ValueError("ip_address zorunlu")
    device = Device(
        name=name, ip_address=ip_address,
        role=str(payload.get("role") or "").strip(),
        criticality=payload.get("criticality") or Device.Criticality.MEDIUM,
        description=str(payload.get("description") or "").strip(),
    )
    _run_full_clean(device)
    device.save()
    return device


def update_device(device, payload):
    for field in ("name", "ip_address", "role", "description"):
        if field in payload:
            setattr(device, field, str(payload[field] or "").strip())
    if "criticality" in payload:
        device.criticality = payload["criticality"]
    _run_full_clean(device)
    device.save()
    return device


def create_device_service(device, payload):
    try:
        port = int(payload.get("port"))
    except (TypeError, ValueError):
        raise ValueError("geçersiz port")
    service = DeviceService(
        device=device, port=port,
        protocol=str(payload.get("protocol") or "tcp").strip().lower(),
        name=str(payload.get("name") or "").strip(),
    )
    _run_full_clean(service)
    service.save()
    return service


def serialize_dependency(dep):
    return {
        "id": dep.pk,
        "source_device": dep.source_device.name,
        "source_device_id": dep.source_device_id,
        "target_device": dep.target_device.name,
        "target_device_id": dep.target_device_id,
        "target_port": dep.target_port,
        "protocol": dep.protocol,
        "criticality": dep.criticality,
        "source": dep.source,
        "description": dep.description,
        "observation_count": dep.observation_count,
        "last_observed_at": dep.last_observed_at.isoformat() if dep.last_observed_at else None,
    }


def create_dependency(payload):
    source_device = resolve_device(payload.get("source_device"))
    target_device = resolve_device(payload.get("target_device"))
    if source_device is None:
        raise ValueError(f"kaynak cihaz bulunamadı: {payload.get('source_device')!r}")
    if target_device is None:
        raise ValueError(f"hedef cihaz bulunamadı: {payload.get('target_device')!r}")
    target_port = payload.get("target_port")
    if target_port not in (None, ""):
        try:
            target_port = int(target_port)
        except (TypeError, ValueError):
            raise ValueError("geçersiz target_port")
    else:
        target_port = None
    dep = Dependency(
        source_device=source_device, target_device=target_device, target_port=target_port,
        protocol=str(payload.get("protocol") or "tcp").strip().lower(),
        criticality=payload.get("criticality") or Dependency.Criticality.HARD,
        # Panelden elle eklenen bir bağımlılık her zaman MANUAL'dır — OBSERVED yalnızca
        # refresh_observed_dependencies() tarafından üretilir, burada asla set edilmez.
        source=Dependency.Source.MANUAL,
        description=str(payload.get("description") or "").strip(),
    )
    _run_full_clean(dep)
    dep.save()
    return dep


def serialize_firewall_rule(rule):
    return {
        "id": rule.pk, "name": rule.name, "source": rule.source, "destination": rule.destination,
        "port": rule.port, "protocol": rule.protocol, "action": rule.action,
        "priority": rule.priority, "enabled": rule.enabled, "description": rule.description,
    }


def create_firewall_rule(payload):
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("name zorunlu")
    port = payload.get("port")
    if port not in (None, ""):
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ValueError("geçersiz port")
    else:
        port = None
    rule = FirewallRule(
        name=name,
        source=str(payload.get("source") or "any").strip(),
        destination=str(payload.get("destination") or "any").strip(),
        port=port,
        protocol=str(payload.get("protocol") or "tcp").strip().lower(),
        action=payload.get("action") or FirewallRule.Action.ALLOW,
        priority=int(payload.get("priority") or 100),
        enabled=bool(payload.get("enabled", True)),
        description=str(payload.get("description") or "").strip(),
    )
    _run_full_clean(rule)
    rule.save()
    return rule


def update_firewall_rule(rule, payload):
    for field in ("name", "source", "destination", "protocol", "description"):
        if field in payload:
            setattr(rule, field, str(payload[field] or "").strip())
    if "port" in payload:
        port = payload["port"]
        if port in (None, ""):
            rule.port = None
        else:
            try:
                rule.port = int(port)
            except (TypeError, ValueError):
                raise ValueError("geçersiz port")
    if "action" in payload:
        rule.action = payload["action"]
    if "priority" in payload:
        try:
            rule.priority = int(payload["priority"])
        except (TypeError, ValueError):
            raise ValueError("geçersiz priority")
    if "enabled" in payload:
        rule.enabled = bool(payload["enabled"])
    _run_full_clean(rule)
    rule.save()
    return rule


def _normalize_ip(raw):
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def resolve_device(identifier):
    """Cihazı ada (büyük/küçük harf duyarsız) ya da IP adresine göre bulur; yoksa None döner.
    `identifier` boşsa da None döner (çağıran "hedef verilmedi" diye yorumlasın)."""
    if not identifier:
        return None
    identifier = str(identifier).strip()
    if not identifier:
        return None
    ip = _normalize_ip(identifier)
    if ip:
        device = Device.objects.filter(ip_address=ip).first()
        if device:
            return device
    return Device.objects.filter(name__iexact=identifier).first()


def refresh_observed_dependencies(window_days=DEFAULT_OBSERVATION_WINDOW_DAYS):
    """Event geçmişinden (yalnızca HER İKİ ucu da bilinen bir Device'a karşılık gelenlerden)
    kaynak->hedef bağımlılık kenarlarını toplar ve Dependency(source=OBSERVED) kayıtlarını
    SIFIRDAN yeniden üretir (yalnızca source=OBSERVED silinir/yazılır — MANUAL kayıtlara hiç
    dokunulmaz). İdempotenttir: tekrar çalıştırmak aynı pencereden aynı sonucu üretir.

    DİKKAT: Event tablosu yalnızca sensörün saldırı/anomali olarak işaretlediği trafiği tutar
    (normal trafiğin tam günlüğü yok) — bu yüzden burada üretilen kenarlar GERÇEK bir servis
    bağımlılığını değil, iki bilinen cihaz arasında gözlemlenmiş şüpheli/anormal trafiği yansıtır.
    Döner: kaç OBSERVED kenar üretildiği."""
    devices_by_ip = {d.ip_address: d for d in Device.objects.all()}
    if not devices_by_ip:
        Dependency.objects.filter(source=Dependency.Source.OBSERVED).delete()
        return 0

    qs = Event.objects.filter(is_replay=False)  # tekrar trafiği ağ haritasına "gözlendi" diye yazılmaz
    if window_days:
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(days=window_days))

    counts = Counter()
    last_seen = {}
    for source_ip, target_host, created_at in qs.values_list("source_ip", "target_host", "created_at"):
        source_device = devices_by_ip.get(source_ip)
        if source_device is None:
            continue
        target_ip = _normalize_ip(target_host)
        target_device = devices_by_ip.get(target_ip) if target_ip else None
        if target_device is None or target_device.pk == source_device.pk:
            continue
        key = (source_device.pk, target_device.pk)
        counts[key] += 1
        if key not in last_seen or created_at > last_seen[key]:
            last_seen[key] = created_at

    Dependency.objects.filter(source=Dependency.Source.OBSERVED).delete()
    rows = [
        Dependency(
            source_device_id=source_id,
            target_device_id=target_id,
            target_port=None,
            protocol="tcp",
            source=Dependency.Source.OBSERVED,
            criticality=Dependency.Criticality.SOFT,
            observation_count=count,
            last_observed_at=last_seen[(source_id, target_id)],
        )
        for (source_id, target_id), count in counts.items()
    ]
    if rows:
        Dependency.objects.bulk_create(rows)
    return len(rows)


# ---- Ağ haritası (Scenario Lab'daki "Ağ haritası" bölümü) -------------------------------------
# whatif.py'deki senaryo grafikleri (_graph_node/_graph_edge) BELİRLİ bir eylemin etkisini
# gösterir (status: target/affected/indirect). Bu fonksiyon senaryodan bağımsız: ağdaki TÜM
# Device + Dependency kayıtlarını, hiçbir senaryo çalıştırmadan, OLDUĞU GİBİ döner — panel bunu
# ayrı bir görünümde (kendi renk şeması: node'un KENDİ criticality'si, "etkilendi mi" değil) çizer.


def _topology_node(device):
    return {"id": device.pk, "name": device.name, "ip": device.ip_address, "criticality": device.criticality}


def _topology_edge(dep):
    edge = {
        "source": dep.source_device_id,
        "target": dep.target_device_id,
        "criticality": dep.criticality,
        "dependency_source": dep.source,
        "protocol": dep.protocol,
    }
    if dep.target_port is not None:
        edge["port"] = dep.target_port
    return edge


def full_graph():
    """{"nodes": [...], "edges": [...]} — ağdaki tüm cihazlar ve bağımlılıklar, filtresiz."""
    devices = Device.objects.order_by("name")
    deps = Dependency.objects.select_related("source_device", "target_device").order_by("id")
    return {
        "nodes": [_topology_node(d) for d in devices],
        "edges": [_topology_edge(dep) for dep in deps],
    }
