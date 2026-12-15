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

from django.utils import timezone

from .models import Dependency, Device, Event

DEFAULT_OBSERVATION_WINDOW_DAYS = 30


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

    qs = Event.objects.all()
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
