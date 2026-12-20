"""Varlık envanteri özeti ("Asset Management & Vulnerability Management"in ilk adımı).

Cihaz (Device), servis/yazılım sürümü (DeviceService) ve elle kaydedilmiş bilinen CVE (Finding)
üçünü panel/CyberGuard için tek bir özette birleştirir. Kritiklik ve CVE şiddeti burada YENİDEN
hesaplanmaz: Device.criticality elle girilmiş haliyle, Finding.status elle girilmiş haliyle
kullanılır. CVE'nin CISA KEV/EPSS üzerinden ne kadar tehlikeli olduğu hâlâ core/threat_feeds.py'nin
canlı sorgusuna aittir (bkz. agent_tools.lookup_cve) — burada ikinci bir "kritiklik" kaynağı
oluşturulmaz.
"""

from .models import Device, Finding


def asset_inventory_summary():
    """Panelin 'Varlık Yönetimi' özet kutusu için üç sayı: varlık, kritik riskli cihaz, açık bulgu."""
    return {
        "device_count": Device.objects.count(),
        "critical_device_count": Device.objects.filter(criticality=Device.Criticality.CRITICAL).count(),
        "open_finding_count": Finding.objects.filter(status=Finding.Status.OPEN).count(),
    }


def device_findings(device):
    """Bir cihazın tüm servislerindeki bulgular, servis bilgisiyle birlikte (en yeni önce)."""
    return (
        Finding.objects.filter(service__device=device)
        .select_related("service")
        .order_by("-discovered_at")
    )
