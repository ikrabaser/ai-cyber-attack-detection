"""Varlık envanteri özeti ("Asset Management & Vulnerability Management"in ilk iki adımı).

Cihaz (Device), servis/yazılım sürümü (DeviceService) ve elle kaydedilmiş bilinen CVE (Finding)
üçünü panel/CyberGuard için tek bir özette birleştirir. Kritiklik ve CVE şiddeti burada YENİDEN
hesaplanmaz: Device.criticality elle girilmiş haliyle, Finding.status elle girilmiş haliyle
kullanılır. CVE'nin CISA KEV/EPSS üzerinden ne kadar tehlikeli olduğu hâlâ core/threat_feeds.py'nin
canlı sorgusuna aittir (threat_feeds.lookup_cve) — burada ikinci bir "kritiklik" kaynağı
oluşturulmaz; bu modül yalnızca o sorguyu her bulguya tek tek uygular (eşleştirme).
"""

from . import threat_feeds
from .models import Device, Finding, KnownExploitedVulnerability


def asset_inventory_summary():
    """Panelin 'Varlık Yönetimi' özet kutusu için dört sayı: varlık, kritik riskli cihaz, açık
    bulgu, ve bunlardan CISA KEV'de aktif istismar kaydı olanlar (gerçekten acil olanlar)."""
    open_findings = Finding.objects.filter(status=Finding.Status.OPEN)
    known_kev_ids = set(KnownExploitedVulnerability.objects.values_list("cve_id", flat=True))
    kev_open_count = sum(1 for cve_id in open_findings.values_list("cve_id", flat=True) if cve_id in known_kev_ids)
    return {
        "device_count": Device.objects.count(),
        "critical_device_count": Device.objects.filter(criticality=Device.Criticality.CRITICAL).count(),
        "open_finding_count": open_findings.count(),
        "kev_open_finding_count": kev_open_count,
    }


def device_findings(device):
    """Bir cihazın tüm servislerindeki bulgular, servis bilgisiyle birlikte (en yeni önce)."""
    return (
        Finding.objects.filter(service__device=device)
        .select_related("service")
        .order_by("-discovered_at")
    )


def device_findings_with_intel(device):
    """device_findings ile aynı, ama her bulguya CISA KEV/EPSS eşleştirmesini (threat_feeds.lookup_cve)
    ekler. intel=None demek "KEV'de kayıtlı değil" demektir — CVE'nin güvenli olduğu anlamına gelmez,
    yalnızca aktif istismar listesinde bulunmadığı anlamına gelir."""
    return [
        {
            "id": finding.pk,
            "cve_id": finding.cve_id,
            "status": finding.status,
            "notes": finding.notes,
            "discovered_at": finding.discovered_at,
            "service": str(finding.service),
            "intel": threat_feeds.lookup_cve(finding.cve_id),
        }
        for finding in device_findings(device)
    ]
