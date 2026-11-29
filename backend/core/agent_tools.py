"""Ajanın (ileride Claude Agent SDK) kullanacağı SALT OKUNUR sorgu araçları.

Hiçbiri veritabanını değiştirmez; eylem önermek hâlâ yalnızca
`core.actions.propose_action` üzerinden olur (bkz. agent.py'deki not). Her
fonksiyon zaten sanitize edilmiş payload üreticilerini sarar (realtime.py,
source_detail.py, incident_report.py); ham `features`/log metni burada da
dışarı çıkmaz, çünkü o üreticiler zaten çıkarmıyor.

Bilinmeyen id için None döner (ajan "bulunamadı" diye yorumlasın); geçersiz
IP için source_detail.SourceError (ValueError) fırlatılır, çünkü bu girdi
hatasıdır, veri yokluğu değildir.
"""

from .incident_report import incident_timeline as _incident_timeline
from .models import EpssScore, Event, Incident, KnownExploitedVulnerability
from .realtime import event_payload, incident_payload
from .source_detail import build_source

MAX_OPEN_INCIDENTS = 50


def get_open_incidents(limit=MAX_OPEN_INCIDENTS):
    """Açık (yeni/inceleniyor/onaylandı) incident'lerin panel payload'u, en son görülen önce."""
    limit = min(int(limit), MAX_OPEN_INCIDENTS)
    incidents = Incident.objects.filter(
        status__in=[s.value for s in Incident.OPEN_STATUSES]
    ).order_by("-last_seen", "-id")[:limit]
    return [incident_payload(i) for i in incidents]


def get_event(event_id):
    """Tek bir olayın panel payload'u (bkz. realtime.event_payload); yoksa None."""
    event = Event.objects.filter(pk=event_id).first()
    return event_payload(event) if event else None


def get_incident(incident_id):
    """Tek bir incident'in panel payload'u (bkz. realtime.incident_payload); yoksa None."""
    incident = Incident.objects.filter(pk=incident_id).first()
    return incident_payload(incident) if incident else None


def get_incident_timeline(incident_id):
    """Incident'in olay + eylem zaman çizelgesi (bkz. incident_report.incident_timeline); yoksa None."""
    incident = Incident.objects.filter(pk=incident_id).first()
    if incident is None:
        return None
    return [dict(row, at=row["at"].isoformat()) for row in _incident_timeline(incident)]


def get_source_history(ip):
    """Bir kaynak IP'nin özeti (bkz. source_detail.build_source). Geçersiz IP: SourceError."""
    return build_source(ip)


def lookup_cve(cve_id):
    """CISA KEV'de aktif istismar kaydı var mı ve FIRST.org EPSS skoru (varsa); günlük besleme
    (bkz. threat_feeds.py), canlı ağ çağrısı yok. KEV'de yoksa None (ajan "bulunamadı" diye
    yorumlasın — bu, CVE'nin güvenli olduğu anlamına gelmez, yalnızca KEV'de kayıtlı değildir)."""
    cve_id = str(cve_id).strip().upper()
    kev = KnownExploitedVulnerability.objects.filter(cve_id=cve_id).first()
    if kev is None:
        return None
    epss = EpssScore.objects.filter(cve_id=cve_id).first()
    return {
        "cve_id": kev.cve_id,
        "vendor_project": kev.vendor_project,
        "product": kev.product,
        "vulnerability_name": kev.vulnerability_name,
        "date_added": kev.date_added.isoformat() if kev.date_added else None,
        "known_ransomware_use": kev.known_ransomware_use,
        "epss_score": epss.score if epss else None,
        "epss_percentile": epss.percentile if epss else None,
    }
