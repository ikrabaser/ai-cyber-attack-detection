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

import collections
import statistics
from datetime import timedelta

from django.utils import timezone

from . import correlation
from . import explain
from . import hunting
from . import ml_explain_models as _em
from . import threat_feeds
from .attck import attck_for
from .incident_report import incident_timeline as _incident_timeline
from .models import Action, Event, Incident
from .realtime import event_payload, incident_payload
from .source_detail import build_source

MAX_OPEN_INCIDENTS = 50
MAX_REPORT_WINDOW_HOURS = 168  # 7 gün
MAX_ANOMALY_WINDOW_HOURS = 168  # 7 gün
MIN_ANOMALY_BUCKET_MINUTES = 15
MAX_ANOMALY_BUCKET_MINUTES = 240
ANOMALY_MIN_COUNT = 3  # bunun altındaki sapmalar gürültü sayılır, "anomali" olarak işaretlenmez
MAX_HISTORY_WINDOW_DAYS = 365
MAX_HISTORY_RESULTS = 50
_RISK_LEVEL_ORDER = ["low", "medium", "high"]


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


def explain_event_classification(event_id):
    """Olayın modellerinin (XGBoost/Autoencoder/LSTM) bu olayı NEDEN böyle sınıflandırdığını
    özellik bazında açıklar (bkz. core/explain.py). Yoksa None.

    Her model yalnızca olayın ham `features` sözlüğünden ÇIKARILAN, modelin beklediği 7 SAYISAL
    alan (bkz. ml_explain_models.FEATURES) ile çalıştırılır — `features` sözlüğündeki diğer
    (metin olabilecek, saldırgan kontrolünde olabilecek) alanlar modele HİÇ gönderilmez; bu da bu
    modülün genel kuralına uyar (bkz. modül docstring'i).

    Bir model o olay için hiç kullanılmadıysa (ör. sensör o modeli yüklemeden çalıştırıldıysa)
    ilgili anahtar None'dır. LSTM için ayrıca: `lstm_score` dolu olsa bile `lstm_sequence` NULL
    olabilir (sensör, lstm_sequence desteği eklenmeden ÖNCE üretilmiş eski bir olay) — bu durumda
    `lstm_window_sensitivity` kendi açık hata mesajını döner (bkz. explain.py), burada gizlenmez."""
    event = Event.objects.filter(pk=event_id).first()
    if event is None:
        return None

    raw = event.features if isinstance(event.features, dict) else {}
    try:
        feature_values = {name: float(raw[name]) for name in _em.FEATURES}
    except (KeyError, TypeError, ValueError):
        feature_values = None

    no_features_error = {"error": "bu olay için sayısal özellik verisi yok"}
    return {
        "event_id": event.pk,
        "xgb_shap": (
            explain.xgb_shap_values(feature_values) if feature_values is not None else no_features_error
        ) if event.xgb_label else None,
        "autoencoder_breakdown": (
            explain.autoencoder_error_breakdown(feature_values)
            if feature_values is not None else no_features_error
        ) if event.ae_score is not None else None,
        "lstm_window_sensitivity": (
            explain.lstm_window_sensitivity(event.lstm_sequence)
        ) if event.lstm_score is not None else None,
    }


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


def get_related_incidents(incident_id):
    """Aynı hedefe farklı kaynak IP'den, zaman bakımından örtüşen diğer incident'ler (bkz.

    correlation.related_incidents). Bilinmeyen incident için None; hedefi/eşleşmesi yoksa [].
    """
    incident = Incident.objects.filter(pk=incident_id).first()
    if incident is None:
        return None
    return correlation.related_incidents_json(incident)


def get_source_history(ip):
    """Bir kaynak IP'nin özeti (bkz. source_detail.build_source). Geçersiz IP: SourceError."""
    return build_source(ip)


def lookup_cve(cve_id):
    """CISA KEV'de aktif istismar kaydı var mı ve FIRST.org EPSS skoru (varsa); günlük besleme
    (bkz. threat_feeds.py), canlı ağ çağrısı yok. KEV'de yoksa None (ajan "bulunamadı" diye
    yorumlasın — bu, CVE'nin güvenli olduğu anlamına gelmez, yalnızca KEV'de kayıtlı değildir).
    Gerçek sorgu threat_feeds.lookup_cve'de — assets.py'nin bulgu zenginleştirmesiyle aynı,
    tek kaynak (bkz. o fonksiyonun docstring'i)."""
    return threat_feeds.lookup_cve(cve_id)


def get_security_report(hours=24):
    """Son `hours` saatteki özet: olay/incident/eylem sayıları, risk ve durum dağılımı, en sık
    görülen saldırı türleri ve kaynak IP'ler. `hours` 1-168 (7 gün) ile sınırlanır."""
    hours = max(1, min(int(hours), MAX_REPORT_WINDOW_HOURS))
    now = timezone.now()
    window_start = now - timedelta(hours=hours)

    event_rows = list(
        Event.objects.filter(created_at__gte=window_start)
        .values_list("risk_level", "status", "attack_type", "source_ip")
    )
    by_level = collections.Counter(row[0] for row in event_rows)
    by_status = collections.Counter(row[1] for row in event_rows)
    top_attack_types = collections.Counter(row[2] for row in event_rows).most_common(5)
    top_sources = collections.Counter(row[3] for row in event_rows).most_common(5)

    incidents_opened = Incident.objects.filter(first_seen__gte=window_start).count()
    incidents_closed = Incident.objects.filter(closed_at__gte=window_start).count()
    incidents_open_now = Incident.objects.filter(
        status__in=[s.value for s in Incident.OPEN_STATUSES]
    ).count()

    action_rows = list(
        Action.objects.filter(created_at__gte=window_start).values_list("status", "kind")
    )
    actions_by_status = collections.Counter(row[0] for row in action_rows)
    actions_by_kind = collections.Counter(row[1] for row in action_rows)

    return {
        "window_hours": hours,
        "window_start": window_start.isoformat(),
        "generated_at": now.isoformat(),
        "events": {
            "total": len(event_rows),
            "by_risk_level": dict(by_level),
            "by_status": dict(by_status),
            "top_attack_types": [
                {"attack_type": a, "attck": attck_for(a), "count": n} for a, n in top_attack_types
            ],
            "top_source_ips": [{"source_ip": ip, "count": n} for ip, n in top_sources],
        },
        "incidents": {
            "opened_in_window": incidents_opened,
            "closed_in_window": incidents_closed,
            "currently_open": incidents_open_now,
        },
        "actions": {
            "total": len(action_rows),
            "by_status": dict(actions_by_status),
            "by_kind": dict(actions_by_kind),
        },
    }


def get_traffic_anomalies(hours=24, bucket_minutes=60):
    """Son `hours` saati `bucket_minutes` dakikalık dilimlere böler; her dilimdeki olay ve yüksek
    riskli olay sayısını döner, ortalamanın belirgin üstünde kalan dilimleri `anomalies`
    listesinde işaretler (eşik: ortalama + 2*standart sapma, en az 3 olay).
    `hours` 1-168, `bucket_minutes` 15-240 ile sınırlanır."""
    hours = max(1, min(int(hours), MAX_ANOMALY_WINDOW_HOURS))
    bucket_minutes = max(
        MIN_ANOMALY_BUCKET_MINUTES, min(int(bucket_minutes), MAX_ANOMALY_BUCKET_MINUTES)
    )
    now = timezone.now()
    window_start = now - timedelta(hours=hours)
    bucket_delta = timedelta(minutes=bucket_minutes)
    bucket_count = max(1, int(timedelta(hours=hours) / bucket_delta))

    rows = Event.objects.filter(created_at__gte=window_start).values_list(
        "created_at", "risk_level"
    )
    counts = [0] * bucket_count
    high_counts = [0] * bucket_count
    for created_at, risk_level in rows:
        idx = min(int((created_at - window_start) / bucket_delta), bucket_count - 1)
        counts[idx] += 1
        if risk_level == Event.Level.HIGH:
            high_counts[idx] += 1

    mean = statistics.fmean(counts) if counts else 0.0
    stdev = statistics.pstdev(counts) if len(counts) > 1 else 0.0
    threshold = mean + 2 * stdev

    buckets = []
    anomalies = []
    for i in range(bucket_count):
        bucket = {
            "start": (window_start + bucket_delta * i).isoformat(),
            "count": counts[i],
            "high_risk_count": high_counts[i],
        }
        buckets.append(bucket)
        if counts[i] >= ANOMALY_MIN_COUNT and counts[i] > threshold:
            anomalies.append(bucket)

    return {
        "window_hours": hours,
        "bucket_minutes": bucket_minutes,
        "mean_count_per_bucket": round(mean, 2),
        "stdev_count_per_bucket": round(stdev, 2),
        "buckets": buckets,
        "anomalies": anomalies,
    }


def search_incident_history(
    attack_type=None, source_ip=None, target_host=None, min_risk_level=None, days=90, limit=20
):
    """Geçmiş incident'leri saldırı türü, kaynak IP, hedef host ve/veya en düşük risk düzeyine
    göre arar — tek bir IP'ye bağlı değildir (bkz. get_source_history, tek-IP geçmişi için).
    `days` 1-365, `limit` 1-50 ile sınırlanır; eşleşme yoksa boş liste döner."""
    days = max(1, min(int(days), MAX_HISTORY_WINDOW_DAYS))
    limit = max(1, min(int(limit), MAX_HISTORY_RESULTS))
    window_start = timezone.now() - timedelta(days=days)

    qs = Incident.objects.filter(last_seen__gte=window_start)
    if attack_type:
        qs = qs.filter(attack_type__icontains=str(attack_type).strip())
    if source_ip:
        qs = qs.filter(source_ip=str(source_ip).strip())
    if target_host:
        qs = qs.filter(events__target_host__icontains=str(target_host).strip())
    if min_risk_level:
        level = str(min_risk_level).strip().lower()
        if level in _RISK_LEVEL_ORDER:
            allowed = _RISK_LEVEL_ORDER[_RISK_LEVEL_ORDER.index(level):]
            qs = qs.filter(risk_level__in=allowed)

    qs = qs.distinct().order_by("-last_seen", "-id")[:limit]
    return [incident_payload(i) for i in qs]


def first_seen_sources(days=7):
    """Son `days` gün içinde İLK KEZ görülen kaynak IP'ler — yeni saldırgan altyapısı sinyali
    (bkz. hunting.first_seen_sources). `days` 1-90 ile sınırlanır."""
    return hunting.first_seen_sources(days=days)


def night_hour_events(start_hour, end_hour, days=7):
    """Son `days` gün içinde yerel saatle [start_hour, end_hour) aralığına düşen, zaten
    kaydedilmiş olaylar (bkz. hunting.night_hour_events). Saatler 0-23'e, `days` 1-90'a
    sabitlenir."""
    return hunting.night_hour_events(start_hour, end_hour, days=days)


def similar_sources(source_ip, days=30, limit=10):
    """Verilen kaynak IP'yle benzer saldırı davranışı (saldırı türü + hedef örtüşmesi + risk
    düzeyi) gösteren diğer kaynak IP'ler (bkz. hunting.similar_sources). `days` 1-90, `limit`
    1-50 ile sınırlanır."""
    return hunting.similar_sources(source_ip, days=days, limit=limit)
