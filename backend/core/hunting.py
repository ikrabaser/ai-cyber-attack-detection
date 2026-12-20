"""Tehdit avcılığı (threat hunting) sorguları: CyberGuard'ın "Analist" modunda doğal dilden
yetkilendirilmiş, parametreli sorgulara çevirdiği araçların arkasındaki saf, salt okunur mantık
(bkz. agent_tools.py'deki ince sarmalayıcılar, agent.py/copilot.py'deki araç kaydı). Hiçbiri
veritabanını değiştirmez, hiçbiri ham SQL çalıştırmaz.

Kapsam ve sınırları önemli: sensör yalnızca settings.RISK_LOW_THRESHOLD'u aşan pencereleri olay
olarak kaydeder (bkz. ingest.py) — "normal" trafiğin tam bir taban çizgisi hiç tutulmuyor. Bu
yüzden burada yalnızca ZATEN depolanmış (dolayısıyla zaten şüpheli) olay/incident verisi üzerinde
anlamlı sorular sorulabilir: "daha önce hiç görülmemiş yeni kaynak IP" ve "gece saatlerinde
gerçekleşen (zaten eşiği aşmış) olaylar" gibi. "Normale kıyasla anormal davranış" veya DNS sorgu
hacmi gibi sinyaller kapsam dışı: sensör Zeek conn.log tabanlı, DNS görünürlüğü yok (ayrı bir
sensör katmanı gerektirir).
"""

from datetime import timedelta

from django.db.models import Count, Min, Q
from django.db.models.functions import ExtractHour
from django.utils import timezone

from .models import Event, Incident

MAX_WINDOW_DAYS = 90


def first_seen_sources(days=7):
    """Son `days` gün içinde İLK KEZ görülen kaynak IP'leri döner: yani bu IP'nin EN ESKİ
    incident'i de bu pencerenin içinde. Daha önce (pencereden önce) görülmüş bir IP'nin bu
    pencerede YENİ bir incident'i olması bunu saymaz — burada aranan "yeni saldırgan altyapısı"
    sinyali, "bilinen bir saldırganın tekrar görülmesi" değil.

    Dönen her satır: {"source_ip", "first_seen" (ISO), "incident_count" (bu IP'nin TÜM zamanlardaki
    incident sayısı — yalnızca pencere içindeki değil, "ne kadar yeni" ile "ne kadar aktif"
    birlikte görülsün diye)}; en yeni ilk-görülmeden en eskiye sıralı. `days` 1-90 ile sınırlanır.
    """
    days = max(1, min(int(days), MAX_WINDOW_DAYS))
    window_start = timezone.now() - timedelta(days=days)

    per_ip = (
        Incident.objects.values("source_ip")
        .annotate(first_ever=Min("first_seen"), incident_count=Count("id"))
        .filter(first_ever__gte=window_start)
        .order_by("-first_ever")
    )
    return [
        {
            "source_ip": row["source_ip"],
            "first_seen": row["first_ever"].isoformat(),
            "incident_count": row["incident_count"],
        }
        for row in per_ip
    ]


def night_hour_events(start_hour, end_hour, days=7):
    """Son `days` gün içinde, YEREL saatle (settings.TIME_ZONE) [start_hour, end_hour) aralığına
    düşen, ZATEN kaydedilmiş (bkz. ingest.py) olayları döner. start_hour > end_hour ise aralık
    gece yarısını sarar (örn. 22, 6 -> 22:00-23:59 VE 00:00-05:59). start_hour == end_hour ise tüm
    günü kapsar.

    Bu "gece saatlerine özel bir anomali modeli" DEĞİLDİR — yalnızca zaten eşiği aşmış olayları
    saat aralığına göre filtreler. `start_hour`/`end_hour` 0-23'e, `days` 1-90'a sabitlenir.
    """
    start_hour = max(0, min(int(start_hour), 23))
    end_hour = max(0, min(int(end_hour), 23))
    days = max(1, min(int(days), MAX_WINDOW_DAYS))
    window_start = timezone.now() - timedelta(days=days)

    qs = Event.objects.filter(created_at__gte=window_start).annotate(local_hour=ExtractHour("created_at"))
    if start_hour != end_hour:
        if start_hour < end_hour:
            qs = qs.filter(local_hour__gte=start_hour, local_hour__lt=end_hour)
        else:
            qs = qs.filter(Q(local_hour__gte=start_hour) | Q(local_hour__lt=end_hour))
    qs = qs.order_by("-created_at")

    return [
        {
            "event_id": event.pk,
            "source_ip": event.source_ip,
            "target_host": event.target_host,
            "attack_type": event.attack_type,
            "risk_level": event.risk_level,
            "created_at": event.created_at.isoformat(),
            "local_hour": event.local_hour,
        }
        for event in qs
    ]
