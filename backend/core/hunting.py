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

from collections import Counter, defaultdict
from datetime import timedelta

from django.db.models import Count, Min, Q
from django.db.models.functions import ExtractHour
from django.utils import timezone

from .models import Event, Incident

MAX_WINDOW_DAYS = 90
MAX_SIMILAR_RESULTS = 50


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


def _dominant(counter):
    return counter.most_common(1)[0][0]


def similar_sources(source_ip, days=30, limit=10):
    """`source_ip`'nin saldırı DAVRANIŞINA en çok benzeyen diğer kaynak IP'leri döner.

    "Benzerlik" burada üç GÖZLEMLENEBİLİR sinyalin toplamı (ham bir ML mesafesi değil, her
    bileşeni ayrı ayrı okunabilen bir skor):
      - aynı BASKIN saldırı türü (penceredeki incident'lerinin çoğunluğu) -> +1.0
      - hedeflenen host kümesinin Jaccard örtüşmesi (|kesişim| / |birleşim|) -> +0-1
      - aynı BASKIN risk düzeyi -> +0.25
    En az bir ORTAK hedef VEYA aynı baskın saldırı türü yoksa hiç listelenmez — aksi halde "aynı
    hiçbir şeyi paylaşmayan iki IP" bile 0.25 risk-düzeyi puanıyla "benzer" görünürdü, ki bu
    anlamsız olurdu. `source_ip` pencerede hiç görülmediyse boş liste. `days` 1-90, `limit` 1-50
    ile sınırlanır.

    Dönen her satır: {"source_ip", "shared_attack_type" (ortak baskın tür, yoksa None),
    "shared_targets" (ortak hedeflenen host'lar), "target_overlap_ratio" (0-1), "same_risk_level"
    (bool), "score"}; en yüksek skordan en düşüğe sıralı.
    """
    days = max(1, min(int(days), MAX_WINDOW_DAYS))
    limit = max(1, min(int(limit), MAX_SIMILAR_RESULTS))
    window_start = timezone.now() - timedelta(days=days)

    incidents = list(
        Incident.objects.filter(last_seen__gte=window_start)
        .values("id", "source_ip", "attack_type", "risk_level")
    )
    incident_ids_by_ip = defaultdict(list)
    attack_counter_by_ip = defaultdict(Counter)
    risk_counter_by_ip = defaultdict(Counter)
    for row in incidents:
        incident_ids_by_ip[row["source_ip"]].append(row["id"])
        attack_counter_by_ip[row["source_ip"]][row["attack_type"]] += 1
        risk_counter_by_ip[row["source_ip"]][row["risk_level"]] += 1

    if source_ip not in incident_ids_by_ip:
        return []

    # Hedef kümesi: incident başına TEK bir hedef değil (bkz. correlation._target_host), bu
    # IP'nin penceredeki TÜM olaylarının dokunduğu hedeflerin tam kümesi — örtüşmeyi daha
    # bilgilendirici kılmak için.
    targets_by_incident = defaultdict(set)
    all_incident_ids = [row["id"] for row in incidents]
    for event in (
        Event.objects.filter(incident_id__in=all_incident_ids)
        .exclude(target_host="")
        .values("incident_id", "target_host")
    ):
        targets_by_incident[event["incident_id"]].add(event["target_host"])

    targets_by_ip = defaultdict(set)
    for ip, inc_ids in incident_ids_by_ip.items():
        for inc_id in inc_ids:
            targets_by_ip[ip] |= targets_by_incident[inc_id]

    my_attack = _dominant(attack_counter_by_ip[source_ip])
    my_risk = _dominant(risk_counter_by_ip[source_ip])
    my_targets = targets_by_ip[source_ip]

    candidates = []
    for other_ip in incident_ids_by_ip:
        if other_ip == source_ip:
            continue
        other_targets = targets_by_ip[other_ip]
        shared_targets = my_targets & other_targets
        union_targets = my_targets | other_targets
        overlap_ratio = (len(shared_targets) / len(union_targets)) if union_targets else 0.0
        other_attack = _dominant(attack_counter_by_ip[other_ip])
        same_attack = other_attack == my_attack
        same_risk = _dominant(risk_counter_by_ip[other_ip]) == my_risk

        if not shared_targets and not same_attack:
            continue  # hiçbir gözlemlenebilir ortaklık yok

        score = (1.0 if same_attack else 0.0) + overlap_ratio + (0.25 if same_risk else 0.0)
        candidates.append({
            "source_ip": other_ip,
            "shared_attack_type": other_attack if same_attack else None,
            "shared_targets": sorted(shared_targets),
            "target_overlap_ratio": round(overlap_ratio, 2),
            "same_risk_level": same_risk,
            "score": round(score, 2),
        })

    candidates.sort(key=lambda c: (-c["score"], c["source_ip"]))
    return candidates[:limit]
