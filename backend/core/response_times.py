"""Tepki süresi: saldırı trafiğinden tespite, tespitten öneriye, öneriden analist kararına.

Üç ölçü de seçilen aralıkta açılmış GERÇEK incident'lerden hesaplanır (saldırı tekrarları sayılmaz,
bkz. Event.is_replay) ve medyan + %90'lık dilim olarak verilir; ortalama tek bir uç değerle (ör. gece
bekleyen bir onay) bozulacağı için kullanılmaz.

- Tespit: incident'in ilk olayının panele düştüğü an − sensörün o olayı ürettiği 10 sn'lik pencerenin
  başlangıcı (features.window_start, Zeek kaydındaki zaman). Pencere uzunluğu ve Zeek'in bağlantıyı
  kayda yazma gecikmesi bu süreye dahildir. Saat farkı ya da eski bir kayıt yüzünden anlamsız çıkan
  değerler (negatif ya da 15 dk'dan uzun) atlanır.
- Öneri: ilk olay − o incident için önerilen ilk eylem (ajanın incelemesi bitip öneri yaptığı an).
- Karar: eylemin önerildiği an − bir insanın onayladığı ya da reddettiği an. Süresi dolan ya da
  kendiliğinden uygulanan (enforce kademesi) eylemler kararsız sayılır ve girmez.

replay=True: saldırı tekrarlarının ayrı hesabı. Tekrarda tespit süresi anlamsızdır (pencere zamanı
kaydın alındığı güne aittir), ama öneri ve karar süreleri sistemin gerçek davranışıdır; panel bunları
gerçek sayılarla karıştırmadan ayrı bir satırda gösterir.
"""

from .models import Action, Event, Incident

MAX_INCIDENTS = 500
DETECT_MAX_SECONDS = 15 * 60
PROPOSE_MAX_SECONDS = 6 * 3600


def _summary(values):
    """Medyan, %90 (en yakın sıra yöntemi) ve örnek sayısı; saniye, bir ondalık."""
    if not values:
        return {"median": None, "p90": None, "n": 0}
    xs = sorted(values)
    n = len(xs)
    median = xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2
    p90 = xs[min(n - 1, max(0, -(-9 * n // 10) - 1))]
    return {"median": round(median, 1), "p90": round(p90, 1), "n": n}


def response_times(since, replay=False):
    incident_ids = list(
        Incident.objects.filter(is_replay=replay, first_seen__gte=since)
        .order_by("-first_seen").values_list("id", flat=True)[:MAX_INCIDENTS]
    )
    first_event = {}
    for e in (Event.objects.filter(incident_id__in=incident_ids, is_replay=replay)
              .order_by("incident_id", "created_at", "id").only("id", "incident_id", "created_at", "features")):
        first_event.setdefault(e.incident_id, e)

    detect = []
    for e in ([] if replay else first_event.values()):
        start = (e.features or {}).get("window_start")
        if isinstance(start, (int, float)) and not isinstance(start, bool):
            seconds = e.created_at.timestamp() - float(start)
            if 0 <= seconds <= DETECT_MAX_SECONDS:
                detect.append(seconds)

    actions = list(
        Action.objects.filter(event__incident_id__in=incident_ids, event__is_replay=replay)
        .select_related("event").order_by("created_at", "id")
    )
    propose, seen = [], set()
    for a in actions:
        inc = a.event.incident_id
        if inc in seen or inc not in first_event:
            continue
        seen.add(inc)
        seconds = (a.created_at - first_event[inc].created_at).total_seconds()
        if 0 <= seconds <= PROPOSE_MAX_SECONDS:
            propose.append(seconds)

    decide = [
        (a.decided_at - a.created_at).total_seconds()
        for a in actions
        if a.decided_by_id and a.decided_at and a.decided_at >= a.created_at
    ]
    return {"detect": _summary(detect), "propose": _summary(propose), "decide": _summary(decide)}
