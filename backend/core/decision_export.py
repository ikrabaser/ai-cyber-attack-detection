"""İnsan kararlarından (core.incidents.decide) etiket çıkarımı.

export_decisions (triage/korelasyon katmanının kanıt kodlarını dışa aktarır) ve
export_ml_features (sensör modellerinin ham özelliklerini dışa aktarır) komutları arasında
PAYLAŞILAN TEK kaynak — "bir incident için geçerli etiket nedir" mantığının iki yerde ayrı ayrı
yazılıp birbirinden sapması (ör. biri "en son karar kazanır" derken öbürünün unutması) riskini
önlemek için buraya çıkarıldı.
"""

from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from .models import AuditLog

LABEL_ATTACK = "attack"
LABEL_FALSE_POSITIVE = "false_positive"
LABEL_UNLABELED = "unlabeled"


class DateParseError(ValueError):
    """--since çözümlenemedi; çağıran (management command) bunu CommandError'a çevirir."""


def parse_since(raw):
    """"YYYY-MM-DD" ya da ISO datetime kabul eder; yalnızca tarihse günün başlangıcı sayılır."""
    dt = parse_datetime(raw)
    if dt is None:
        day = parse_date(raw)
        if day is None:
            raise DateParseError(
                f"--since geçersiz tarih: {raw!r} (ör. 2026-11-01 ya da 2026-11-01T00:00:00)"
            )
        dt = timezone.datetime.combine(day, timezone.datetime.min.time())
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt)
    return dt


def _label_for_entry(entry):
    """Denetim kaydından etiket: Onayla -> attack, Yanlış alarm -> false_positive, Çöz -> unlabeled."""
    if entry.verb == "confirm_incident":
        return LABEL_ATTACK
    if entry.verb == "close_incident":
        return LABEL_FALSE_POSITIVE if entry.outcome == "false_positive" else LABEL_UNLABELED
    return None


def label_map(include_unlabeled=False, since=None):
    """{incident_id: {"label", "decided_at" (isoformat str), "triage" (karar anındaki anlık
    görüntü)}} — her incident için EN SON etiketli karar geçerlidir (ör. önce yanlış-alarm
    denip sonra onaylanırsa: attack). Hareketsizlik kapanışı (incidents.close_idle) gibi insan
    kararı OLMAYANLAR hiç görünmez — yalnızca core.incidents.decide() üzerinden confirm_incident/
    close_incident olarak işlenmiş kararlar sayılır.

    `include_unlabeled=False` (varsayılan): yalnızca "Çöz" ile kapatılan, daha önce hiç
    etiketlenmemiş incident'ler dışarıda bırakılır — "Çöz" tek başına ne saldırı ne yanlış alarm
    demektir, ML için anlamsız bir etikettir. `since` verilirse yalnızca o andan sonraki kararlar
    sayılır (daha önceki bir karar görülmez; "en son" da yalnızca bu pencere içinde değerlendirilir
    — bkz. export_decisions'ın mevcut davranışı, burada DEĞİŞTİRİLMEDİ).
    """
    entries = AuditLog.objects.filter(verb__in=["confirm_incident", "close_incident"]).order_by("id")
    if since is not None:
        entries = entries.filter(created_at__gte=since)
    latest = {}
    for entry in entries:
        if (entry.detail or {}).get("replay"):
            continue  # saldırı tekrarına verilen karar gerçek trafiğin etiketi değildir
        snap = (entry.detail or {}).get("triage")
        incident_id = (entry.detail or {}).get("incident_id")
        label = _label_for_entry(entry)
        if not snap or incident_id is None or label is None:
            continue  # hareketsizlik kapanışı gibi insan kararı olmayanlar
        if label == LABEL_UNLABELED:
            # Önce Onayla denmişse o etiket zaten var; Çöz onu bozmaz.
            if incident_id in latest and latest[incident_id]["label"] != LABEL_UNLABELED:
                continue
            if not include_unlabeled:
                continue
        latest[incident_id] = {
            "incident_id": incident_id,
            "decided_at": entry.created_at.isoformat(),
            "label": label,
            "triage": snap,
        }
    return latest
