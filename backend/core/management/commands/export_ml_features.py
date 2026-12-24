import csv
import json

from django.core.management.base import BaseCommand, CommandError

from core import ml_explain_models as em
from core.attck import attck_for
from core.decision_export import DateParseError, label_map, parse_since
from core.models import Event

# Sıra: insan okunabilirliği + hata ayıklama kolaylığı için sabit (dict anahtar sırasına güvenmek
# yerine). em.FEATURES: core/ml_explain_models.py — sensör modellerinin (XGBoost/Autoencoder/LSTM)
# beklediği 7 sayısal alan, core/explain.py'nin (SHAP/breakdown) kullandığı AYNI küme.
FIELDS = [
    "event_id", "incident_id", "attack_type", "attck_id", "attck_tactic",
    *em.FEATURES,
    "xgb_score", "ae_score", "lstm_score", "risk_score", "risk_level",
    "label", "decided_at",
]


def collect_rows(include_unlabeled=False, since=None):
    """Etiketli (onaylanmış/yanlış-alarm) incident'lerin altındaki olayların HAM sayısal
    özellikleriyle (bkz. FIELDS) birleştirilmiş satırları döner: (rows, skipped_count).

    Etiket mantığı core.decision_export'tan gelir (export_decisions ile AYNI kaynak — bkz. o
    modülün docstring'i). export_decisions'tan FARKI: o triage/korelasyon katmanının (kural
    tabanlı risk skorlaması) kanıt kodlarını dışa aktarır; bu, sensör modellerinin KENDİ girdi
    özelliklerini dışa aktarır — olası bir yeniden-eğitim için ham malzeme. IP burada da YAZILMAZ
    (export_decisions'la aynı gizlilik kuralı).

    Bir olayın `features` alanı 7 sayısal alanın hepsini içermiyorsa (ör. ingest_event'ten önceki
    eski kayıt, ya da eksik/bozuk veri) o olay atlanır ve `skipped_count`'a sayılır — uydurma bir
    değer YAZILMAZ.
    """
    mapping = label_map(include_unlabeled=include_unlabeled, since=since)
    if not mapping:
        return [], 0

    rows = []
    skipped = 0
    # Saldırı tekrarı olayları gerçek trafik değildir, eğitim verisine girmez (bkz. Event.is_replay).
    events = Event.objects.filter(incident_id__in=mapping.keys(), is_replay=False).order_by("id")
    for event in events:
        raw = event.features if isinstance(event.features, dict) else {}
        try:
            feature_values = {name: float(raw[name]) for name in em.FEATURES}
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue
        entry = mapping[event.incident_id]
        technique = attck_for(event.attack_type)
        rows.append({
            "event_id": event.pk,
            "incident_id": event.incident_id,
            "attack_type": event.attack_type,
            "attck_id": technique["id"] if technique else "",
            "attck_tactic": technique["tactic"] if technique else "",
            **feature_values,
            "xgb_score": event.xgb_score,
            "ae_score": event.ae_score,
            "lstm_score": event.lstm_score,
            "risk_score": event.risk_score,
            "risk_level": event.risk_level,
            "label": entry["label"],
            "decided_at": entry["decided_at"],
        })
    return rows, skipped


class Command(BaseCommand):
    help = (
        "Etiketli (onaylanmış/yanlış-alarm) incident'lerin altındaki olayların HAM sayısal "
        "özelliklerini (core/ml_explain_models.py:FEATURES) dışa aktarır — sensör modellerinin "
        "(XGBoost/Autoencoder/LSTM) olası bir yeniden-eğitimi için ham girdi.\n"
        "export_decisions'tan FARKI: o triage/korelasyon katmanının kanıt kodlarını dışa aktarır; "
        "bu, sensör modellerinin KENDİ girdi özelliklerini dışa aktarır. Etiket mantığı ikisinde de "
        "AYNI kaynaktan gelir (core.decision_export) — bir karar iki komutta da aynı etikete sahip.\n"
        "Hiçbir modeli eğitmez/değiştirmez; yalnızca var olan insan kararlarını sorgulanabilir bir "
        "forma getirir. IP yazılmaz."
    )

    def add_arguments(self, parser):
        parser.add_argument("--format", choices=["csv", "jsonl"], default="csv")
        parser.add_argument("--out", help="Dosya yolu (verilmezse ekrana yazılır)")
        parser.add_argument("--include-unlabeled", action="store_true",
                            help="Çöz ile kapatılanları da (etiket: unlabeled) yaz")
        parser.add_argument("--since", help="Yalnızca bu tarihten/andan sonraki kararlar (ör. 2026-11-01)")

    def handle(self, *args, **opts):
        try:
            since = parse_since(opts["since"]) if opts["since"] else None
        except DateParseError as exc:
            raise CommandError(str(exc))
        rows, skipped = collect_rows(opts["include_unlabeled"], since=since)

        try:
            out = open(opts["out"], "w", encoding="utf-8", newline="") if opts["out"] else self.stdout
        except OSError as exc:
            raise CommandError(f"Dosya açılamadı: {exc}")
        try:
            if opts["format"] == "jsonl":
                for row in rows:
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
            else:
                writer = csv.writer(out)
                writer.writerow(FIELDS)
                for row in rows:
                    writer.writerow([row[k] for k in FIELDS])
        finally:
            if opts["out"]:
                out.close()

        n_attack = sum(1 for r in rows if r["label"] == "attack")
        summary = (
            f"{len(rows)} olay ({n_attack} saldırı, {len(rows) - n_attack} diğer), "
            f"{skipped} olay sayısal özellik eksikliği nedeniyle atlandı."
        )
        if opts["out"]:
            self.stdout.write(self.style.SUCCESS(f"{summary} -> {opts['out']}"))
        else:
            self.stderr.write(summary)
