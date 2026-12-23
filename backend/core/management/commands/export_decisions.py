import csv
import json

from django.core.management.base import BaseCommand, CommandError

from core.decision_export import DateParseError, label_map, parse_since


class Command(BaseCommand):
    help = (
        "İnsan kararlarını (karar anındaki triage özeti + etiket) ML için dışa aktarır.\n"
        "Etiket: Onayla = attack, Yanlış alarm = false_positive. Çöz tek başına etiket sayılmaz (varsayılan: dışarıda).\n"
        "Aynı incident için birden fazla etiketli karar varsa en son olan geçerlidir. IP ve karar veren kullanıcı yazılmaz.\n"
        "--since verilirse yalnızca o andan sonraki kararlar sayılır (daha önceki bir karar varsa görülmez; "
        "'en son' da yalnızca bu pencere içinde değerlendirilir)."
    )

    def add_arguments(self, parser):
        parser.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
        parser.add_argument("--out", help="Dosya yolu (verilmezse ekrana yazılır)")
        parser.add_argument("--include-unlabeled", action="store_true",
                            help="Çöz ile kapatılanları da (etiket: unlabeled) yaz")
        parser.add_argument("--since", help="Yalnızca bu tarihten/andan sonraki kararlar (ör. 2026-11-01)")

    def _rows(self, include_unlabeled, since=None):
        # Etiket mantığı (hangi karar "geçerli", "en son karar kazanır" vb.) core.decision_export'ta
        # — export_ml_features komutuyla PAYLAŞILIR, burada ayrıca yazılmaz (bkz. o modülün docstring'i).
        mapping = label_map(include_unlabeled, since=since)
        rows = []
        for incident_id, entry in mapping.items():
            snap = entry["triage"]
            rows.append({
                "incident_id": incident_id,
                "decided_at": entry["decided_at"],
                "label": entry["label"],
                "verdict": snap.get("verdict"),
                "score": snap.get("score"),
                "confidence": snap.get("confidence"),
                "status_before": (snap.get("incident") or {}).get("status_before"),
                "event_count": (snap.get("incident") or {}).get("event_count"),
                "max_risk": (snap.get("incident") or {}).get("max_risk"),
                "risk_level": (snap.get("incident") or {}).get("risk_level"),
                "tactics": snap.get("tactics") or [],
                "evidence": {e["code"]: e["weight"] for e in snap.get("evidence") or []},
            })
        return rows

    def handle(self, *args, **opts):
        try:
            since = parse_since(opts["since"]) if opts["since"] else None
        except DateParseError as exc:
            raise CommandError(str(exc))
        rows = self._rows(opts["include_unlabeled"], since=since)
        try:
            out = open(opts["out"], "w", encoding="utf-8", newline="") if opts["out"] else self.stdout
        except OSError as exc:
            raise CommandError(f"Dosya açılamadı: {exc}")
        try:
            if opts["format"] == "jsonl":
                for row in rows:
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
            else:
                codes = sorted({code for row in rows for code in row["evidence"]})
                base = ["incident_id", "decided_at", "label", "verdict", "score", "confidence", "status_before",
                        "event_count", "max_risk", "risk_level"]
                writer = csv.writer(out)
                writer.writerow(base + [f"e_{c}" for c in codes])
                for row in rows:
                    writer.writerow([row[k] for k in base] + [row["evidence"].get(c, 0) for c in codes])
        finally:
            if opts["out"]:
                out.close()
        if opts["out"]:
            self.stdout.write(self.style.SUCCESS(f"{len(rows)} karar yazıldı: {opts['out']}"))
