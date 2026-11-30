from django.core.management.base import BaseCommand, CommandError

from core.ingest import IngestError, ingest_event
from core.realtime import DETECTED_BY


class Command(BaseCommand):
    help = (
        "Sensör yokken boru hattını denemek için sahte bir olay üretir "
        "(olay -> kuyruk -> agent -> eylem -> panel)."
    )

    def add_arguments(self, parser):
        parser.add_argument("--ip", required=True, help="Kaynak IP (korumalı IP verirsen reddedilme akışını görürsün)")
        parser.add_argument("--risk", type=float, default=0.92)
        parser.add_argument("--attack", default="ssh_bruteforce")
        parser.add_argument("--target", default="web-01")
        parser.add_argument("--detected-by", choices=DETECTED_BY,
                            help="Panelde 'karar kaynağı' rozetini denemek için (sensör --model ile çalışırken bunu kendisi yazar)")
        parser.add_argument("--ae-score", type=float,
                            help="Autoencoder'ın görüşünü denemek için (sensör --autoencoder ile çalışırken bunu kendisi yazar)")
        parser.add_argument("--lstm-score", type=float,
                            help="LSTM'in görüşünü denemek için (sensör --lstm ile çalışırken bunu kendisi yazar)")

    def handle(self, *args, **opts):
        payload = {
            "source_ip": opts["ip"],
            "target_host": opts["target"],
            "attack_type": opts["attack"],
            "xgb_label": opts["attack"],
            "xgb_score": opts["risk"],
            "risk_score": opts["risk"],
            "summary": "emit_test_event ile üretilen sahte olay",
            "features": {"detected_by": opts["detected_by"]} if opts["detected_by"] else {},
        }
        if opts["ae_score"] is not None:
            payload["ae_score"] = opts["ae_score"]
        if opts["lstm_score"] is not None:
            payload["lstm_score"] = opts["lstm_score"]
        try:
            event = ingest_event(payload)
        except IngestError as exc:
            raise CommandError(str(exc))
        if event is None:
            self.stdout.write("Risk eşiğin altında, olay üretilmedi.")
        else:
            self.stdout.write(self.style.SUCCESS(f"Olay oluşturuldu: #{event.pk} ({event.risk_level})"))
