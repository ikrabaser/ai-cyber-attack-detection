from django.core.management.base import BaseCommand

from core import topology


class Command(BaseCommand):
    help = (
        "What-If Analizi'nin OBSERVED bağımlılık kenarlarını Event geçmişinden yeniden üretir "
        "(elle çalıştırma; saatlik procrastinate görevi tasks.refresh_observed_topology aynı işi "
        "otomatik yapar). MANUAL (elle girilmiş) Dependency kayıtlarına dokunmaz."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--window-days", type=int, default=topology.DEFAULT_OBSERVATION_WINDOW_DAYS,
            help="Kaç günlük Event geçmişine bakılacağı (varsayılan: 30)",
        )

    def handle(self, *args, **opts):
        count = topology.refresh_observed_dependencies(window_days=opts["window_days"])
        self.stdout.write(f"OBSERVED bağımlılık: {count} kenar üretildi")
