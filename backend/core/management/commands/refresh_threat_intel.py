from django.core.management.base import BaseCommand

from core import threat_feeds


class Command(BaseCommand):
    help = (
        "CISA KEV, FIRST.org EPSS ve abuse.ch Feodo Tracker'ı çeker, veritabanına yazar "
        "(elle çalıştırma; günlük procrastinate görevi tasks.refresh_threat_intel_feeds aynı "
        "işi otomatik yapar)."
    )

    def handle(self, *args, **opts):
        summary = threat_feeds.refresh_all()
        if "kev" in summary:
            self.stdout.write(f"CISA KEV: {summary['kev']} CVE")
        if "epss" in summary:
            self.stdout.write(f"EPSS: {summary['epss']} skor")
        if "malicious_ips" in summary:
            self.stdout.write(f"abuse.ch (Feodo Tracker): {summary['malicious_ips']} IP")
        for err in summary.get("errors", []):
            self.stderr.write(self.style.WARNING(err))
