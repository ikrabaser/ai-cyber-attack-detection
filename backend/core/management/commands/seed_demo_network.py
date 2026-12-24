"""Senaryo simülatörü (dijital ikiz) için örnek bir şirket ağı yükler.

    python manage.py seed_demo_network            # yükler (tekrar çalıştırmak güvenli, kopya oluşmaz)
    python manage.py seed_demo_network --clear    # yalnızca bu komutun eklediklerini siler

Örnek ağ 10.20.0.0/16'da 18 cihazlık küçük bir şirkettir; laboratuvardaki hedef makine (10.77.0.10)
de eklenir ki lab saldırıları panelde kayıtlı bir cihaza bağlansın. Eklenen cihazların ve güvenlik
duvarı kurallarının açıklaması MARKER ile başlar; --clear yalnızca bunları siler (servisler, bulgular
ve bağımlılıklar cihazla birlikte gider). Bağımlılık açıklamaları panelde gösterildiği için işaretsizdir.
Aynı ad ya da IP'de elle eklenmiş bir cihaz varsa ona dokunulmaz, o cihaz atlanır.

CVE'ler gerçek ve yazılan sürümü gerçekten etkileyen açıklardır; ne kadar tehlikeli oldukları (CISA
KEV, EPSS) panelde her açılışta canlı sorgulanır, burada saklanmaz.
"""

from django.core.management.base import BaseCommand
from django.db import transaction

from core.models import Dependency, Device, DeviceService, Finding, FirewallRule

MARKER = "[örnek ağ]"

# ad, IP, rol, kritiklik, işletim sistemi, sürüm, açıklama, servisler [(port, protokol, ad, sürüm)]
DEVICES = [
    ("FW-EDGE-01", "10.20.0.1", "güvenlik duvarı (firewall)", "critical", "OPNsense", "24.7",
     "İnternet ile iç ağ arasındaki sınır", [(443, "tcp", "https", "OPNsense web arayüzü")]),
    ("VPN-GW-01", "10.20.0.2", "VPN ağ geçidi", "high", "OpenWrt", "23.05",
     "Uzaktan çalışanların girişi", [(1194, "udp", "openvpn", "OpenVPN 2.6"), (22, "tcp", "ssh", "OpenSSH 9.2p1")]),
    ("LB-01", "10.20.1.5", "yük dengeleyici", "high", "Ubuntu", "22.04",
     "Web trafiğini iki web sunucusuna dağıtır", [(443, "tcp", "https", "HAProxy 2.8"), (80, "tcp", "http", "HAProxy 2.8")]),
    ("WEB-01", "10.20.1.10", "web sunucu", "critical", "Ubuntu", "22.04",
     "Müşteri sitesi", [(443, "tcp", "https", "nginx 1.22.1"), (22, "tcp", "ssh", "OpenSSH 8.9p1")]),
    ("WEB-02", "10.20.1.11", "web sunucu", "high", "Ubuntu", "22.04",
     "Müşteri sitesi (ikinci düğüm)", [(443, "tcp", "https", "nginx 1.22.1"), (22, "tcp", "ssh", "OpenSSH 8.9p1")]),
    ("API-01", "10.20.2.10", "API sunucu", "critical", "Debian", "12",
     "Sipariş ve stok servisi", [(8443, "tcp", "https", "Spring Boot 2.6, log4j 2.14.1"), (22, "tcp", "ssh", "OpenSSH 9.2p1")]),
    ("DB-01", "10.20.3.10", "veritabanı sunucu", "critical", "Debian", "12",
     "Ana veritabanı", [(5432, "tcp", "postgres", "PostgreSQL 15.4"), (22, "tcp", "ssh", "OpenSSH 9.2p1")]),
    ("DB-02", "10.20.3.11", "veritabanı sunucu", "high", "Debian", "12",
     "Salt okunur kopya", [(5432, "tcp", "postgres", "PostgreSQL 15.4")]),
    ("CACHE-01", "10.20.3.20", "önbellek sunucu", "medium", "Debian", "12",
     "Oturum ve sorgu önbelleği", [(6379, "tcp", "redis", "Redis 7.0.11")]),
    ("AUTH-01", "10.20.4.10", "kimlik doğrulama sunucu", "critical", "Windows Server", "2022",
     "Etki alanı denetleyicisi", [(636, "tcp", "ldaps", ""), (389, "tcp", "ldap", ""), (88, "tcp", "kerberos", "")]),
    ("DNS-01", "10.20.4.20", "DNS sunucu", "high", "Ubuntu", "22.04",
     "İç ad çözümleme", [(53, "udp", "dns", "BIND 9.18"), (53, "tcp", "dns", "BIND 9.18")]),
    ("MAIL-01", "10.20.5.10", "mail sunucu", "medium", "Ubuntu", "20.04",
     "Şirket e-postası", [(25, "tcp", "smtp", "Postfix 3.4"), (993, "tcp", "imaps", "Dovecot 2.3")]),
    ("FILE-01", "10.20.5.20", "dosya sunucu", "medium", "Windows Server", "2019",
     "Ortak klasörler", [(445, "tcp", "smb", "")]),
    ("BACKUP-01", "10.20.6.10", "yedekleme sunucu", "high", "Ubuntu", "22.04",
     "Gece yedekleri", [(873, "tcp", "rsync", "rsync 3.2.7"), (22, "tcp", "ssh", "OpenSSH 8.9p1")]),
    ("MON-01", "10.20.6.20", "izleme / loglama sunucu", "medium", "Ubuntu", "22.04",
     "Grafana, Prometheus ve syslog", [(3000, "tcp", "grafana", "Grafana 10.2"), (9090, "tcp", "prometheus", "Prometheus 2.47"), (514, "udp", "syslog", "")]),
    ("SENSOR-01", "10.20.6.30", "sensör", "medium", "Ubuntu", "22.04",
     "Zeek ve CyberGuard sensörü", [(22, "tcp", "ssh", "OpenSSH 8.9p1")]),
    ("WS-FIN-01", "10.20.10.21", "istemci / iş istasyonu", "low", "Windows", "11",
     "Muhasebe", [(3389, "tcp", "rdp", "")]),
    ("WS-DEV-01", "10.20.10.22", "istemci / iş istasyonu", "low", "Ubuntu", "24.04",
     "Yazılım geliştirici", [(22, "tcp", "ssh", "OpenSSH 9.6p1")]),
    ("LAB-HEDEF-01", "10.77.0.10", "web sunucu", "high", "Ubuntu", "22.04",
     "Laboratuvardaki hedef makine (lab/)", [(22, "tcp", "ssh", "OpenSSH"), (80, "tcp", "http", "")]),
]

# cihaz, port, protokol, CVE, durum, not
FINDINGS = [
    ("WEB-01", 22, "tcp", "CVE-2024-6387", "open", "regreSSHion: OpenSSH 8.5p1–9.7p1, glibc tabanlı Linux"),
    ("WEB-01", 443, "tcp", "CVE-2023-44487", "open", "HTTP/2 Rapid Reset"),
    ("WEB-02", 443, "tcp", "CVE-2023-44487", "open", "HTTP/2 Rapid Reset"),
    ("VPN-GW-01", 22, "tcp", "CVE-2024-6387", "open", "regreSSHion"),
    ("API-01", 8443, "tcp", "CVE-2021-44228", "open", "Log4Shell: log4j 2.0–2.14.1"),
    ("DB-01", 5432, "tcp", "CVE-2023-5869", "accepted_risk", "15.5'te giderildi; bakım penceresine kadar risk kabul edildi"),
    ("CACHE-01", 6379, "tcp", "CVE-2023-45145", "open", "Unix soket izin yarışı; 7.0.14'te giderildi"),
]

# kaynak, hedef, port, protokol, zorunlu mu (hard) / esnek (soft), açıklama
DEPENDENCIES = [
    ("LB-01", "WEB-01", 443, "tcp", "soft", "Yük dengeleyici; WEB-02 de aynı işi görür"),
    ("LB-01", "WEB-02", 443, "tcp", "soft", "Yük dengeleyici; WEB-01 de aynı işi görür"),
    ("WEB-01", "API-01", 8443, "tcp", "hard", "Sipariş ve stok çağrıları"),
    ("WEB-02", "API-01", 8443, "tcp", "hard", "Sipariş ve stok çağrıları"),
    ("WEB-01", "DNS-01", 53, "udp", "hard", "Ad çözümleme"),
    ("API-01", "DB-01", 5432, "tcp", "hard", "Ana veritabanı"),
    ("API-01", "CACHE-01", 6379, "tcp", "soft", "Önbellek; yoksa yavaşlar ama çalışır"),
    ("API-01", "AUTH-01", 636, "tcp", "hard", "Kullanıcı doğrulama"),
    ("DB-02", "DB-01", 5432, "tcp", "hard", "Replikasyon"),
    ("BACKUP-01", "DB-01", 5432, "tcp", "hard", "Gece veritabanı yedeği"),
    ("BACKUP-01", "FILE-01", 445, "tcp", "hard", "Gece dosya yedeği"),
    ("MAIL-01", "AUTH-01", 636, "tcp", "hard", "Posta kutusu girişi"),
    ("MAIL-01", "DNS-01", 53, "udp", "hard", "MX ve ad çözümleme"),
    ("FILE-01", "AUTH-01", 88, "tcp", "hard", "Kerberos"),
    ("VPN-GW-01", "AUTH-01", 636, "tcp", "hard", "VPN kullanıcı doğrulama"),
    ("WS-FIN-01", "FILE-01", 445, "tcp", "hard", "Muhasebe klasörleri"),
    ("WS-FIN-01", "MAIL-01", 993, "tcp", "soft", "E-posta"),
    ("WS-DEV-01", "API-01", 8443, "tcp", "soft", "Geliştirme sırasında API denemeleri"),
    ("SENSOR-01", "MON-01", 514, "udp", "hard", "Sensör günlükleri"),
]

# öncelik, ad, kaynak, hedef, port, protokol, eylem. Değerlendirme beyaz listedir (eşleşen kural yoksa
# engel, bkz. core/whatif.py): her bağımlılığın trafiği bir izin kuralıyla karşılanır.
FIREWALL_RULES = [
    (10, "İnternetten yük dengeleyiciye HTTPS", "any", "10.20.1.5", 443, "tcp", "allow"),
    (15, "VPN girişi", "any", "10.20.0.2", 1194, "udp", "allow"),
    (20, "Yük dengeleyiciden web sunucularına", "10.20.1.5", "10.20.1.0/24", 443, "tcp", "allow"),
    (30, "Web katmanından API'ye", "10.20.1.0/24", "10.20.2.10", 8443, "tcp", "allow"),
    (32, "Geliştiriciden API'ye", "10.20.10.22", "10.20.2.10", 8443, "tcp", "allow"),
    (40, "API'den veritabanına", "10.20.2.10", "10.20.3.10", 5432, "tcp", "allow"),
    (42, "API'den önbelleğe", "10.20.2.10", "10.20.3.20", 6379, "tcp", "allow"),
    (45, "Yedeklemeden veritabanına", "10.20.6.10", "10.20.3.10", 5432, "tcp", "allow"),
    (47, "Veritabanı replikasyonu", "10.20.3.11", "10.20.3.10", 5432, "tcp", "allow"),
    (50, "Kimlik doğrulama (LDAPS)", "10.20.0.0/16", "10.20.4.10", 636, "tcp", "allow"),
    (52, "Kerberos", "10.20.0.0/16", "10.20.4.10", 88, "tcp", "allow"),
    (55, "İç DNS", "10.20.0.0/16", "10.20.4.20", 53, "udp", "allow"),
    (60, "Dosya paylaşımı", "10.20.0.0/16", "10.20.5.20", 445, "tcp", "allow"),
    (62, "E-posta (IMAPS)", "10.20.10.0/24", "10.20.5.10", 993, "tcp", "allow"),
    (70, "Sensör günlükleri", "10.20.6.30", "10.20.6.20", 514, "udp", "allow"),
    (90, "Yönetim SSH'si yalnızca VPN'den", "10.20.0.2", "10.20.0.0/16", 22, "tcp", "allow"),
    (95, "Dışarıdan SSH yasak", "any", "10.20.0.0/16", 22, "tcp", "deny"),
    (99, "Dışarıdan RDP yasak", "any", "10.20.10.0/24", 3389, "tcp", "deny"),
]


def _desc(text):
    return f"{MARKER} {text}".strip()


class Command(BaseCommand):
    help = "Senaryo simülatörü için örnek bir şirket ağı yükler (--clear ile yalnızca onu siler)."

    def add_arguments(self, parser):
        parser.add_argument("--clear", action="store_true", help="Yalnızca bu komutun eklediği kayıtları siler.")

    def handle(self, *args, clear=False, **options):
        if clear:
            self._clear()
        else:
            self._seed()

    @transaction.atomic
    def _clear(self):
        rules = FirewallRule.objects.filter(description__startswith=MARKER).delete()[0]
        # Cihaz silinince servisleri, bulguları ve bağımlılıkları da gider (CASCADE).
        devices = Device.objects.filter(description__startswith=MARKER)
        n_devices = devices.count()
        deps = Dependency.objects.filter(source_device__in=devices).count()
        devices.delete()
        self.stdout.write(self.style.SUCCESS(
            f"Örnek ağ silindi: {n_devices} cihaz, {deps} bağımlılık, {rules} güvenlik duvarı kuralı."))

    @transaction.atomic
    def _seed(self):
        made = {"device": 0, "service": 0, "finding": 0, "dependency": 0, "rule": 0}
        devices, skipped = {}, []
        for name, ip, role, crit, os_name, os_version, text, services in DEVICES:
            existing = Device.objects.filter(name=name).first() or Device.objects.filter(ip_address=ip).first()
            if existing and not existing.description.startswith(MARKER):
                skipped.append(f"{name} ({ip}): elle eklenmiş '{existing.name}' ile çakışıyor, atlandı")
                continue
            device, created = Device.objects.update_or_create(
                name=name,
                defaults={"ip_address": ip, "role": role, "criticality": crit, "os_name": os_name,
                          "os_version": os_version, "description": _desc(text)},
            )
            made["device"] += created
            devices[name] = device
            for port, proto, svc, version in services:
                _, created = DeviceService.objects.update_or_create(
                    device=device, port=port, protocol=proto, defaults={"name": svc, "version": version})
                made["service"] += created

        for name, port, proto, cve, status, note in FINDINGS:
            if name not in devices:
                continue
            service = DeviceService.objects.get(device=devices[name], port=port, protocol=proto)
            _, created = Finding.objects.update_or_create(
                service=service, cve_id=cve, defaults={"status": status, "notes": note})
            made["finding"] += created

        for src, dst, port, proto, crit, text in DEPENDENCIES:
            if src not in devices or dst not in devices:
                continue
            _, created = Dependency.objects.update_or_create(
                source_device=devices[src], target_device=devices[dst], target_port=port, protocol=proto,
                source=Dependency.Source.MANUAL, defaults={"criticality": crit, "description": text})
            made["dependency"] += created

        for priority, name, src, dst, port, proto, action in FIREWALL_RULES:
            _, created = FirewallRule.objects.update_or_create(
                name=name, description__startswith=MARKER,
                defaults={"source": src, "destination": dst, "port": port, "protocol": proto, "action": action,
                          "priority": priority, "enabled": True, "description": _desc("Örnek ağ kuralı")})
            made["rule"] += created

        for line in skipped:
            self.stdout.write(self.style.WARNING(line))
        self.stdout.write(self.style.SUCCESS(
            "Örnek ağ hazır: {device} yeni cihaz, {service} yeni servis, {finding} yeni bulgu, "
            "{dependency} yeni bağımlılık, {rule} yeni güvenlik duvarı kuralı "
            f"(toplam {len(devices)} cihaz). Silmek için: --clear".format(**made)))
