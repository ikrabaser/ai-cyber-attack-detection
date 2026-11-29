"""Bilinen kötü amaçlı IP kontrolü (statik liste + canlı abuse.ch beslemesi).

Burada yapılan şey: THREAT_INTEL_BAD_IPS içindeki adres/ağlarla VE
`MaliciousIp` tablosundaki (abuse.ch Feodo Tracker, günlük besleme, bkz.
`threat_feeds.py`) IP'lerle olayın kaynak IP'sini karşılaştırmak. Yalnızca
onay kartında ek bir ipucu göstermek için; hiçbir eylemi engellemez ya da
otomatik onaylamaz (karar yine politika katmanında).

protection.py'deki korumalı hedef kontrolünün tersine bu liste
bilgilendiricidir: ayrıştırılamayan ya da boş bir girdi güvenlik kararını
etkilemediği için sessizce atlanır (fail-open), fail-closed değil.
"""

import ipaddress

from django.conf import settings
from django.core.cache import cache

# abuse.ch verisi günde bir güncellenir (bkz. threat_feeds.py); birkaç dakikalık gecikme önemsiz.
# Önbellek olmadan is_known_bad_ip her çağrıda bir sorgu yapar — incident/olay listesi gibi N
# satırlık bir yanıtta bu N sorguya katlanır (bkz. tests_action_card.py'deki sorgu sayısı testi).
_MALICIOUS_IP_CACHE_KEY = "threat_intel:malicious_ips"
_MALICIOUS_IP_CACHE_SECONDS = 300


def _malicious_ip_set():
    ips = cache.get(_MALICIOUS_IP_CACHE_KEY)
    if ips is None:
        from .models import MaliciousIp  # döngüsel import'tan kaçınmak için burada

        ips = frozenset(MaliciousIp.objects.values_list("ip_address", flat=True))
        cache.set(_MALICIOUS_IP_CACHE_KEY, ips, _MALICIOUS_IP_CACHE_SECONDS)
    return ips


def _bad_networks():
    nets = []
    for raw in settings.THREAT_INTEL_BAD_IPS:
        raw = raw.strip()
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return nets


def is_known_bad_ip(ip) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if any(addr in net for net in _bad_networks()):
        return True
    return str(addr) in _malicious_ip_set()
