"""Müdahale arka uçları.

İlk sürümde yalnızca LogOnlyBackend vardı: hiçbir şeyi gerçekten değiştirmiyordu.
RealFirewallBackend (Faz E) gerçek uygulamadır: lab'ın zeek konteyneri target ile
AYNI ağ alanını paylaştığı (network_mode: "service:target", bkz. lab/docker-compose.lab.yml)
ve zaten NET_ADMIN/NET_RAW yetkisine sahip olduğu için, o konteynere iptables kuralı
ekleyip kaldırmak target'a giden/giden trafiği gerçekten engeller.

Django/celery konteynerine docker.sock VERİLMEZ (host üzerinde fiilen root yetkisi demektir).
Bunun yerine docker.sock'u yalnızca ayrı, dar yetkili bir servis (firewall_executor/, bkz. o
dizindeki README) görür; bu servis SADECE iki komutu (block-ip/unblock-ip, sabit konteyner adı,
doğrulanmış IP) kabul eder. RealFirewallBackend bu servise paylaşılan bir sır ile HTTP isteği
atar — mevcut agent_tools felsefesiyle aynı: ajan/backend'e geniş yetki yerine, dar ve
denetlenebilir TEK bir kapı.

FIREWALL_BACKEND ile seçilir; varsayılan hâlâ LogOnlyBackend'dir (güvenli varsayılan — gerçek
engelleme yalnızca .env'de açıkça FIREWALL_BACKEND=core.firewall.RealFirewallBackend yazılınca
devreye girer). Böylece politika, onay ve denetim akışı güvenlik duvarına dokunmadan uçtan uca
test edilebilir.
"""

import logging

import requests
from django.conf import settings
from django.utils.module_loading import import_string

log = logging.getLogger(__name__)


class FirewallBackend:
    def block_ip(self, ip, ttl_seconds) -> dict:
        raise NotImplementedError

    def unblock_ip(self, ip) -> dict:
        raise NotImplementedError

    def isolate_host(self, host) -> dict:
        raise NotImplementedError

    def release_host(self, host) -> dict:
        raise NotImplementedError

    def apply_config_fix(self, host, fix_id, params) -> dict:
        raise NotImplementedError


class LogOnlyBackend(FirewallBackend):
    """Sadece loglar; sistemde hiçbir değişiklik yapmaz."""

    def _noop(self, what, **kw):
        log.info("LogOnlyBackend: %s %s", what, kw)
        return {"applied": False, "note": "gerçek güvenlik duvarı arka ucu yapılandırılmadı", "op": what, **kw}

    def block_ip(self, ip, ttl_seconds):
        return self._noop("block_ip", ip=ip, ttl_seconds=ttl_seconds)

    def unblock_ip(self, ip):
        return self._noop("unblock_ip", ip=ip)

    def isolate_host(self, host):
        return self._noop("isolate_host", host=host)

    def release_host(self, host):
        return self._noop("release_host", host=host)

    def apply_config_fix(self, host, fix_id, params):
        return self._noop("apply_config_fix", host=host, fix_id=fix_id)


class RealFirewallBackend(FirewallBackend):
    """Lab'daki zeek konteynerine (target ile ağ alanını paylaşır) iptables kuralı ekleyip
    kaldıran, dar yetkili firewall_executor servisine HTTP ile komut gönderir.

    host izolasyonu ve yapılandırma düzeltmesinin bu lab'da ağ düzeyinde bir karşılığı yok:
    - isolate_host/release_host: lab'daki tek envanter cihazı target'tır ve o zaten
      PROTECTED_IPS ile korunur (protection.py bu çağrıya hiç izin vermez); pratikte isolate
      edilecek "host" saldırganın kendisidir, bu da block_ip ile aynı şeydir.
    - apply_config_fix: bir ağ kuralı değil, host üzerinde yapılandırma değişikliğidir; bu
      backend'in kapsamı dışında kalır (LogOnlyBackend gibi yalnızca loglar).
    """

    def _post(self, path, payload):
        url = settings.FIREWALL_EXECUTOR_URL.rstrip("/") + path
        try:
            resp = requests.post(
                url, json=payload, timeout=10,
                headers={"X-Firewall-Token": settings.FIREWALL_EXECUTOR_TOKEN},
            )
        except requests.RequestException as exc:
            log.error("firewall-executor'a ulaşılamadı: %s %s", path, exc)
            return {"applied": False, "error": f"firewall-executor'a ulaşılamadı: {exc}"}
        if resp.status_code != 200:
            body = resp.text[:200]
            log.error("firewall-executor hata döndürdü: %s %s %s", path, resp.status_code, body)
            return {"applied": False, "error": f"firewall-executor {resp.status_code}: {body}"}
        try:
            data = resp.json()
        except ValueError:
            data = {}
        return {"applied": True, **data}

    def block_ip(self, ip, ttl_seconds):
        return self._post("/block-ip", {"ip": ip})

    def unblock_ip(self, ip):
        return self._post("/unblock-ip", {"ip": ip})

    def isolate_host(self, host):
        return self.block_ip(host, ttl_seconds=None)

    def release_host(self, host):
        return self.unblock_ip(host)

    def apply_config_fix(self, host, fix_id, params):
        log.info("RealFirewallBackend: apply_config_fix desteklenmiyor (%s %s)", host, fix_id)
        return {
            "applied": False,
            "note": "bu backend'de config_fix desteklenmiyor",
            "op": "apply_config_fix",
            "host": host,
            "fix_id": fix_id,
        }


def get_backend() -> FirewallBackend:
    return import_string(settings.FIREWALL_BACKEND)()
