"""Dar yetkili firewall yürütücüsü.

Neden ayrı, küçük bir servis: Django/celery konteynerine docker.sock vermek, o konteynere HOST
ÜZERİNDE fiilen root yetkisi vermek demektir (docker API'siyle herhangi bir konteyner başlatılıp
istenen volume/capability ile çalıştırılabilir). Bunun yerine docker.sock'u SADECE bu küçük,
tek-dosyalık servise veriyoruz; bu servis dışarıya yalnızca İKİ komut sunar (IP engelle/kaldır),
başka hiçbir docker işlemini kabul etmez. Django tarafı (core/firewall.py RealFirewallBackend)
bu servise paylaşılan bir token ile HTTP isteği atar — agent_tools'un "salt okunur ajan + tek
yazma aracı propose_action" felsefesiyle aynı tasarım.

Nasıl çalışır: lab'daki zeek konteyneri (bkz. lab/docker-compose.lab.yml) target ile AYNI ağ
alanını paylaşır (network_mode: "service:target") ve zaten NET_ADMIN/NET_RAW yetkisine sahiptir.
Bu servis, docker.sock üzerinden o konteynerde `docker exec` ile iptables komutu çalıştırır —
böylece target'a giden trafiği GERÇEKTEN engeller (Zeek'in kendisi etkilenmez, yalnızca INPUT
zincirine bir DROP kuralı eklenir/kaldırılır).

Güvenlik notları (raporda açıkça yazılacak sınırlamalar):
- docker.sock erişimi, doğası gereği host üzerinde geniş yetkidir; bu dosyanın küçük ve
  denetlenebilir kalması, yetkiyi SIFIRLAMAZ, yalnızca KÖTÜYE KULLANIM YÜZEYİNİ daraltır.
- FIREWALL_TARGET_CONTAINER ile hangi konteynerin hedef alınacağı sabitlenir: istek gövdesinden
  konteyner adı ASLA alınmaz, yoksa bir saldırgan keyfi konteynerde komut çalıştırtabilirdi.
  Hedef konteynerin image'inin de `zeek` içermesi beklenir (ek bir savunma katmanı).
- IP girdisi `ipaddress` ile ayrıştırılır; ayrıştırılamayan hiçbir değer iptables'a ULAŞMAZ.
  Komutlar shell'e metin olarak değil, ayrı argüman listesi olarak verilir (shell injection yok).
  Yine de command injection'ın imkansız olduğunu iddia ETMİYORUZ — bu, docker.sock'un doğasında
  var olan riski azaltan bir katman, tek başına yeterli bir izolasyon değil.
- Paylaşılan token (FIREWALL_EXECUTOR_TOKEN) sabit-zaman karşılaştırmayla (hmac.compare_digest)
  doğrulanır; token boşsa servis hiçbir isteği kabul etmez (fail-closed).
"""

import ipaddress
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hmac import compare_digest

import docker
from docker.errors import APIError, NotFound

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("firewall_executor")

TOKEN = os.environ.get("FIREWALL_EXECUTOR_TOKEN", "")
TARGET_CONTAINER = os.environ.get("FIREWALL_TARGET_CONTAINER", "siber-lab-zeek-1")
PORT = int(os.environ.get("FIREWALL_EXECUTOR_PORT", "8181"))
RULE_COMMENT = "ids-real-firewall-backend"  # kuralı iptables listesinde tanımak için


def _parse_ip(raw):
    try:
        return str(ipaddress.ip_address(str(raw).strip()))
    except (ValueError, TypeError):
        return None


def _get_container():
    client = docker.from_env()
    container = client.containers.get(TARGET_CONTAINER)
    # Ek savunma katmanı: yalnızca ismiyle değil, image'i de zeek olan bir konteynerde çalışırız.
    image_tags = " ".join(container.image.tags) if container.image.tags else ""
    if "zeek" not in TARGET_CONTAINER.lower() and "zeek" not in image_tags.lower():
        raise ValueError(f"{TARGET_CONTAINER} bir zeek konteyneri gibi görünmüyor (image: {image_tags!r})")
    return container


def _exec(container, args):
    result = container.exec_run(args, privileged=False)
    output = (result.output or b"").decode("utf-8", errors="replace")
    return result.exit_code, output


def _rule_exists(container, ip):
    code, _ = _exec(container, ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", RULE_COMMENT])
    return code == 0


def block_ip(ip):
    container = _get_container()
    if _rule_exists(container, ip):
        return {"rule": "already_blocked", "ip": ip}
    code, output = _exec(container, ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", RULE_COMMENT])
    if code != 0:
        raise RuntimeError(f"iptables -I başarısız (çıkış {code}): {output.strip()}")
    return {"rule": "added", "ip": ip}


def unblock_ip(ip):
    container = _get_container()
    if not _rule_exists(container, ip):
        return {"rule": "was_not_blocked", "ip": ip}
    code, output = _exec(container, ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", RULE_COMMENT])
    if code != 0:
        raise RuntimeError(f"iptables -D başarısız (çıkış {code}): {output.strip()}")
    return {"rule": "removed", "ip": ip}


class Handler(BaseHTTPRequestHandler):
    server_version = "firewall-executor/1.0"

    def log_message(self, fmt, *args):  # http.server'ın varsayılan stderr logu yerine
        log.info("%s - %s", self.address_string(), fmt % args)

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        if not TOKEN:
            return False  # token tanımlı değilse HİÇBİR istek kabul edilmez (fail-closed)
        given = self.headers.get("X-Firewall-Token", "")
        return compare_digest(given, TOKEN)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 4096:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"ok": True, "target_container": TARGET_CONTAINER})
            return
        self._send_json(404, {"error": "bulunamadı"})

    def do_POST(self):
        if self.path not in ("/block-ip", "/unblock-ip"):
            self._send_json(404, {"error": "bulunamadı"})
            return
        if not self._authorized():
            self._send_json(401, {"error": "yetkisiz"})
            return
        body = self._read_json_body()
        if not body or "ip" not in body:
            self._send_json(400, {"error": "gövdede 'ip' alanı gerekli"})
            return
        ip = _parse_ip(body["ip"])
        if ip is None:
            self._send_json(400, {"error": f"geçersiz IP: {body['ip']!r}"})
            return
        try:
            op = block_ip if self.path == "/block-ip" else unblock_ip
            result = op(ip)
            self._send_json(200, result)
        except NotFound:
            log.error("hedef konteyner bulunamadı: %s", TARGET_CONTAINER)
            self._send_json(503, {"error": f"hedef konteyner çalışmıyor: {TARGET_CONTAINER}"})
        except (APIError, ValueError, RuntimeError) as exc:
            log.error("firewall işlemi başarısız: %s", exc)
            self._send_json(502, {"error": str(exc)})


def main():
    if not TOKEN:
        log.warning("FIREWALL_EXECUTOR_TOKEN tanımlı değil — servis her isteği 401 ile reddedecek (fail-closed).")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log.info("firewall-executor dinliyor :%s (hedef konteyner: %s)", PORT, TARGET_CONTAINER)
    server.serve_forever()


if __name__ == "__main__":
    main()
