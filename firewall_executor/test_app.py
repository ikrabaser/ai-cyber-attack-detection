"""app.py testleri: gerçek docker/iptables'a hiç dokunmadan — docker.from_env() mock'lanır.
HTTP katmanı gerçek bir soket üzerinden test edilir (localhost, rastgele boş port).
"""

import json
import os
import unittest
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import MagicMock, patch

os.environ.setdefault("FIREWALL_EXECUTOR_TOKEN", "test-token")
os.environ.setdefault("FIREWALL_TARGET_CONTAINER", "siber-lab-zeek-1")

import app  # noqa: E402 - ortam değişkenlerinden SONRA import edilmeli (modül seviyesinde okunuyorlar)


class ParseIpTests(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertEqual(app._parse_ip("203.0.113.1"), "203.0.113.1")

    def test_strips_whitespace(self):
        self.assertEqual(app._parse_ip("  203.0.113.1  "), "203.0.113.1")

    def test_invalid_is_none(self):
        self.assertIsNone(app._parse_ip("not-an-ip"))
        self.assertIsNone(app._parse_ip("10.77.0.20; rm -rf /"))
        self.assertIsNone(app._parse_ip(""))
        self.assertIsNone(app._parse_ip(None))


class GetContainerTests(unittest.TestCase):
    @patch("app.docker.from_env")
    def test_rejects_container_whose_image_is_not_zeek(self, from_env):
        client = MagicMock()
        container = MagicMock()
        container.image.tags = ["postgres:17"]
        client.containers.get.return_value = container
        from_env.return_value = client
        with patch("app.TARGET_CONTAINER", "some-other-container"):
            with self.assertRaises(ValueError):
                app._get_container()

    @patch("app.docker.from_env")
    def test_accepts_container_named_zeek_even_without_matching_image_tag(self, from_env):
        client = MagicMock()
        container = MagicMock()
        container.image.tags = []
        client.containers.get.return_value = container
        from_env.return_value = client
        self.assertIs(app._get_container(), container)


def _free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class HandlerTests(unittest.TestCase):
    """app.Handler'ı gerçek bir HTTP soketi üzerinden test eder (docker tamamen mock'lu)."""

    def setUp(self):
        self.port = _free_port()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", self.port), app.Handler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)

    def _post(self, path, body=None, token="test-token"):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Firewall-Token"] = token
        data = json.dumps(body).encode() if body is not None else b""
        conn.request("POST", path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = json.loads(resp.read() or b"{}")
        conn.close()
        return resp.status, payload

    def test_health_needs_no_token(self):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertTrue(payload["ok"])

    def test_missing_token_is_401(self):
        status, payload = self._post("/block-ip", {"ip": "203.0.113.1"}, token=None)
        self.assertEqual(status, 401)

    def test_wrong_token_is_401(self):
        status, payload = self._post("/block-ip", {"ip": "203.0.113.1"}, token="wrong")
        self.assertEqual(status, 401)

    def test_missing_ip_is_400(self):
        status, payload = self._post("/block-ip", {})
        self.assertEqual(status, 400)

    def test_invalid_ip_is_400(self):
        status, payload = self._post("/block-ip", {"ip": "not-an-ip"})
        self.assertEqual(status, 400)

    def test_unknown_path_is_404(self):
        status, payload = self._post("/delete-everything", {"ip": "203.0.113.1"})
        self.assertEqual(status, 404)

    @patch("app.block_ip")
    def test_valid_block_request_calls_block_ip_and_returns_its_result(self, block_ip):
        block_ip.return_value = {"rule": "added", "ip": "203.0.113.1"}
        status, payload = self._post("/block-ip", {"ip": "203.0.113.1"})
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"rule": "added", "ip": "203.0.113.1"})
        block_ip.assert_called_once_with("203.0.113.1")

    @patch("app.unblock_ip")
    def test_valid_unblock_request_calls_unblock_ip(self, unblock_ip):
        unblock_ip.return_value = {"rule": "removed", "ip": "203.0.113.1"}
        status, payload = self._post("/unblock-ip", {"ip": "203.0.113.1"})
        self.assertEqual(status, 200)
        unblock_ip.assert_called_once_with("203.0.113.1")

    @patch("app.block_ip")
    def test_container_not_found_is_503(self, block_ip):
        from docker.errors import NotFound

        block_ip.side_effect = NotFound("yok")
        status, payload = self._post("/block-ip", {"ip": "203.0.113.1"})
        self.assertEqual(status, 503)

    @patch("app.block_ip")
    def test_runtime_error_is_502(self, block_ip):
        block_ip.side_effect = RuntimeError("iptables başarısız")
        status, payload = self._post("/block-ip", {"ip": "203.0.113.1"})
        self.assertEqual(status, 502)
        self.assertIn("iptables", payload["error"])


class ComposeFileTests(unittest.TestCase):
    """firewall-executor yalnızca bir profille (lab-firewall) başlar; ama Compose değişkenleri profil
    kapalıyken de TÜM dosya için çözer. Bu serviste zorunlu (soru işaretli) bir değişken olursa, .env'de
    o değişken yokken `docker compose exec backend ...` gibi ilgisiz komutlar da çalışmaz (bir kez
    yaşandı). Her zaman gereken sırlar (Postgres, Centrifugo) için zorunlu sözdizimi doğru kalır."""

    def service_block(self, name):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docker-compose.yml")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        start = lines.index(f"  {name}:")
        block = []
        for line in lines[start + 1:]:
            if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
                break  # bir sonraki servis
            if line and not line.startswith(" "):
                break  # üst seviye anahtar (volumes:, networks: ...)
            block.append(line)
        return "\n".join(block)

    def test_profile_gated_service_has_no_required_variables(self):
        block = self.service_block("firewall-executor")
        self.assertIn("lab-firewall", block)
        self.assertNotIn(":?", block)

    def test_empty_token_still_fails_closed(self):
        with patch.object(app, "TOKEN", ""):
            handler = app.Handler.__new__(app.Handler)
            handler.headers = {"X-Firewall-Token": ""}
            self.assertFalse(handler._authorized())


if __name__ == "__main__":
    unittest.main()
