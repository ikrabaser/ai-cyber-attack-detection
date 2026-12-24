"""core.firewall testleri: LogOnlyBackend (zaten var olan davranış) ve RealFirewallBackend
(firewall_executor'a HTTP isteği) — hiçbiri gerçek ağa/docker'a çıkmaz, requests.post mock'lanır.
"""

from unittest.mock import Mock, patch

from django.test import SimpleTestCase, override_settings

from . import firewall


class LogOnlyBackendTests(SimpleTestCase):
    def setUp(self):
        self.backend = firewall.LogOnlyBackend()

    def test_block_ip_is_a_noop(self):
        result = self.backend.block_ip("203.0.113.1", ttl_seconds=600)
        self.assertEqual(result["applied"], False)
        self.assertEqual(result["ip"], "203.0.113.1")

    def test_every_op_reports_applied_false(self):
        self.assertFalse(self.backend.unblock_ip("203.0.113.1")["applied"])
        self.assertFalse(self.backend.isolate_host("host1")["applied"])
        self.assertFalse(self.backend.release_host("host1")["applied"])
        self.assertFalse(self.backend.apply_config_fix("host1", "ssh_disable_password_auth", {})["applied"])


@override_settings(FIREWALL_EXECUTOR_URL="http://firewall-executor:8181", FIREWALL_EXECUTOR_TOKEN="test-token")
class RealFirewallBackendTests(SimpleTestCase):
    def setUp(self):
        self.backend = firewall.RealFirewallBackend()

    def _ok_response(self, **json_body):
        resp = Mock()
        resp.status_code = 200
        resp.json.return_value = json_body
        return resp

    @patch("core.firewall.requests.post")
    def test_block_ip_posts_to_the_executor_with_the_token(self, post):
        post.return_value = self._ok_response(rule="added")
        result = self.backend.block_ip("203.0.113.1", ttl_seconds=600)
        post.assert_called_once_with(
            "http://firewall-executor:8181/block-ip", json={"ip": "203.0.113.1"}, timeout=10,
            headers={"X-Firewall-Token": "test-token"},
        )
        self.assertEqual(result, {"applied": True, "rule": "added"})

    @patch("core.firewall.requests.post")
    def test_unblock_ip_posts_to_the_executor(self, post):
        post.return_value = self._ok_response(rule="removed")
        result = self.backend.unblock_ip("203.0.113.1")
        post.assert_called_once_with(
            "http://firewall-executor:8181/unblock-ip", json={"ip": "203.0.113.1"}, timeout=10,
            headers={"X-Firewall-Token": "test-token"},
        )
        self.assertEqual(result, {"applied": True, "rule": "removed"})

    @patch("core.firewall.requests.post")
    def test_isolate_host_and_release_host_reuse_block_unblock(self, post):
        post.return_value = self._ok_response(rule="added")
        self.backend.isolate_host("203.0.113.1")
        post.assert_called_once_with(
            "http://firewall-executor:8181/block-ip", json={"ip": "203.0.113.1"}, timeout=10,
            headers={"X-Firewall-Token": "test-token"},
        )
        post.reset_mock()
        post.return_value = self._ok_response(rule="removed")
        self.backend.release_host("203.0.113.1")
        post.assert_called_once_with(
            "http://firewall-executor:8181/unblock-ip", json={"ip": "203.0.113.1"}, timeout=10,
            headers={"X-Firewall-Token": "test-token"},
        )

    def test_apply_config_fix_is_not_supported(self):
        result = self.backend.apply_config_fix("host1", "ssh_disable_password_auth", {})
        self.assertFalse(result["applied"])
        self.assertIn("desteklenmiyor", result["note"])

    @patch("core.firewall.requests.post")
    def test_non_200_response_is_reported_without_raising(self, post):
        resp = Mock()
        resp.status_code = 403
        resp.text = "yetkisiz"
        post.return_value = resp
        result = self.backend.block_ip("203.0.113.1", ttl_seconds=600)
        self.assertFalse(result["applied"])
        self.assertIn("403", result["error"])

    @patch("core.firewall.requests.post")
    def test_connection_error_is_reported_without_raising(self, post):
        import requests

        post.side_effect = requests.ConnectionError("refused")
        result = self.backend.block_ip("203.0.113.1", ttl_seconds=600)
        self.assertFalse(result["applied"])
        self.assertIn("refused", result["error"])

    @patch("core.firewall.requests.post")
    def test_url_trailing_slash_does_not_double_up(self, post):
        post.return_value = self._ok_response()
        with override_settings(FIREWALL_EXECUTOR_URL="http://firewall-executor:8181/"):
            self.backend.block_ip("203.0.113.1", ttl_seconds=600)
        post.assert_called_once_with(
            "http://firewall-executor:8181/block-ip", json={"ip": "203.0.113.1"}, timeout=10,
            headers={"X-Firewall-Token": "test-token"},
        )


class GetBackendTests(SimpleTestCase):
    def test_default_is_log_only(self):
        self.assertIsInstance(firewall.get_backend(), firewall.LogOnlyBackend)

    @override_settings(FIREWALL_BACKEND="core.firewall.RealFirewallBackend")
    def test_setting_selects_real_backend(self):
        self.assertIsInstance(firewall.get_backend(), firewall.RealFirewallBackend)
