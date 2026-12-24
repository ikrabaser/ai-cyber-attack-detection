"""Otomatik müdahale kademesinin panelden değiştirilmesi (core/remediation_mode.py)."""

import json

from django.test import TestCase, override_settings

from . import actions, rbac, remediation_mode
from .models import Action, AuditLog, RuntimeSetting
from .testing import make_operator
from .tests import make_event

URL = "/panel/api/remediation-mode/"
PASSWORD = "Mavi-Kalkan-2026!"


@override_settings(AUTO_REMEDIATION_MODE="advise", AUTO_REMEDIATION_PANEL_MAX="enforce",
                   PROTECTED_IPS=["192.168.56.1"])
class RemediationModeTests(TestCase):
    def setUp(self):
        self.admin = make_operator("yonetici", password=PASSWORD, roles=[rbac.ADMINISTRATOR], is_staff=True)
        self.responder = make_operator("mudahale", password=PASSWORD, roles=[rbac.RESPONDER])

    def _post(self, body, user=None):
        self.client.force_login(user or self.admin)
        return self.client.post(URL, json.dumps(body), content_type="application/json")

    def test_default_comes_from_env(self):
        self.assertEqual(remediation_mode.current(), "advise")
        self.client.force_login(self.responder)
        data = self.client.get(URL).json()
        self.assertEqual(data["mode"], "advise")
        self.assertEqual(data["source"], "env")
        self.assertFalse(data["canChange"])

    def test_only_administrators_can_change(self):
        resp = self._post({"mode": "dry_run"}, user=self.responder)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(remediation_mode.current(), "advise")
        self.assertTrue(AuditLog.objects.filter(verb="permission_denied", target=URL).exists())

    def test_administrator_switches_to_dry_run_without_password(self):
        resp = self._post({"mode": "dry_run", "reason": "deneme haftası"})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["mode"], "dry_run")
        self.assertEqual(data["source"], "panel")
        self.assertEqual(data["updatedBy"], "yonetici")
        self.assertEqual(remediation_mode.current(), "dry_run")
        log = AuditLog.objects.get(verb="remediation_mode_changed")
        self.assertEqual(log.detail["previous"], "advise")
        self.assertEqual(log.detail["reason"], "deneme haftası")

    def test_enforce_needs_the_password(self):
        self.assertEqual(self._post({"mode": "enforce"}).status_code, 403)
        self.assertEqual(self._post({"mode": "enforce", "password": "yanlis"}).status_code, 403)
        self.assertEqual(remediation_mode.current(), "advise")
        self.assertEqual(
            AuditLog.objects.filter(verb="remediation_mode_change", outcome="denied").count(), 2
        )
        resp = self._post({"mode": "enforce", "password": PASSWORD})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(remediation_mode.current(), "enforce")
        # Geri düşürmek şifre istemez.
        self.assertEqual(self._post({"mode": "advise"}).status_code, 200)
        self.assertEqual(remediation_mode.current(), "advise")

    @override_settings(LOGIN_MAX_FAILURES=2)
    def test_wrong_passwords_count_towards_the_sign_in_limit(self):
        for _ in range(2):
            self._post({"mode": "enforce", "password": "yanlis"})
        resp = self._post({"mode": "enforce", "password": PASSWORD})
        self.assertEqual(resp.status_code, 429)
        self.assertEqual(remediation_mode.current(), "advise")

    @override_settings(AUTO_REMEDIATION_PANEL_MAX="dry_run")
    def test_panel_ceiling(self):
        resp = self._post({"mode": "enforce", "password": PASSWORD})
        self.assertEqual(resp.status_code, 403)
        self.assertIn("en fazla", resp.json()["error"])
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(URL).json()["allowed"], ["advise", "dry_run"])

    @override_settings(PROTECTED_IPS=[])
    def test_enforce_refused_without_protected_ips(self):
        resp = self._post({"mode": "enforce", "password": PASSWORD})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("PROTECTED_IPS", resp.json()["error"])

    def test_bad_input(self):
        self.assertEqual(self._post({"mode": "kapat"}).status_code, 400)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(URL, "{bozuk", content_type="application/json").status_code, 400)

    def test_actions_follow_the_panel_choice(self):
        RuntimeSetting.objects.create(key=remediation_mode.KEY, value="dry_run")
        action = actions.propose_action(make_event("203.0.113.9", risk=0.9), "block_ip", "203.0.113.9")
        self.assertEqual(action.status, Action.Status.DRY_RUN)
        RuntimeSetting.objects.filter(key=remediation_mode.KEY).update(value="advise")
        action = actions.propose_action(make_event("203.0.113.10", risk=0.9), "block_ip", "203.0.113.10")
        self.assertEqual(action.status, Action.Status.PENDING_APPROVAL)

    def test_panel_shows_mode_as_a_button(self):
        self.client.force_login(self.responder)
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="soc-mode-open"', body)
        self.assertIn('id="soc-mode-dialog"', body)
        self.assertIn('"remediationModeUrl": "/panel/api/remediation-mode/"', body)
        self.assertIn('"changeRemediationMode": false', body)
