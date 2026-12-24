"""İki adımlı doğrulama (core/two_factor.py, views_two_factor.py, middleware, admin girişi)."""

import time
from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings

from . import rbac, two_factor
from .models import AuditLog, RecoveryCode, TwoFactorDevice
from .testing import make_operator

PASSWORD = "Mavi-Kalkan-2026!"


class TotpTests(TestCase):
    def test_rfc6238_reference_vector(self):
        # RFC 6238 Ek B, SHA1: anahtar "12345678901234567890", T=59 -> 94287082 (8 hane); son 6 hane 287082.
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
        self.assertEqual(two_factor.code_at(secret, 59 // 30), "287082")
        self.assertEqual(two_factor.code_at(secret, 1111111109 // 30), "081804")

    def test_window_and_replay(self):
        secret = two_factor.new_secret()
        now = 1_800_000_000
        step = two_factor.current_step(now)
        self.assertEqual(two_factor.match_step(secret, two_factor.code_at(secret, step), now=now), step)
        self.assertEqual(two_factor.match_step(secret, two_factor.code_at(secret, step - 1), now=now), step - 1)
        self.assertIsNone(two_factor.match_step(secret, two_factor.code_at(secret, step - 3), now=now))
        self.assertIsNone(two_factor.match_step(secret, two_factor.code_at(secret, step), now=now, after_step=step))
        self.assertIsNone(two_factor.match_step(secret, "abc", now=now))

    def test_provisioning_uri_and_qr(self):
        secret = two_factor.new_secret()
        uri = two_factor.provisioning_uri(secret, "ayse")
        self.assertTrue(uri.startswith("otpauth://totp/CyberGuard%3Aayse?secret="))
        self.assertTrue(two_factor.qr_svg_data_uri(uri).startswith("data:image/svg+xml"))


class TwoFactorLoginTests(TestCase):
    def setUp(self):
        self.user = make_operator("ayse", password=PASSWORD, roles=[rbac.ANALYST])
        self.secret = two_factor.new_secret()
        self.codes = two_factor.enable(self.user, self.secret)
        TwoFactorDevice.objects.filter(user=self.user).update(last_step=0)

    def _password_step(self, **extra):
        return self.client.post("/login/", {"username": "ayse", "password": PASSWORD, **extra})

    def _code(self, offset=0):
        return two_factor.code_at(self.secret, two_factor.current_step() + offset)

    def test_password_alone_does_not_sign_in(self):
        resp = self._password_step()
        self.assertRedirects(resp, "/login/2fa/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/panel/").status_code, 302)
        self.assertTrue(AuditLog.objects.filter(verb="login_password_ok", outcome="2fa_pending").exists())
        page = self.client.get("/login/2fa/")
        self.assertContains(page, 'autocomplete="one-time-code"')
        self.assertEqual(page["Referrer-Policy"], "same-origin")

    def test_correct_code_signs_in_and_cannot_be_reused(self):
        self._password_step()
        code = self._code()
        resp = self.client.post("/login/2fa/", {"code": code})
        self.assertRedirects(resp, "/panel/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/panel/").status_code, 200)
        log = AuditLog.objects.filter(verb="login_succeeded", target="ayse").latest("pk")
        self.assertEqual(log.detail["second_factor"], "totp")
        # Aynı kod ikinci bir girişte kabul edilmez.
        other = self.client_class()
        other.post("/login/", {"username": "ayse", "password": PASSWORD})
        self.assertEqual(other.post("/login/2fa/", {"code": code}).status_code, 400)

    def test_wrong_codes_count_towards_the_lock(self):
        self._password_step()
        with override_settings(LOGIN_MAX_FAILURES=3):
            for _ in range(2):
                self.assertEqual(self.client.post("/login/2fa/", {"code": "000000"}).status_code, 400)
            resp = self.client.post("/login/2fa/", {"code": "000000"})
            self.assertRedirects(resp, "/login/", fetch_redirect_response=False)
            # Kilitliyken doğru şifre de ikinci adıma geçirmez.
            self.assertEqual(self._password_step().status_code, 429)
        self.assertEqual(AuditLog.objects.filter(verb="login_2fa_failed").count(), 3)

    def test_recovery_code_works_once(self):
        self._password_step()
        resp = self.client.post("/login/2fa/", {"code": self.codes[0].upper()})
        self.assertRedirects(resp, "/panel/", fetch_redirect_response=False)
        self.assertEqual(two_factor.remaining_recovery_codes(self.user), 9)
        self.client.post("/logout/")
        self._password_step()
        self.assertEqual(self.client.post("/login/2fa/", {"code": self.codes[0]}).status_code, 400)
        self.assertFalse(RecoveryCode.objects.filter(code_hash__contains=self.codes[1]).exists())

    def test_pending_login_expires(self):
        self._password_step()
        with patch("core.views_two_factor.time.time", return_value=time.time() + 600):
            resp = self.client.post("/login/2fa/", {"code": self._code()})
        self.assertRedirects(resp, "/login/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/panel/").status_code, 302)

    def test_second_step_without_password_step_goes_back(self):
        self.assertRedirects(self.client.get("/login/2fa/"), "/login/", fetch_redirect_response=False)

    def test_next_is_kept_for_the_admin_site_only(self):
        admin = make_operator("yonetici", password=PASSWORD, roles=[rbac.ADMINISTRATOR], is_staff=True)
        self.client.post("/login/?next=/admin/", {"username": "yonetici", "password": PASSWORD, "next": "/admin/"})
        self.assertEqual(self.client.get("/admin/").status_code, 200)
        self.client.post("/logout/")
        resp = self.client.post("/login/", {"username": "yonetici", "password": PASSWORD,
                                            "next": "https://evil.example/admin/"})
        self.assertRedirects(resp, "/panel/", fetch_redirect_response=False)
        self.assertIsNotNone(admin)


class AdminLoginIsClosedTests(TestCase):
    def test_django_admin_login_redirects_to_our_login(self):
        resp = self.client.get("/admin/login/?next=/admin/core/event/")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/login/?next=%2Fadmin%2Fcore%2Fevent%2F")
        # Şifreyi doğrudan admin formuna göndermek de oturum açmaz.
        make_operator("yonetici", password=PASSWORD, roles=[rbac.ADMINISTRATOR], is_staff=True)
        self.client.post("/admin/login/", {"username": "yonetici", "password": PASSWORD})
        self.assertEqual(self.client.get("/admin/").status_code, 302)
        self.assertIn("/login/", self.client.get("/admin/")["Location"])


class AccountSecurityTests(TestCase):
    def setUp(self):
        self.user = make_operator("ayse", password=PASSWORD, roles=[rbac.ANALYST])
        self.client.force_login(self.user)

    def test_requires_sign_in(self):
        self.client.post("/logout/")
        self.assertEqual(self.client.get("/account/security/").status_code, 302)

    def test_enable_flow_shows_codes_once(self):
        page = self.client.post("/account/security/", {"action": "start"})
        self.assertContains(page, "data:image/svg+xml")
        secret = self.client.session[two_factor.SETUP_SESSION_KEY]
        code = two_factor.code_at(secret, two_factor.current_step())
        # Yanlış şifreyle açılmaz.
        bad = self.client.post("/account/security/", {"action": "confirm", "code": code, "password": "yanlis"})
        self.assertEqual(bad.status_code, 400)
        self.assertFalse(two_factor.is_enabled(self.user))
        ok = self.client.post("/account/security/", {"action": "confirm", "code": code, "password": PASSWORD})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(two_factor.is_enabled(self.user))
        self.assertEqual(len(ok.context["new_codes"]), 10)
        self.assertContains(ok, ok.context["new_codes"][0])
        self.assertNotIn(two_factor.SETUP_SESSION_KEY, self.client.session)
        # Sonraki ziyaret kodları göstermez; yalnızca özetleri saklanır.
        again = self.client.get("/account/security/")
        self.assertNotContains(again, ok.context["new_codes"][0])
        self.assertFalse(RecoveryCode.objects.filter(code_hash=ok.context["new_codes"][0]).exists())
        self.assertTrue(AuditLog.objects.filter(verb="two_factor_enabled", target="ayse").exists())

    def test_disable_needs_password_and_code(self):
        secret = two_factor.new_secret()
        codes = two_factor.enable(self.user, secret)
        TwoFactorDevice.objects.filter(user=self.user).update(last_step=0)
        self.assertEqual(self.client.post("/account/security/", {
            "action": "disable", "password": PASSWORD, "code": "000000"}).status_code, 400)
        self.assertTrue(two_factor.is_enabled(self.user))
        resp = self.client.post("/account/security/", {"action": "disable", "password": PASSWORD, "code": codes[0]})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(two_factor.is_enabled(self.user))
        self.assertFalse(RecoveryCode.objects.filter(user=self.user).exists())

    def test_change_password_keeps_this_session(self):
        resp = self.client.post("/account/security/", {
            "action": "password", "old_password": PASSWORD,
            "new_password1": "Liman-Bulut-Kalkan-87", "new_password2": "Liman-Bulut-Kalkan-87"})
        self.assertEqual(resp.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("Liman-Bulut-Kalkan-87"))
        self.assertEqual(self.client.get("/panel/").status_code, 200)

    def test_logout_needs_post(self):
        self.assertEqual(self.client.get("/logout/").status_code, 405)
        self.assertRedirects(self.client.post("/logout/"), "/login/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/panel/").status_code, 302)

    def test_panel_links_to_account_and_logout(self):
        body = self.client.get("/panel/").content.decode()
        self.assertIn('href="/account/security/"', body)
        self.assertIn('action="/logout/"', body)


@override_settings(TWO_FACTOR_REQUIRED_ROLES=[rbac.ADMINISTRATOR])
class RequiredTwoFactorTests(TestCase):
    def test_admin_without_two_factor_only_reaches_account_page(self):
        admin = make_operator("yonetici", password=PASSWORD, roles=[rbac.ADMINISTRATOR], is_staff=True)
        self.client.force_login(admin)
        self.assertRedirects(self.client.get("/panel/"), "/account/security/?required=1",
                             fetch_redirect_response=False)
        self.assertEqual(self.client.get("/admin/").status_code, 302)
        api = self.client.get("/panel/api/snapshot/")
        self.assertEqual(api.status_code, 403)
        self.assertTrue(api.json()["twoFactorRequired"])
        page = self.client.get("/account/security/?required=1")
        self.assertContains(page, "zorunlu")
        two_factor.enable(admin, two_factor.new_secret())
        self.assertEqual(self.client.get("/panel/").status_code, 200)

    def test_other_roles_are_not_forced(self):
        user = make_operator("ayse", password=PASSWORD, roles=[rbac.ANALYST])
        self.client.force_login(user)
        self.assertEqual(self.client.get("/panel/").status_code, 200)


class ResetCommandTests(TestCase):
    def test_admin_can_reset_a_lost_device(self):
        user = make_operator("ayse", password=PASSWORD)
        two_factor.enable(user, two_factor.new_secret())
        call_command("two_factor_reset", "ayse", stdout=StringIO())
        self.assertFalse(two_factor.is_enabled(user))
        self.assertTrue(AuditLog.objects.filter(verb="two_factor_reset", target="ayse").exists())
