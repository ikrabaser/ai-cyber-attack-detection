"""Panel girişi deneme sınırı (core/login_throttle.py + views_auth) testleri."""

from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import login_throttle, rbac
from .models import AuditLog, FailedLogin
from .testing import make_operator

User = get_user_model()
PASSWORD = "Dogru-Parola-2026"


@override_settings(LOGIN_MAX_FAILURES=5, LOGIN_MAX_FAILURES_PER_IP=30, LOGIN_LOCKOUT_SECONDS=900)
class LoginThrottleTests(TestCase):
    def setUp(self):
        self.user = make_operator("ikra", password=PASSWORD, roles=[rbac.VIEWER])

    def login(self, username="ikra", password="yanlis", **extra):
        return self.client.post("/login/", {"username": username, "password": password}, **extra)

    def fail(self, n, username="ikra", **extra):
        for _ in range(n):
            self.login(username, **extra)

    def test_lock_after_max_failures_even_with_correct_password(self):
        self.fail(5)
        resp = self.login(password=PASSWORD)
        self.assertEqual(resp.status_code, 429)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertContains(resp, "Çok fazla başarısız deneme", status_code=429)
        self.assertTrue(AuditLog.objects.filter(verb="login_locked", target="ikra").exists())

    def test_the_failure_that_fills_the_limit_already_shows_the_lock(self):
        self.fail(4)
        resp = self.login()
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'class="error-message is-locked"')
        self.assertContains(resp, "15 dakika")

    def test_below_the_limit_correct_password_still_works(self):
        self.fail(4)
        resp = self.login(password=PASSWORD)
        self.assertEqual(resp.status_code, 302)

    def test_password_is_not_checked_while_locked(self):
        self.fail(5)
        with mock.patch("django.contrib.auth.forms.authenticate") as auth:
            self.login(password=PASSWORD)
        auth.assert_not_called()

    def test_success_resets_the_account_counter(self):
        self.fail(4)
        self.assertEqual(self.login(password=PASSWORD).status_code, 302)
        self.client.logout()
        self.fail(4)
        self.assertEqual(self.login(password=PASSWORD).status_code, 302)

    def test_unknown_account_locks_the_same_way(self):
        self.fail(5, username="kimseyok")
        resp = self.login("kimseyok")
        self.assertEqual(resp.status_code, 429)
        self.assertContains(resp, "Çok fazla başarısız deneme", status_code=429)

    def test_account_name_is_case_and_space_insensitive(self):
        self.fail(3, username="IKRA")
        self.fail(2, username="  ikra ")
        self.assertEqual(self.login(password=PASSWORD).status_code, 429)

    def test_lock_expires_after_the_window(self):
        self.fail(5)
        FailedLogin.objects.update(created_at=timezone.now() - timedelta(seconds=901))
        self.assertEqual(self.login(password=PASSWORD).status_code, 302)

    @override_settings(LOGIN_MAX_FAILURES_PER_IP=3)
    def test_ip_limit_stops_spraying_many_accounts(self):
        for name in ("a", "b", "c"):
            self.login(name)
        self.assertEqual(self.login(password=PASSWORD).status_code, 429)
        # Başka bir IP'den aynı hesap etkilenmez (hesap sınırı dolmadı).
        other = self.login(password=PASSWORD, REMOTE_ADDR="198.51.100.9")
        self.assertEqual(other.status_code, 302)

    def test_empty_username_is_not_counted(self):
        for _ in range(6):
            self.login(username="")
        self.assertFalse(FailedLogin.objects.exists())

    def test_typed_secrets_are_not_stored_in_plain_text(self):
        self.login(username=PASSWORD)  # parola yanlışlıkla kullanıcı adı kutusuna yazıldı
        row = FailedLogin.objects.get()
        self.assertNotIn(PASSWORD.casefold(), row.username_key)
        self.assertEqual(len(row.username_key), 64)
        entry = AuditLog.objects.get(verb="login_failed")
        self.assertEqual(entry.target, "(bilinmeyen hesap)")
        self.assertNotIn(PASSWORD, str(entry.detail))

    def test_existing_account_name_is_audited_and_success_is_logged(self):
        self.login()
        self.assertTrue(AuditLog.objects.filter(verb="login_failed", target="ikra", actor="ip:127.0.0.1").exists())
        self.login(password=PASSWORD)
        ok = AuditLog.objects.get(verb="login_succeeded")
        self.assertEqual(ok.actor, f"user:{self.user.pk}")
        self.assertEqual(ok.detail.get("ip"), "127.0.0.1")

    def test_old_rows_are_cleaned_up(self):
        old = FailedLogin.objects.create(username_key="x" * 64, ip="10.0.0.1")
        FailedLogin.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=2))
        self.login()
        self.assertFalse(FailedLogin.objects.filter(pk=old.pk).exists())

    def test_client_ip_ignores_forwarded_header(self):
        self.login(HTTP_X_FORWARDED_FOR="203.0.113.1")
        self.assertEqual(FailedLogin.objects.get().ip, "127.0.0.1")

    def test_username_key_is_stable_and_keyed(self):
        key = login_throttle.username_key("ikra")
        self.assertEqual(key, login_throttle.username_key(" IKRA "))
        with override_settings(SECRET_KEY="baska-bir-gizli-anahtar-degeri"):
            self.assertNotEqual(login_throttle.username_key("ikra"), key)


class LoginPageMarkupTests(TestCase):
    def test_accessibility_and_helper_elements_present(self):
        resp = self.client.get("/login/")
        self.assertContains(resp, 'id="caps-warning"')
        self.assertContains(resp, 'aria-live="polite"')
        self.assertContains(resp, 'autocomplete="current-password"')
        self.assertContains(resp, 'autocomplete="username"')
        self.assertNotContains(resp, 'class="error-message is-locked"')


class FailedLoginAdminTests(TestCase):
    def test_admin_can_list_and_delete_but_not_add(self):
        admin = User.objects.create_superuser("yonetici", password="x")
        self.client.force_login(admin)
        row = FailedLogin.objects.create(username_key="a" * 64, ip="10.0.0.9")
        self.assertContains(self.client.get(reverse("admin:core_failedlogin_changelist")), "10.0.0.9")
        self.assertEqual(self.client.get(reverse("admin:core_failedlogin_add")).status_code, 403)
        self.client.post(reverse("admin:core_failedlogin_delete", args=[row.pk]), {"post": "yes"})
        self.assertFalse(FailedLogin.objects.exists())
