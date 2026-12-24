"""Şifremi unuttum (core/password_reset.py, views_password.py, password_reset_link komutu)."""

import re
from io import StringIO
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.management import call_command
from django.test import TestCase, override_settings

from . import password_reset
from .models import AuditLog, FailedLogin, PasswordResetRequest
from .testing import make_operator

NEW_PASSWORD = "Liman-Bulut-Kalkan-87"
MAIL = dict(
    EMAIL_HOST="smtp.example.test",
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    PANEL_BASE_URL="https://soc.example.test",
)


def _link_path(body):
    return re.search(r"https://soc\.example\.test(/password-reset/[^\s]+/)", body).group(1)


@override_settings(**MAIL)
class ResetRequestTests(TestCase):
    def setUp(self):
        self.user = make_operator("ayse", password="Eski-Sifre-2026!", email="ayse@example.test")

    def test_login_page_links_to_reset(self):
        self.assertContains(self.client.get("/login/"), 'href="/password-reset/"')

    def test_same_answer_whether_or_not_the_account_exists(self):
        with patch.object(password_reset, "queue_email") as queued:
            known = self.client.post("/password-reset/", {"email": "AYSE@example.test"})
            unknown = self.client.post("/password-reset/", {"email": "kimse@example.test"})
        self.assertRedirects(known, "/password-reset/sent/", fetch_redirect_response=False)
        self.assertRedirects(unknown, "/password-reset/sent/", fetch_redirect_response=False)
        # Kuyruğa her iki durumda da aynı iş bırakılır: yanıt süresi hesabın varlığını söylemez.
        self.assertEqual(queued.call_count, 2)
        page = self.client.get("/password-reset/sent/")
        self.assertContains(page, "E-postanızı kontrol edin")
        self.assertNotContains(page, "ayse")
        self.assertEqual(page["Referrer-Policy"], "same-origin")
        logs = AuditLog.objects.filter(verb="password_reset_requested")
        self.assertEqual(set(logs.values_list("target", flat=True)), {"-"})

    def test_worker_sends_only_to_real_active_accounts(self):
        self.assertEqual(password_reset.send_for_email("kimse@example.test"), 0)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(password_reset.send_for_email("Ayse@Example.test"), 1)
        self.assertEqual(mail.outbox[0].to, ["ayse@example.test"])
        self.assertIn("https://soc.example.test/password-reset/", mail.outbox[0].body)
        make_operator("pasif", email="pasif@example.test", is_active=False)
        self.assertEqual(password_reset.send_for_email("pasif@example.test"), 0)

    def test_link_uses_configured_address_not_the_host_header(self):
        password_reset.send_for_email("ayse@example.test")
        self.assertNotIn("evil.example", mail.outbox[0].body)
        self.assertIn("https://soc.example.test/", mail.outbox[0].body)

    def test_requests_are_rate_limited_per_email(self):
        with patch.object(password_reset, "queue_email") as queued:
            for _ in range(5):
                resp = self.client.post("/password-reset/", {"email": "ayse@example.test"})
                self.assertRedirects(resp, "/password-reset/sent/", fetch_redirect_response=False)
        self.assertEqual(queued.call_count, 3)  # PASSWORD_RESET_MAX_PER_EMAIL
        self.assertEqual(AuditLog.objects.filter(verb="password_reset_requested", outcome="throttled").count(), 2)
        # E-posta açık metin saklanmaz.
        self.assertFalse(PasswordResetRequest.objects.filter(email_key__icontains="ayse").exists())

    @override_settings(PASSWORD_RESET_MAX_PER_IP=2)
    def test_requests_are_rate_limited_per_ip(self):
        with patch.object(password_reset, "queue_email") as queued:
            for i in range(4):
                self.client.post("/password-reset/", {"email": f"kisi{i}@example.test"})
        self.assertEqual(queued.call_count, 2)

    def test_invalid_email_shows_an_error(self):
        resp = self.client.post("/password-reset/", {"email": "olmaz"})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'id="reset-error"')

    @override_settings(EMAIL_HOST="")
    def test_without_a_mail_server_points_to_the_administrator(self):
        page = self.client.get("/password-reset/")
        self.assertContains(page, "e-postayla sıfırlama açık değil")
        self.assertNotContains(page, 'name="email"')
        with patch.object(password_reset, "queue_email") as queued:
            self.client.post("/password-reset/", {"email": "ayse@example.test"})
        queued.assert_not_called()


@override_settings(**MAIL)
class ResetConfirmTests(TestCase):
    def setUp(self):
        self.user = make_operator("ayse", password="Eski-Sifre-2026!", email="ayse@example.test")
        password_reset.send_for_email("ayse@example.test")
        self.path = _link_path(mail.outbox[0].body)

    def _open(self):
        resp = self.client.get(self.path)
        # Django belirteci oturuma alır ve adresten çıkarır.
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].endswith("/set-password/"))
        return resp["Location"]

    def test_full_reset_flow(self):
        FailedLogin.objects.create(username_key="x", ip="192.0.2.1")
        set_url = self._open()
        page = self.client.get(set_url)
        self.assertContains(page, "Yeni şifre belirleyin")
        self.assertEqual(page["Referrer-Policy"], "same-origin")
        resp = self.client.post(set_url, {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD})
        self.assertRedirects(resp, "/login/", fetch_redirect_response=False)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(NEW_PASSWORD))
        self.assertTrue(AuditLog.objects.filter(verb="password_reset_completed", target="ayse").exists())
        login_page = self.client.get("/login/").content.decode()
        self.assertIn("Şifreniz değiştirildi", login_page)
        self.assertIn('value="ayse"', login_page)
        # Aynı bağlantı ikinci kez çalışmaz (şifre özeti değişti).
        again = self.client.get(self.path)
        self.assertContains(again, "Bu bağlantı kullanılamıyor")

    def test_weak_password_is_refused(self):
        set_url = self._open()
        resp = self.client.post(set_url, {"new_password1": "kisa", "new_password2": "kisa"})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'id="reset-error"')
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("Eski-Sifre-2026!"))

    def test_tampered_link_is_refused(self):
        resp = self.client.get(self.path.rstrip("/")[:-3] + "xyz/")
        self.assertContains(resp, "Bu bağlantı kullanılamıyor")

    def test_old_sessions_end_after_reset(self):
        other = self.client_class()
        other.login(username="ayse", password="Eski-Sifre-2026!")
        self.assertEqual(other.get("/panel/").status_code, 200)
        # Oturum açmak bekleyen bağlantıyı geçersiz kılar (belirteç son girişe bağlı): yenisini al.
        self.assertContains(self.client.get(self.path), "Bu bağlantı kullanılamıyor")
        self.path = password_reset.reset_url(self.user.__class__.objects.get(pk=self.user.pk)).replace(
            "https://soc.example.test", "")
        set_url = self._open()
        self.client.post(set_url, {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD})
        self.assertEqual(other.get("/panel/").status_code, 302)


@override_settings(PANEL_BASE_URL="https://soc.example.test")
class ResetLinkCommandTests(TestCase):
    def test_prints_a_working_link(self):
        make_operator("ayse", password="Eski-Sifre-2026!")
        out = StringIO()
        call_command("password_reset_link", "ayse", stdout=out)
        path = _link_path(out.getvalue())
        self.assertEqual(self.client.get(path).status_code, 302)
        self.assertTrue(AuditLog.objects.filter(verb="password_reset_link_created", target="ayse").exists())
        self.assertEqual(get_user_model().objects.get(username="ayse").username, "ayse")
