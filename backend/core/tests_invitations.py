"""Davetle hesap açma (core/invitations.py, views_invite.py, admin, `invite` komutu)."""

from datetime import timedelta
from io import StringIO

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from . import invitations, rbac
from .models import AuditLog, Invitation
from .testing import make_operator

GOOD_PASSWORD = "Mavi-Kalkan-2026!"


@override_settings(EMAIL_HOST="", PANEL_BASE_URL="https://soc.example.test")
class InvitationFlowTests(TestCase):
    def _invite(self, role=rbac.ANALYST, email="Ayse@Example.test", **kw):
        return invitations.create(email, role, **kw)

    def _accept(self, token, username="ayse", p1=GOOD_PASSWORD, p2=None):
        return self.client.post(
            f"/invite/{token}/",
            {"username": username, "password1": p1, "password2": p2 if p2 is not None else p1},
        )

    def test_token_is_only_stored_hashed(self):
        invitation, token = self._invite()
        self.assertEqual(invitation.email, "ayse@example.test")
        self.assertNotEqual(invitation.token_hash, token)
        self.assertEqual(invitation.token_hash, invitations.hash_token(token))
        self.assertFalse(Invitation.objects.filter(token_hash=token).exists())
        self.assertGreaterEqual(len(token), 40)
        self.assertEqual(invitations.invite_url(token), f"https://soc.example.test/invite/{token}/")

    def test_invite_page_shows_email_role_and_safe_headers(self):
        _, token = self._invite()
        resp = self.client.get(f"/invite/{token}/")
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode()
        self.assertIn("ayse@example.test", body)
        self.assertIn("Analist", body)
        self.assertIn('autocomplete="new-password"', body)
        self.assertEqual(resp["Referrer-Policy"], "same-origin")
        self.assertIn("no-store", resp["Cache-Control"])
        self.assertIn("form-action 'self'", resp["Content-Security-Policy"])
        self.assertIn("noindex", resp["X-Robots-Tag"])

    def test_accepting_creates_the_account_with_the_role(self):
        invitation, token = self._invite()
        resp = self._accept(token)
        self.assertRedirects(resp, "/login/", fetch_redirect_response=False)
        user = get_user_model().objects.get(username="ayse")
        self.assertEqual(user.email, "ayse@example.test")
        self.assertTrue(user.check_password(GOOD_PASSWORD))
        self.assertEqual(rbac.role_of(user), rbac.ANALYST)
        self.assertFalse(user.is_staff)
        invitation.refresh_from_db()
        self.assertIsNotNone(invitation.accepted_at)
        self.assertEqual(invitation.accepted_user, user)
        self.assertTrue(AuditLog.objects.filter(verb="invitation_accepted", target="ayse@example.test").exists())
        # Giriş sayfası karşılar ve kullanıcı adını hazır doldurur; yalnızca bir kez.
        page = self.client.get("/login/").content.decode()
        self.assertIn('id="login-welcome"', page)
        self.assertIn('value="ayse"', page)
        self.assertNotIn('id="login-welcome"', self.client.get("/login/").content.decode())
        # Yeni hesapla panele girilebilir.
        self.client.post("/login/", {"username": "ayse", "password": GOOD_PASSWORD})
        self.assertEqual(self.client.get("/panel/").status_code, 200)

    def test_administrator_invite_gets_admin_access(self):
        _, token = self._invite(role=rbac.ADMINISTRATOR, email="yonetici@example.test")
        self._accept(token, username="yonetici")
        user = get_user_model().objects.get(username="yonetici")
        self.assertTrue(user.is_staff)
        self.assertTrue(user.has_perm("core.add_invitation"))

    def test_link_works_only_once(self):
        _, token = self._invite()
        self._accept(token)
        resp = self._accept(token, username="baskasi")
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(get_user_model().objects.filter(username="baskasi").exists())

    def test_bad_expired_and_revoked_links_look_the_same(self):
        inv_expired, expired = self._invite(email="eski@example.test")
        Invitation.objects.filter(pk=inv_expired.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
        inv_revoked, revoked = self._invite(email="iptal@example.test")
        self.assertTrue(invitations.revoke(inv_revoked))
        bodies = set()
        for token in (expired, revoked, "yok-boyle-bir-belirtec", "x" * 300):
            resp = self.client.get(f"/invite/{token}/")
            self.assertEqual(resp.status_code, 404, token[:20])
            self.assertEqual(resp["Referrer-Policy"], "same-origin")
            body = resp.content.decode()
            self.assertIn("Bu davet kullanılamıyor", body)
            self.assertNotIn("@example.test", body)
            bodies.add(body[body.index("<main>"):body.index("</main>")])
        self.assertEqual(len(bodies), 1)

    def test_password_rules_are_enforced(self):
        _, token = self._invite()
        cases = [
            ("kisa1!", "kisa1!"),                    # 12 karakterden kısa
            ("123456789012345", "123456789012345"),  # yalnızca rakam
            ("ayse@example.test", "ayse@example.test"),  # e-postaya benziyor
            (GOOD_PASSWORD, GOOD_PASSWORD + "x"),    # tekrar farklı
        ]
        for p1, p2 in cases:
            resp = self._accept(token, p1=p1, p2=p2)
            self.assertEqual(resp.status_code, 200, p1)
            self.assertIn('id="invite-error"', resp.content.decode())
        self.assertFalse(get_user_model().objects.filter(username="ayse").exists())

    def test_username_must_be_free(self):
        make_operator("ayse")
        _, token = self._invite()
        resp = self._accept(token, username="AYSE")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Bu kullanıcı adı alınmış.", resp.content.decode())

    def test_cannot_invite_existing_account_or_twice(self):
        make_operator("mevcut", email="mevcut@example.test")
        with self.assertRaises(invitations.InvitationError):
            invitations.create("MEVCUT@example.test", rbac.VIEWER)
        self._invite(email="yeni@example.test")
        with self.assertRaises(invitations.InvitationError):
            invitations.create("yeni@example.test", rbac.VIEWER)
        with self.assertRaises(invitations.InvitationError):
            invitations.create("baska@example.test", "Superuser")

    @override_settings(
        EMAIL_HOST="smtp.example.test",
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    )
    def test_invitation_email_carries_the_link(self):
        invitation, token = self._invite()
        self.assertTrue(invitations.send(invitation, token))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["ayse@example.test"])
        self.assertIn(invitations.invite_url(token), mail.outbox[0].body)

    def test_email_is_skipped_without_a_mail_server(self):
        invitation, token = self._invite()
        self.assertFalse(invitations.send(invitation, token))
        self.assertEqual(len(mail.outbox), 0)


@override_settings(EMAIL_HOST="", PANEL_BASE_URL="https://soc.example.test")
class InvitationAdminTests(TestCase):
    def test_administrator_creates_an_invitation_and_sees_the_link_once(self):
        admin_user = make_operator("yonetici", password="x", roles=[rbac.ADMINISTRATOR], is_staff=True)
        self.client.force_login(admin_user)
        resp = self.client.post(
            "/admin/core/invitation/add/", {"email": "ali@example.test", "role": rbac.RESPONDER}, follow=True
        )
        self.assertEqual(resp.status_code, 200)
        invitation = Invitation.objects.get(email="ali@example.test")
        self.assertEqual(invitation.role, rbac.RESPONDER)
        self.assertEqual(invitation.created_by, admin_user)
        shown = [str(m) for m in resp.context["messages"]]
        self.assertTrue(any("https://soc.example.test/invite/" in m for m in shown), shown)
        self.assertTrue(AuditLog.objects.filter(verb="invitation_created", target="ali@example.test").exists())
        # Detay sayfası bağlantıyı bir daha göstermez (belirteç saklanmıyor).
        detail = self.client.get(f"/admin/core/invitation/{invitation.pk}/change/").content.decode()
        self.assertNotIn("/invite/", detail)

    def test_admin_rejects_existing_email(self):
        admin_user = make_operator("yonetici", password="x", roles=[rbac.ADMINISTRATOR], is_staff=True)
        make_operator("ali", email="ali@example.test")
        self.client.force_login(admin_user)
        resp = self.client.post("/admin/core/invitation/add/", {"email": "ali@example.test", "role": rbac.VIEWER})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "zaten bir hesap var")
        self.assertFalse(Invitation.objects.exists())

    def test_revoke_action(self):
        admin_user = make_operator("yonetici", password="x", roles=[rbac.ADMINISTRATOR], is_staff=True)
        invitation, token = invitations.create("ali@example.test", rbac.VIEWER, created_by=admin_user)
        self.client.force_login(admin_user)
        self.client.post("/admin/core/invitation/", {
            "action": "revoke_selected", "_selected_action": [invitation.pk],
        })
        invitation.refresh_from_db()
        self.assertIsNotNone(invitation.revoked_at)
        self.assertEqual(self.client.get(f"/invite/{token}/").status_code, 404)

    def test_only_administrators_hold_invitation_permissions(self):
        for role in (rbac.VIEWER, rbac.ANALYST, rbac.RESPONDER, rbac.SECURITY_ENGINEER):
            user = make_operator(f"u-{role}".replace(" ", "-"), roles=[role])
            self.assertFalse(user.has_perm("core.add_invitation"), role)
        admin_user = make_operator("yonetici", roles=[rbac.ADMINISTRATOR])
        for perm in ("core.add_invitation", "core.view_invitation", "core.change_invitation"):
            self.assertTrue(admin_user.has_perm(perm), perm)
        self.assertFalse(admin_user.has_perm("core.delete_invitation"))


@override_settings(EMAIL_HOST="", PANEL_BASE_URL="https://soc.example.test")
class InviteCommandTests(TestCase):
    def test_create_list_and_revoke(self):
        out = StringIO()
        call_command("invite", "veli@example.test", "engineer", "--hours", "24", stdout=out)
        text = out.getvalue()
        self.assertIn("https://soc.example.test/invite/", text)
        self.assertIn("Güvenlik mühendisi", text)
        invitation = Invitation.objects.get(email="veli@example.test")
        self.assertEqual(invitation.role, rbac.SECURITY_ENGINEER)
        self.assertAlmostEqual(
            (invitation.expires_at - invitation.created_at).total_seconds(), 24 * 3600, delta=5
        )
        out = StringIO()
        call_command("invite", "--list", stdout=out)
        self.assertIn("veli@example.test", out.getvalue())
        self.assertIn("pending", out.getvalue())
        call_command("invite", "--revoke", "VELI@example.test", stdout=StringIO())
        invitation.refresh_from_db()
        self.assertIsNotNone(invitation.revoked_at)

    def test_bad_input(self):
        with self.assertRaises(CommandError):
            call_command("invite", "x@example.test", "root", stdout=StringIO())
        with self.assertRaises(CommandError):
            call_command("invite", "x@example.test", "viewer", "--hours", "0", stdout=StringIO())
        with self.assertRaises(CommandError):
            call_command("invite", "--revoke", "yok@example.test", stdout=StringIO())
