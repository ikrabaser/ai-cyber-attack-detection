from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import Client, TestCase

from .testing import make_operator


class WorkspaceLoginTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()

        cls.staff = make_operator("test_operator", password="TestPassword123!")

        cls.viewer = User.objects.create_user(
            username="test_viewer",
            password="TestPassword123!",
        )

    def test_login_page(self):
        response = self.client.get("/login/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Content-Security-Policy", response)
        self.assertIn("no-store", response["Cache-Control"])

    def test_staff_can_login(self):
        response = self.client.post("/login/", {
            "username": "test_operator",
            "password": "TestPassword123!",
        })

        self.assertRedirects(
            response,
            "/panel/",
            fetch_redirect_response=False,
        )
        self.assertEqual(
            self.client.session["_auth_user_id"], str(self.staff.pk)
        )

    def test_non_staff_cannot_login(self):
        response = self.client.post("/login/", {
            "username": "test_viewer",
            "password": "TestPassword123!",
        })

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_invalid_password(self):
        response = self.client.post("/login/", {
            "username": "test_operator",
            "password": "wrong",
        })

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_external_redirect_is_ignored(self):
        response = self.client.post("/login/", {
            "username": "test_operator",
            "password": "TestPassword123!",
            "next": "https://example.com",
        })

        self.assertEqual(response["Location"], "/panel/")

    def test_panel_redirect(self):
        response = self.client.get("/panel/")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/login/"))

    def test_csrf_required(self):
        client = Client(enforce_csrf_checks=True)
        response = client.post("/login/", {
            "username": "test_operator",
            "password": "TestPassword123!",
        })

        self.assertEqual(response.status_code, 403)

class LoginPageAssetsTests(TestCase):
    """Giriş sayfası dış kaynak kullanmaz; font ve ürün görseli beyaz listeden, kendi sunucumuzdan gelir."""

    def test_assets_are_served_from_the_whitelist_only(self):
        names = [("inter-latin.woff2", "font/woff2"), ("inter-latin-ext.woff2", "font/woff2")] + [
            (f"panel-{view}-{lang}-{theme}.webp", "image/webp")
            for view in ("live", "actions", "models")
            for lang in ("tr", "en")
            for theme in ("light", "dark")
        ]
        for name, ctype in names:
            resp = self.client.get(f"/site/{name}")
            self.assertEqual(resp.status_code, 200, name)
            self.assertEqual(resp["Content-Type"], ctype)
            self.assertEqual(resp["X-Content-Type-Options"], "nosniff")
        for bad in ("INTER-LICENSE.txt", "..%2Fviews_website.py", "panel.html", "yok.webp", "panel-preview-tr-dark.webp"):
            self.assertEqual(self.client.get(f"/site/{bad}").status_code, 404, bad)

    def test_page_loads_nothing_from_other_origins(self):
        resp = self.client.get("/login/")
        csp = resp["Content-Security-Policy"]
        self.assertIn("font-src 'self'", csp)
        self.assertIn("img-src 'self' data:", csp)
        body = resp.content.decode()
        for view in ("live", "actions", "models"):
            self.assertIn(f'src="/site/panel-{view}-tr-dark.webp"', body)
            self.assertIn(f'src="/site/panel-{view}-tr-light.webp"', body)
        self.assertNotIn("fonts.googleapis", body)
        self.assertNotIn("<canvas", body)  # eski animasyonlu sahne kaldırıldı

    def test_panel_tour_has_three_views_and_only_the_first_is_shown(self):
        body = self.client.get("/login/").content.decode()
        self.assertEqual(body.count('class="tour-tab'), 3)
        self.assertEqual(body.count('aria-pressed="true"'), 1)
        self.assertEqual(body.count('class="slide is-active"'), 1)
        self.assertEqual(body.count('class="slide" data-slide'), 2)
        self.assertIn('aria-controls="tour-screen"', body)
        # Kendiliğinden ilerleyen içerik için açık bir duraklat/oynat düğmesi (WCAG 2.2.2).
        self.assertIn('id="tour-play"', body)
        self.assertIn('data-label-pause="Turu duraklat"', body)

    def test_floating_labels_have_real_label_elements(self):
        body = self.client.get("/login/").content.decode()
        self.assertIn('<label for="id_username">', body)
        self.assertIn('<label for="id_password">', body)
        self.assertIn('placeholder=" "', body)


class LoginCarriesPreferencesTests(TestCase):
    """Girişte seçilen dil panele geçer; tema da panelle aynı ayarı kullanır."""

    def test_language_chosen_on_sign_in_page_is_used_by_the_panel(self):
        make_operator("ikra", password="Parola-123456")
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/login/"})
        page = self.client.get("/login/").content.decode()
        self.assertIn('<html lang="en">', page)
        self.assertIn('src="/site/panel-actions-en-dark.webp"', page)
        self.client.post("/login/", {"username": "ikra", "password": "Parola-123456"})
        panel = self.client.get("/panel/").content.decode()
        self.assertIn('lang="en"', panel)

    def test_theme_uses_the_same_storage_key_as_the_panel(self):
        page = self.client.get("/login/").content.decode()
        self.assertIn('localStorage.getItem("soc-theme")', page)
        self.assertIn('localStorage.setItem("soc-theme"', page)
        panel_template = (Path(__file__).resolve().parent / "templates" / "core" / "panel.html").read_text()
        self.assertIn("localStorage.getItem('soc-theme')", panel_template)
