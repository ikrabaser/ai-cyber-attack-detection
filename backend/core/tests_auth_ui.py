from django.contrib.auth import get_user_model
from django.test import Client, TestCase


class WorkspaceLoginTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()

        cls.staff = User.objects.create_user(
            username="test_operator",
            password="TestPassword123!",
            is_staff=True,
        )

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