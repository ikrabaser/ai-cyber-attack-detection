from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import Device, DeviceService, Finding, KnownExploitedVulnerability

User = get_user_model()
URL = "/panel/api/assets/"


def make_device(name="web-01", ip="10.0.0.10", criticality=Device.Criticality.MEDIUM, **extra):
    return Device.objects.create(name=name, ip_address=ip, criticality=criticality, **extra)


class AssetsViewAuthTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("user", password="x")

    def test_anonymous_and_non_staff_get_403_json(self):
        self.assertEqual(self.client.get(URL).status_code, 403)
        self.client.force_login(self.plain)
        resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp["Content-Type"], "application/json")

    def test_post_is_rejected(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.post(URL).status_code, 405)

    def test_response_is_not_cached(self):
        self.client.force_login(self.staff)
        resp = self.client.get(URL)
        self.assertEqual(resp["Cache-Control"], "no-store")


class AssetsViewContentTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_empty_inventory(self):
        resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(
            body["summary"],
            {
                "device_count": 0,
                "critical_device_count": 0,
                "open_finding_count": 0,
                "kev_open_finding_count": 0,
            },
        )
        self.assertEqual(body["devices"], [])

    def test_devices_carry_criticality_os_and_finding_counts(self):
        critical = make_device(
            name="db-01", ip="10.0.0.20", criticality=Device.Criticality.CRITICAL,
            os_name="Ubuntu", os_version="22.04",
        )
        service = DeviceService.objects.create(device=critical, port=5432, name="postgres", version="14.9")
        KnownExploitedVulnerability.objects.create(cve_id="CVE-2024-0001", product="X")
        Finding.objects.create(service=service, cve_id="CVE-2024-0001", status=Finding.Status.OPEN)
        Finding.objects.create(service=service, cve_id="CVE-2024-9999", status=Finding.Status.OPEN)
        Finding.objects.create(service=service, cve_id="CVE-2024-8888", status=Finding.Status.PATCHED)
        make_device(name="web-01", ip="10.0.0.10")  # kritik değil, bulgusu yok

        body = self.client.get(URL).json()

        self.assertEqual(body["summary"]["device_count"], 2)
        self.assertEqual(body["summary"]["critical_device_count"], 1)
        self.assertEqual(body["summary"]["open_finding_count"], 2)
        self.assertEqual(body["summary"]["kev_open_finding_count"], 1)

        by_name = {d["name"]: d for d in body["devices"]}
        self.assertEqual(
            by_name["db-01"],
            {
                "id": critical.pk,
                "name": "db-01",
                "ip_address": "10.0.0.20",
                "criticality": Device.Criticality.CRITICAL,
                "os_name": "Ubuntu",
                "os_version": "22.04",
                "open_finding_count": 2,
                "kev_open_finding_count": 1,
            },
        )
        self.assertEqual(by_name["web-01"]["open_finding_count"], 0)
        self.assertEqual(by_name["web-01"]["kev_open_finding_count"], 0)

    def test_devices_are_ordered_by_name(self):
        make_device(name="zeta", ip="10.0.0.2")
        make_device(name="alpha", ip="10.0.0.1")
        names = [d["name"] for d in self.client.get(URL).json()["devices"]]
        self.assertEqual(names, ["alpha", "zeta"])
