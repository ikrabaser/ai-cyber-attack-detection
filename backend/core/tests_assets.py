from django.db import IntegrityError, transaction
from django.test import TestCase

from . import assets
from .models import Device, DeviceService, Finding, KnownExploitedVulnerability


def make_device(name="web-01", ip="10.0.0.10", criticality=Device.Criticality.MEDIUM, **extra):
    return Device.objects.create(name=name, ip_address=ip, criticality=criticality, **extra)


class DeviceOsFieldsTests(TestCase):
    def test_os_fields_are_optional(self):
        device = make_device()
        self.assertEqual(device.os_name, "")
        self.assertEqual(device.os_version, "")

    def test_os_fields_can_be_set(self):
        device = make_device(os_name="Ubuntu", os_version="22.04")
        device.refresh_from_db()
        self.assertEqual(device.os_name, "Ubuntu")
        self.assertEqual(device.os_version, "22.04")


class DeviceServiceVersionTests(TestCase):
    def test_version_is_optional_and_shown_in_str(self):
        device = make_device()
        bare = DeviceService.objects.create(device=device, port=22, name="ssh")
        self.assertEqual(bare.version, "")

        versioned = DeviceService.objects.create(
            device=device, port=443, name="nginx", version="1.25.3"
        )
        self.assertIn("nginx", str(versioned))


class FindingTests(TestCase):
    def setUp(self):
        self.device = make_device()
        self.service = DeviceService.objects.create(
            device=self.device, port=5432, name="postgres", version="14.9"
        )

    def test_default_status_is_open(self):
        finding = Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")
        self.assertEqual(finding.status, Finding.Status.OPEN)

    def test_cve_id_is_normalized_to_uppercase_on_save(self):
        finding = Finding.objects.create(service=self.service, cve_id=" cve-2024-0001 ")
        self.assertEqual(finding.cve_id, "CVE-2024-0001")

    def test_case_insensitive_duplicate_is_rejected(self):
        Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")
        with self.assertRaises(IntegrityError), transaction.atomic():
            Finding.objects.create(service=self.service, cve_id="cve-2024-0001")

    def test_str_includes_cve_id_and_status(self):
        finding = Finding.objects.create(
            service=self.service, cve_id="CVE-2024-0001", status=Finding.Status.PATCHED
        )
        text = str(finding)
        self.assertIn("CVE-2024-0001", text)
        self.assertIn("patched", text)

    def test_same_cve_twice_on_same_service_is_rejected(self):
        Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")
        with self.assertRaises(IntegrityError), transaction.atomic():
            Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")

    def test_same_cve_on_two_different_services_is_allowed(self):
        other_service = DeviceService.objects.create(device=self.device, port=22, name="ssh")
        Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")
        Finding.objects.create(service=other_service, cve_id="CVE-2024-0001")
        self.assertEqual(Finding.objects.filter(cve_id="CVE-2024-0001").count(), 2)

    def test_deleting_service_deletes_its_findings(self):
        Finding.objects.create(service=self.service, cve_id="CVE-2024-0001")
        self.service.delete()
        self.assertEqual(Finding.objects.count(), 0)


class AssetInventorySummaryTests(TestCase):
    def test_empty_inventory(self):
        self.assertEqual(
            assets.asset_inventory_summary(),
            {
                "device_count": 0,
                "critical_device_count": 0,
                "open_finding_count": 0,
                "kev_open_finding_count": 0,
            },
        )

    def test_counts_devices_criticality_and_open_findings(self):
        normal = make_device(name="web-01", ip="10.0.0.10", criticality=Device.Criticality.MEDIUM)
        critical = make_device(
            name="db-01", ip="10.0.0.20", criticality=Device.Criticality.CRITICAL
        )
        service = DeviceService.objects.create(device=critical, port=5432, name="postgres")
        DeviceService.objects.create(device=normal, port=80, name="http")
        Finding.objects.create(service=service, cve_id="CVE-2024-0001", status=Finding.Status.OPEN)
        Finding.objects.create(
            service=service, cve_id="CVE-2024-0002", status=Finding.Status.PATCHED
        )

        summary = assets.asset_inventory_summary()

        self.assertEqual(summary["device_count"], 2)
        self.assertEqual(summary["critical_device_count"], 1)
        self.assertEqual(summary["open_finding_count"], 1)  # yalnızca açık olan sayılır

    def test_kev_open_finding_count_only_counts_open_and_kev_matched(self):
        device = make_device()
        service = DeviceService.objects.create(device=device, port=443, name="nginx")
        KnownExploitedVulnerability.objects.create(cve_id="CVE-2024-0001", product="X")
        # açık + KEV'de -> sayılır
        Finding.objects.create(service=service, cve_id="CVE-2024-0001", status=Finding.Status.OPEN)
        # giderilmiş + KEV'de -> sayılmaz
        other_service = DeviceService.objects.create(device=device, port=22, name="ssh")
        Finding.objects.create(
            service=other_service, cve_id="CVE-2024-0001", status=Finding.Status.PATCHED
        )
        # açık ama KEV'de değil -> sayılmaz
        Finding.objects.create(service=service, cve_id="CVE-2024-9999", status=Finding.Status.OPEN)

        self.assertEqual(assets.asset_inventory_summary()["kev_open_finding_count"], 1)


class DeviceFindingsTests(TestCase):
    def test_returns_findings_across_all_services_newest_first(self):
        device = make_device()
        ssh = DeviceService.objects.create(device=device, port=22, name="ssh")
        http = DeviceService.objects.create(device=device, port=80, name="http")
        first = Finding.objects.create(service=ssh, cve_id="CVE-2024-0001")
        second = Finding.objects.create(service=http, cve_id="CVE-2024-0002")

        results = list(assets.device_findings(device))

        self.assertEqual([f.pk for f in results], [second.pk, first.pk])

    def test_other_devices_findings_are_excluded(self):
        device = make_device(name="web-01", ip="10.0.0.10")
        other = make_device(name="web-02", ip="10.0.0.11")
        other_service = DeviceService.objects.create(device=other, port=22, name="ssh")
        Finding.objects.create(service=other_service, cve_id="CVE-2024-0001")

        self.assertEqual(list(assets.device_findings(device)), [])
