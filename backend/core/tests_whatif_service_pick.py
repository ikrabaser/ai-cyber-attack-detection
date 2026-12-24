"""Senaryo formunda port, seçilen cihazın kayıtlı servislerinden gelir; sonuç cümleleri arayüz
diline çevrilir."""

from django.test import TestCase
from django.utils import translation

from core import whatif
from core.models import Dependency, Device, DeviceService
from core.testing import make_operator


class TopologyServicesTests(TestCase):
    def test_devices_carry_their_services_sorted_by_port(self):
        dev = Device.objects.create(name="DB-01", ip_address="10.20.3.10")
        DeviceService.objects.create(device=dev, port=5432, protocol="tcp", name="postgres")
        DeviceService.objects.create(device=dev, port=22, protocol="tcp", name="ssh")
        api = Device.objects.create(name="API-01", ip_address="10.20.2.10")
        Dependency.objects.create(source_device=api, target_device=dev, target_port=5432, protocol="tcp")
        Device.objects.create(name="WS-01", ip_address="10.20.10.21")
        self.client.force_login(make_operator("ops"))
        devices = {d["name"]: d for d in self.client.get("/panel/api/topology/").json()["devices"]}
        self.assertEqual(devices["DB-01"]["services"], [
            {"port": 22, "protocol": "tcp", "name": "ssh", "dependents": 0},
            {"port": 5432, "protocol": "tcp", "name": "postgres", "dependents": 1},
        ])
        self.assertEqual(devices["WS-01"]["services"], [])

    def test_panel_has_service_picker(self):
        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="wf-service"', html)
        self.assertIn("close_port: ['device', 'service']", html)
        self.assertIn("wfFillServices", html)


class WhatIfNoteTranslationTests(TestCase):
    def test_notes_follow_the_active_language(self):
        Device.objects.create(name="WS-01", ip_address="10.20.10.21")
        with translation.override("tr"):
            self.assertEqual(whatif.close_port("WS-01", 5432)["verdict"]["note"],
                             "Bilinen hiçbir cihaz bu porta bağımlı görünmüyor.")
        with translation.override("en"):
            result = whatif.close_port("WS-01", 5432)
            self.assertEqual(result["verdict"]["note"], "No known device appears to depend on this port.")
            self.assertIn("default DENY", result["security_benefit"]["note"])
            self.assertEqual(whatif.close_port("YOK-01", 22)["error"], "device not found: YOK-01")
