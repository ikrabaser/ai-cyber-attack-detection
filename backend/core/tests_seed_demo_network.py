"""seed_demo_network: örnek şirket ağı, senaryo simülatörü için."""

from io import StringIO

from django.core.management import call_command
from django.test import TestCase

from core import whatif
from core.management.commands.seed_demo_network import DEPENDENCIES, DEVICES, FINDINGS, FIREWALL_RULES, MARKER
from core.models import Dependency, Device, DeviceService, Finding, FirewallRule


def seed(*args):
    out = StringIO()
    call_command("seed_demo_network", *args, stdout=out)
    return out.getvalue()


class SeedDemoNetworkTests(TestCase):
    def test_seeds_everything_once(self):
        seed()
        self.assertEqual(Device.objects.count(), len(DEVICES))
        self.assertEqual(Finding.objects.count(), len(FINDINGS))
        self.assertEqual(Dependency.objects.count(), len(DEPENDENCIES))
        self.assertEqual(FirewallRule.objects.count(), len(FIREWALL_RULES))
        services = DeviceService.objects.count()
        seed()  # tekrar çalıştırmak kopya üretmez
        self.assertEqual(Device.objects.count(), len(DEVICES))
        self.assertEqual(DeviceService.objects.count(), services)
        self.assertEqual(Dependency.objects.count(), len(DEPENDENCIES))
        self.assertEqual(FirewallRule.objects.count(), len(FIREWALL_RULES))

    def test_clear_removes_only_what_it_added(self):
        mine = Device.objects.create(name="BENIM-SUNUCU", ip_address="10.99.0.5", description="elle")
        rule = FirewallRule.objects.create(name="Benim kuralım", description="elle")
        seed()
        seed("--clear")
        self.assertEqual(list(Device.objects.all()), [mine])
        self.assertEqual(list(FirewallRule.objects.all()), [rule])
        self.assertEqual(Dependency.objects.count(), 0)
        self.assertEqual(Finding.objects.count(), 0)

    def test_does_not_touch_a_manually_added_device_with_the_same_ip(self):
        Device.objects.create(name="lab-hedef", ip_address="10.77.0.10", description="elle eklendi")
        out = seed()
        self.assertIn("atlandı", out)
        self.assertEqual(Device.objects.get(ip_address="10.77.0.10").name, "lab-hedef")
        self.assertFalse(Device.objects.filter(name="LAB-HEDEF-01").exists())

    def test_closing_the_database_port_hits_its_dependents(self):
        seed()
        result = whatif.close_port("DB-01", 5432)
        affected = {row["device"] for row in result["affected_manual"]}
        self.assertEqual(affected, {"API-01", "DB-02", "BACKUP-01"})
        self.assertEqual(result["hard_dependents_count"], 3)
        self.assertNotIn(MARKER, " ".join(row.get("description", "") for row in result["affected_manual"]))

    def test_every_dependency_flow_is_allowed_by_a_rule(self):
        # Değerlendirme beyaz liste: izin kuralı olmayan bağımlılık "zaten engelli" görünürdü.
        seed()
        for dep in Dependency.objects.select_related("source_device", "target_device"):
            action, _ = whatif.effective_action_for_flow(
                dep.source_device.ip_address, dep.target_device.ip_address, dep.target_port, dep.protocol)
            self.assertEqual(action, FirewallRule.Action.ALLOW, str(dep))
