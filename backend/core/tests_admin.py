"""Tehdit istihbaratı modellerinin admin'e kaydedildiğini doğrular: sayfalar açılıyor,
veri görünüyor, ama elle ekleme/silme kapalı (yalnızca otomatik besleme yazar)."""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from .models import EpssScore, KnownExploitedVulnerability, MaliciousIp

User = get_user_model()


class ThreatIntelAdminTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_superuser("yonetici", password="x")
        self.client.force_login(self.admin)
        KnownExploitedVulnerability.objects.create(
            cve_id="CVE-2026-0001", vendor_project="Acme", product="Widget",
            vulnerability_name="Acme Widget RCE", known_ransomware_use=True,
        )
        EpssScore.objects.create(cve_id="CVE-2026-0001", score=0.93, percentile=0.99)
        MaliciousIp.objects.create(ip_address="203.0.113.5", malware="Emotet")

    def test_kev_changelist_loads_and_shows_data(self):
        resp = self.client.get(reverse("admin:core_knownexploitedvulnerability_changelist"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "CVE-2026-0001")

    def test_epss_changelist_loads_and_shows_data(self):
        resp = self.client.get(reverse("admin:core_epssscore_changelist"))
        self.assertEqual(resp.status_code, 200)
        # tr yereli ondalık ayracı olarak virgül kullanır (Django sayı biçimlendirmesi).
        self.assertContains(resp, "0,93")

    def test_malicious_ip_changelist_loads_and_shows_data(self):
        resp = self.client.get(reverse("admin:core_maliciousip_changelist"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "203.0.113.5")

    def test_manual_add_is_disabled_for_all_three(self):
        for model_admin, obj in [
            (KnownExploitedVulnerability, KnownExploitedVulnerability.objects.first()),
            (EpssScore, EpssScore.objects.first()),
            (MaliciousIp, MaliciousIp.objects.first()),
        ]:
            name = model_admin._meta.model_name
            add_resp = self.client.get(f"/admin/core/{name}/add/")
            self.assertEqual(add_resp.status_code, 403, name)
            delete_resp = self.client.get(f"/admin/core/{name}/{obj.pk}/delete/")
            self.assertEqual(delete_resp.status_code, 403, name)
