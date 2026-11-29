from django.core.cache import cache
from django.test import TestCase, override_settings

from .models import MaliciousIp
from .threat_intel import is_known_bad_ip


class ThreatIntelTests(TestCase):
    @override_settings(THREAT_INTEL_BAD_IPS=["203.0.113.7", "198.51.100.0/24"])
    def test_exact_match(self):
        self.assertTrue(is_known_bad_ip("203.0.113.7"))

    @override_settings(THREAT_INTEL_BAD_IPS=["203.0.113.7", "198.51.100.0/24"])
    def test_network_match(self):
        self.assertTrue(is_known_bad_ip("198.51.100.9"))

    @override_settings(THREAT_INTEL_BAD_IPS=["203.0.113.7"])
    def test_no_match(self):
        self.assertFalse(is_known_bad_ip("10.0.0.5"))

    @override_settings(THREAT_INTEL_BAD_IPS=[])
    def test_empty_list_never_matches(self):
        self.assertFalse(is_known_bad_ip("203.0.113.7"))

    @override_settings(THREAT_INTEL_BAD_IPS=["203.0.113.7"])
    def test_unparseable_ip_is_not_bad_fail_open(self):
        # protection.is_protected_ip tersine: bu liste bilgilendiricidir, güvenlik kararı
        # etkilemediği için ayrıştırılamayan girdi "kötü değil" sayılır (fail-open).
        self.assertFalse(is_known_bad_ip("not-an-ip"))
        self.assertFalse(is_known_bad_ip(""))

    @override_settings(THREAT_INTEL_BAD_IPS=["not-a-valid-entry", "203.0.113.7"])
    def test_bad_config_entry_is_skipped_not_fatal(self):
        # Yapılandırmada hatalı bir satır olsa bile geçerli olanlar çalışmaya devam eder.
        self.assertTrue(is_known_bad_ip("203.0.113.7"))
        self.assertFalse(is_known_bad_ip("10.0.0.1"))


@override_settings(THREAT_INTEL_BAD_IPS=[])
class MaliciousIpDatabaseTests(TestCase):
    """abuse.ch Feodo Tracker'dan (canlı besleme, bkz. threat_feeds.py) dolan MaliciousIp tablosu,
    elle girilen statik listenin yanında, ikinci bir kaynak olarak kontrol edilir."""

    def setUp(self):
        cache.clear()  # IP kümesi önbelleklenir (bkz. threat_intel.py); testler arasında sızmasın

    def test_ip_from_malicious_ip_table_is_known_bad(self):
        MaliciousIp.objects.create(ip_address="50.16.16.211", malware="QakBot")
        self.assertTrue(is_known_bad_ip("50.16.16.211"))

    def test_ip_not_in_either_source_is_not_bad(self):
        MaliciousIp.objects.create(ip_address="50.16.16.211", malware="QakBot")
        self.assertFalse(is_known_bad_ip("10.0.0.1"))

    @override_settings(THREAT_INTEL_BAD_IPS=["203.0.113.7"])
    def test_static_list_still_works_alongside_the_table(self):
        MaliciousIp.objects.create(ip_address="50.16.16.211", malware="QakBot")
        self.assertTrue(is_known_bad_ip("203.0.113.7"))
        self.assertTrue(is_known_bad_ip("50.16.16.211"))

    def test_repeated_calls_cost_one_query_not_n(self):
        # Bir incident listesi N satır döndürürken is_known_bad_ip N kez çağrılır; önbellek
        # olmadan bu N sorguya katlanırdı (bkz. tests_action_card.py'deki sorgu sayısı testi).
        MaliciousIp.objects.create(ip_address="50.16.16.211", malware="QakBot")
        with self.assertNumQueries(1):
            for _ in range(5):
                is_known_bad_ip("50.16.16.211")
                is_known_bad_ip("10.0.0.1")

    def test_refresh_invalidates_the_cache_immediately(self):
        from unittest.mock import patch

        from . import threat_feeds

        self.assertFalse(is_known_bad_ip("50.16.16.211"))  # önbelleği boş kümeyle doldurur
        with patch("core.threat_feeds._get", return_value=(
            '"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
            '"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"\n'
        )):
            threat_feeds.refresh_malicious_ips()
        # TTL dolmadan, hemen: refresh_malicious_ips önbelleği sildiği için eski boş küme kalmaz.
        self.assertTrue(is_known_bad_ip("50.16.16.211"))
