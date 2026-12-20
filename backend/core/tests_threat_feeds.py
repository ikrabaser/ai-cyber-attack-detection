from unittest.mock import patch

from django.test import TestCase

from . import threat_feeds
from .models import EpssScore, KnownExploitedVulnerability, MaliciousIp

KEV_FIXTURE = """
{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.11.27",
  "count": 2,
  "vulnerabilities": [
    {
      "cveID": "CVE-2026-120705",
      "vendorProject": "OSGeo",
      "product": "GeoServer",
      "vulnerabilityName": "OSGeo GeoServer XML Injection Vulnerability",
      "dateAdded": "2026-11-27",
      "shortDescription": "Allows an unauthenticated attacker to read local files.",
      "requiredAction": "Apply mitigations.",
      "dueDate": "2026-11-30",
      "knownRansomwareCampaignUse": "Unknown",
      "notes": "",
      "cwes": ["CWE-91"]
    },
    {
      "cveID": "CVE-2021-44228",
      "vendorProject": "Apache",
      "product": "Log4j2",
      "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
      "dateAdded": "2021-12-10",
      "shortDescription": "Log4Shell.",
      "requiredAction": "Apply updates.",
      "dueDate": "2021-12-24",
      "knownRansomwareCampaignUse": "Known",
      "notes": "",
      "cwes": ["CWE-502"]
    }
  ]
}
"""

EPSS_FIXTURE = """
{
  "status": "OK",
  "status-code": 200,
  "version": "1.0",
  "access": "public",
  "total": 1,
  "offset": 0,
  "limit": 100,
  "data": [
    {"cve": "CVE-2021-44228", "epss": "0.99999", "percentile": "1.00000", "date": "2026-11-28"}
  ]
}
"""

FEODO_FIXTURE = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)          #
# Last updated: 2026-03-04 14:28:39 UTC                        #
################################################################
#
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2022-06-04 21:24:53","162.243.103.246","8080","offline","2026-03-07","Emotet"
"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"
"""


class ParseKevTests(TestCase):
    def test_parses_every_entry(self):
        rows = threat_feeds.parse_kev(KEV_FIXTURE)
        self.assertEqual([r["cve_id"] for r in rows], ["CVE-2026-120705", "CVE-2021-44228"])

    def test_known_ransomware_use_is_a_bool(self):
        rows = threat_feeds.parse_kev(KEV_FIXTURE)
        by_id = {r["cve_id"]: r for r in rows}
        self.assertFalse(by_id["CVE-2026-120705"]["known_ransomware_use"])
        self.assertTrue(by_id["CVE-2021-44228"]["known_ransomware_use"])

    def test_entry_without_cve_id_is_skipped(self):
        raw = '{"vulnerabilities": [{"vendorProject": "X"}, {"cveID": "CVE-2020-0001"}]}'
        rows = threat_feeds.parse_kev(raw)
        self.assertEqual([r["cve_id"] for r in rows], ["CVE-2020-0001"])


class ParseEpssTests(TestCase):
    def test_parses_score_and_percentile_as_float(self):
        scores = threat_feeds.parse_epss(EPSS_FIXTURE)
        score, percentile, date = scores["CVE-2021-44228"]
        self.assertAlmostEqual(score, 0.99999)
        self.assertAlmostEqual(percentile, 1.0)
        self.assertEqual(date, "2026-11-28")

    def test_row_with_bad_score_is_skipped_not_fatal(self):
        raw = '{"data": [{"cve": "CVE-2020-0001", "epss": "not-a-number", "percentile": "0.5"}]}'
        self.assertEqual(threat_feeds.parse_epss(raw), {})


class ParseFeodoCsvTests(TestCase):
    def test_parses_every_row(self):
        rows = threat_feeds.parse_feodo_csv(FEODO_FIXTURE)
        self.assertEqual([r["ip_address"] for r in rows], ["162.243.103.246", "50.16.16.211"])

    def test_first_seen_is_date_only_not_time(self):
        rows = threat_feeds.parse_feodo_csv(FEODO_FIXTURE)
        self.assertEqual(rows[0]["first_seen"], "2022-06-04")

    def test_malware_family_is_kept(self):
        rows = threat_feeds.parse_feodo_csv(FEODO_FIXTURE)
        self.assertEqual(rows[1]["malware"], "QakBot")

    def test_comment_header_lines_are_not_mistaken_for_data(self):
        rows = threat_feeds.parse_feodo_csv(FEODO_FIXTURE)
        self.assertEqual(len(rows), 2)


class RefreshKevAndEpssTests(TestCase):
    @patch("core.threat_feeds._get")
    def test_upserts_kev_and_matching_epss(self, mock_get):
        mock_get.side_effect = [KEV_FIXTURE, EPSS_FIXTURE]
        kev_count, epss_count = threat_feeds.refresh_kev_and_epss()
        self.assertEqual(kev_count, 2)
        self.assertEqual(epss_count, 1)
        self.assertEqual(KnownExploitedVulnerability.objects.count(), 2)
        log4j = KnownExploitedVulnerability.objects.get(cve_id="CVE-2021-44228")
        self.assertEqual(log4j.product, "Log4j2")
        self.assertTrue(log4j.known_ransomware_use)
        self.assertAlmostEqual(EpssScore.objects.get(cve_id="CVE-2021-44228").score, 0.99999)
        # EPSS yalnızca KEV'deki CVE'ler için sorgulanır: GeoServer için skor yok (fixture'da da yok).
        self.assertFalse(EpssScore.objects.filter(cve_id="CVE-2026-120705").exists())

    @patch("core.threat_feeds._get")
    def test_rerun_updates_existing_rows_instead_of_duplicating(self, mock_get):
        mock_get.side_effect = [KEV_FIXTURE, EPSS_FIXTURE, KEV_FIXTURE, EPSS_FIXTURE]
        threat_feeds.refresh_kev_and_epss()
        threat_feeds.refresh_kev_and_epss()
        self.assertEqual(KnownExploitedVulnerability.objects.count(), 2)
        self.assertEqual(EpssScore.objects.count(), 1)


class RefreshMaliciousIpsTests(TestCase):
    @patch("core.threat_feeds._get")
    def test_upserts_ips(self, mock_get):
        mock_get.return_value = FEODO_FIXTURE
        count = threat_feeds.refresh_malicious_ips()
        self.assertEqual(count, 2)
        self.assertEqual(MaliciousIp.objects.count(), 2)
        self.assertEqual(MaliciousIp.objects.get(ip_address="50.16.16.211").malware, "QakBot")


class RefreshAllTests(TestCase):
    @patch("core.threat_feeds._get")
    def test_one_source_failing_does_not_stop_the_others(self, mock_get):
        def side_effect(url, params=None):
            if url == threat_feeds.FEODO_URL:
                raise ConnectionError("abuse.ch unreachable")
            return {threat_feeds.KEV_URL: KEV_FIXTURE, threat_feeds.EPSS_URL: EPSS_FIXTURE}[url]

        mock_get.side_effect = side_effect
        summary = threat_feeds.refresh_all()
        # KEV/EPSS başarılı: veritabanına yazıldı, özette sayıları var.
        self.assertEqual(summary["kev"], 2)
        self.assertEqual(KnownExploitedVulnerability.objects.count(), 2)
        # abuse.ch başarısız: özete hata olarak düştü, ama istisna dışarı sızmadı ve KEV'i engellemedi.
        self.assertNotIn("malicious_ips", summary)
        self.assertEqual(len(summary["errors"]), 1)
        self.assertIn("abuse.ch", summary["errors"][0])


class LookupCveTests(TestCase):
    def test_cve_in_kev_with_epss_returns_both(self):
        KnownExploitedVulnerability.objects.create(
            cve_id="CVE-2021-44228", vendor_project="Apache", product="Log4j2",
            vulnerability_name="Apache Log4j2 Remote Code Execution Vulnerability",
            date_added="2021-12-10", known_ransomware_use=True,
        )
        EpssScore.objects.create(cve_id="CVE-2021-44228", score=0.99999, percentile=1.0)

        result = threat_feeds.lookup_cve("cve-2021-44228")  # küçük harf de çalışmalı
        self.assertEqual(result["cve_id"], "CVE-2021-44228")
        self.assertTrue(result["known_ransomware_use"])
        self.assertAlmostEqual(result["epss_score"], 0.99999)
        self.assertEqual(result["date_added"], "2021-12-10")

    def test_cve_in_kev_without_epss_yet_returns_none_scores(self):
        KnownExploitedVulnerability.objects.create(cve_id="CVE-2026-120705", product="GeoServer")
        result = threat_feeds.lookup_cve("CVE-2026-120705")
        self.assertIsNone(result["epss_score"])
        self.assertIsNone(result["epss_percentile"])

    def test_cve_not_in_kev_returns_none(self):
        self.assertIsNone(threat_feeds.lookup_cve("CVE-9999-00000"))
