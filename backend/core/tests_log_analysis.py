from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase

from . import log_analysis
from .models import Event, Incident

User = get_user_model()
URL = "/panel/api/log-analyzer/"

CONN_HEADER = (
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "duration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\t"
    "history\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\t"
    "string\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\n"
)


def _conn_row(ts, src="203.0.113.9", src_port=40000, dst="198.51.100.5", dst_port=22,
              state="S0", duration=0.01):
    return (f"{ts:.6f}\tC{dst_port:05d}\t{src}\t{src_port}\t{dst}\t{dst_port}\ttcp\t-\t"
            f"{duration}\t0\t0\t{state}\t-\t-\t0\t-\t1\t40\t0\t0\t(empty)\n")


def port_scan_log():
    """Tek kaynaktan, tek pencerede (10 sn), 15 farklı porta FAILED (S0) bağlantı — port_scan
    kuralını tetikler (bkz. sensor/rules.py: SCAN_MIN_PORTS=10)."""
    base = 1700000000.0
    lines = CONN_HEADER + "".join(
        _conn_row(base + i * 0.1, dst_port=1000 + i) for i in range(15)
    )
    return lines


def benign_log():
    """Tek, başarılı (SF) bağlantı — hiçbir kuralı tetiklemez."""
    return CONN_HEADER + _conn_row(1700000000.0, state="SF", duration=0.5)


def _upload(content, name="conn.log"):
    return SimpleUploadedFile(name, content.encode("utf-8"), content_type="text/plain")


class AnalyzeFunctionTests(TestCase):
    def test_port_scan_traffic_is_detected(self):
        result = log_analysis.analyze(_upload(port_scan_log()))
        self.assertEqual(result["window_seconds"], 10)
        self.assertEqual(len(result["detections"]), 1)
        det = result["detections"][0]
        self.assertEqual(det["source_ip"], "203.0.113.9")
        self.assertEqual(det["attack_type"], "port_scan")
        self.assertIn(det["risk_level"], ("medium", "high"))
        self.assertTrue(det["reasons"])

    def test_benign_traffic_produces_no_detections(self):
        result = log_analysis.analyze(_upload(benign_log()))
        self.assertEqual(result["windows_examined"], 1)
        self.assertEqual(result["detections"], [])

    def test_empty_file_is_rejected(self):
        with self.assertRaisesRegex(log_analysis.LogAnalysisError, "boş"):
            log_analysis.analyze(_upload(CONN_HEADER))  # başlık var, veri satırı yok

    def test_missing_conn_log_is_rejected(self):
        with self.assertRaisesRegex(log_analysis.LogAnalysisError, "gerekli"):
            log_analysis.analyze(None)

    def test_malformed_log_is_rejected_with_a_clear_message(self):
        bad = "bu bir zeek log dosyası değil\n"
        with self.assertRaisesRegex(log_analysis.LogAnalysisError, "okunamadı"):
            log_analysis.analyze(_upload(bad))

    def test_oversized_conn_log_is_rejected(self):
        huge = SimpleUploadedFile(
            "conn.log", b"x" * (log_analysis.MAX_UPLOAD_BYTES + 1), content_type="text/plain",
        )
        with self.assertRaisesRegex(log_analysis.LogAnalysisError, "çok büyük"):
            log_analysis.analyze(huge)

    def test_ssh_log_is_optional_and_used_when_given(self):
        # ssh.log olmadan da, boş ssh.log ile de aynı sonuç: iki kodun yolunu da çalıştırır.
        result = log_analysis.analyze(_upload(benign_log()), _upload(CONN_HEADER, name="ssh.log"))
        self.assertEqual(result["detections"], [])

    def test_analysis_never_writes_to_the_database(self):
        before_events, before_incidents = Event.objects.count(), Incident.objects.count()
        log_analysis.analyze(_upload(port_scan_log()))
        self.assertEqual(Event.objects.count(), before_events)
        self.assertEqual(Incident.objects.count(), before_incidents)


class LogAnalyzerViewAuthTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.plain = User.objects.create_user("user", password="x")

    def test_anonymous_and_non_staff_get_403_json(self):
        resp = self.client.post(URL, {"conn_log": _upload(benign_log())})
        self.assertEqual(resp.status_code, 403)
        self.client.force_login(self.plain)
        resp = self.client.post(URL, {"conn_log": _upload(benign_log())})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp["Content-Type"], "application/json")

    def test_get_is_rejected(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(URL).status_code, 405)


class LogAnalyzerViewContentTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_valid_upload_returns_the_analysis(self):
        resp = self.client.post(URL, {"conn_log": _upload(port_scan_log())})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Cache-Control"], "no-store")
        body = resp.json()
        self.assertEqual(len(body["detections"]), 1)
        self.assertEqual(body["detections"][0]["attack_type"], "port_scan")

    def test_missing_conn_log_returns_400(self):
        resp = self.client.post(URL, {})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.json())

    def test_malformed_upload_returns_400_not_500(self):
        resp = self.client.post(URL, {"conn_log": _upload("bozuk veri\n")})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.json())
