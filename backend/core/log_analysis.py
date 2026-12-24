"""Zeek Log Analizi: panelden yüklenen bir conn.log (+ isteğe bağlı ssh.log) dosyasını,
sensörün CANLI kullandığı AYNI kural mantığıyla analiz eder (bkz. core/views_panel.py:
log_analyzer_view). SALT-OKUNUR bir özelliktir: hiçbir Incident/Event yazmaz, yalnızca
"bu trafik canlıda ne tetiklerdi" raporu döner.

Neden kopya değil de kütüphane: sensor/zeek_reader.py, sensor/features.py, sensor/rules.py
docker-compose.yml'de backend container'ına SALT-OKUNUR mount edilir (bkz. sensor/_lib
bağlama noktası), böylece TEK kaynak kalır — kopyalansaydı ikisi zamanla birbirinden
sapabilirdi (train/serve skew'in bir panel sürümü). sensor/ kendi başına bir Python paketi
değil, düz script dizinidir (üst düzey import'lar, `from features import ...` gibi); bu
yüzden burada sys.path'e eklenir, normal paket importu gibi davranılmaz.

ML modelleri (TreeModel/LstmModel/AutoencoderModel) bilinçli olarak KAPSAM DIŞI: bu, kural
tabanlı tespitin aynısını (sensörün varsayılan, modelsiz modu) görmek için küçük bir ilk
adımdır; --model/--autoencoder/--lstm sensörün CLI'sinde zaten var, panelde değil.
"""

import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

# sensor/ içeriği Docker'da buraya salt-okunur bağlanır (bkz. docker-compose.yml: backend
# servisi). Docker dışında (örn. `python manage.py test --settings=config.settings_test`,
# bkz. settings_test.py'nin kendi amacı) bu bağlama noktası yoktur; onun yerine depodaki
# gerçek konumuna (backend/'in kardeşi olan sensor/) bakılır — İKİSİ DE AYNI dosyaları
# gösterir, kopya değildir. Hiçbiri yoksa import başarısız olur ve analyze() kullanıcıya
# anlaşılır bir hata döner — sessizce yanlış sonuç üretmez.
SENSOR_LIB_PATH = "/app/sensor_lib"
_REPO_SENSOR_PATH = str(Path(__file__).resolve().parent.parent.parent / "sensor")
for _candidate in (SENSOR_LIB_PATH, _REPO_SENSOR_PATH):
    if os.path.isdir(_candidate) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)
        break

# Lab log dosyası için fazlasıyla yeterli; büyük yüklemeleri (yanlışlıkla ya da kötü niyetle)
# ayrıştırma/bellek maliyeti doğurmadan baştan reddeder.
MAX_UPLOAD_BYTES = 5 * 1024 * 1024


class LogAnalysisError(Exception):
    """Kullanıcıya olduğu gibi gösterilebilir hata (eksik/bozuk dosya, biçim hatası vb.)."""


def _write_temp(uploaded_file):
    """Django UploadedFile'ı geçici bir dosyaya yazar (zeek_reader.read_log bir YOL bekler,
    dosya nesnesi değil)."""
    fd, path = tempfile.mkstemp(suffix=".log")
    try:
        with os.fdopen(fd, "wb") as fh:
            for chunk in uploaded_file.chunks():
                fh.write(chunk)
    except Exception:
        os.unlink(path)
        raise
    return path


def analyze(conn_log_file, ssh_log_file=None):
    """conn_log_file / ssh_log_file: Django UploadedFile (ssh_log_file isteğe bağlı).

    Döner: {"window_seconds", "windows_examined", "detections": [...]}
    detections (en yeni önce): [{"window_start" (ISO 8601), "source_ip", "attack_type",
        "risk_level", "risk_score", "reasons": [...], "target_host"}, ...]

    Hiçbir veritabanı yazısı yapmaz. Geçersiz/eksik/bozuk girdi LogAnalysisError fırlatır.
    """
    try:
        import features
        import rules
        import zeek_reader
    except ImportError as exc:
        raise LogAnalysisError(
            _("Sensör kütüphanesi bulunamadı (sensor/ bu ortamda salt-okunur bağlanmamış "
              "olabilir — bkz. docker-compose.yml).")
        ) from exc

    if conn_log_file is None:
        raise LogAnalysisError(_("conn.log dosyası gerekli."))
    if conn_log_file.size > MAX_UPLOAD_BYTES:
        raise LogAnalysisError(
            _("conn.log çok büyük (en fazla %(mb)s MB).") % {"mb": MAX_UPLOAD_BYTES // (1024 * 1024)})
    if ssh_log_file is not None and ssh_log_file.size > MAX_UPLOAD_BYTES:
        raise LogAnalysisError(
            _("ssh.log çok büyük (en fazla %(mb)s MB).") % {"mb": MAX_UPLOAD_BYTES // (1024 * 1024)})

    window = features.WINDOW_SECONDS
    conn_path = _write_temp(conn_log_file)
    ssh_path = _write_temp(ssh_log_file) if ssh_log_file is not None else None
    try:
        try:
            records = list(zeek_reader.read_log(conn_path))
        except (ValueError, OSError) as exc:
            raise LogAnalysisError(_("conn.log okunamadı: %(err)s") % {"err": exc}) from exc
        if not records:
            raise LogAnalysisError(_("conn.log boş ya da hiç bağlantı kaydı içermiyor."))

        ssh_records = []
        if ssh_path is not None:
            try:
                ssh_records = list(zeek_reader.read_log(ssh_path))
            except (ValueError, OSError) as exc:
                raise LogAnalysisError(_("ssh.log okunamadı: %(err)s") % {"err": exc}) from exc

        rows = features.extract(records, window=window, ssh_records=ssh_records)
        found = rules.detect(rows, window=window)
    finally:
        os.unlink(conn_path)
        if ssh_path is not None:
            os.unlink(ssh_path)

    detections = [
        {
            "window_start": datetime.fromtimestamp(det.window_start, tz=timezone.utc).isoformat(),
            "source_ip": det.src_ip,
            "attack_type": det.attack_type,
            "risk_level": det.level,
            "risk_score": round(det.risk_score, 4),
            "reasons": [localize_reason(r) for r in det.reasons],
            "target_host": det.row.get("top_dst_host"),
        }
        for det in sorted(found, key=lambda d: d.window_start, reverse=True)
    ]
    starts = [row["window_start"] for row in rows]
    return {
        "window_seconds": window,
        "windows_examined": len(rows),
        "first_window": min(starts) if starts else None,
        "last_window": max(starts) if starts else None,
        "detections": detections,
    }


# ---- Kural nedenlerinin arayüz diline çevrilmesi -----------------------------------------------
# Nedenler sensör tarafında (sensor/rules.py) Türkçe üretilir; sensör Django'ya bağlı değildir.
# Panelde yalnızca kurallar çalıştığından (ML kapsam dışı) beş kalıp vardır; tanınmayan bir neden
# olduğu gibi kalır.
_REASON_PATTERNS = [
    (re.compile(r"^(\d+) bağlantıyla (\d+) farklı porta dokundu$"),
     gettext_lazy("%(conns)s bağlantıyla %(ports)s farklı porta dokundu"), ("conns", "ports")),
    (re.compile(r"^bağlantıların %(\d+)'i başarısız$"),
     gettext_lazy("bağlantıların %%%(pct)s'i başarısız"), ("pct",)),
    (re.compile(r"^(.+) \((\d+)\) servisine (\d+) bağlantı \(bağlantıların %(\d+)'i aynı porta\)$"),
     gettext_lazy("%(service)s (%(port)s) servisine %(conns)s bağlantı (bağlantıların %%%(pct)s'i aynı porta)"),
     ("service", "port", "conns", "pct")),
    (re.compile(r"^(\d+) başarısız SSH parola denemesi \(Zeek ssh\.log\), (\d+) bağlantıda$"),
     gettext_lazy("%(failed)s başarısız SSH parola denemesi (Zeek ssh.log), %(conns)s bağlantıda"), ("failed", "conns")),
    (re.compile(r"^(\d+)\. tetiklenen pencere \(\+([\d.]+)\)$"),
     gettext_lazy("%(n)s. tetiklenen pencere (+%(bonus)s)"), ("n", "bonus")),
]


def localize_reason(reason):
    for pattern, template, names in _REASON_PATTERNS:
        m = pattern.match(reason)
        if m:
            return str(template) % dict(zip(names, m.groups()))
    return reason


# ---- Örnek kayıtlar: laboratuvarda gerçekten koşturulmuş saldırıların Zeek çıktıları ---------------
# core/sample_logs/<id>/ altında conn.log, ssh.log ve lab'in koşu günlüğü runs.jsonl (lab/run_scenario,
# her senaryonun etiketi, kaynak IP'si, başlangıç/bitişi). runs.jsonl "gerçekte ne yapıldı"yı verir;
# böylece rapor, kuralların bulduğunu laboratuvarda yapılanla yan yana gösterebilir.
SAMPLE_DIR = Path(__file__).resolve().parent / "sample_logs"
SAMPLES = {
    "lab-2026-11-17": (
        gettext_lazy("17 Kasım lab koşusu"),
        gettext_lazy("Port taraması, SSH kaba kuvvet ve normal trafik"),
    ),
    "lab-2026-12-24": (
        gettext_lazy("24 Aralık SSH saldırısı"),
        gettext_lazy("Ana sayfadaki gerçek saldırının kayıtları"),
    ),
}


def sample_list():
    return [{"id": key, "title": str(title), "description": str(desc)} for key, (title, desc) in SAMPLES.items()]


def _lab_runs(directory, first, last, window):
    path = directory / "runs.jsonl"
    if not path.exists() or first is None:
        return []
    runs = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            run = json.loads(line)
        except json.JSONDecodeError:
            continue
        # Yalnızca kaydın kapsadığı zaman aralığındaki koşular (runs.jsonl birikimlidir).
        if run["end"] >= first - window and run["start"] <= last + window:
            runs.append(run)
    return runs


def compare_with_lab(result, runs):
    """Laboratuvarda yapılan her koşu için kuralların ne bulduğu. Saldırı koşusu: aynı kaynaktan, aynı
    türde ve koşu süresine denk gelen bir pencere tetiklendiyse "tespit edildi". Normal koşu: o kaynaktan
    hiçbir pencere tetiklenmediyse "yanlış alarm yok"."""
    window = result["window_seconds"]
    detections = [
        dict(d, _ts=datetime.fromisoformat(d["window_start"]).timestamp()) for d in result["detections"]
    ]
    rows = []
    for run in runs:
        during = [d for d in detections
                  if d["source_ip"] == run["src_ip"] and run["start"] - window <= d["_ts"] <= run["end"] + window]
        if run["label"] == "normal":
            hits = during
            ok = not hits
        else:
            hits = [d for d in during if d["attack_type"] == run["label"]]
            ok = bool(hits)
        rows.append({
            "label": run["label"],
            "scenario": run.get("scenario", ""),
            "source_ip": run["src_ip"],
            "target_ip": run.get("dst_ip", ""),
            "start": datetime.fromtimestamp(run["start"], tz=timezone.utc).isoformat(),
            "duration_seconds": round(run["end"] - run["start"]),
            "windows": len(hits),
            "ok": ok,
        })
    return rows


def analyze_sample(sample_id):
    if sample_id not in SAMPLES:
        raise LogAnalysisError(_("Bilinmeyen örnek kayıt."))
    directory = SAMPLE_DIR / sample_id
    conn = SimpleUploadedFile("conn.log", (directory / "conn.log").read_bytes())
    ssh_path = directory / "ssh.log"
    ssh = SimpleUploadedFile("ssh.log", ssh_path.read_bytes()) if ssh_path.exists() else None
    result = analyze(conn, ssh)
    title, desc = SAMPLES[sample_id]
    result["sample"] = {"id": sample_id, "title": str(title), "description": str(desc)}
    runs = _lab_runs(directory, result["first_window"], result["last_window"], result["window_seconds"])
    result["lab_runs"] = compare_with_lab(result, runs)
    return result
