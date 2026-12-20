"""Canlı tehdit istihbaratı beslemeleri: CISA KEV, FIRST.org EPSS, abuse.ch Feodo Tracker.

Bu modül yalnızca VERİ ÇEKER ve veritabanına yazar; hiçbir karar vermez, hiçbir eylemi
tetiklemez. Canlı alarm yolunda (sensör -> olay -> ajan) bu modüle ya da dış ağa HİÇBİR
çağrı yoktur: tablolar yalnızca `refresh_all()` ile doldurulur (günlük procrastinate görevi,
bkz. `tasks.py`, ya da elle `python manage.py refresh_threat_intel`); ajan ve panel yalnızca
önceden doldurulmuş veritabanını okur (bkz. `agent_tools.lookup_cve`, `threat_intel.is_known_bad_ip`).

Her kaynağın ayrıştırması (parse_*) SAF fonksiyon: ağ çağrısı yok, metin alır veri döndürür;
testler sabit (fixture) metinle çağırır, hiçbir test gerçek ağa çıkmaz. Ağ çağrısı yalnızca
`_get()`'te, tek yerde.

Kaynaklar:
    CISA KEV  https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
              (cisa.gov'un resmi aynısı; cisa.gov'un kendi adresi istemci tarafında 403 Forbidden
              döndürüyor — muhtemelen bot/WAF koruması, requests'in varsayılan User-Agent'ını
              reddediyor. GitHub'daki resmi cisagov/kev-data deposu aynı veriyi günlük yayınlıyor.)
    EPSS      https://api.first.org/data/v1/epss  (yalnızca KEV'deki CVE'ler için, 100'erli gruplar)
    abuse.ch  https://feodotracker.abuse.ch/downloads/ipblocklist.csv  (botnet C2 IP'leri, Feodo Tracker)

Neden yalnızca KEV'in CVE'leri için EPSS çekiliyor, tüm EPSS kataloğu değil: EPSS'in günlük toplu
dökümü ~350.000 CVE içerir ve tüm katalog bu projede kullanılmıyor; FIRST.org'un kendi belgeleri de
tam kopya için API yerine toplu CSV önerir, ama bize yalnızca "aktif istismar edilen" alt kümesi
(KEV) lazım, o da API'nin 100'lük toplu sorgusuna rahatça sığıyor.
"""

import csv
import json
import logging

import requests

from .models import EpssScore, KnownExploitedVulnerability, MaliciousIp

logger = logging.getLogger(__name__)

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
EPSS_BATCH = 100
TIMEOUT = 20

# Bazı kaynaklar (ör. cisa.gov'un kendisi) varsayılan requests User-Agent'ını reddediyor;
# gerçek bir tarayıcıya benzer bir değer göndermek zararsız ve ileride başka bir kaynak
# aynı korumayı uygularsa diye savunmacı bir önlem.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0 Safari/537.36"
)


def _get(url, params=None):
    resp = requests.get(url, params=params, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
    resp.raise_for_status()
    return resp.text


def parse_kev(raw_json):
    """CISA KEV JSON metni -> normalize edilmiş sözlük listesi. Boş/eksik cve_id'li girdiler atlanır."""
    data = json.loads(raw_json)
    out = []
    for v in data.get("vulnerabilities", []):
        cve_id = (v.get("cveID") or "").strip()
        if not cve_id:
            continue
        out.append({
            "cve_id": cve_id,
            "vendor_project": v.get("vendorProject") or "",
            "product": v.get("product") or "",
            "vulnerability_name": v.get("vulnerabilityName") or "",
            "date_added": v.get("dateAdded") or None,
            "due_date": v.get("dueDate") or None,
            "known_ransomware_use": (v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
            "short_description": v.get("shortDescription") or "",
        })
    return out


def parse_epss(raw_json):
    """FIRST.org EPSS API yanıtı -> {cve_id: (skor, yüzdelik, tarih)}. Ayrıştırılamayan satır atlanır."""
    data = json.loads(raw_json)
    out = {}
    for row in data.get("data", []):
        cve_id = (row.get("cve") or "").strip()
        if not cve_id:
            continue
        try:
            out[cve_id] = (float(row["epss"]), float(row["percentile"]), row.get("date") or None)
        except (KeyError, TypeError, ValueError):
            continue
    return out


def parse_feodo_csv(raw_csv):
    """abuse.ch Feodo Tracker CSV metni -> normalize edilmiş sözlük listesi. Dosyanın başındaki
    '#' ile başlayan yorum/başlık bloğu atlanır; gerçek başlık satırı (first_seen_utc,dst_ip,...)
    ondan sonra gelir."""
    lines = [ln for ln in raw_csv.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    out = []
    for row in csv.DictReader(lines):
        ip = (row.get("dst_ip") or "").strip()
        if not ip:
            continue
        first_seen_utc = (row.get("first_seen_utc") or "").strip()
        out.append({
            "ip_address": ip,
            "malware": (row.get("malware") or "").strip(),
            "first_seen": first_seen_utc.split(" ")[0] if first_seen_utc else None,
            "last_online": (row.get("last_online") or "").strip() or None,
        })
    return out


def refresh_kev_and_epss():
    """CISA KEV'i çeker, upsert eder; sonra KEV'deki her CVE için EPSS skorunu 100'erli gruplar
    halinde çeker, upsert eder. (kev_sayısı, epss_sayısı) döner."""
    kev_rows = parse_kev(_get(KEV_URL))
    for row in kev_rows:
        KnownExploitedVulnerability.objects.update_or_create(
            cve_id=row["cve_id"], defaults={k: v for k, v in row.items() if k != "cve_id"},
        )

    cve_ids = [row["cve_id"] for row in kev_rows]
    epss_count = 0
    for i in range(0, len(cve_ids), EPSS_BATCH):
        batch = cve_ids[i:i + EPSS_BATCH]
        scores = parse_epss(_get(EPSS_URL, params={"cve": ",".join(batch)}))
        for cve_id, (score, percentile, score_date) in scores.items():
            EpssScore.objects.update_or_create(
                cve_id=cve_id, defaults={"score": score, "percentile": percentile, "score_date": score_date},
            )
            epss_count += 1
    return len(kev_rows), epss_count


def refresh_malicious_ips():
    """abuse.ch Feodo Tracker'ı çeker, upsert eder. IP sayısını döner.

    `threat_intel.is_known_bad_ip` sorgu sayısını sabit tutmak için IP kümesini önbelleğe alır
    (bkz. orada); burada o önbelleği siliyoruz ki yeni liste bir sonraki çağrıda hemen görünsün,
    günün geri kalanında eski liste yüzünden tutarsızlık olmasın."""
    rows = parse_feodo_csv(_get(FEODO_URL))
    for row in rows:
        MaliciousIp.objects.update_or_create(
            ip_address=row["ip_address"],
            defaults={
                "malware": row["malware"], "first_seen": row["first_seen"], "last_online": row["last_online"],
            },
        )
    from django.core.cache import cache

    from .threat_intel import _MALICIOUS_IP_CACHE_KEY
    cache.delete(_MALICIOUS_IP_CACHE_KEY)
    return len(rows)


def refresh_all():
    """Üç kaynağı da çeker. Biri başarısız olursa diğeri yine de denenir (biri geçici olarak
    kapalıyken diğerleri eski ama güncel kalabilir); toplanan hatalar özet sözlükte döner,
    sessizce yutulmaz — procrastinate görevi veya komut bunu loglar/gösterir."""
    summary = {}
    errors = []
    try:
        summary["kev"], summary["epss"] = refresh_kev_and_epss()
    except Exception as exc:
        logger.exception("CISA KEV / EPSS güncellemesi başarısız")
        errors.append(f"kev/epss: {exc}")
    try:
        summary["malicious_ips"] = refresh_malicious_ips()
    except Exception as exc:
        logger.exception("abuse.ch güncellemesi başarısız")
        errors.append(f"abuse.ch: {exc}")
    if errors:
        summary["errors"] = errors
    return summary


def lookup_cve(cve_id):
    """CISA KEV'de aktif istismar kaydı var mı ve FIRST.org EPSS skoru (varsa); günlük besleme
    (refresh_all), canlı ağ çağrısı yok. KEV'de yoksa None (bu, CVE'nin güvenli olduğu anlamına
    gelmez, yalnızca KEV'de kayıtlı değildir). Hem agent_tools.lookup_cve (CyberGuard aracı) hem
    assets.py (varlık envanteri bulgu zenginleştirme) bunu kullanır — tek kaynak."""
    cve_id = str(cve_id).strip().upper()
    kev = KnownExploitedVulnerability.objects.filter(cve_id=cve_id).first()
    if kev is None:
        return None
    epss = EpssScore.objects.filter(cve_id=cve_id).first()
    return {
        "cve_id": kev.cve_id,
        "vendor_project": kev.vendor_project,
        "product": kev.product,
        "vulnerability_name": kev.vulnerability_name,
        "date_added": kev.date_added.isoformat() if kev.date_added else None,
        "known_ransomware_use": kev.known_ransomware_use,
        "epss_score": epss.score if epss else None,
        "epss_percentile": epss.percentile if epss else None,
    }
