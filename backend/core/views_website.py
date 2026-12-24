import secrets
from functools import lru_cache
from pathlib import Path

from django.http import Http404, HttpResponse
from django.shortcuts import render
from django.utils.translation import get_language
from django.views.decorators.http import require_safe


@require_safe
def landing(request):
    lang = "tr" if (get_language() or "tr").startswith("tr") else "en"
    nonce = secrets.token_urlsafe(24)

    translations = {
        "platform": ("Platform", "Platform"),
        "architecture": ("Mimari", "Architecture"),
        "signin": ("Panele giriş", "Sign in"),
        "eyebrow": ("Güvenlik operasyon platformu", "Security operations platform"),
        "title": ("Tehditleri görün. Kontrolü elinizde tutun.", "See threats. Stay in control."),
        "description": (
            "Ağ trafiğini izleyin, güvenlik olaylarını analiz edin ve riskleri tek bir çalışma alanından yönetin.",
            "Monitor network traffic, investigate incidents and manage risks from one security workspace."
        ),
        "explore": ("Platformu keşfet", "Explore platform"),
        "preview": ("Örnek panel görünümü", "Illustrative workspace"),
        "overview": ("Genel bakış", "Overview"),
        "incidents": ("Güvenlik olayları", "Incidents"),
        "assets": ("Varlıklar", "Assets"),
        "response": ("Müdahale", "Response"),
        "activity": ("Tehdit aktivitesi", "Threat activity"),
        "total": ("Toplam olay", "Total events"),
        "critical": ("Kritik olay", "Critical events"),
        "pending": ("Bekleyen eylem", "Pending actions"),
        "capabilities": ("Tek platform. Bütüncül güvenlik.", "One platform. Unified security."),
        "detect": ("Tehdit tespiti", "Threat detection"),
        "detect_desc": ("Makine öğrenmesi ile ağ trafiği analizi.", "Network traffic analysis with machine learning."),
        "analyze": ("AI destekli analiz", "AI-assisted investigation"),
        "analyze_desc": ("Güvenlik olaylarını ve kanıtlarını inceleyin.", "Investigate security incidents and evidence."),
        "respond": ("Kontrollü müdahale", "Controlled response"),
        "respond_desc": ("İnsan onaylı ve geri alınabilir müdahale.", "Human-approved and reversible response."),
        "architecture_title": ("Tespitten müdahaleye.", "From detection to response."),
        "theme": ("Temayı değiştir", "Change theme"),
        "language": ("Dil", "Language"),
    }

    copy = {
        key: value[0 if lang == "tr" else 1]
        for key, value in translations.items()
    }

    response = render(request, "website/index.html", {
        "copy": copy,
        "lang": lang,
        "nonce": nonce,
    })

    response["Content-Security-Policy"] = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )

    return response

# Herkese açık site sayfalarının (giriş, karşılama) kendi dosyaları. Dış CDN yok (CSP buna izin
# vermez): fontlar ve ürün görseli depodan, beyaz listedeki adlarla servis edilir. Ürün görseli,
# yalnızca dokümantasyon IP aralıkları (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) içeren
# yapay verilerle çekilmiş bir panel ekranıdır: giriş öncesi sayfada gerçek ağ bilgisi görünmez.
SITE_ASSETS_DIR = Path(__file__).resolve().parent / "website_assets"
SITE_ASSETS = {
    "inter-latin.woff2": "font/woff2",
    "inter-latin-ext.woff2": "font/woff2",
}
# Giriş sayfasındaki dizüstü turunun görselleri: üç panel görünümü × iki dil × iki tema.
PANEL_TOUR_VIEWS = ("live", "actions", "models")
SITE_ASSETS.update({
    f"panel-{view}-{lang}-{theme}.webp": "image/webp"
    for view in PANEL_TOUR_VIEWS
    for lang in ("tr", "en")
    for theme in ("light", "dark")
})


@lru_cache(maxsize=32)
def _site_asset_bytes(name):
    return (SITE_ASSETS_DIR / name).read_bytes()


@require_safe
def site_asset(request, name):
    content_type = SITE_ASSETS.get(name)
    if content_type is None:
        raise Http404("bilinmeyen dosya")
    try:
        body = _site_asset_bytes(name)
    except OSError:
        raise Http404("dosya bulunamadı")
    response = HttpResponse(body, content_type=content_type)
    response["Cache-Control"] = "public, max-age=604800"
    response["X-Content-Type-Options"] = "nosniff"
    return response
