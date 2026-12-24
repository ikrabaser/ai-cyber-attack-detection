import math
import secrets
from functools import lru_cache
from pathlib import Path

from django.conf import settings
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils.translation import get_language
from django.views.decorators.http import require_safe

from .site_pages import asset_version


@require_safe
def landing(request):
    """Tanıtım sayfası. Kapalıysa (SITE_LANDING_ENABLED=false) doğrudan giriş sayfasına yönlenir."""
    if not settings.SITE_LANDING_ENABLED:
        return redirect("workspace-login")

    lang = "tr" if (get_language() or "tr").startswith("tr") else "en"
    nonce = secrets.token_urlsafe(24)
    response = render(request, "website/landing.html", {
        "lang": lang,
        "tr": lang == "tr",
        "nonce": nonce,
        "landing_enabled": True,
        "block_minutes": math.ceil(settings.AUTO_BLOCK_TTL_SECONDS / 60),
        "max_block_minutes": math.ceil(settings.MAX_AUTO_BLOCK_TTL_SECONDS / 60),
        "asset_v": asset_version(),
    })
    response["Content-Security-Policy"] = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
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
    # Logo: sekme ikonu (SVG ve eski tarayıcılar için PNG) ve iOS ana ekran ikonu.
    "favicon.svg": "image/svg+xml",
    "favicon-32.png": "image/png",
    "apple-touch-icon.png": "image/png",
}
# Giriş sayfasındaki dizüstü turunun görselleri: üç panel görünümü × iki dil × iki tema.
PANEL_TOUR_VIEWS = ("live", "actions", "models")
SITE_ASSETS.update({
    f"panel-{view}-{lang}-{theme}.webp": "image/webp"
    for view in PANEL_TOUR_VIEWS
    for lang in ("tr", "en")
    for theme in ("light", "dark")
})
# Tanıtım sayfasındaki Platform karolarının görselleri: panelden alınmış kesitler × iki dil × iki tema.
PLATFORM_TILES = ("map", "approve", "twin", "model", "attck")
SITE_ASSETS.update({
    f"tile-{tile}-{lang}-{theme}.webp": "image/webp"
    for tile in PLATFORM_TILES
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
