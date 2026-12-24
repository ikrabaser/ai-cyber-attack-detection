"""Oturum açmadan görülen sayfaların (davet, şifre sıfırlama) ortak bağlamı ve güvenlik başlıkları."""

import secrets

from django.conf import settings
from django.utils.translation import get_language


def base_context(nonce):
    lang = "tr" if (get_language() or "tr").startswith("tr") else "en"
    return {
        "lang": lang,
        "tr": lang == "tr",
        "nonce": nonce,
        "landing_enabled": settings.SITE_LANDING_ENABLED,
        "min_length": min_password_length(),
    }


def new_nonce():
    return secrets.token_urlsafe(24)


def secure(response, nonce):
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
    response["Cache-Control"] = "no-store, no-cache, max-age=0, must-revalidate, private"
    # Belirteç adres çubuğunda olabilir: başka bir siteye Referer ile sızmasın, dizinlenmesin.
    # "no-referrer" değil "same-origin": tarayıcı formu gönderirken Origin'i "null" yapar ve Django'nun
    # CSRF denetimi isteği reddeder. same-origin, kendi sitemize Referer'ı bırakır, dışarıya göndermez.
    response["Referrer-Policy"] = "same-origin"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


def min_password_length():
    for item in settings.AUTH_PASSWORD_VALIDATORS:
        if item["NAME"].endswith("MinimumLengthValidator"):
            return item.get("OPTIONS", {}).get("min_length", 8)
    return 0
