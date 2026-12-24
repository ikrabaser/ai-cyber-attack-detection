from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import redirect

from . import two_factor

# Zorunlu iki adımlı doğrulamayı henüz açmamış bir kullanıcının girebileceği yerler.
ALLOWED_PREFIXES = (
    "/account/security/",
    "/logout/",
    "/login/",
    "/i18n/",
    "/jsi18n/",
    "/site/",
    "/healthz/",
)


class TwoFactorRequiredMiddleware:
    """TWO_FACTOR_REQUIRED_ROLES'taki bir rolün kullanıcısı iki adımlı doğrulamayı açmadıysa paneli,
    yönetim sayfalarını ve API'leri kullanamaz; Hesap güvenliği sayfasına yönlendirilir."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if settings.TWO_FACTOR_REQUIRED_ROLES:
            user = getattr(request, "user", None)
            path = request.path
            if (
                user is not None
                and user.is_authenticated
                and not path.startswith(ALLOWED_PREFIXES)
                and two_factor.is_required(user)
                and not two_factor.is_enabled(user)
            ):
                if "/api/" in path or request.headers.get("Accept", "").startswith("application/json"):
                    return JsonResponse(
                        {"error": "iki adımlı doğrulama gerekli", "twoFactorRequired": True}, status=403
                    )
                return redirect("/account/security/?required=1")
        return self.get_response(request)
