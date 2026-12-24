import math
import secrets
import time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import ValidationError
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import get_language

from . import audit, login_throttle, rbac, two_factor
from .views_invite import WELCOME_SESSION_KEY
from .views_password import RESET_DONE_SESSION_KEY

UNKNOWN_ACCOUNT = "(bilinmeyen hesap)"

# Oturum açıldıktan sonra dönülebilecek yerler: panel ve yönetim. Başka her adres /panel/'e döner
# (açık yönlendirme olmasın).
SAFE_NEXT_PREFIXES = ("/panel/", "/admin/")


def safe_next(value):
    value = str(value or "")
    if (
        value.startswith(SAFE_NEXT_PREFIXES)
        and url_has_allowed_host_and_scheme(value, allowed_hosts=None)
        and "//" not in value
        and "\\" not in value
    ):
        return value
    return "/panel/"


def admin_login_redirect(request):
    """Django'nun kendi /admin/login/ formu şifreden sonra doğrudan oturum açar: deneme sınırını ve
    iki adımlı doğrulamayı atlardı. Bu yüzden yönetim girişi de bizim giriş sayfamıza yönlenir."""
    target = safe_next(request.GET.get("next") or "/admin/")
    return redirect(f"{reverse('workspace-login')}?{urlencode({'next': target})}")


def _audit_target(username):
    """Denetim kaydında hesap adı yalnızca gerçekten var olan bir hesapsa yazılır: kullanıcı adı
    kutusuna yanlışlıkla yazılmış bir parola kayda geçmesin."""
    User = get_user_model()
    username = (username or "").strip()
    if username and User.objects.filter(**{User.USERNAME_FIELD: username}).exists():
        return username[:100]
    return UNKNOWN_ACCOUNT


class WorkspaceAuthenticationForm(AuthenticationForm):
    """Panele giriş: doğru parola yetmez, hesabın bir panel rolü (core.view_workspace) olmalı.

    Rolsüz hesap için de "kullanıcı adı ya da parola hatalı" ile AYNI mesaj döner: farklı bir
    mesaj, parolanın doğru olduğunu (hesabın var olduğunu) saldırgana söylerdi.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Boş placeholder: kayan etiket (floating label) CSS'i alanın dolu olup olmadığını
        # :placeholder-shown ile anlar; görünür bir metin değildir, etiketin yerini tutmaz.
        for name in ("username", "password"):
            self.fields[name].widget.attrs["placeholder"] = " "

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not rbac.can(user, rbac.VIEW_WORKSPACE):
            raise ValidationError(
                self.error_messages["invalid_login"],
                code="invalid_login",
                params={"username": self.username_field.verbose_name},
            )


class WorkspaceLoginView(LoginView):
    template_name = "website/login.html"
    authentication_form = WorkspaceAuthenticationForm

    locked_seconds = 0

    def _submitted_username(self):
        return self.request.POST.get("username", "")

    def post(self, request, *args, **kwargs):
        # Kilit varsa parola HİÇ denetlenmez (doğru parola da reddedilir). Form bağlanmadan (unbound)
        # yeniden çizilir: bağlı bir formun hatalarına erişmek kimlik doğrulamayı tetiklerdi.
        username = self._submitted_username()
        ip = login_throttle.client_ip(request)
        remaining = login_throttle.lock_remaining(username, ip)
        if remaining:
            audit.record(f"ip:{ip or '-'}", "login_locked", _audit_target(username), "denied")
            self.locked_seconds = remaining
            form = self.get_form_class()(request, initial={"username": username.strip()[:150]})
            return self.render_to_response(self.get_context_data(form=form), status=429)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        username = self._submitted_username()
        if username.strip():
            ip = login_throttle.client_ip(self.request)
            login_throttle.record_failure(username, ip)
            audit.record(f"ip:{ip or '-'}", "login_failed", _audit_target(username), "denied")
            # Bu deneme sınırı doldurduysa kullanıcı bunu bir sonraki denemede değil HEMEN görsün.
            self.locked_seconds = login_throttle.lock_remaining(username, ip)
        return super().form_invalid(form)

    def form_valid(self, form):
        user = form.get_user()
        if two_factor.is_enabled(user):
            # Şifre doğru ama oturum HENÜZ açılmaz: ikinci adım /login/2fa/ (bkz. views_two_factor).
            # Deneme sayacı da ikinci adım geçilince sıfırlanır.
            self.request.session.cycle_key()
            self.request.session[two_factor.PENDING_SESSION_KEY] = {
                "uid": user.pk,
                "backend": user.backend,
                "at": time.time(),
                "next": safe_next(self.request.POST.get("next") or self.request.GET.get("next")),
            }
            audit.record(f"user:{user.pk}", "login_password_ok", user.get_username(), "2fa_pending",
                         ip=login_throttle.client_ip(self.request))
            return redirect("login-2fa")
        login_throttle.record_success(self._submitted_username())
        response = super().form_valid(form)
        audit.record(f"user:{user.pk}", "login_succeeded", user.get_username(), "ok",
                     ip=login_throttle.client_ip(self.request))
        return response

    def get_initial(self):
        # Davetle hesap açılınca ya da şifre sıfırlanınca kullanıcı adı hazır gelsin. Yalnızca bir kez.
        initial = super().get_initial()
        if self.request.method == "GET":
            self.welcome_username = self.request.session.pop(WELCOME_SESSION_KEY, "")
            self.reset_username = self.request.session.pop(RESET_DONE_SESSION_KEY, "")
            if self.welcome_username or self.reset_username:
                initial["username"] = self.welcome_username or self.reset_username
        return initial

    def get_success_url(self):
        # Yalnızca kendi sayfalarımıza dönülür (/panel/ ya da /admin/); başka her adres yok sayılır.
        return safe_next(self.request.POST.get("next") or self.request.GET.get("next"))

    def dispatch(self, request, *args, **kwargs):
        self.csp_nonce = secrets.token_urlsafe(24)

        response = super().dispatch(request, *args, **kwargs)

        response["Content-Security-Policy"] = (
            "default-src 'none'; "
            f"script-src 'nonce-{self.csp_nonce}'; "
            f"style-src 'nonce-{self.csp_nonce}'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "form-action 'self'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'"
        )
        response["Cache-Control"] = (
            "no-store, no-cache, max-age=0, must-revalidate, private"
        )

        return response

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["nonce"] = self.csp_nonce
        context["locked_minutes"] = math.ceil(self.locked_seconds / 60) if self.locked_seconds else 0
        context["login_max_failures"] = settings.LOGIN_MAX_FAILURES
        context["lockout_minutes"] = math.ceil(settings.LOGIN_LOCKOUT_SECONDS / 60)
        context["landing_enabled"] = settings.SITE_LANDING_ENABLED
        context["welcome_username"] = getattr(self, "welcome_username", "")
        context["reset_username"] = getattr(self, "reset_username", "")
        context["lang"] = (
            "tr" if (get_language() or "tr").startswith("tr") else "en"
        )
        context["tr"] = context["lang"] == "tr"
        context["next_url"] = safe_next(self.request.GET.get("next") or self.request.POST.get("next"))
        return context