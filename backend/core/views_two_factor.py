"""İki adımlı doğrulama sayfaları (bkz. core/two_factor.py).

/login/2fa/         oturum açmanın ikinci adımı (uygulama kodu ya da kurtarma kodu)
/account/security/  hesap güvenliği: iki adımlı doğrulamayı aç/kapat, kurtarma kodları, şifre değiştir
"""

import time

from django import forms
from django.contrib.auth import get_user_model, login, update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.views import redirect_to_login
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from . import audit, login_throttle, rbac, two_factor
from .site_pages import base_context, new_nonce, secure


def _code_attrs(field):
    field.widget.attrs.update({
        "placeholder": " ", "autocomplete": "one-time-code", "inputmode": "text",
        "autocapitalize": "none", "spellcheck": "false", "maxlength": "20",
    })


class CodeForm(forms.Form):
    code = forms.CharField(max_length=20)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _code_attrs(self.fields["code"])


def _pending_user(request):
    data = request.session.get(two_factor.PENDING_SESSION_KEY)
    if not isinstance(data, dict) or time.time() - float(data.get("at", 0)) > two_factor.PENDING_TTL_SECONDS:
        request.session.pop(two_factor.PENDING_SESSION_KEY, None)
        return None, None
    user = get_user_model().objects.filter(pk=data.get("uid"), is_active=True).first()
    if user is None or not two_factor.is_enabled(user) or not rbac.can(user, rbac.VIEW_WORKSPACE):
        request.session.pop(two_factor.PENDING_SESSION_KEY, None)
        return None, None
    return user, data


@require_http_methods(["GET", "HEAD", "POST"])
def login_second_step(request):
    user, pending = _pending_user(request)
    if user is None:
        return redirect("workspace-login")
    nonce = new_nonce()
    context = base_context(nonce)
    username = user.get_username()
    ip = login_throttle.client_ip(request)
    form = CodeForm(request.POST or None)
    status = 200
    if request.method == "POST":
        if login_throttle.lock_remaining(username, ip):
            request.session.pop(two_factor.PENDING_SESSION_KEY, None)
            audit.record(f"ip:{ip or '-'}", "login_locked", username, "denied", step="2fa")
            return redirect("workspace-login")
        method = two_factor.verify(user, form.data.get("code", "")) if form.is_valid() else None
        if method is None:
            login_throttle.record_failure(username, ip)
            audit.record(f"ip:{ip or '-'}", "login_2fa_failed", username, "denied")
            if login_throttle.lock_remaining(username, ip):
                request.session.pop(two_factor.PENDING_SESSION_KEY, None)
                return redirect("workspace-login")
            context["code_error"] = True
            form = CodeForm()  # yanlış kod kutuda kalmasın; yeni kod yazılacak
            form.fields["code"].widget.attrs.update({"aria-invalid": "true", "aria-describedby": "twofa-error"})
            status = 400
        else:
            request.session.pop(two_factor.PENDING_SESSION_KEY, None)
            login(request, user, backend=pending.get("backend"))
            login_throttle.record_success(username)
            audit.record(f"user:{user.pk}", "login_succeeded", username, "ok", ip=ip, second_factor=method)
            if method == "recovery":
                request.session["two_factor_recovery_used"] = two_factor.remaining_recovery_codes(user)
            return redirect(pending.get("next") or "/panel/")
    context.update({"form": form, "username": username})
    return secure(render(request, "website/login_2fa.html", context, status=status), nonce)


def _check_password(request, user, password):
    """Şifreyi yeniden doğrula; yanlışlar giriş deneme sınırına sayılır."""
    username = user.get_username()
    ip = login_throttle.client_ip(request)
    if login_throttle.lock_remaining(username, ip):
        return "locked"
    if not user.check_password(password or ""):
        login_throttle.record_failure(username, ip)
        return "wrong"
    return "ok"


@require_http_methods(["GET", "HEAD", "POST"])
def account_security(request):
    user = request.user
    if not user.is_authenticated:
        return redirect_to_login(request.get_full_path(), "workspace-login")
    nonce = new_nonce()
    context = base_context(nonce)
    tr = context["tr"]
    actor = f"user:{user.get_username()}"
    action = request.POST.get("action", "") if request.method == "POST" else ""
    error = ""
    notice = ""
    setup_secret = request.session.get(two_factor.SETUP_SESSION_KEY) if action in ("", "confirm") else None
    new_codes = None
    password_form = PasswordChangeForm(user)

    def msg(tr_text, en_text):
        return tr_text if tr else en_text

    if action == "start" and not two_factor.is_enabled(user):
        setup_secret = two_factor.new_secret()
        request.session[two_factor.SETUP_SESSION_KEY] = setup_secret
    elif action == "cancel_setup":
        request.session.pop(two_factor.SETUP_SESSION_KEY, None)
        setup_secret = None
    elif action == "confirm" and setup_secret and not two_factor.is_enabled(user):
        check = _check_password(request, user, request.POST.get("password"))
        step = two_factor.match_step(setup_secret, request.POST.get("code", ""))
        if check == "locked":
            error = msg("Çok fazla hatalı şifre denemesi; biraz sonra tekrar deneyin.",
                        "Too many wrong password attempts; try again a little later.")
        elif check != "ok":
            error = msg("Şifre doğru değil.", "That password isn't right.")
        elif step is None:
            error = msg("Kod doğru değil. Uygulamadaki güncel 6 haneli kodu yazın; telefonunuzun saati doğru olmalı.",
                        "That code isn't right. Enter the current 6-digit code from the app; your phone's clock must be correct.")
        else:
            new_codes = two_factor.enable(user, setup_secret)
            request.session.pop(two_factor.SETUP_SESSION_KEY, None)
            setup_secret = None
            audit.record(actor, "two_factor_enabled", user.get_username(), "ok")
    elif action in ("disable", "regenerate") and two_factor.is_enabled(user):
        check = _check_password(request, user, request.POST.get("password"))
        if check == "locked":
            error = msg("Çok fazla hatalı şifre denemesi; biraz sonra tekrar deneyin.",
                        "Too many wrong password attempts; try again a little later.")
        elif check != "ok":
            error = msg("Şifre doğru değil.", "That password isn't right.")
        elif two_factor.verify(user, request.POST.get("code", "")) is None:
            login_throttle.record_failure(user.get_username(), login_throttle.client_ip(request))
            error = msg("Kod doğru değil.", "That code isn't right.")
        elif action == "disable":
            two_factor.disable(user)
            audit.record(actor, "two_factor_disabled", user.get_username(), "ok")
            notice = msg("İki adımlı doğrulama kapatıldı.", "Two-step verification is off.")
        else:
            new_codes = two_factor.regenerate_recovery_codes(user)
            audit.record(actor, "two_factor_recovery_regenerated", user.get_username(), "ok")
    elif action == "password":
        password_form = PasswordChangeForm(user, request.POST)
        if password_form.is_valid():
            password_form.save()
            update_session_auth_hash(request, password_form.user)
            audit.record(actor, "password_changed", user.get_username(), "ok")
            notice = msg("Şifreniz değiştirildi. Diğer cihazlardaki oturumlar kapandı.",
                         "Your password was changed. Sessions on other devices were signed out.")
            password_form = PasswordChangeForm(user)
        else:
            error = msg("Şifre değiştirilemedi.", "The password wasn't changed.")

    for name, auto in (("old_password", "current-password"), ("new_password1", "new-password"),
                       ("new_password2", "new-password")):
        password_form.fields[name].widget.attrs.update({"placeholder": " ", "autocomplete": auto})
        password_form.fields[name].widget.attrs.pop("autofocus", None)

    enabled = two_factor.is_enabled(user)
    device = getattr(user, "two_factor", None) if enabled else None
    context.update({
        "user_name": user.get_username(),
        "role_label": rbac.role_label(user),
        "enabled": enabled,
        "required": two_factor.is_required(user),
        "required_notice": request.GET.get("required") == "1" and not enabled,
        "device": device,
        "remaining_codes": two_factor.remaining_recovery_codes(user) if enabled else 0,
        "recovery_used": request.session.pop("two_factor_recovery_used", None),
        "setup_secret": setup_secret,
        "setup_secret_grouped": two_factor.group_secret(setup_secret) if setup_secret else "",
        "setup_qr": two_factor.qr_svg_data_uri(two_factor.provisioning_uri(setup_secret, user.get_username()))
        if setup_secret else "",
        "new_codes": new_codes,
        "error": error,
        "notice": notice,
        "action": action,
        "password_form": password_form,
        "can_use_panel": rbac.can(user, rbac.VIEW_WORKSPACE) and (enabled or not two_factor.is_required(user)),
    })
    status = 400 if error else 200
    return secure(render(request, "website/account_security.html", context, status=status), nonce)
