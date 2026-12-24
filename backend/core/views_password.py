"""Şifremi unuttum sayfaları (bkz. core/password_reset.py).

/password-reset/                         e-posta iste, hep aynı yanıtı ver
/password-reset/sent/                    "e-posta gönderildiyse..." sayfası
/password-reset/<uidb64>/<token>/        Django'nun PasswordResetConfirmView'u: belirteci oturuma
                                         alıp adresten çıkarır, yeni şifre formunu gösterir
"""

from django import forms
from django.contrib.auth import views as auth_views
from django.contrib.auth.forms import SetPasswordForm
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.views.decorators.http import require_http_methods

from . import audit, login_throttle, password_reset
from .site_pages import base_context, new_nonce, secure

# Giriş sayfası bu anahtarla "şifreniz değişti" der (bkz. views_auth).
RESET_DONE_SESSION_KEY = "password_reset_done_username"


class ResetRequestForm(forms.Form):
    email = forms.EmailField(max_length=254)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].widget.attrs.update({"placeholder": " ", "autocomplete": "email"})


@require_http_methods(["GET", "HEAD", "POST"])
def reset_request(request):
    nonce = new_nonce()
    context = base_context(nonce)
    context["email_enabled"] = password_reset.email_enabled()
    form = ResetRequestForm(request.POST or None)
    if request.method == "POST" and context["email_enabled"] and form.is_valid():
        email = form.cleaned_data["email"]
        ip = login_throttle.client_ip(request)
        allowed = password_reset.allow_request(email, ip)
        if allowed:
            password_reset.queue_email(email)
        # Hedef olarak e-posta yazılmaz (hesabın varlığı denetim kaydından da okunmasın).
        audit.record(f"ip:{ip or '-'}", "password_reset_requested", "-", "ok" if allowed else "throttled")
        return redirect("password-reset-sent")
    if form.errors:
        for name in form.errors:
            form.fields[name].widget.attrs.update({"aria-invalid": "true", "aria-describedby": "reset-error"})
    context.update({"form": form, "state": "request"})
    return secure(render(request, "website/password_reset.html", context), nonce)


@require_http_methods(["GET", "HEAD"])
def reset_sent(request):
    nonce = new_nonce()
    context = base_context(nonce)
    context.update({"state": "sent", "email_enabled": password_reset.email_enabled()})
    return secure(render(request, "website/password_reset.html", context), nonce)


class NewPasswordForm(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name in ("new_password1", "new_password2"):
            self.fields[name].widget.attrs.update({"placeholder": " ", "autocomplete": "new-password"})


class ResetConfirmView(auth_views.PasswordResetConfirmView):
    template_name = "website/password_reset_confirm.html"
    form_class = NewPasswordForm
    post_reset_login = False
    success_url = reverse_lazy("workspace-login")

    def dispatch(self, *args, **kwargs):
        self.nonce = new_nonce()
        return secure(super().dispatch(*args, **kwargs), self.nonce)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(base_context(self.nonce))
        form = context.get("form")
        if form is not None and form.errors:
            for name in form.errors:
                if name in form.fields:
                    form.fields[name].widget.attrs.update(
                        {"aria-invalid": "true", "aria-describedby": "reset-error"}
                    )
        return context

    def form_valid(self, form):
        response = super().form_valid(form)
        user = form.user
        # Şifre değişti: o hesabın giriş kilidini de kaldır, eski oturumlar şifre özetine bağlı
        # olduğundan kendiliğinden düşer.
        login_throttle.record_success(user.get_username())
        audit.record(f"user:{user.get_username()}", "password_reset_completed", user.get_username(), "ok",
                     ip=login_throttle.client_ip(self.request))
        self.request.session[RESET_DONE_SESSION_KEY] = user.get_username()
        return redirect("workspace-login")
