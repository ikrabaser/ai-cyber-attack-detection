"""Davet bağlantısıyla hesap açma sayfası: /invite/<belirteç>/ (bkz. core/invitations.py)."""

import secrets

from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError
from django.shortcuts import redirect, render
from django.utils.translation import get_language
from django.views.decorators.http import require_http_methods

from . import invitations, rbac

# Oturum açma sayfası bu anahtarla "hesabınız açıldı" der ve kullanıcı adını hazır doldurur.
WELCOME_SESSION_KEY = "invite_welcome_username"


class InviteAcceptForm(forms.Form):
    username = forms.CharField(max_length=150)
    password1 = forms.CharField(strip=False, widget=forms.PasswordInput)
    password2 = forms.CharField(strip=False, widget=forms.PasswordInput)

    def __init__(self, *args, invitation=None, tr=True, **kwargs):
        super().__init__(*args, **kwargs)
        self.invitation = invitation
        self.tr = tr
        attrs = {
            "username": {"autocomplete": "username", "autocapitalize": "none", "spellcheck": "false"},
            "password1": {"autocomplete": "new-password"},
            "password2": {"autocomplete": "new-password"},
        }
        for name, extra in attrs.items():
            # Boş placeholder: kayan etiket CSS'i alanın dolu olup olmadığını :placeholder-shown ile anlar.
            self.fields[name].widget.attrs.update({"placeholder": " ", **extra})

    def _msg(self, tr_text, en_text):
        return tr_text if self.tr else en_text

    def clean_username(self):
        User = get_user_model()
        username = self.cleaned_data["username"].strip()
        try:
            User.username_validator(username)
        except ValidationError:
            raise ValidationError(self._msg(
                "Kullanıcı adında yalnızca harf, rakam ve @ . + - _ olabilir.",
                "A username may only contain letters, digits and @ . + - _",
            ))
        if User.objects.filter(**{f"{User.USERNAME_FIELD}__iexact": username}).exists():
            raise ValidationError(self._msg("Bu kullanıcı adı alınmış.", "That username is taken."))
        return username

    def clean(self):
        cleaned = super().clean()
        p1, p2 = cleaned.get("password1"), cleaned.get("password2")
        if p1 and p2 and p1 != p2:
            self.add_error("password2", self._msg("Şifreler aynı değil.", "The passwords don't match."))
            return cleaned
        if p1:
            User = get_user_model()
            probe = User(username=cleaned.get("username") or "", email=self.invitation.email)
            try:
                password_validation.validate_password(p1, user=probe)
            except ValidationError as exc:
                self.add_error("password1", exc)
        return cleaned


def _lang():
    return "tr" if (get_language() or "tr").startswith("tr") else "en"


def _secure(response, nonce):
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
    # Belirteç adres çubuğunda: başka bir siteye Referer ile sızmasın, arama motoru dizinlemesin.
    # "no-referrer" değil "same-origin": tarayıcı formu gönderirken Origin'i "null" yapar ve Django'nun
    # CSRF denetimi isteği reddeder. same-origin, kendi sitemize Referer'ı bırakır, dışarıya göndermez.
    response["Referrer-Policy"] = "same-origin"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@require_http_methods(["GET", "HEAD", "POST"])
def invite_accept(request, token):
    lang = _lang()
    tr = lang == "tr"
    nonce = secrets.token_urlsafe(24)
    invitation = invitations.find_usable(token)
    context = {
        "lang": lang,
        "tr": tr,
        "nonce": nonce,
        "landing_enabled": settings.SITE_LANDING_ENABLED,
        "invitation": invitation,
        "role_label": rbac.role_labels().get(invitation.role, invitation.role) if invitation else "",
        "inviter": invitation.created_by.get_username() if invitation and invitation.created_by else "",
        "min_length": _min_password_length(),
    }
    if invitation is None:
        # Geçersiz, süresi dolmuş, kullanılmış ya da iptal edilmiş: hepsine aynı yanıt.
        return _secure(render(request, "website/invite.html", context, status=404), nonce)

    form = InviteAcceptForm(request.POST or None, invitation=invitation, tr=tr)
    if request.method == "POST" and form.is_valid():
        try:
            user = invitations.accept(token, form.cleaned_data["username"], form.cleaned_data["password1"])
        except invitations.InvitationError:
            # Yarış: iki sekmeden aynı anda gönderildi ya da kullanıcı adı o arada alındı.
            form.add_error(None, "Davet kullanılamadı; sayfayı yenileyin." if tr else
                           "The invitation could not be used; reload the page.")
        else:
            request.session[WELCOME_SESSION_KEY] = user.get_username()
            return redirect("workspace-login")
    # Hatalı alanları ekran okuyucuya bildir: alan geçersiz ve açıklaması hata kutusunda.
    for name in form.errors:
        if name in form.fields:
            form.fields[name].widget.attrs.update({"aria-invalid": "true", "aria-describedby": "invite-error"})
    context["form"] = form
    return _secure(render(request, "website/invite.html", context), nonce)


def _min_password_length():
    for item in settings.AUTH_PASSWORD_VALIDATORS:
        if item["NAME"].endswith("MinimumLengthValidator"):
            return item.get("OPTIONS", {}).get("min_length", 8)
    return 0
