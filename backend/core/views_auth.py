import secrets

from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import ValidationError
from django.utils.translation import get_language

from . import rbac


class WorkspaceAuthenticationForm(AuthenticationForm):
    """Panele giriş: doğru parola yetmez, hesabın bir panel rolü (core.view_workspace) olmalı.

    Rolsüz hesap için de "kullanıcı adı ya da parola hatalı" ile AYNI mesaj döner: farklı bir
    mesaj, parolanın doğru olduğunu (hesabın var olduğunu) saldırgana söylerdi.
    """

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

    def get_success_url(self):
        # Always enter the authorized workspace.
        # Do not accept an arbitrary redirect destination.
        return "/panel/"

    def dispatch(self, request, *args, **kwargs):
        self.csp_nonce = secrets.token_urlsafe(24)

        response = super().dispatch(request, *args, **kwargs)

        response["Content-Security-Policy"] = (
            "default-src 'none'; "
            f"script-src 'nonce-{self.csp_nonce}'; "
            f"style-src 'nonce-{self.csp_nonce}'; "
            "img-src data:; "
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
        context["lang"] = (
            "tr" if (get_language() or "tr").startswith("tr") else "en"
        )
        return context