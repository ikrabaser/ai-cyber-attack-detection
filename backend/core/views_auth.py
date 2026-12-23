import secrets

from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.views import LoginView
from django.utils.translation import get_language


class WorkspaceLoginView(LoginView):
    template_name = "website/login.html"
    authentication_form = AdminAuthenticationForm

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