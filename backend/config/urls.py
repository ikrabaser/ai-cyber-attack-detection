from django.contrib import admin
from django.contrib.auth.views import LogoutView
from django.urls import include, path
from django.views.i18n import JavaScriptCatalog

from core.views_invite import invite_accept
from core.views_two_factor import account_security, login_second_step
from core.views_password import ResetConfirmView, reset_request, reset_sent
from core.views_website import landing, site_asset
from core.views_auth import WorkspaceLoginView, admin_login_redirect

urlpatterns = [
    path("", landing, name="landing"),
    path("login/", WorkspaceLoginView.as_view(), name="workspace-login"),
    path("invite/<str:token>/", invite_accept, name="invite-accept"),
    path("login/2fa/", login_second_step, name="login-2fa"),
    path("logout/", LogoutView.as_view(next_page="workspace-login"), name="logout"),
    path("account/security/", account_security, name="account-security"),
    path("password-reset/", reset_request, name="password-reset"),
    path("password-reset/sent/", reset_sent, name="password-reset-sent"),
    path("password-reset/<uidb64>/<token>/", ResetConfirmView.as_view(), name="password-reset-confirm"),
    path("site/<str:name>", site_asset, name="site-asset"),
    # Django'nun kendi yönetim girişi deneme sınırını ve iki adımlı doğrulamayı atlardı: bizimkine yönlen.
    path("admin/login/", admin_login_redirect),
    path("admin/", admin.site.urls),
    # Dil değiştirme (POST, bkz. core/templates/core/panel.html: dil formu) ve panelin JS'inin
    # kullandığı gettext/ngettext çevirileri (bkz. core/log_analysis.py vb. hata mesajları ile
    # AYNI .po kataloğundan — locale/en/LC_MESSAGES/django.po).
    path("i18n/", include("django.conf.urls.i18n")),
    # packages verilmez: ortak katalog ayarlardaki LOCALE_PATHS'ten (locale/) gelir, core
    # uygulamasının kendi locale/ alt dizini yoktur — TEK kaynak, {% trans %} ile aynı .po.
    path("jsi18n/", JavaScriptCatalog.as_view(), name="javascript-catalog"),
    path("", include("core.urls")),
]
