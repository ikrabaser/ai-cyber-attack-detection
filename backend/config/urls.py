from django.contrib import admin
from django.urls import include, path
from django.views.i18n import JavaScriptCatalog

from core.views_invite import invite_accept
from core.views_website import landing, site_asset
from core.views_auth import WorkspaceLoginView

urlpatterns = [
    path("", landing, name="landing"),
    path("login/", WorkspaceLoginView.as_view(), name="workspace-login"),
    path("invite/<str:token>/", invite_accept, name="invite-accept"),
    path("site/<str:name>", site_asset, name="site-asset"),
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
