"""Otomatik müdahale kademesi (advise | dry_run | enforce) ve panelden değiştirilmesi.

Kademe önce .env'deki AUTO_REMEDIATION_MODE ile başlar. Yönetici (Administrator rolü,
core.change_remediation_mode izni) panelden değiştirebilir; seçim veritabanına (RuntimeSetting) yazılır
ve .env'nin üstüne geçer. Kodun her yeri kademeyi `current()` ile okur.

Korumalar:
- Panelden seçilebilecek en yüksek kademe AUTO_REMEDIATION_PANEL_MAX ile sınırlanır (varsayılan enforce).
- enforce'a geçmek için şifre yeniden istenir (açık bırakılmış bir oturumla otomatik müdahale açılamaz);
  yanlış şifre giriş deneme sınırına sayılır.
- enforce, PROTECTED_IPS boşken seçilemez (ağ geçidi, DNS ve sensör engellenebilirdi).
- Her değişiklik (ve her reddedilen deneme) denetim kaydına düşer: kim, neyden neye, neden.
"""

from django.conf import settings
from django.db import transaction
from django.utils.translation import gettext as _

from . import audit, login_throttle, rbac
from .models import RuntimeSetting

MODES = ("advise", "dry_run", "enforce")
KEY = "auto_remediation_mode"


class ModeChangeError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def current():
    row = RuntimeSetting.objects.filter(key=KEY).only("value").first()
    if row is not None and row.value in MODES:
        return row.value
    return settings.AUTO_REMEDIATION_MODE


def panel_max():
    return settings.AUTO_REMEDIATION_PANEL_MAX


def allowed_modes():
    return [m for m in MODES if MODES.index(m) <= MODES.index(panel_max())]


def info(user=None):
    row = RuntimeSetting.objects.filter(key=KEY).select_related("updated_by").first()
    from_panel = row is not None and row.value in MODES
    return {
        "mode": current(),
        "source": "panel" if from_panel else "env",
        "envMode": settings.AUTO_REMEDIATION_MODE,
        "updatedBy": row.updated_by.get_username() if from_panel and row.updated_by else None,
        "updatedAt": row.updated_at.isoformat() if from_panel else None,
        "allowed": allowed_modes(),
        "panelMax": panel_max(),
        "protectedIpsSet": bool(settings.PROTECTED_IPS),
        "canChange": rbac.can(user, rbac.CHANGE_REMEDIATION_MODE) if user is not None else False,
    }


def set_mode(mode, user, password="", reason="", ip=None):
    """Kademeyi değiştir. Hata durumunda ModeChangeError (mesaj kullanıcıya gösterilebilir)."""
    actor = f"user:{user.get_username()}"
    if not rbac.can(user, rbac.CHANGE_REMEDIATION_MODE):
        audit.record(actor, "remediation_mode_change", mode or "-", "denied", reason="yetki yok")
        raise ModeChangeError(_("Bu ayarı yalnızca Yönetici rolü değiştirebilir."), 403)
    if mode not in MODES:
        raise ModeChangeError(_("Geçersiz kademe."))
    if mode not in allowed_modes():
        audit.record(actor, "remediation_mode_change", mode, "denied", reason="panel sınırı",
                     panel_max=panel_max())
        raise ModeChangeError(
            _("Bu kurulumda panelden en fazla '%(max)s' seçilebilir (AUTO_REMEDIATION_PANEL_MAX).") % {"max": panel_max()},
            403,
        )
    previous = current()
    if mode == previous:
        return previous
    if mode == "enforce":
        if not settings.PROTECTED_IPS:
            raise ModeChangeError(
                _("PROTECTED_IPS boşken enforce açılamaz: ağ geçidi, DNS ve sensör engellenebilir.")
            )
        username = user.get_username()
        if login_throttle.lock_remaining(username, ip):
            raise ModeChangeError(_("Çok fazla hatalı şifre denemesi; biraz sonra tekrar deneyin."), 429)
        if not password or not user.check_password(password):
            login_throttle.record_failure(username, ip)
            audit.record(actor, "remediation_mode_change", mode, "denied", reason="şifre doğrulanamadı")
            raise ModeChangeError(_("Şifre doğrulanamadı."), 403)
    reason = (reason or "").strip()[:300]
    with transaction.atomic():
        RuntimeSetting.objects.update_or_create(key=KEY, defaults={"value": mode, "updated_by": user})
        audit.record(actor, "remediation_mode_changed", mode, "ok", previous=previous,
                     reason=reason, ip=ip)
    return mode
