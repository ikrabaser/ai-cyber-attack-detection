"""Panel girişi için deneme sınırı (brute-force koruması).

Kurallar (ayarlar settings.py'de, .env ile değişir):
- Aynı hesap adına LOGIN_LOCKOUT_SECONDS içinde LOGIN_MAX_FAILURES başarısız deneme -> o hesap adı
  aynı süre kilitlenir. Kilit, hesap var olsun ya da olmasın AYNI davranır: kilidin varlığı hesabın
  varlığını sızdırmaz.
- Aynı IP'den aynı pencerede LOGIN_MAX_FAILURES_PER_IP başarısız deneme -> o IP kilitlenir (çok hesabı
  deneyen tarayıcıya karşı).
- Kilit sürerken parola HİÇ denetlenmez (doğru parola da reddedilir, parola hash'i hesaplanmaz).
- Başarılı giriş o hesabın başarısız kayıtlarını siler.

Bilinen ödünleşim: hesap kilidi, bir saldırganın belirli bir hesabı geçici olarak kilitlemesine izin
verir (hizmet engelleme). Kilit kalıcı değildir ve süre kısadır; bunu dengelemek için iki adımlı doğrulama
var (core/two_factor.py, yönetici zorunlu kılabilir). Kurum hesabıyla giriş (OIDC ile SSO) sonraki adım.
Docker Desktop'ta (Windows/macOS) tüm istemciler aynı ağ geçidi IP'siyle
görünebilir: IP sınırı o durumda fiilen genel bir sınıra dönüşür.
"""

import hashlib
import hmac
import ipaddress
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from .models import FailedLogin

CLEANUP_AFTER = timedelta(days=1)


def username_key(username):
    """Kullanıcı adının anahtarlı özeti; büyük/küçük harf ve baştaki/sondaki boşluk fark etmez."""
    normalized = (username or "").strip().casefold()
    return hmac.new(
        settings.SECRET_KEY.encode(), b"login-throttle:" + normalized.encode(), hashlib.sha256
    ).hexdigest()


def client_ip(request):
    """İstemci IP'si. X-Forwarded-For'a GÜVENİLMEZ (istemci istediğini yazabilir); ters vekil
    arkasında çalışılacaksa vekilin bu başlığı temizleyip REMOTE_ADDR'i doğru ayarlaması gerekir."""
    raw = request.META.get("REMOTE_ADDR", "")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _window_start(now):
    return now - timedelta(seconds=settings.LOGIN_LOCKOUT_SECONDS)


def _remaining(rows, limit, now):
    """Penceredeki son `limit` denemenin en eskisinden itibaren kilit süresi; kilit yoksa 0."""
    if limit <= 0:
        return 0
    times = list(rows.order_by("-created_at").values_list("created_at", flat=True)[:limit])
    if len(times) < limit:
        return 0
    unlock_at = times[-1] + timedelta(seconds=settings.LOGIN_LOCKOUT_SECONDS)
    return max(0, int((unlock_at - now).total_seconds()))


def lock_remaining(username, ip, now=None):
    """Kilit varsa kalan saniye, yoksa 0."""
    now = now or timezone.now()
    recent = FailedLogin.objects.filter(created_at__gte=_window_start(now))
    by_user = _remaining(recent.filter(username_key=username_key(username)), settings.LOGIN_MAX_FAILURES, now)
    by_ip = _remaining(recent.filter(ip=ip), settings.LOGIN_MAX_FAILURES_PER_IP, now) if ip else 0
    return max(by_user, by_ip)


def record_failure(username, ip, now=None):
    now = now or timezone.now()
    FailedLogin.objects.filter(created_at__lt=now - CLEANUP_AFTER).delete()
    FailedLogin.objects.create(username_key=username_key(username), ip=ip)


def record_success(username):
    FailedLogin.objects.filter(username_key=username_key(username)).delete()
