"""Şifremi unuttum: e-postayla tek kullanımlık, süreli sıfırlama bağlantısı.

- Belirteç Django'nun PasswordResetTokenGenerator'ıdır: kullanıcının şifre özetine ve son girişine
  bağlıdır, şifre değişince ya da oturum açılınca kendiliğinden geçersiz olur; PASSWORD_RESET_TIMEOUT
  sonra süresi dolar. Veritabanında saklanmaz.
- Hesabın var olup olmadığı sızdırılmaz: kayıtlı olsun olmasın her e-posta için AYNI yanıt verilir.
- İstek sınırı: aynı e-postaya saatte PASSWORD_RESET_MAX_PER_EMAIL, aynı IP'den saatte
  PASSWORD_RESET_MAX_PER_IP istek. Sınır aşılınca da aynı yanıt verilir, yalnızca e-posta gitmez
  (bir saldırgan bir kişinin gelen kutusunu sıfırlama e-postasıyla dolduramaz).
- Bağlantının adresi istekteki Host başlığından değil PANEL_BASE_URL'den kurulur: sahte bir Host
  başlığıyla saldırganın sitesine giden bir bağlantı e-postaya yazdırılamaz.
- E-posta sunucusu (EMAIL_HOST) ayarlı değilse e-postayla sıfırlama kapalıdır; şifreyi yönetici
  sıfırlar ya da `manage.py password_reset_link <kullanıcı>` ile bağlantı üretip kişiye iletir.
"""

import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.tokens import default_token_generator
from django.core.mail import send_mail
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from .models import PasswordResetRequest

WINDOW = timedelta(hours=1)
CLEANUP_AFTER = timedelta(days=1)


def email_enabled():
    return bool(settings.EMAIL_HOST)


def email_key(email):
    normalized = (email or "").strip().casefold()
    return hmac.new(
        settings.SECRET_KEY.encode(), b"password-reset:" + normalized.encode(), hashlib.sha256
    ).hexdigest()


def allow_request(email, ip):
    """İsteği say; sınır aşılmadıysa True. Sınır aşılsa da istek kaydedilir (sayım sürer)."""
    now = timezone.now()
    PasswordResetRequest.objects.filter(created_at__lt=now - CLEANUP_AFTER).delete()
    since = now - WINDOW
    key = email_key(email)
    per_email = PasswordResetRequest.objects.filter(email_key=key, created_at__gte=since).count()
    per_ip = (
        PasswordResetRequest.objects.filter(ip=ip, created_at__gte=since).count() if ip else 0
    )
    PasswordResetRequest.objects.create(email_key=key, ip=ip)
    return (
        per_email < settings.PASSWORD_RESET_MAX_PER_EMAIL
        and per_ip < settings.PASSWORD_RESET_MAX_PER_IP
    )


def reset_url(user, base_url=None):
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    path = reverse("password-reset-confirm", kwargs={"uidb64": uid, "token": token})
    return (base_url or settings.PANEL_BASE_URL).rstrip("/") + path


def send_reset_email(user):
    url = reset_url(user)
    minutes = max(1, settings.PASSWORD_RESET_TIMEOUT // 60)
    body = (
        f"Merhaba {user.get_username()},\n\n"
        "CyberGuard hesabınız için şifre sıfırlama istendi. Yeni şifre belirlemek için bu bağlantıyı "
        f"açın ({minutes} dakika geçerli, tek kullanımlık):\n{url}\n\n"
        "Bu isteği siz yapmadıysanız e-postayı yok sayın; şifreniz değişmez. Tekrarlanırsa "
        "yöneticinize haber verin.\n\n"
        "---\n\n"
        f"Hello {user.get_username()},\n\n"
        "A password reset was requested for your CyberGuard account. Open this link to set a new "
        f"password (valid for {minutes} minutes, single use):\n{url}\n\n"
        "If you didn't request this, ignore this email; your password won't change. If it keeps "
        "happening, tell your administrator.\n"
    )
    send_mail(
        "CyberGuard şifre sıfırlama / password reset",
        body,
        settings.NOTIFY_EMAIL_FROM,
        [user.email],
        fail_silently=False,
    )


def users_for_email(email):
    """Sıfırlanabilecek hesaplar: etkin, şifresi kullanılabilir ve e-postası birebir eşleşen."""
    from django.contrib.auth import get_user_model

    User = get_user_model()
    email = (email or "").strip()
    return [
        user
        for user in User.objects.filter(email__iexact=email, is_active=True)
        if user.has_usable_password() and user.email.casefold() == email.casefold()
    ]


def send_for_email(email):
    """Görevden (worker) çağrılır: e-postaya bağlı hesaplara sıfırlama e-postası gönderir.
    Hesap yoksa hiçbir şey yapmaz. Gönderilen hesap sayısını döner."""
    from . import audit

    sent = 0
    for user in users_for_email(email):
        send_reset_email(user)
        audit.record("system", "password_reset_email_sent", user.get_username(), "ok")
        sent += 1
    return sent


def queue_email(email):
    """E-postayı arka plan görevine bırak. İstek yanıtı hesap var olsun olmasın aynı işi yapar ve
    aynı sürede döner: yanıt süresinden hesabın varlığı çıkarılamaz."""
    from .tasks import send_password_reset_email

    send_password_reset_email.defer(email=email)
