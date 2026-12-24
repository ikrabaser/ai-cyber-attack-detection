"""İki adımlı doğrulama: doğrulama uygulaması (TOTP, RFC 6238) ve tek kullanımlık kurtarma kodları.

Akış:
- Kullanıcı Hesap güvenliği sayfasında (/account/security/) şifresini ve uygulamadaki kodu girerek açar;
  10 kurtarma kodu bir kez gösterilir.
- Açıksa oturum açma iki adımdır: şifre doğruysa oturum HENÜZ açılmaz, kısa ömürlü bir "bekleyen giriş"
  oturuma yazılır ve /login/2fa/ kodu ister. Yanlış kodlar giriş deneme sınırına sayılır (aynı kilit).
- TWO_FACTOR_REQUIRED_ROLES'taki rollerde (ör. Administrator) iki adımlı doğrulama zorunludur: açmamış
  kullanıcı oturum açınca yalnızca Hesap güvenliği sayfasını kullanabilir (bkz. TwoFactorRequiredMiddleware).

Kod üretimi standart kütüphaneyle yapılır (HMAC-SHA1, 30 sn, 6 hane; Google Authenticator, Microsoft
Authenticator, 1Password, Bitwarden ile uyumlu). Saat kaymasına karşı bir önceki/sonraki adım da kabul
edilir; kabul edilen adım saklanır ve aynı ya da daha eski bir kod tekrar kullanılamaz.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import rbac
from .models import RecoveryCode, TwoFactorDevice

STEP = 30
DIGITS = 6
WINDOW = 1  # ± adım
ISSUER = "CyberGuard"
RECOVERY_COUNT = 10
PENDING_SESSION_KEY = "two_factor_pending"
SETUP_SESSION_KEY = "two_factor_setup_secret"
PENDING_TTL_SECONDS = 300


# --- TOTP --------------------------------------------------------------------------------------------

def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret):
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded)


def code_at(secret, step):
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** DIGITS)).zfill(DIGITS)


def current_step(now=None):
    return int((now if now is not None else time.time()) // STEP)


def match_step(secret, code, now=None, after_step=0):
    """Kod geçerliyse eşleşen adımı, değilse None döner. `after_step` ve öncesi kabul edilmez."""
    code = normalize_code(code)
    if len(code) != DIGITS or not code.isdigit():
        return None
    base = current_step(now)
    for step in range(base - WINDOW, base + WINDOW + 1):
        if step <= after_step:
            continue
        if hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def normalize_code(code):
    return "".join(ch for ch in str(code or "") if not ch.isspace())


def provisioning_uri(secret, username):
    label = quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def qr_svg_data_uri(uri):
    """Kurulum QR kodu: sunucuda SVG olarak üretilir (dış servis yok), sayfaya data: adresiyle gömülür."""
    import segno

    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#000", light="#fff")


def group_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


# --- Kullanıcı durumu -----------------------------------------------------------------------------------

def is_enabled(user):
    return bool(getattr(user, "pk", None)) and TwoFactorDevice.objects.filter(user_id=user.pk).exists()


def is_required(user):
    roles = set(settings.TWO_FACTOR_REQUIRED_ROLES)
    if not roles or user is None or not user.is_authenticated:
        return False
    if user.is_superuser and rbac.ADMINISTRATOR in roles:
        return True
    return bool(set(user.groups.values_list("name", flat=True)) & roles)


def enable(user, secret):
    """Cihazı kaydet, eski kurtarma kodlarını sil, yenilerini üret; açık metin kodları döner."""
    with transaction.atomic():
        TwoFactorDevice.objects.update_or_create(
            user=user, defaults={"secret": secret, "last_step": current_step(), "last_used_at": timezone.now()}
        )
        return regenerate_recovery_codes(user)


def disable(user):
    with transaction.atomic():
        TwoFactorDevice.objects.filter(user=user).delete()
        RecoveryCode.objects.filter(user=user).delete()


def _hash_recovery(code):
    return hashlib.sha256(normalize_recovery(code).encode()).hexdigest()


def normalize_recovery(code):
    return "".join(ch for ch in str(code or "").lower() if ch.isalnum())


def regenerate_recovery_codes(user):
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"  # karışan harfler yok (0/o, 1/l/i)
    codes = []
    RecoveryCode.objects.filter(user=user).delete()
    for _ in range(RECOVERY_COUNT):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    RecoveryCode.objects.bulk_create(RecoveryCode(user=user, code_hash=_hash_recovery(c)) for c in codes)
    return codes


def remaining_recovery_codes(user):
    return RecoveryCode.objects.filter(user=user, used_at__isnull=True).count()


def verify(user, code):
    """Uygulama kodu ya da kurtarma kodu. Başarılıysa "totp" / "recovery", değilse None.

    Kilitli satırla çalışır: aynı kod iki eşzamanlı istekte iki kez kabul edilmez.
    """
    with transaction.atomic():
        device = TwoFactorDevice.objects.select_for_update().filter(user=user).first()
        if device is None:
            return None
        cleaned = normalize_code(code)
        if cleaned.isdigit():
            step = match_step(device.secret, cleaned, after_step=device.last_step)
            if step is None:
                return None
            device.last_step = step
            device.last_used_at = timezone.now()
            device.save(update_fields=["last_step", "last_used_at"])
            return "totp"
        if len(normalize_recovery(code)) != 10:
            return None
        row = (
            RecoveryCode.objects.select_for_update()
            .filter(user=user, code_hash=_hash_recovery(code), used_at__isnull=True)
            .first()
        )
        if row is None:
            return None
        row.used_at = timezone.now()
        row.save(update_fields=["used_at"])
        return "recovery"
