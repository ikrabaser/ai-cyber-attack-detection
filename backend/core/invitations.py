"""Davetle hesap açma.

Akış: yönetici (Administrator rolü) bir e-posta ve rol girer → tek kullanımlık, süreli bir bağlantı
oluşur → bağlantı e-postayla gider (EMAIL_HOST ayarlıysa) ya da yöneticiye gösterilir → kişi bağlantıyı
açar, kullanıcı adını ve şifresini kendisi belirler → hesap o rolle açılır, davet kapanır.

Güvenlik notları:
- Belirteç 256 bitlik rastgele bir değerdir (secrets.token_urlsafe(32)); veritabanında yalnızca
  SHA-256 özeti durur. Bağlantıyı yalnızca davet oluşturulurken bir kez görebilirsiniz.
- Geçersiz, süresi dolmuş, kullanılmış ve iptal edilmiş belirteçler dışarıya AYNI yanıtı verir:
  hangisi olduğu bağlantıyı deneyen birine söylenmez.
- Kabul bir veritabanı kilidiyle (select_for_update) yapılır: aynı bağlantı iki kez kullanılamaz.
"""

import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.mail import send_mail
from django.db import transaction
from django.utils import timezone

from . import audit, rbac
from .models import Invitation


class InvitationError(Exception):
    pass


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def invite_url(token, base_url=None):
    base = (base_url or settings.PANEL_BASE_URL).rstrip("/")
    return f"{base}/invite/{token}/"


def create(email, role, created_by=None, hours=None):
    """Davet oluştur; (davet, belirteç) döner. Belirteç yalnızca burada açık metin olarak vardır."""
    email = (email or "").strip().lower()
    if role not in rbac.ROLE_PERMISSIONS:
        raise InvitationError(f"Bilinmeyen rol: {role}")
    User = get_user_model()
    if User.objects.filter(email__iexact=email).exists():
        raise InvitationError("Bu e-posta adresiyle zaten bir hesap var.")
    now = timezone.now()
    if Invitation.objects.filter(
        email__iexact=email, accepted_at__isnull=True, revoked_at__isnull=True, expires_at__gt=now
    ).exists():
        raise InvitationError("Bu adrese bekleyen bir davet var; yenisi için önce onu iptal edin.")
    token = secrets.token_urlsafe(32)
    invitation = Invitation.objects.create(
        email=email,
        role=role,
        token_hash=hash_token(token),
        created_by=created_by,
        expires_at=now + timedelta(hours=hours or settings.INVITE_TTL_HOURS),
    )
    audit.record(_actor(created_by), "invitation_created", email, "ok", role=role, invitation=invitation.pk)
    return invitation, token


def find_usable(token):
    """Kullanılabilir daveti döndür; değilse None (nedeni ne olursa olsun)."""
    if not token or len(token) > 100:
        return None
    invitation = Invitation.objects.filter(token_hash=hash_token(token)).first()
    if invitation is None or not invitation.is_usable:
        return None
    return invitation


def accept(token, username, password):
    """Daveti kabul edip hesabı aç. Doğrulama (kullanıcı adı, şifre kuralları) formda yapılır."""
    User = get_user_model()
    with transaction.atomic():
        invitation = (
            Invitation.objects.select_for_update().filter(token_hash=hash_token(token)).first()
        )
        if invitation is None or not invitation.is_usable:
            raise InvitationError("Davet geçersiz.")
        if User.objects.filter(**{f"{User.USERNAME_FIELD}__iexact": username}).exists():
            raise InvitationError("Bu kullanıcı adı alınmış.")
        user = User.objects.create_user(username=username, email=invitation.email, password=password)
        assign_role(user, invitation.role)
        invitation.accepted_at = timezone.now()
        invitation.accepted_user = user
        invitation.save(update_fields=["accepted_at", "accepted_user"])
        audit.record(
            f"user:{user.get_username()}", "invitation_accepted", invitation.email, "ok",
            role=invitation.role, invitation=invitation.pk,
        )
    return user


def revoke(invitation, by=None):
    if invitation.accepted_at or invitation.revoked_at:
        return False
    invitation.revoked_at = timezone.now()
    invitation.save(update_fields=["revoked_at"])
    audit.record(_actor(by), "invitation_revoked", invitation.email, "ok", invitation=invitation.pk)
    return True


def assign_role(user, role):
    """Kullanıcıyı tek bir role koy (diğer rol gruplarından çıkar). Administrator /admin/ için
    is_staff'ı da açar, diğer roller kapatır; süper kullanıcıya dokunulmaz."""
    groups = {g.name: g for g in Group.objects.filter(name__in=list(rbac.ROLE_PERMISSIONS))}
    if role not in groups:
        raise InvitationError(f"Rol grubu yok: {role} (migrate çalıştırıldı mı?)")
    user.groups.remove(*[g for name, g in groups.items() if name != role])
    user.groups.add(groups[role])
    if not user.is_superuser:
        user.is_staff = role == rbac.ADMINISTRATOR
        user.save(update_fields=["is_staff"])


def send(invitation, token, base_url=None):
    """Davet e-postasını gönder. E-posta sunucusu ayarlı değilse False döner (bağlantı elle iletilir).

    Metin iki dilli: davet edilen kişinin dilini henüz bilmiyoruz.
    """
    if not settings.EMAIL_HOST:
        return False
    url = invite_url(token, base_url)
    hours = max(1, round((invitation.expires_at - invitation.created_at).total_seconds() / 3600))
    body = (
        "CyberGuard çalışma alanına davet edildiniz.\n\n"
        f"Hesabınızı açmak ve şifrenizi belirlemek için bu bağlantıyı açın ({hours} saat geçerli, "
        f"tek kullanımlık):\n{url}\n\n"
        "Bu daveti beklemiyorsanız e-postayı yok sayabilirsiniz.\n\n"
        "---\n\n"
        "You have been invited to the CyberGuard workspace.\n\n"
        f"Open this link to create your account and set your password (valid for {hours} hours, "
        f"single use):\n{url}\n\n"
        "If you were not expecting this invitation, you can ignore this email.\n"
    )
    send_mail(
        "CyberGuard daveti / invitation",
        body,
        settings.NOTIFY_EMAIL_FROM,
        [invitation.email],
        fail_silently=False,
    )
    return True


def _actor(user):
    return f"user:{user.get_username()}" if user is not None else "cli"
