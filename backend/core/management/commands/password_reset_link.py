from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from core import audit, password_reset


class Command(BaseCommand):
    help = (
        "Bir kullanıcı için tek kullanımlık şifre sıfırlama bağlantısı üretir (e-posta sunucusu "
        "yoksa yönetici bunu kişiye iletir). Bağlantı PASSWORD_RESET_TIMEOUT kadar geçerlidir; "
        "kullanıcı şifresini değiştirince ya da oturum açınca geçersiz olur."
    )

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, **opts):
        User = get_user_model()
        try:
            user = User.objects.get(**{User.USERNAME_FIELD: opts["username"]})
        except User.DoesNotExist:
            raise CommandError(f"Kullanıcı bulunamadı: {opts['username']}")
        if not user.is_active:
            raise CommandError("Bu hesap pasif; önce etkinleştirin.")
        url = password_reset.reset_url(user)
        audit.record("cli", "password_reset_link_created", user.get_username(), "ok")
        minutes = max(1, settings.PASSWORD_RESET_TIMEOUT // 60)
        self.stdout.write(f"Sıfırlama bağlantısı ({minutes} dakika geçerli, tek kullanımlık):")
        self.stdout.write(url)
