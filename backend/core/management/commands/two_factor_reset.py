from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from core import audit, two_factor


class Command(BaseCommand):
    help = (
        "Bir kullanıcının iki adımlı doğrulamasını ve kurtarma kodlarını siler (telefon ve kodlar "
        "kaybolduysa). Kullanıcı bir sonraki girişte yeniden açar."
    )

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, **opts):
        User = get_user_model()
        try:
            user = User.objects.get(**{User.USERNAME_FIELD: opts["username"]})
        except User.DoesNotExist:
            raise CommandError(f"Kullanıcı bulunamadı: {opts['username']}")
        if not two_factor.is_enabled(user):
            raise CommandError("Bu kullanıcıda iki adımlı doğrulama açık değil.")
        two_factor.disable(user)
        audit.record("cli", "two_factor_reset", user.get_username(), "ok")
        self.stdout.write(self.style.SUCCESS(f"{user.get_username()}: iki adımlı doğrulama sıfırlandı."))
