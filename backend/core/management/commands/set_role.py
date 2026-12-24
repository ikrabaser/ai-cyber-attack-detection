from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from core import audit, rbac

ROLE_ALIASES = {
    "viewer": rbac.VIEWER,
    "analyst": rbac.ANALYST,
    "responder": rbac.RESPONDER,
    "engineer": rbac.SECURITY_ENGINEER,
    "security-engineer": rbac.SECURITY_ENGINEER,
    "admin": rbac.ADMINISTRATOR,
    "administrator": rbac.ADMINISTRATOR,
}


class Command(BaseCommand):
    help = (
        "Bir kullanıcının panel rolünü ayarlar (bkz. core/rbac.py). Önceki rol grupları kaldırılır, "
        "yenisi eklenir. Administrator rolü /admin/ için is_staff'ı da açar; diğer roller kapatır "
        "(süper kullanıcıya dokunulmaz). --list ile kullanıcıları ve rollerini listeler."
    )

    def add_arguments(self, parser):
        parser.add_argument("username", nargs="?")
        parser.add_argument("role", nargs="?", help="viewer | analyst | responder | engineer | admin")
        parser.add_argument("--list", action="store_true", help="Kullanıcıları ve rollerini listele")

    def handle(self, *args, **opts):
        # Rol tanımları koddan değişmiş olabilir: her çalıştırmada grupları tanımla eşitle.
        groups = rbac.sync_roles(Group, Permission)
        User = get_user_model()

        if opts["list"]:
            for user in User.objects.order_by("username"):
                role = rbac.role_of(user) or "-"
                flags = " (süper kullanıcı)" if user.is_superuser else ""
                state = "" if user.is_active else " [pasif]"
                self.stdout.write(f"{user.get_username():<24} {role}{flags}{state}")
            return

        username, role_key = opts["username"], opts["role"]
        if not username or not role_key:
            raise CommandError("Kullanım: set_role <kullanıcı> <rol>  ya da  set_role --list")
        role = ROLE_ALIASES.get(role_key.strip().lower())
        if role is None:
            raise CommandError(f"Bilinmeyen rol: {role_key}. Seçenekler: {', '.join(sorted(set(ROLE_ALIASES)))}")
        try:
            user = User.objects.get(**{User.USERNAME_FIELD: username})
        except User.DoesNotExist:
            raise CommandError(f"Kullanıcı bulunamadı: {username}")

        with transaction.atomic():
            user.groups.remove(*[g for name, g in groups.items() if name != role])
            user.groups.add(groups[role])
            if not user.is_superuser:
                user.is_staff = role == rbac.ADMINISTRATOR
                user.save(update_fields=["is_staff"])
            audit.record("cli:set_role", "set_role", user.get_username(), "ok", role=role)

        self.stdout.write(self.style.SUCCESS(f"{user.get_username()} -> {role}"))
