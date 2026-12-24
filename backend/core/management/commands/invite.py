from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from core import invitations, rbac
from core.management.commands.set_role import ROLE_ALIASES
from core.models import Invitation


class Command(BaseCommand):
    help = (
        "Davetle hesap açma (bkz. core/invitations.py). invite <e-posta> <rol> bir davet oluşturur, "
        "e-posta sunucusu ayarlıysa gönderir ve tek kullanımlık bağlantıyı yazar. "
        "--list davetleri listeler, --revoke <e-posta> o adresin bekleyen davetini iptal eder."
    )

    def add_arguments(self, parser):
        parser.add_argument("email", nargs="?")
        parser.add_argument("role", nargs="?", help="viewer | analyst | responder | engineer | admin")
        parser.add_argument("--hours", type=int, default=None, help=f"Geçerlilik (varsayılan {settings.INVITE_TTL_HOURS})")
        parser.add_argument("--list", action="store_true", help="Davetleri listele")
        parser.add_argument("--revoke", metavar="E-POSTA", help="Bu adresin bekleyen davetini iptal et")

    def handle(self, *args, **opts):
        if opts["list"]:
            now = timezone.now()
            for inv in Invitation.objects.all()[:200]:
                self.stdout.write(
                    f"{inv.email:<32} {inv.role:<18} {inv.state(now):<9} "
                    f"son: {inv.expires_at:%Y-%m-%d %H:%M}"
                )
            return

        if opts["revoke"]:
            pending = [
                inv for inv in Invitation.objects.filter(email__iexact=opts["revoke"].strip())
                if inv.is_usable
            ]
            if not pending:
                raise CommandError("Bu adrese bekleyen davet yok.")
            for inv in pending:
                invitations.revoke(inv)
            self.stdout.write(self.style.SUCCESS(f"{len(pending)} davet iptal edildi."))
            return

        email, role_key = opts["email"], opts["role"]
        if not email or not role_key:
            raise CommandError("Kullanım: invite <e-posta> <rol>  |  invite --list  |  invite --revoke <e-posta>")
        role = ROLE_ALIASES.get(role_key.strip().lower())
        if role is None:
            raise CommandError(f"Bilinmeyen rol: {role_key}. Seçenekler: {', '.join(sorted(set(ROLE_ALIASES)))}")
        if opts["hours"] is not None and not 1 <= opts["hours"] <= 24 * 14:
            raise CommandError("--hours 1 ile 336 (14 gün) arasında olmalı.")
        try:
            invitation, token = invitations.create(email, role, hours=opts["hours"])
        except invitations.InvitationError as exc:
            raise CommandError(str(exc))
        try:
            sent = invitations.send(invitation, token)
        except Exception as exc:
            sent = False
            self.stderr.write(f"E-posta gönderilemedi: {exc.__class__.__name__}")
        label = rbac.role_labels()[role]
        self.stdout.write(self.style.SUCCESS(f"Davet oluşturuldu: {invitation.email} -> {label}"))
        if sent:
            self.stdout.write("Davet e-postası gönderildi.")
        self.stdout.write(f"Bağlantı (tek kullanımlık, {invitation.expires_at:%Y-%m-%d %H:%M}'e kadar):")
        self.stdout.write(invitations.invite_url(token))
