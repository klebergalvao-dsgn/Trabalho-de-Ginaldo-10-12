"""Remove credenciais que não servem mais para nada (vencidas, usadas ou revogadas).

Não toca na auditoria. Pode rodar periodicamente (cron). Use --dry-run para só contar.
"""

from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.accounts.models import AuthSession, PasswordResetToken, RefreshToken


class Command(BaseCommand):
    help = "Apaga refresh tokens, códigos de redefinição e sessões encerradas há mais de N dias."

    def add_arguments(self, parser):
        parser.add_argument("--older-than-days", type=int, default=30)
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, older_than_days, dry_run, **options):
        cutoff = timezone.now() - timedelta(days=older_than_days)
        now = timezone.now()
        querysets = {
            "refresh tokens": RefreshToken.objects.filter(Q(expires_at__lt=cutoff) | Q(used_at__lt=cutoff)),
            "códigos de redefinição": PasswordResetToken.objects.filter(
                Q(expires_at__lt=cutoff) | Q(used_at__lt=cutoff)
            ),
            "sessões": AuthSession.objects.filter(
                Q(revoked_at__lt=cutoff) | Q(expires_at__lt=cutoff), expires_at__lt=now
            ),
        }
        with transaction.atomic():
            for label, qs in querysets.items():
                count = qs.count()
                if not dry_run:
                    qs.delete()
                self.stdout.write(f"{label}: {count} {'seriam removidos' if dry_run else 'removidos'}")
