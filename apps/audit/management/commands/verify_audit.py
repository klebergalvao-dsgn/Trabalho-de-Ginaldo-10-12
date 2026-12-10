from django.core.management.base import BaseCommand, CommandError

from apps.audit.models import AuditLog
from apps.audit.services import verify_chain


class Command(BaseCommand):
    help = "Recalcula a cadeia de HMAC da auditoria e aponta registros alterados, removidos ou inseridos por fora."

    def handle(self, *args, **options):
        problems = verify_chain()
        total = AuditLog.objects.count()
        if problems:
            for p in problems:
                self.stderr.write(f"registro {p.entry_id}: {p.reason}")
            raise CommandError(f"Auditoria inconsistente: {len(problems)} problema(s) em {total} registro(s).")
        self.stdout.write(self.style.SUCCESS(f"Auditoria íntegra: {total} registro(s) verificados."))
