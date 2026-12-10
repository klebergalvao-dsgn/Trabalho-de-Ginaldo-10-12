"""Inicialização segura: cria a agência e o proprietário uma única vez.

A senha nunca vai na linha de comando (ficaria no histórico do shell e na lista de processos):
vem da variável BOOTSTRAP_OWNER_PASSWORD ou é digitada sem eco.
"""

import getpass
import os

from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.management.base import BaseCommand, CommandError
from rest_framework.exceptions import ValidationError

from apps.agency.services import BootstrapError, bootstrap


class Command(BaseCommand):
    help = "Cria a agência e a conta do proprietário (só funciona uma vez)."

    def add_arguments(self, parser):
        parser.add_argument("--agency-name", required=True)
        parser.add_argument("--owner-email", required=True)
        parser.add_argument("--owner-name", required=True)

    def _password(self) -> str:
        from_env = os.environ.get("BOOTSTRAP_OWNER_PASSWORD")
        if from_env:
            return from_env
        first = getpass.getpass("Senha do proprietário: ")
        if first != getpass.getpass("Repita a senha: "):
            raise CommandError("As senhas não coincidem.")
        return first

    def handle(self, *args, agency_name, owner_email, owner_name, **options):
        try:
            owner = bootstrap(
                agency_name=agency_name,
                owner_email=owner_email,
                owner_name=owner_name,
                owner_password=self._password(),
            )
        except BootstrapError as exc:
            raise CommandError(str(exc)) from exc
        except DjangoValidationError as exc:
            raise CommandError("Dados inválidos: " + " ".join(exc.messages)) from exc
        except ValidationError as exc:
            messages = [m for msgs in exc.detail.values() for m in msgs] if isinstance(exc.detail, dict) else exc.detail
            raise CommandError("Senha recusada: " + " ".join(str(m) for m in messages)) from exc
        self.stdout.write(self.style.SUCCESS(f"Agência criada. Proprietário: {owner.email}"))
