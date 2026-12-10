"""Envio de e-mail só depois do commit e fora do ciclo da requisição. O conteúdo nunca vai para o log."""

from __future__ import annotations

import logging

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction

from apps.common.background import run_in_background

logger = logging.getLogger("apps.mail")


def _send(subject: str, body: str, to: str) -> None:
    try:
        send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, [to], fail_silently=False)
    except Exception:  # falha de SMTP não deve derrubar a operação já concluída
        logger.exception("Falha ao enviar e-mail (assunto: %s)", subject)


def send_after_commit(subject: str, body: str, to: str) -> None:
    transaction.on_commit(lambda: run_in_background(_send, subject, body, to))
