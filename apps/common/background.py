"""Execução fora do ciclo da requisição.

Usado onde o tempo de resposta não pode depender de dados secretos (ex.: se um e-mail está
cadastrado). A requisição faz sempre o mesmo trabalho: valida, agenda e responde.
Com BACKGROUND_JOBS_ASYNC=false (testes), roda na hora, na mesma thread.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from django.conf import settings
from django.db import connections

logger = logging.getLogger("apps.background")


def _guarded(fn: Callable, args: tuple) -> None:
    try:
        fn(*args)
    except Exception:  # erro em segundo plano não tem a quem responder: só o log registra
        logger.exception("Falha em tarefa de segundo plano: %s", getattr(fn, "__qualname__", fn))
    finally:
        connections.close_all()


def run_in_background(fn: Callable, *args) -> None:
    if settings.BACKGROUND_JOBS_ASYNC:
        threading.Thread(target=_guarded, args=(fn, args), daemon=True).start()
    else:
        fn(*args)
