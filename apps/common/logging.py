"""Filtro de log que mascara valores sensíveis (senhas, tokens, cabeçalho Authorization)."""

from __future__ import annotations

import logging
import re

_SENSITIVE = re.compile(
    r"""(?ix)
    (?P<key>["']?(?:password|new_password|senha|token|refresh_token|access_token|authorization|secret)["']?
      \s*[:=]\s*["']?)
    (?P<value>[^"'\s,}]+)
    """
)
_BEARER = re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_\.=]+")


def redact(text: str) -> str:
    text = _BEARER.sub("Bearer [REDACTED]", text)
    return _SENSITIVE.sub(lambda m: f"{m.group('key')}[REDACTED]", text)


class RedactSensitiveFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - nunca derrubar o log por causa do filtro
            return True
        redacted = redact(message)
        if redacted != message:
            record.msg, record.args = redacted, ()
        return True
