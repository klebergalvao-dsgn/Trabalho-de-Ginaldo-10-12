"""Geração e hash de tokens opacos (convites, refresh tokens, redefinição de senha).

O valor bruto só existe em memória e na mensagem entregue ao destinatário; o banco guarda o SHA-256.
Tokens têm 256 bits de entropia, então um hash rápido (sem sal) é adequado: força bruta é inviável.
"""

from __future__ import annotations

import hashlib
import secrets


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
