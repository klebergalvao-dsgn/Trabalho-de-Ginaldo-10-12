from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit.models import AuditLog

GENESIS_HASH = "0" * 64

ACTIONS = {
    "agency.bootstrapped": "Agência inicializada",
    "agency.renamed": "Agência renomeada",
    "auth.login": "Login",
    "auth.logout": "Logout",
    "auth.refresh_reuse_detected": "Reuso de refresh token detectado (sessão revogada)",
    "auth.password_reset_requested": "Redefinição de senha solicitada",
    "auth.password_reset_completed": "Senha redefinida",
    "invitation.created": "Convite criado",
    "invitation.revoked": "Convite revogado",
    "invitation.expired": "Convite expirado",
    "invitation.accepted": "Convite aceito",
    "member.joined": "Membro entrou",
    "member.role_changed": "Papel de membro alterado",
    "member.removed": "Membro removido",
    "member.left": "Membro saiu",
}

_FORBIDDEN_METADATA = ("password", "senha", "token", "secret", "hash")


def _key() -> bytes:
    return settings.AUDIT_HMAC_KEY.encode("utf-8")


def compute_hash(
    *, prev_hash: str, created_at, actor_id, action: str, entity_type: str, entity_id: str, metadata: dict[str, Any]
) -> str:
    payload = json.dumps(
        {
            "prev": prev_hash,
            "at": created_at.isoformat(),
            "actor": str(actor_id) if actor_id else None,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(_key(), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _check_metadata(metadata: dict[str, Any]) -> None:
    for key in metadata:
        if any(word in key.lower() for word in _FORBIDDEN_METADATA):
            raise ValueError(f"Metadado sensível não pode ir para a auditoria: {key}")


def record(
    action: str, *, entity_type: str, entity_id: Any = "", actor=None, metadata: dict[str, Any] | None = None
) -> AuditLog:
    """Grava um evento. Deve rodar dentro da mesma transação da operação auditada."""
    if action not in ACTIONS:
        raise ValueError(f"Ação de auditoria desconhecida: {action}")
    metadata = dict(metadata or {})
    _check_metadata(metadata)
    actor_id = getattr(actor, "pk", actor)
    with transaction.atomic():
        # Com transaction_mode=IMMEDIATE, escritas são serializadas: a leitura do último hash
        # e a inclusão acontecem sem que outra transação intercale.
        prev = AuditLog.objects.order_by("-id").values_list("entry_hash", flat=True).first() or GENESIS_HASH
        created_at = timezone.now()
        entity_id = str(entity_id) if entity_id else ""
        entry = AuditLog(
            created_at=created_at,
            actor_id=actor_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            metadata=metadata,
            prev_hash=prev,
            entry_hash=compute_hash(
                prev_hash=prev,
                created_at=created_at,
                actor_id=actor_id,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                metadata=metadata,
            ),
        )
        entry.save()
    return entry


@dataclass(frozen=True)
class ChainProblem:
    entry_id: int
    reason: str


def verify_chain(entries: Iterable[AuditLog] | None = None) -> list[ChainProblem]:
    """Recalcula a cadeia inteira em ordem crescente e lista as linhas inconsistentes."""
    problems: list[ChainProblem] = []
    expected_prev = GENESIS_HASH
    rows = entries if entries is not None else AuditLog.objects.order_by("id").iterator()
    for row in rows:
        if row.prev_hash != expected_prev:
            problems.append(ChainProblem(row.id, "elo anterior não confere (linha removida ou inserida fora de ordem)"))
        recomputed = compute_hash(
            prev_hash=row.prev_hash,
            created_at=row.created_at,
            actor_id=row.actor_id,
            action=row.action,
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            metadata=row.metadata,
        )
        if not hmac.compare_digest(recomputed, row.entry_hash):
            problems.append(ChainProblem(row.id, "conteúdo alterado"))
        expected_prev = row.entry_hash
    return problems


def label(action: str) -> str:
    return ACTIONS.get(action, action)
