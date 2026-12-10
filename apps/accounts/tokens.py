"""Emissão, rotação e revogação de tokens.

- Access token: JWT HS256 de vida curta (5 min). Carrega sub (usuário), sid (sessão) e typ.
  A cada requisição a sessão é consultada no banco, então logout, remoção do membro e troca de
  senha cortam o acesso na hora, sem esperar o JWT expirar.
- Refresh token: valor opaco de 256 bits, uso único, guardado só como hash. Cada uso gera um novo.
  Apresentar de novo um refresh já usado indica roubo: a sessão inteira é revogada.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import Enum

import jwt
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import AuthSession, RefreshToken, User
from apps.common.crypto import hash_token, new_token

AUTH_SCHEME = "Bearer"  # esquema do cabeçalho Authorization (RFC 6750)


class TokenError(Exception):
    """Token ausente, malformado, expirado, revogado ou de outro tipo."""


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    access_expires_in: int
    refresh_token: str
    refresh_expires_in: int

    def as_response(self) -> dict:
        return {
            "token_type": AUTH_SCHEME,
            "access_token": self.access_token,
            "expires_in": self.access_expires_in,
            "refresh_token": self.refresh_token,
            "refresh_expires_in": self.refresh_expires_in,
        }


def _cfg(key: str):
    return settings.AUTH_TOKENS[key]


def _encode_access(user: User, session: AuthSession, now) -> tuple[str, int]:
    ttl = _cfg("ACCESS_TTL")
    exp = min(now + ttl, session.expires_at)
    payload = {
        "iss": _cfg("ISSUER"),
        "aud": _cfg("AUDIENCE"),
        "sub": str(user.pk),
        "sid": str(session.pk),
        "jti": uuid.uuid4().hex,
        "typ": "access",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, _cfg("SIGNING_KEY"), algorithm=_cfg("ALGORITHM"))
    return token, max(int((exp - now).total_seconds()), 0)


def _new_refresh(session: AuthSession, now) -> tuple[str, int]:
    raw = new_token()
    expires_at = min(now + _cfg("REFRESH_TTL"), session.expires_at)
    RefreshToken.objects.create(session=session, token_hash=hash_token(raw), created_at=now, expires_at=expires_at)
    return raw, max(int((expires_at - now).total_seconds()), 0)


def start_session(user: User) -> IssuedTokens:
    now = timezone.now()
    with transaction.atomic():
        session = AuthSession.objects.create(
            user=user, created_at=now, last_used_at=now, expires_at=now + _cfg("SESSION_MAX_AGE")
        )
        _enforce_session_limit(user, now)
        refresh, refresh_in = _new_refresh(session, now)
    access, access_in = _encode_access(user, session, now)
    return IssuedTokens(access, access_in, refresh, refresh_in)


def _enforce_session_limit(user: User, now) -> None:
    """Mantém no máximo MAX_ACTIVE_SESSIONS sessões ativas por pessoa; as mais antigas caem."""
    active = AuthSession.objects.filter(user=user, revoked_at__isnull=True, expires_at__gt=now).order_by("-created_at")
    excess = list(active.values_list("pk", flat=True)[_cfg("MAX_ACTIVE_SESSIONS") :])
    if excess:
        AuthSession.objects.filter(pk__in=excess).update(revoked_at=now, revoke_reason="session_limit")


def authenticate_access_token(token: str) -> tuple[User, AuthSession]:
    try:
        payload = jwt.decode(
            token,
            _cfg("SIGNING_KEY"),
            algorithms=[_cfg("ALGORITHM")],  # lista fixa: rejeita "none" e troca de algoritmo
            audience=_cfg("AUDIENCE"),
            issuer=_cfg("ISSUER"),
            options={"require": ["exp", "iat", "sub", "sid", "jti", "typ", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError("invalid") from exc
    if payload.get("typ") != "access":
        raise TokenError("wrong_type")
    try:
        session_id = uuid.UUID(str(payload["sid"]))
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise TokenError("invalid") from exc

    session = (
        AuthSession.objects.select_related("user", "user__membership").filter(pk=session_id, user_id=user_id).first()
    )
    if session is None or not session.is_active():
        raise TokenError("revoked")
    user = session.user
    if not user.is_active or not hasattr(user, "membership"):
        raise TokenError("inactive")
    return user, session


class RotationOutcome(Enum):
    OK = "ok"
    INVALID = "invalid"
    REUSED = "reused"


def rotate_refresh_token(raw: str) -> tuple[RotationOutcome, IssuedTokens | None, AuthSession | None]:
    """Troca um refresh token por um par novo. Reuso revoga a sessão (e o commit acontece antes do erro)."""
    now = timezone.now()
    with transaction.atomic():
        current = (
            RefreshToken.objects.select_related("session", "session__user", "session__user__membership")
            .filter(token_hash=hash_token(raw))
            .first()
        )
        if current is None:
            return RotationOutcome.INVALID, None, None
        session = current.session

        # Marca como usado só se ainda não foi (compare-and-set): duas chamadas simultâneas com o
        # mesmo token não conseguem ambas passar daqui.
        claimed = RefreshToken.objects.filter(pk=current.pk, used_at__isnull=True).update(used_at=now)
        if not claimed:
            if session.revoked_at is None:
                revoke_session(session, reason="refresh_reuse", now=now)
            return RotationOutcome.REUSED, None, session

        user = session.user
        if (
            current.expires_at <= now
            or not session.is_active(now)
            or not user.is_active
            or not hasattr(user, "membership")
        ):
            return RotationOutcome.INVALID, None, session

        AuthSession.objects.filter(pk=session.pk).update(last_used_at=now)
        refresh, refresh_in = _new_refresh(session, now)
    access, access_in = _encode_access(user, session, now)
    return RotationOutcome.OK, IssuedTokens(access, access_in, refresh, refresh_in), session


def revoke_session(session: AuthSession, *, reason: str, now=None) -> None:
    AuthSession.objects.filter(pk=session.pk, revoked_at__isnull=True).update(
        revoked_at=now or timezone.now(), revoke_reason=reason
    )


def revoke_all_sessions(user: User, *, reason: str) -> int:
    return AuthSession.objects.filter(user=user, revoked_at__isnull=True).update(
        revoked_at=timezone.now(), revoke_reason=reason
    )
