"""Regras de autenticação: login, refresh, logout e redefinição de senha."""

from __future__ import annotations

import logging
from datetime import timedelta
from functools import lru_cache

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone
from rest_framework import exceptions, serializers

from apps.accounts import tokens
from apps.accounts.models import AuthSession, PasswordResetToken, User, normalize_email
from apps.audit import services as audit
from apps.common.crypto import hash_token, new_token
from apps.common.mail import send_after_commit

logger = logging.getLogger("apps.accounts")


class InvalidCredentials(exceptions.AuthenticationFailed):
    default_code = "invalid_credentials"
    default_detail = "E-mail ou senha incorretos."


class InvalidRefreshToken(exceptions.AuthenticationFailed):
    default_code = "invalid_refresh_token"
    default_detail = "Refresh token inválido, expirado ou revogado."


class InvalidResetToken(exceptions.ValidationError):
    default_code = "invalid_reset_token"


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return make_password(new_token())


def password_errors(password: str, user: User) -> list[str]:
    try:
        validate_password(password, user=user)
    except DjangoValidationError as exc:
        return list(exc.messages)
    return []


def ensure_valid_password(password: str, user: User, field: str = "password") -> None:
    errors = password_errors(password, user)
    if errors:
        raise serializers.ValidationError({field: errors})


def login(email: str, password: str) -> tokens.IssuedTokens:
    user = User.objects.select_related("membership").filter(email=normalize_email(email)).first()
    if user is None:
        # Mesmo custo de Argon2 de um login real: o tempo de resposta não revela se o e-mail existe.
        check_password(password, _dummy_hash())
        raise InvalidCredentials()
    if not user.check_password(password) or not user.is_active or not hasattr(user, "membership"):
        logger.info("Login recusado para usuário %s", user.pk)
        raise InvalidCredentials()

    issued = tokens.start_session(user)
    with transaction.atomic():
        User.objects.filter(pk=user.pk).update(last_login=timezone.now())
        audit.record("auth.login", entity_type="user", entity_id=user.pk, actor=user)
    return issued


def refresh(raw_token: str) -> tokens.IssuedTokens:
    outcome, issued, session = tokens.rotate_refresh_token(raw_token)
    if outcome is tokens.RotationOutcome.REUSED and session is not None and session.revoked_at is None:
        logger.warning("Reuso de refresh token: sessão %s revogada", session.pk)
        with transaction.atomic():
            audit.record(
                "auth.refresh_reuse_detected",
                entity_type="session",
                entity_id=session.pk,
                actor=session.user_id,
            )
    if outcome is not tokens.RotationOutcome.OK or issued is None:
        raise InvalidRefreshToken()
    return issued


def logout(user: User, session: AuthSession) -> None:
    with transaction.atomic():
        tokens.revoke_session(session, reason="logout")
        audit.record("auth.logout", entity_type="session", entity_id=session.pk, actor=user)


def request_password_reset(email: str) -> None:
    """Sempre termina em silêncio: quem chama não descobre se o e-mail existe."""
    user = User.objects.select_related("membership").filter(email=normalize_email(email)).first()
    if user is None or not user.is_active or not hasattr(user, "membership"):
        return

    cfg = settings.AUTH_TOKENS
    now = timezone.now()
    with transaction.atomic():
        recent = PasswordResetToken.objects.filter(user=user, created_at__gte=now - timedelta(hours=1)).count()
        if recent >= cfg["PASSWORD_RESET_MAX_PER_HOUR"]:
            return
        # Só o link mais recente vale.
        PasswordResetToken.objects.filter(user=user, used_at__isnull=True).update(used_at=now)
        raw = new_token()
        PasswordResetToken.objects.create(
            user=user, token_hash=hash_token(raw), created_at=now, expires_at=now + cfg["PASSWORD_RESET_TTL"]
        )
        audit.record("auth.password_reset_requested", entity_type="user", entity_id=user.pk, actor=user)
        minutes = int(cfg["PASSWORD_RESET_TTL"].total_seconds() // 60)
        send_after_commit(
            "Agência 360 — redefinição de senha",
            (
                f"Olá, {user.full_name}.\n\n"
                f"Use o código abaixo para criar uma nova senha (válido por {minutes} minutos, uma única vez):\n\n"
                f"{raw}\n\n"
                "Envie-o em POST /api/v1/auth/password-reset/confirm. Se não foi você, ignore este e-mail."
            ),
            user.email,
        )


def confirm_password_reset(raw_token: str, new_password: str) -> None:
    now = timezone.now()
    record = (
        PasswordResetToken.objects.select_related("user", "user__membership")
        .filter(token_hash=hash_token(raw_token), used_at__isnull=True, expires_at__gt=now)
        .first()
    )
    if record is None or not record.user.is_active or not hasattr(record.user, "membership"):
        raise InvalidResetToken({"token": ["Código inválido, expirado ou já utilizado."]})
    user = record.user
    # Valida a senha antes de consumir o código: senha fraca não queima o link.
    ensure_valid_password(new_password, user, field="new_password")

    with transaction.atomic():
        claimed = PasswordResetToken.objects.filter(pk=record.pk, used_at__isnull=True, expires_at__gt=now).update(
            used_at=now
        )
        if not claimed:
            raise InvalidResetToken({"token": ["Código inválido, expirado ou já utilizado."]})
        PasswordResetToken.objects.filter(user=user, used_at__isnull=True).update(used_at=now)
        user.set_password(new_password)
        user.save(update_fields=["password"])
        tokens.revoke_all_sessions(user, reason="password_reset")
        audit.record("auth.password_reset_completed", entity_type="user", entity_id=user.pk, actor=user)
