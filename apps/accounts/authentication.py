from __future__ import annotations

from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, get_authorization_header

from apps.accounts.tokens import TokenError, authenticate_access_token


class JWTAuthentication(BaseAuthentication):
    """Authorization: Bearer <access_token>. Qualquer falha resulta na mesma resposta 401."""

    keyword = b"bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if not parts:
            return None
        if len(parts) != 2 or parts[0].lower() != self.keyword:
            raise exceptions.AuthenticationFailed()
        try:
            token = parts[1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise exceptions.AuthenticationFailed() from exc
        if len(token) > 2048:
            raise exceptions.AuthenticationFailed()
        try:
            user, session = authenticate_access_token(token)
        except TokenError as exc:
            raise exceptions.AuthenticationFailed() from exc
        return user, session

    def authenticate_header(self, request):
        return 'Bearer realm="agencia360"'
