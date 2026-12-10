"""Limites de requisição.

As taxas são lidas das settings a cada chamada (e não congeladas na importação), o que permite
ajustá-las por ambiente. Os limites por e-mail guardam só o hash do e-mail no cache.
"""

from __future__ import annotations

import hashlib

from django.conf import settings
from rest_framework.throttling import SimpleRateThrottle


class _SettingsRateThrottle(SimpleRateThrottle):
    scope = ""

    def get_rate(self):
        return settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"][self.scope]

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


class AnonThrottle(_SettingsRateThrottle):
    scope = "anon"

    def get_cache_key(self, request, view):
        if request.user is not None and request.user.is_authenticated:
            return None
        return super().get_cache_key(request, view)


class UserThrottle(_SettingsRateThrottle):
    scope = "user"

    def get_cache_key(self, request, view):
        if request.user is None or not request.user.is_authenticated:
            return None
        return self.cache_format % {"scope": self.scope, "ident": str(request.user.pk)}


class _EmailThrottle(_SettingsRateThrottle):
    """Limita por e-mail informado no corpo, para conter ataques distribuídos em vários IPs."""

    def get_cache_key(self, request, view):
        # Sem try/except: JSON malformado ou tipo de mídia errado precisam virar 400/415 aqui mesmo.
        # (Engolir o erro faria o DRF tratar o corpo como vazio dali em diante.)
        data = request.data
        email = data.get("email") if isinstance(data, dict) else None
        if not isinstance(email, str) or not email.strip():
            return None
        digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
        return self.cache_format % {"scope": self.scope, "ident": digest}


class LoginIPThrottle(_SettingsRateThrottle):
    scope = "login_ip"


class LoginEmailThrottle(_EmailThrottle):
    scope = "login_email"


class RefreshThrottle(_SettingsRateThrottle):
    scope = "refresh"


class PasswordResetIPThrottle(_SettingsRateThrottle):
    scope = "password_reset_ip"


class PasswordResetEmailThrottle(_EmailThrottle):
    scope = "password_reset_email"


class PasswordResetConfirmThrottle(_SettingsRateThrottle):
    scope = "password_reset_confirm"


class InvitationAcceptThrottle(_SettingsRateThrottle):
    scope = "invitation_accept"
