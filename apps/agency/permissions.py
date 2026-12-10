from __future__ import annotations

from rest_framework.permissions import BasePermission

from apps.agency.roles import is_team_manager


def role_of(user) -> str | None:
    membership = getattr(user, "membership", None) if user is not None else None
    return membership.role if membership is not None else None


class IsAgencyMember(BasePermission):
    """Padrão global: só quem tem vínculo ativo com a agência passa."""

    def has_permission(self, request, view) -> bool:
        user = request.user
        return bool(user is not None and user.is_authenticated and user.is_active and role_of(user))


class IsTeamManager(BasePermission):
    """Proprietário ou administrador."""

    def has_permission(self, request, view) -> bool:
        role = role_of(request.user)
        return role is not None and is_team_manager(role)
