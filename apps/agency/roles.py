"""Papéis e hierarquia.

Regra única de autorização entre pessoas: só se gerencia quem está ABAIXO na hierarquia, e só se
atribui papel ABAIXO do próprio. Assim ninguém promove alguém ao próprio nível ou acima,
admin não mexe em admin nem em owner, e owner nunca é atribuído pela API.
"""

from __future__ import annotations

from django.db import models


class Role(models.TextChoices):
    OWNER = "owner", "Proprietário"
    ADMIN = "admin", "Administrador"
    MANAGER = "manager", "Gerente"
    SELLER = "seller", "Vendedor"


RANK = {Role.SELLER: 1, Role.MANAGER: 2, Role.ADMIN: 3, Role.OWNER: 4}
ASSIGNABLE_ROLES = (Role.ADMIN, Role.MANAGER, Role.SELLER)
TEAM_MANAGERS = (Role.OWNER, Role.ADMIN)


def can_manage(actor_role: str, target_role: str) -> bool:
    return RANK[Role(actor_role)] > RANK[Role(target_role)]


def can_assign(actor_role: str, role: str) -> bool:
    return Role(role) != Role.OWNER and RANK[Role(actor_role)] > RANK[Role(role)]


def is_team_manager(role: str) -> bool:
    return Role(role) in TEAM_MANAGERS
