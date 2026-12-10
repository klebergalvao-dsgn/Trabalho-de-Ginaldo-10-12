"""Regras da agência: inicialização, equipe, convites e painel."""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.accounts import tokens
from apps.accounts.models import User, normalize_email
from apps.accounts.services import ensure_valid_password
from apps.accounts.validators import validate_display_name
from apps.agency.models import Agency, Invitation, InvitationStatus, Membership
from apps.agency.roles import Role, can_assign, can_manage, is_team_manager
from apps.audit import services as audit
from apps.audit.models import AuditLog
from apps.common.crypto import hash_token, new_token
from apps.common.exceptions import Conflict, DomainError, Forbidden, NotFound
from apps.common.mail import send_after_commit


class BootstrapError(Exception):
    pass


# --- Inicialização -----------------------------------------------------------
def bootstrap(*, agency_name: str, owner_email: str, owner_name: str, owner_password: str) -> User:
    """Cria a agência e o proprietário. Só funciona uma vez: depois disso, só por convite."""
    with transaction.atomic():
        if Agency.objects.exists() or Membership.objects.filter(role=Role.OWNER).exists():
            raise BootstrapError("A agência já foi inicializada.")
        agency_name = validate_display_name(agency_name)
        owner_name = validate_display_name(owner_name)
        email = normalize_email(owner_email)
        if User.objects.filter(email=email).exists():
            raise BootstrapError("Já existe uma conta com esse e-mail.")
        candidate = User(email=email, full_name=owner_name)
        ensure_valid_password(owner_password, candidate)
        agency = Agency.objects.create(id=Agency.SINGLETON_ID, name=agency_name)
        owner = User.objects.create_user(email=email, full_name=owner_name, password=owner_password)
        Membership.objects.create(user=owner, role=Role.OWNER)
        audit.record(
            "agency.bootstrapped",
            entity_type="agency",
            entity_id=agency.pk,
            actor=owner,
            metadata={"owner_id": str(owner.pk)},
        )
    return owner


def get_agency() -> Agency:
    agency = Agency.objects.filter(pk=Agency.SINGLETON_ID).first()
    if agency is None:
        raise NotFound(message="A agência ainda não foi inicializada.")
    return agency


def rename_agency(actor: User, name: str) -> Agency:
    with transaction.atomic():
        agency = get_agency()
        old = agency.name
        if old == name:
            return agency
        Agency.objects.filter(pk=agency.pk).update(name=name, updated_at=timezone.now())
        audit.record(
            "agency.renamed", entity_type="agency", entity_id=agency.pk, actor=actor, metadata={"from": old, "to": name}
        )
    agency.refresh_from_db()
    return agency


# --- Equipe ------------------------------------------------------------------
def _membership_or_404(user_id) -> Membership:
    membership = Membership.objects.select_related("user").filter(user_id=user_id).first()
    if membership is None:
        raise NotFound(message="Membro não encontrado.")
    return membership


def change_role(actor: User, target_user_id, new_role: str) -> Membership:
    actor_role = actor.membership.role
    target = _membership_or_404(target_user_id)
    if target.user_id == actor.pk:
        raise Forbidden("cannot_change_own_role", "Você não pode alterar o seu próprio papel.")
    if target.role == Role.OWNER:
        raise Forbidden("owner_is_protected", "O papel do proprietário não pode ser alterado.")
    if new_role == Role.OWNER:
        raise Forbidden("owner_not_assignable", "O papel de proprietário não pode ser atribuído.")
    if not can_manage(actor_role, target.role) or not can_assign(actor_role, new_role):
        raise Forbidden("insufficient_role", "Seu papel não permite essa alteração.")
    if target.role == new_role:
        return target

    old_role = target.role
    with transaction.atomic():
        # Só altera se o papel ainda for o que foi checado (evita corrida com outra alteração).
        changed = Membership.objects.filter(pk=target.pk, role=old_role).update(
            role=new_role, updated_at=timezone.now()
        )
        if not changed:
            raise Conflict("concurrent_change", "O papel foi alterado por outra pessoa. Tente de novo.")
        audit.record(
            "member.role_changed",
            entity_type="user",
            entity_id=target.user_id,
            actor=actor,
            metadata={"from": old_role, "to": new_role},
        )
    target.refresh_from_db()
    return target


def remove_member(actor: User, target_user_id) -> None:
    target = _membership_or_404(target_user_id)
    leaving = target.user_id == actor.pk
    if target.role == Role.OWNER:
        raise Forbidden("owner_is_protected", "O proprietário não pode ser removido.")
    actor_role = actor.membership.role
    # Remover outra pessoa é tarefa de gestor (proprietário/administrador) e só para quem está abaixo.
    if not leaving and not (is_team_manager(actor_role) and can_manage(actor_role, target.role)):
        raise Forbidden("insufficient_role", "Seu papel não permite remover este membro.")

    with transaction.atomic():
        deleted, _ = Membership.objects.filter(pk=target.pk, role=target.role).delete()
        if not deleted:
            raise Conflict("concurrent_change", "O membro foi alterado por outra pessoa. Tente de novo.")
        User.objects.filter(pk=target.user_id).update(is_active=False)
        tokens.revoke_all_sessions(target.user, reason="member_removed")
        audit.record(
            "member.left" if leaving else "member.removed",
            entity_type="user",
            entity_id=target.user_id,
            actor=actor,
            metadata={"role": target.role},
        )


# --- Convites ----------------------------------------------------------------
@dataclass(frozen=True)
class CreatedInvitation:
    invitation: Invitation
    token: str


def _expire_stale(email: str, actor) -> None:
    now = timezone.now()
    stale = list(
        Invitation.objects.filter(email=email, status=InvitationStatus.PENDING, expires_at__lte=now).values_list(
            "pk", flat=True
        )
    )
    for pk in stale:
        if Invitation.objects.filter(pk=pk, status=InvitationStatus.PENDING).update(
            status=InvitationStatus.EXPIRED, closed_at=now
        ):
            audit.record("invitation.expired", entity_type="invitation", entity_id=pk, actor=actor)


def create_invitation(actor: User, email: str, role: str) -> CreatedInvitation:
    if not can_assign(actor.membership.role, role):
        raise Forbidden("insufficient_role", "Seu papel não permite convidar alguém com esse papel.")
    email = normalize_email(email)
    if Membership.objects.filter(user__email=email).exists():
        raise Conflict("already_member", "Essa pessoa já faz parte da equipe.")

    raw = new_token()
    now = timezone.now()
    try:
        with transaction.atomic():
            _expire_stale(email, actor)
            invitation = Invitation.objects.create(
                email=email,
                role=role,
                token_hash=hash_token(raw),
                invited_by=actor,
                created_at=now,
                expires_at=now + settings.AUTH_TOKENS["INVITATION_TTL"],
            )
            audit.record(
                "invitation.created",
                entity_type="invitation",
                entity_id=invitation.pk,
                actor=actor,
                metadata={"role": role},
            )
            days = settings.AUTH_TOKENS["INVITATION_TTL"].days
            send_after_commit(
                "Agência 360 — convite para a equipe",
                (
                    f"Você foi convidado(a) para a equipe da agência {get_agency().name}.\n\n"
                    f"Código do convite (válido por {days} dias, uma única vez):\n\n{raw}\n\n"
                    "Envie-o em POST /api/v1/invitations/accept com seu nome e uma senha."
                ),
                email,
            )
    except IntegrityError as exc:
        raise Conflict("pending_invitation_exists", "Já existe um convite pendente para esse e-mail.") from exc
    return CreatedInvitation(invitation, raw)


def list_open_invitations():
    return Invitation.objects.filter(status=InvitationStatus.PENDING).order_by("-created_at")


def revoke_invitation(actor: User, invitation_id) -> None:
    invitation = Invitation.objects.filter(pk=invitation_id).first()
    if invitation is None:
        raise NotFound(message="Convite não encontrado.")
    if not can_manage(actor.membership.role, invitation.role):
        raise Forbidden("insufficient_role", "Seu papel não permite revogar este convite.")
    now = timezone.now()
    with transaction.atomic():
        if not Invitation.objects.filter(pk=invitation.pk, status=InvitationStatus.PENDING).update(
            status=InvitationStatus.REVOKED, closed_at=now
        ):
            raise Conflict("invitation_closed", "Este convite já foi aceito, revogado ou expirou.")
        audit.record("invitation.revoked", entity_type="invitation", entity_id=invitation.pk, actor=actor)


def _invalid_invitation() -> DomainError:
    return DomainError("invalid_invitation", "Convite inválido, expirado ou já utilizado.")


def accept_invitation(raw_token: str, full_name: str, password: str) -> tokens.IssuedTokens:
    """Cria (ou reativa) a conta do convidado e o vínculo, de forma atômica e uma única vez.

    A posse do código, enviado ao e-mail convidado, é a prova de que a pessoa controla esse e-mail.
    """
    now = timezone.now()
    invitation = Invitation.objects.filter(token_hash=hash_token(raw_token)).first()
    if invitation is None or not invitation.is_usable(now):
        raise _invalid_invitation()

    existing = User.objects.filter(email=invitation.email).first()
    if existing is not None and hasattr(existing, "membership"):
        raise Conflict("already_member", "Essa conta já faz parte da equipe.")
    candidate = existing or User(email=invitation.email, full_name=full_name)
    candidate.full_name = full_name
    ensure_valid_password(password, candidate)  # antes de consumir o convite

    try:
        with transaction.atomic():
            if existing is not None:
                # Ex-membro sendo reconvidado: reativa a conta com a nova senha e derruba sessões antigas.
                existing.set_password(password)
                existing.is_active = True
                existing.save(update_fields=["full_name", "password", "is_active"])
                tokens.revoke_all_sessions(existing, reason="reinvited")
                user = existing
            else:
                user = User.objects.create_user(email=invitation.email, full_name=full_name, password=password)
            # Consome o convite só se ainda estiver pendente e válido (compare-and-set). Se outra
            # requisição levou antes, tudo acima é desfeito pelo rollback.
            claimed = Invitation.objects.filter(
                pk=invitation.pk, status=InvitationStatus.PENDING, expires_at__gt=now
            ).update(status=InvitationStatus.ACCEPTED, closed_at=now, accepted_by=user)
            if not claimed:
                raise _invalid_invitation()
            Membership.objects.create(user=user, role=invitation.role)
            audit.record("invitation.accepted", entity_type="invitation", entity_id=invitation.pk, actor=user)
            audit.record(
                "member.joined", entity_type="user", entity_id=user.pk, actor=user, metadata={"role": invitation.role}
            )
    except IntegrityError as exc:
        raise _invalid_invitation() from exc
    return tokens.start_session(user)


# --- Painel ------------------------------------------------------------------
def dashboard(user: User) -> dict:
    role = user.membership.role
    manager = is_team_manager(role)
    data = {
        "agency": {"name": get_agency().name},
        "my_role": role,
        "member_count": Membership.objects.count(),
        "pending_invitations": None,
        "recent_activity": None,
    }
    if manager:
        now = timezone.now()
        data["pending_invitations"] = Invitation.objects.filter(
            status=InvitationStatus.PENDING, expires_at__gt=now
        ).count()
        data["recent_activity"] = [
            {"action": e.action, "label": audit.label(e.action), "at": e.created_at.isoformat()}
            for e in AuditLog.objects.order_by("-id")[:8]
        ]
    return data
