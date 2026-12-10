from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.db.models.functions import Length, Lower
from django.db.models.lookups import Exact
from django.utils import timezone

from apps.agency.roles import Role

ROLE_VALUES = [r.value for r in Role]


class Agency(models.Model):
    """A agência. Existe no máximo uma linha (id = 1), criada pelo comando bootstrap_agency."""

    SINGLETON_ID = 1

    id = models.PositiveSmallIntegerField(primary_key=True, default=SINGLETON_ID, editable=False)
    name = models.CharField(max_length=120)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name_plural = "agencies"
        constraints = [
            models.CheckConstraint(condition=Q(id=1), name="agency_singleton"),
            models.CheckConstraint(condition=~Q(name=""), name="agency_name_not_empty"),
        ]

    def __str__(self) -> str:
        return self.name


class Membership(models.Model):
    """Vínculo da pessoa com a agência. Sem vínculo, a pessoa não acessa nada."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="membership")
    role = models.CharField(max_length=10, choices=Role.choices)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=Q(role__in=ROLE_VALUES), name="membership_valid_role"),
            # No máximo um proprietário. Triggers (migration 0002) impedem removê-lo, rebaixá-lo
            # ou promover outra pessoa a proprietário.
            models.UniqueConstraint(fields=["role"], condition=Q(role=Role.OWNER), name="membership_single_owner"),
        ]

    def __str__(self) -> str:
        return f"{self.user_id} ({self.role})"


class InvitationStatus(models.TextChoices):
    PENDING = "pending", "Pendente"
    ACCEPTED = "accepted", "Aceito"
    REVOKED = "revoked", "Revogado"
    EXPIRED = "expired", "Expirado"


class Invitation(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(max_length=254)
    role = models.CharField(max_length=10, choices=Role.choices)
    token_hash = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=10, choices=InvitationStatus.choices, default=InvitationStatus.PENDING)
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="invitations_sent"
    )
    accepted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["status", "expires_at"], name="invitation_status_expiry")]
        constraints = [
            models.CheckConstraint(condition=Q(email=Lower("email")), name="invitation_email_lowercase"),
            models.CheckConstraint(
                condition=Q(role__in=[Role.ADMIN, Role.MANAGER, Role.SELLER]), name="invitation_role_not_owner"
            ),
            models.CheckConstraint(
                condition=Q(status__in=[s.value for s in InvitationStatus]), name="invitation_valid_status"
            ),
            models.CheckConstraint(condition=Exact(Length("token_hash"), 64), name="invitation_hash_length"),
            models.CheckConstraint(
                condition=Q(expires_at__gt=models.F("created_at")), name="invitation_expiry_after_start"
            ),
            # Aceito <=> tem quem aceitou.
            models.CheckConstraint(
                condition=Q(status=InvitationStatus.ACCEPTED, accepted_by__isnull=False)
                | (~Q(status=InvitationStatus.ACCEPTED) & Q(accepted_by__isnull=True)),
                name="invitation_accepted_consistency",
            ),
            # Um único convite pendente por e-mail.
            models.UniqueConstraint(
                fields=["email"], condition=Q(status=InvitationStatus.PENDING), name="invitation_one_pending_per_email"
            ),
        ]

    def __str__(self) -> str:
        return f"convite {self.pk} ({self.status})"

    def is_usable(self, now=None) -> bool:
        now = now or timezone.now()
        return self.status == InvitationStatus.PENDING and self.expires_at > now
