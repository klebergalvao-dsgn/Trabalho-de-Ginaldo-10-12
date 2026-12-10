from __future__ import annotations

from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils import timezone
from rest_framework import serializers

from apps.accounts.validators import validate_display_name
from apps.agency.roles import ASSIGNABLE_ROLES
from apps.common.serializers import StrictSerializer, TokenField

ROLE_CHOICES = [r.value for r in ASSIGNABLE_ROLES]


class DisplayNameField(serializers.CharField):
    def __init__(self, **kwargs):
        super().__init__(max_length=120, **kwargs)

    def to_internal_value(self, data):
        value = super().to_internal_value(data)
        try:
            return validate_display_name(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc


# --- Entrada -----------------------------------------------------------------
class AgencyUpdateSerializer(StrictSerializer):
    name = DisplayNameField()


class RoleUpdateSerializer(StrictSerializer):
    role = serializers.ChoiceField(choices=ROLE_CHOICES)


class InvitationCreateSerializer(StrictSerializer):
    email = serializers.EmailField(max_length=254)
    role = serializers.ChoiceField(choices=ROLE_CHOICES)


class InvitationAcceptSerializer(StrictSerializer):
    token = TokenField()
    full_name = DisplayNameField()
    password = serializers.CharField(max_length=128, trim_whitespace=False)


# --- Saída -------------------------------------------------------------------
class AgencySerializer(serializers.Serializer):
    name = serializers.CharField()
    created_at = serializers.DateTimeField()


class MemberSerializer(serializers.Serializer):
    user_id = serializers.UUIDField()
    full_name = serializers.CharField(source="user.full_name")
    email = serializers.EmailField(source="user.email")
    role = serializers.CharField()
    joined_at = serializers.DateTimeField(source="created_at")


class InvitationSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    email = serializers.EmailField()
    role = serializers.CharField()
    status = serializers.CharField()
    created_at = serializers.DateTimeField()
    expires_at = serializers.DateTimeField()
    expired = serializers.SerializerMethodField()

    def get_expired(self, obj) -> bool:
        return obj.expires_at <= timezone.now()
