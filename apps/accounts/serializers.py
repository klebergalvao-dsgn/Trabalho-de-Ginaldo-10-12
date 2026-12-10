from __future__ import annotations

from rest_framework import serializers

from apps.common.serializers import StrictSerializer, TokenField


class LoginSerializer(StrictSerializer):
    email = serializers.EmailField(max_length=254)
    password = serializers.CharField(max_length=128, trim_whitespace=False)


class RefreshSerializer(StrictSerializer):
    refresh_token = TokenField()


class PasswordResetRequestSerializer(StrictSerializer):
    email = serializers.EmailField(max_length=254)


class PasswordResetConfirmSerializer(StrictSerializer):
    token = TokenField()
    new_password = serializers.CharField(max_length=128, trim_whitespace=False)


class MeSerializer(serializers.Serializer):
    id = serializers.UUIDField(source="pk")
    email = serializers.EmailField()
    full_name = serializers.CharField()
    role = serializers.CharField(source="membership.role")
