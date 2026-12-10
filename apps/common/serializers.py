"""Base de validação estrita: campos não declarados são rejeitados (proteção contra mass assignment)."""

from __future__ import annotations

from rest_framework import serializers


class StrictSerializer(serializers.Serializer):
    """Serializer de entrada que recusa qualquer campo além dos declarados."""

    default_error_messages = {"unexpected": "Campos não permitidos: {fields}."}

    def to_internal_value(self, data):
        if not isinstance(data, dict):
            raise serializers.ValidationError({"non_field_errors": ["O corpo deve ser um objeto JSON."]})
        unexpected = sorted(set(data) - set(self.fields))
        if unexpected:
            raise serializers.ValidationError(
                {"non_field_errors": [self.error_messages["unexpected"].format(fields=", ".join(unexpected))]}
            )
        return super().to_internal_value(data)

    def create(self, validated_data):  # pragma: no cover - serializers só validam entrada
        raise NotImplementedError

    def update(self, instance, validated_data):  # pragma: no cover
        raise NotImplementedError


class TokenField(serializers.RegexField):
    """Token opaco gerado por secrets.token_urlsafe(32): 43 caracteres base64url."""

    def __init__(self, **kwargs):
        super().__init__(
            regex=r"^[A-Za-z0-9_-]{43}$",
            max_length=43,
            min_length=43,
            trim_whitespace=False,
            error_messages={"invalid": "Token inválido."},
            **kwargs,
        )
