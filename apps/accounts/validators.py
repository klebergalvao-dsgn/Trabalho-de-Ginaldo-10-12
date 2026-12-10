from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

from django.contrib.auth.password_validation import CommonPasswordValidator
from django.core.exceptions import ValidationError


class MaximumLengthValidator:
    """Limita o tamanho da senha (evita custo abusivo de hash com entradas enormes)."""

    def __init__(self, max_length: int = 128):
        self.max_length = max_length

    def validate(self, password: str, user=None) -> None:
        if len(password) > self.max_length:
            raise ValidationError(f"A senha pode ter no máximo {self.max_length} caracteres.", code="password_too_long")

    def get_help_text(self) -> str:
        return f"A senha pode ter no máximo {self.max_length} caracteres."


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    return frozenset(CommonPasswordValidator().passwords)


_EDGE_NOISE = re.compile(r"^[\W\d_]+|[\W\d_]+$")


class PaddedCommonPasswordValidator:
    """Recusa senha comum "disfarçada" com números ou símbolos nas pontas (ex.: password12345678, !!senha2026)."""

    def validate(self, password: str, user=None) -> None:
        core = _EDGE_NOISE.sub("", password.lower().strip())
        if len(core) >= 3 and core in _common_passwords():
            raise ValidationError(
                "Essa senha é uma senha comum com números ou símbolos nas pontas.", code="password_padded_common"
            )

    def get_help_text(self) -> str:
        return "A senha não pode ser uma senha comum com números ou símbolos acrescentados."


def validate_display_name(value: str) -> str:
    """Nome de pessoa ou da agência: sem caracteres de controle e com tamanho razoável."""
    value = unicodedata.normalize("NFC", value).strip()
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        raise ValidationError("O nome contém caracteres inválidos.", code="invalid_characters")
    if not 2 <= len(value) <= 120:
        raise ValidationError("O nome deve ter entre 2 e 120 caracteres.", code="invalid_length")
    return value
