"""Formato único de erro da API e exceções de domínio.

Toda resposta de erro tem o formato:
    {"error": {"code": "...", "message": "...", "fields": {...}}}
Nada de stack trace, SQL ou mensagens internas: o detalhe fica só no log do servidor.
"""

from __future__ import annotations

import logging

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import RequestDataTooBig, SuspiciousOperation
from django.db import DatabaseError
from django.http import Http404
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.views import exception_handler

logger = logging.getLogger("apps.api")


class DomainError(exceptions.APIException):
    """Erro de regra de negócio com código estável para o cliente."""

    status_code = status.HTTP_400_BAD_REQUEST
    default_code = "invalid_request"
    default_detail = "Requisição inválida."

    def __init__(self, code: str | None = None, message: str | None = None, status_code: int | None = None):
        if status_code is not None:
            self.status_code = status_code
        super().__init__(detail=message or self.default_detail, code=code or self.default_code)


class Conflict(DomainError):
    status_code = status.HTTP_409_CONFLICT
    default_code = "conflict"
    default_detail = "A operação conflita com o estado atual."


class Forbidden(DomainError):
    status_code = status.HTTP_403_FORBIDDEN
    default_code = "permission_denied"
    default_detail = "Você não tem permissão para executar esta ação."


class NotFound(DomainError):
    status_code = status.HTTP_404_NOT_FOUND
    default_code = "not_found"
    default_detail = "Recurso não encontrado."


GENERIC_MESSAGES = {
    status.HTTP_400_BAD_REQUEST: "Requisição inválida.",
    status.HTTP_401_UNAUTHORIZED: "Autenticação necessária ou inválida.",
    status.HTTP_403_FORBIDDEN: "Você não tem permissão para executar esta ação.",
    status.HTTP_404_NOT_FOUND: "Recurso não encontrado.",
    status.HTTP_405_METHOD_NOT_ALLOWED: "Método não permitido.",
    status.HTTP_406_NOT_ACCEPTABLE: "Formato de resposta não suportado.",
    status.HTTP_415_UNSUPPORTED_MEDIA_TYPE: "Envie o corpo como application/json.",
    status.HTTP_429_TOO_MANY_REQUESTS: "Muitas requisições. Tente novamente mais tarde.",
}


def _code_of(exc: exceptions.APIException) -> str:
    codes = exc.get_codes()
    if isinstance(codes, str):
        return codes
    return exc.default_code


def api_exception_handler(exc, context):
    if isinstance(exc, Http404):
        exc = exceptions.NotFound()
    elif isinstance(exc, DjangoPermissionDenied):
        exc = exceptions.PermissionDenied()

    if isinstance(exc, RequestDataTooBig):
        return Response(
            {"error": {"code": "payload_too_large", "message": "O corpo da requisição é grande demais."}},
            status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    if isinstance(exc, SuspiciousOperation):
        logger.warning("Requisição suspeita recusada: %s", type(exc).__name__)
        return Response(
            {"error": {"code": "bad_request", "message": "Requisição inválida."}}, status=status.HTTP_400_BAD_REQUEST
        )

    if isinstance(exc, DatabaseError):
        # Violação de integridade que escapou das validações: não expõe a mensagem do banco.
        logger.warning("Erro de banco tratado como conflito: %s", type(exc).__name__)
        return Response(
            {"error": {"code": "conflict", "message": "A operação conflita com o estado atual."}},
            status=status.HTTP_409_CONFLICT,
        )

    response = exception_handler(exc, context)
    if response is None:
        return None  # vira 500 genérico (handler500)

    body: dict = {"code": _code_of(exc)}
    if isinstance(exc, exceptions.ValidationError):
        body["code"] = "validation_error"
        body["message"] = "Confira os campos enviados."
        detail = exc.detail
        body["fields"] = detail if isinstance(detail, dict) else {"non_field_errors": detail}
    elif isinstance(exc, exceptions.ParseError):
        body["code"] = "malformed_json"
        body["message"] = "O corpo da requisição não é um JSON válido."
    elif type(exc).__module__.startswith("apps."):
        # Exceções do próprio projeto (DomainError, InvalidCredentials...) têm mensagem própria e segura.
        body["message"] = str(exc.detail)
    else:
        body["message"] = GENERIC_MESSAGES.get(response.status_code, "Requisição inválida.")

    response.data = {"error": body}
    return response
