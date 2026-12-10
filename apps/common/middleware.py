"""Garante resposta JSON genérica para qualquer exceção não tratada, inclusive com DEBUG ligado.

A API nunca devolve a página de erro HTML do Django (que expõe rotas, settings e stack trace).
O detalhe fica só no log do servidor.
"""

import logging

from django.http import JsonResponse

logger = logging.getLogger("apps.api")


class JsonExceptionMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        logger.exception("Erro não tratado em %s %s", request.method, request.path)
        return JsonResponse(
            {"error": {"code": "server_error", "message": "Erro interno. Tente novamente."}}, status=500
        )
