"""Respostas JSON para 404/500 fora do DRF (nunca HTML, nunca detalhes internos)."""

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt  # rota coringa: qualquer método numa rota inexistente é 404, não falha de CSRF
def not_found(request, exception=None):
    return JsonResponse({"error": {"code": "not_found", "message": "Recurso não encontrado."}}, status=404)


def server_error(request):
    return JsonResponse({"error": {"code": "server_error", "message": "Erro interno. Tente novamente."}}, status=500)


def bad_request(request, exception=None):
    return JsonResponse({"error": {"code": "bad_request", "message": "Requisição inválida."}}, status=400)


def permission_denied(request, exception=None):
    return JsonResponse({"error": {"code": "permission_denied", "message": "Acesso negado."}}, status=403)


def csrf_failure(request, reason=""):
    return JsonResponse({"error": {"code": "permission_denied", "message": "Acesso negado."}}, status=403)
