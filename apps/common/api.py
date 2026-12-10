from rest_framework.permissions import AllowAny
from rest_framework.views import APIView


class PublicView(APIView):
    """Endpoint sem autenticação prévia (login, refresh, convite, redefinição de senha).

    Não processa o cabeçalho Authorization, mas continua anunciando o esquema Bearer:
    sem isso o DRF transformaria as respostas 401 em 403.
    """

    authentication_classes: list = []
    permission_classes = [AllowAny]

    def get_authenticate_header(self, request):
        return 'Bearer realm="agencia360"'
