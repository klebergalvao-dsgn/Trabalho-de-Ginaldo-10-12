from rest_framework.generics import ListAPIView
from rest_framework.permissions import IsAuthenticated

from apps.agency.permissions import IsAgencyMember, IsTeamManager
from apps.audit.models import AuditLog
from apps.audit.serializers import AuditLogSerializer


class AuditLogListView(ListAPIView):
    """Somente leitura, paginado. Não existe endpoint que altere ou apague auditoria."""

    permission_classes = [IsAuthenticated, IsAgencyMember, IsTeamManager]
    serializer_class = AuditLogSerializer
    http_method_names = ["get", "head", "options"]

    def get_queryset(self):
        return AuditLog.objects.order_by("-id")
