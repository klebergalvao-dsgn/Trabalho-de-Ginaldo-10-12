from __future__ import annotations

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.agency import services
from apps.agency.models import Membership
from apps.agency.permissions import IsAgencyMember, IsTeamManager
from apps.agency.serializers import (
    AgencySerializer,
    AgencyUpdateSerializer,
    InvitationAcceptSerializer,
    InvitationCreateSerializer,
    InvitationSerializer,
    MemberSerializer,
    RoleUpdateSerializer,
)
from apps.common import throttling
from apps.common.api import PublicView

MANAGERS_ONLY = [IsAuthenticated, IsAgencyMember, IsTeamManager]


class AgencyView(APIView):
    def get_permissions(self):
        if self.request.method == "PATCH":
            return [p() for p in MANAGERS_ONLY]
        return super().get_permissions()

    def get(self, request):
        return Response(AgencySerializer(services.get_agency()).data)

    def patch(self, request):
        data = AgencyUpdateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        agency = services.rename_agency(request.user, data.validated_data["name"])
        return Response(AgencySerializer(agency).data)


class DashboardView(APIView):
    def get(self, request):
        return Response(services.dashboard(request.user))


class MemberListView(APIView):
    def get(self, request):
        members = Membership.objects.select_related("user").order_by("created_at")
        return Response(MemberSerializer(members, many=True).data)


class MemberDetailView(APIView):
    """PATCH altera o papel (gestores). DELETE remove o membro, ou permite sair (próprio id)."""

    def get_permissions(self):
        if self.request.method == "PATCH":
            return [p() for p in MANAGERS_ONLY]
        return super().get_permissions()

    def patch(self, request, user_id):
        data = RoleUpdateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        membership = services.change_role(request.user, user_id, data.validated_data["role"])
        return Response(MemberSerializer(membership).data)

    def delete(self, request, user_id):
        services.remove_member(request.user, user_id)
        return Response(status=status.HTTP_204_NO_CONTENT)


class InvitationListView(APIView):
    permission_classes = MANAGERS_ONLY

    def get(self, request):
        return Response(InvitationSerializer(services.list_open_invitations(), many=True).data)

    def post(self, request):
        data = InvitationCreateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        created = services.create_invitation(request.user, data.validated_data["email"], data.validated_data["role"])
        body = InvitationSerializer(created.invitation).data
        # Exibido uma única vez (o banco guarda só o hash), para quem convidou repassar se o e-mail falhar.
        body["token"] = created.token
        return Response(body, status=status.HTTP_201_CREATED)


class InvitationDetailView(APIView):
    permission_classes = MANAGERS_ONLY

    def delete(self, request, invitation_id):
        services.revoke_invitation(request.user, invitation_id)
        return Response(status=status.HTTP_204_NO_CONTENT)


class InvitationAcceptView(PublicView):
    throttle_classes = [throttling.InvitationAcceptThrottle]

    def post(self, request):
        data = InvitationAcceptSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        issued = services.accept_invitation(
            data.validated_data["token"], data.validated_data["full_name"], data.validated_data["password"]
        )
        return Response(issued.as_response(), status=status.HTTP_201_CREATED)
