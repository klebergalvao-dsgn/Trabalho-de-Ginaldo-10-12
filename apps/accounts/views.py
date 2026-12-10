"""Endpoints de autenticação. As views só validam entrada e chamam os serviços."""

from __future__ import annotations

from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts import services
from apps.accounts.serializers import (
    LoginSerializer,
    MeSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetRequestSerializer,
    RefreshSerializer,
)
from apps.common import throttling
from apps.common.api import PublicView
from apps.common.background import run_in_background

RESET_REQUESTED = {"detail": "Se o e-mail pertencer a um membro ativo, enviaremos um código de redefinição."}


class LoginView(PublicView):
    throttle_classes = [throttling.LoginIPThrottle, throttling.LoginEmailThrottle]

    def post(self, request):
        data = LoginSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        issued = services.login(data.validated_data["email"], data.validated_data["password"])
        return Response(issued.as_response())


class RefreshView(PublicView):
    throttle_classes = [throttling.RefreshThrottle]

    def post(self, request):
        data = RefreshSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        issued = services.refresh(data.validated_data["refresh_token"])
        return Response(issued.as_response())


class LogoutView(APIView):
    def post(self, request):
        services.logout(request.user, request.auth)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    def get(self, request):
        return Response(MeSerializer(request.user).data)


class PasswordResetRequestView(PublicView):
    throttle_classes = [throttling.PasswordResetIPThrottle, throttling.PasswordResetEmailThrottle]

    def post(self, request):
        data = PasswordResetRequestSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        # Mesmo trabalho para qualquer e-mail: a busca e a emissão acontecem em segundo plano.
        run_in_background(services.request_password_reset, data.validated_data["email"])
        return Response(RESET_REQUESTED, status=status.HTTP_202_ACCEPTED)


class PasswordResetConfirmView(PublicView):
    throttle_classes = [throttling.PasswordResetConfirmThrottle]

    def post(self, request):
        data = PasswordResetConfirmSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        services.confirm_password_reset(data.validated_data["token"], data.validated_data["new_password"])
        return Response(status=status.HTTP_204_NO_CONTENT)
