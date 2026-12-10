"""Autenticação: login, tokens de acesso, refresh com rotação, logout e ataques a tokens."""

from __future__ import annotations

import time
import uuid
from datetime import timedelta
from unittest import mock

import jwt
import pytest
from django.conf import settings
from django.utils import timezone

from apps.accounts.models import AuthSession, RefreshToken, User
from apps.audit.models import AuditLog
from tests.conftest import client_for, strong_password

LOGIN = "/api/v1/auth/login"
REFRESH = "/api/v1/auth/refresh"
LOGOUT = "/api/v1/auth/logout"
ME = "/api/v1/auth/me"


def _jwt(payload_overrides=None, key=None, algorithm="HS256", drop=()):
    cfg = settings.AUTH_TOKENS
    now = int(time.time())
    payload = {
        "iss": cfg["ISSUER"],
        "aud": cfg["AUDIENCE"],
        "sub": str(uuid.uuid4()),
        "sid": str(uuid.uuid4()),
        "jti": uuid.uuid4().hex,
        "typ": "access",
        "iat": now,
        "exp": now + 60,
    }
    payload.update(payload_overrides or {})
    for k in drop:
        payload.pop(k, None)
    return jwt.encode(payload, key or cfg["SIGNING_KEY"], algorithm=algorithm)


def _claims(access: str) -> dict:
    return jwt.decode(access, options={"verify_signature": False})


# --- Login ---------------------------------------------------------------------
class TestLogin:
    def test_success_returns_token_pair_and_audits(self, api, owner):
        r = api.post(LOGIN, {"email": owner.email, "password": owner.password}, format="json")
        assert r.status_code == 200
        body = r.json()
        assert set(body) == {"token_type", "access_token", "expires_in", "refresh_token", "refresh_expires_in"}
        assert body["token_type"] == "Bearer"
        assert 0 < body["expires_in"] <= 300
        assert AuditLog.objects.filter(action="auth.login", actor_id=owner.user.pk).exists()

    def test_email_is_case_and_space_insensitive(self, api, owner):
        r = api.post(LOGIN, {"email": "  DONA@Agencia.TEST ", "password": owner.password}, format="json")
        assert r.status_code == 200

    def test_password_is_stored_with_argon2(self, owner):
        assert User.objects.get(pk=owner.user.pk).password.startswith("argon2")

    def test_wrong_password_and_unknown_email_are_indistinguishable(self, api, owner):
        wrong = api.post(LOGIN, {"email": owner.email, "password": "senha-errada-123456"}, format="json")
        unknown = api.post(LOGIN, {"email": "ninguem@agencia.test", "password": "senha-errada-123456"}, format="json")
        assert wrong.status_code == unknown.status_code == 401
        assert (
            wrong.json()
            == unknown.json()
            == {"error": {"code": "invalid_credentials", "message": "E-mail ou senha incorretos."}}
        )
        assert wrong["WWW-Authenticate"].startswith("Bearer")

    def test_unknown_email_still_runs_argon2(self, api, owner):
        with mock.patch("apps.accounts.services.check_password", wraps=None, return_value=False) as spy:
            api.post(LOGIN, {"email": "ninguem@agencia.test", "password": "qualquer-coisa-1"}, format="json")
        spy.assert_called_once()

    def test_removed_member_cannot_login(self, api, owner, make_member):
        seller = make_member("seller")
        client_for(owner).delete(f"/api/v1/members/{seller.user.pk}")
        r = api.post(LOGIN, {"email": seller.email, "password": seller.password}, format="json")
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "invalid_credentials"

    @pytest.mark.parametrize(
        "body",
        [
            {},
            {"email": "dona@agencia.test"},
            {"password": "x"},
            {"email": "nao-e-email", "password": "x"},
            {"email": ["dona@agencia.test"], "password": "x"},
            {"email": "dona@agencia.test", "password": None},
            {"email": "dona@agencia.test", "password": "x" * 129},
        ],
    )
    def test_malformed_bodies_are_rejected(self, api, owner, body):
        r = api.post(LOGIN, body, format="json")
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "validation_error"

    def test_unexpected_fields_are_rejected(self, api, owner):
        r = api.post(LOGIN, {"email": owner.email, "password": owner.password, "role": "owner"}, format="json")
        assert r.status_code == 400
        assert "role" in str(r.json())

    def test_body_must_be_a_json_object(self, api, owner):
        r = api.post(LOGIN, '["dona@agencia.test"]', content_type="application/json")
        assert r.status_code == 400

    def test_invalid_json_and_wrong_media_type(self, api, owner):
        broken = api.post(LOGIN, '{"email": ', content_type="application/json")
        assert broken.status_code == 400
        assert broken.json()["error"]["code"] == "malformed_json"
        form = api.post(LOGIN, {"email": owner.email, "password": owner.password})  # multipart
        assert form.status_code == 415

    def test_throttled_per_email_even_across_ips(self, api, owner):
        codes = []
        for i in range(7):
            r = api.post(
                LOGIN, {"email": owner.email, "password": "errada-123456789"}, format="json", REMOTE_ADDR=f"10.0.0.{i}"
            )
            codes.append(r.status_code)
        assert codes[:5] == [401] * 5
        assert codes[5] == 429
        assert "Retry-After" in r

    def test_throttled_per_ip_across_emails(self, api, owner):
        codes = [
            api.post(LOGIN, {"email": f"x{i}@agencia.test", "password": "errada-123456789"}, format="json").status_code
            for i in range(12)
        ]
        assert codes[:10] == [401] * 10
        assert 429 in codes[10:]


# --- Token de acesso -----------------------------------------------------------
PROTECTED = [("get", ME), ("post", LOGOUT), ("get", "/api/v1/dashboard"), ("get", "/api/v1/members")]


class TestAccessToken:
    def test_me_returns_identity_without_secrets(self, owner):
        r = client_for(owner).get(ME)
        assert r.status_code == 200
        assert r.json() == {"id": str(owner.user.pk), "email": owner.email, "full_name": "Ana Souza", "role": "owner"}

    @pytest.mark.parametrize(("method", "url"), PROTECTED)
    def test_no_token_is_401(self, api, owner, method, url):
        r = getattr(api, method)(url)
        assert r.status_code == 401
        assert r["WWW-Authenticate"].startswith("Bearer")

    @pytest.mark.parametrize(
        "header",
        [
            "Bearer",
            "Bearer a b",
            "Token abc",
            "Basic ZG9uYTp4",
            "Bearer não-ascii-ç",
            "Bearer " + "a" * 3000,
            "Bearer x.y.z",
        ],
    )
    def test_garbage_authorization_header(self, api, owner, header):
        r = api.get(ME, HTTP_AUTHORIZATION=header)
        assert r.status_code == 401

    def test_alg_none_is_rejected(self, api, owner):
        claims = _claims(owner.access)
        forged = jwt.encode(claims, key=None, algorithm="none")
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {forged}").status_code == 401

    def test_token_signed_with_other_key_is_rejected(self, api, owner):
        claims = _claims(owner.access)
        forged = _jwt(claims, key="outra-chave-" * 6)
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {forged}").status_code == 401

    def test_algorithm_confusion_hs512_is_rejected(self, api, owner):
        claims = _claims(owner.access)
        forged = _jwt(claims, algorithm="HS512")
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {forged}").status_code == 401

    def test_expired_token_is_rejected(self, api, owner):
        claims = _claims(owner.access)
        old = _jwt({**claims, "iat": int(time.time()) - 600, "exp": int(time.time()) - 1})
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {old}").status_code == 401

    @pytest.mark.parametrize("claim", ["sid", "sub", "exp", "typ", "aud", "iss", "jti", "iat"])
    def test_missing_required_claim_is_rejected(self, api, owner, claim):
        token = _jwt(_claims(owner.access), drop=(claim,))
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401

    @pytest.mark.parametrize(("claim", "value"), [("typ", "refresh"), ("aud", "outro-sistema"), ("iss", "outro")])
    def test_wrong_type_audience_or_issuer_is_rejected(self, api, owner, claim, value):
        token = _jwt({**_claims(owner.access), claim: value})
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401

    def test_valid_signature_but_session_of_another_user_is_rejected(self, api, owner, make_member):
        seller = make_member("seller")
        # Mesmo com a chave (cenário de vazamento), trocar o sub para outro usuário não funciona.
        token = _jwt({**_claims(seller.access), "sub": str(owner.user.pk)})
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401

    def test_refresh_token_cannot_be_used_as_access_token(self, api, owner):
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {owner.refresh}").status_code == 401

    def test_session_hard_expiry_cuts_access(self, api, owner):
        now = timezone.now()
        AuthSession.objects.filter(user=owner.user).update(
            created_at=now - timedelta(days=8), expires_at=now - timedelta(seconds=1)
        )
        assert client_for(owner).get(ME).status_code == 401


# --- Refresh -------------------------------------------------------------------
class TestRefresh:
    def test_rotation_issues_new_pair_and_invalidates_old_refresh(self, api, owner):
        r = api.post(REFRESH, {"refresh_token": owner.refresh}, format="json")
        assert r.status_code == 200
        new = r.json()
        assert new["refresh_token"] != owner.refresh
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {new['access_token']}").status_code == 200
        assert RefreshToken.objects.get(token_hash__isnull=False, session__user=owner.user, used_at__isnull=True)

    def test_reuse_of_rotated_refresh_revokes_the_whole_session(self, api, owner):
        first = api.post(REFRESH, {"refresh_token": owner.refresh}, format="json").json()
        reuse = api.post(REFRESH, {"refresh_token": owner.refresh}, format="json")
        assert reuse.status_code == 401
        assert reuse.json()["error"]["code"] == "invalid_refresh_token"
        # O atacante (ou a vítima) que tinha o par novo também perde o acesso.
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {first['access_token']}").status_code == 401
        assert api.post(REFRESH, {"refresh_token": first["refresh_token"]}, format="json").status_code == 401
        session = AuthSession.objects.get(user=owner.user)
        assert session.revoked_at is not None
        assert session.revoke_reason == "refresh_reuse"
        assert AuditLog.objects.filter(action="auth.refresh_reuse_detected").count() == 1

    def test_other_sessions_survive_reuse_detection(self, api, owner):
        other = api.post(LOGIN, {"email": owner.email, "password": owner.password}, format="json").json()
        api.post(REFRESH, {"refresh_token": owner.refresh}, format="json")
        api.post(REFRESH, {"refresh_token": owner.refresh}, format="json")
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {other['access_token']}").status_code == 200

    def test_unknown_or_malformed_refresh(self, api, owner):
        assert api.post(REFRESH, {"refresh_token": "A" * 43}, format="json").status_code == 401
        assert api.post(REFRESH, {"refresh_token": "curto"}, format="json").status_code == 400
        assert api.post(REFRESH, {"refresh_token": owner.access}, format="json").status_code == 400
        assert api.post(REFRESH, {}, format="json").status_code == 400

    def test_expired_refresh_is_rejected(self, api, owner):
        RefreshToken.objects.filter(session__user=owner.user).update(expires_at=timezone.now() - timedelta(seconds=1))
        assert api.post(REFRESH, {"refresh_token": owner.refresh}, format="json").status_code == 401

    def test_refresh_after_logout_fails(self, api, owner):
        assert client_for(owner).post(LOGOUT).status_code == 204
        assert api.post(REFRESH, {"refresh_token": owner.refresh}, format="json").status_code == 401

    def test_refresh_never_outlives_session_max_age(self, api, owner):
        AuthSession.objects.filter(user=owner.user).update(expires_at=timezone.now() + timedelta(seconds=30))
        body = api.post(REFRESH, {"refresh_token": owner.refresh}, format="json").json()
        assert body["refresh_expires_in"] <= 30
        assert body["expires_in"] <= 30

    def test_refresh_ignores_authorization_header(self, api, owner):
        r = api.post(REFRESH, {"refresh_token": owner.refresh}, format="json", HTTP_AUTHORIZATION="Bearer lixo")
        assert r.status_code == 200


# --- Logout --------------------------------------------------------------------
class TestLogout:
    def test_logout_revokes_access_immediately(self, owner):
        c = client_for(owner)
        assert c.post(LOGOUT).status_code == 204
        assert c.get(ME).status_code == 401
        assert AuditLog.objects.filter(action="auth.logout").exists()

    def test_logout_only_ends_current_session(self, api, owner):
        other = api.post(LOGIN, {"email": owner.email, "password": owner.password}, format="json").json()
        client_for(owner).post(LOGOUT)
        assert api.get(ME, HTTP_AUTHORIZATION=f"Bearer {other['access_token']}").status_code == 200


def test_new_password_strength_helper_is_strong():
    assert len(strong_password()) >= 24


class TestSessionHygiene:
    def test_active_sessions_are_capped(self, owner, settings):
        from apps.accounts import services

        cap = settings.AUTH_TOKENS["MAX_ACTIVE_SESSIONS"]
        first = owner.access
        for _ in range(cap):
            services.login(owner.email, owner.password)
        active = AuthSession.objects.filter(user=owner.user, revoked_at__isnull=True).count()
        assert active == cap
        from rest_framework.test import APIClient

        assert APIClient().get(ME, HTTP_AUTHORIZATION=f"Bearer {first}").status_code == 401  # a mais antiga caiu

    def test_cleanup_command_removes_only_dead_credentials(self, api, owner):
        from django.core.management import call_command

        api.post(REFRESH, {"refresh_token": owner.refresh}, format="json")  # gera um token usado
        old = timezone.now() - timedelta(days=60)
        RefreshToken.objects.filter(used_at__isnull=False).update(used_at=old)
        before_audit = AuditLog.objects.count()
        call_command("cleanup_tokens")
        assert RefreshToken.objects.filter(used_at__isnull=False).count() == 0
        assert RefreshToken.objects.filter(used_at__isnull=True).count() == 1  # o vigente continua
        assert AuditLog.objects.count() == before_audit
