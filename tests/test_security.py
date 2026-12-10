"""Superfície da API: negação por padrão, formato de erros, cabeçalhos, logs e configuração."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
from django.urls import get_resolver

from apps.common.logging import RedactSensitiveFilter, redact
from tests.conftest import client_for

ROOT = Path(__file__).resolve().parent.parent

PUBLIC = {
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/password-reset",
    "/api/v1/auth/password-reset/confirm",
    "/api/v1/invitations/accept",
}
PROTECTED = [
    ("get", "/api/v1/auth/me"),
    ("post", "/api/v1/auth/logout"),
    ("get", "/api/v1/agency"),
    ("patch", "/api/v1/agency"),
    ("get", "/api/v1/dashboard"),
    ("get", "/api/v1/members"),
    ("patch", "/api/v1/members/00000000-0000-0000-0000-000000000001"),
    ("delete", "/api/v1/members/00000000-0000-0000-0000-000000000001"),
    ("get", "/api/v1/invitations"),
    ("post", "/api/v1/invitations"),
    ("delete", "/api/v1/invitations/00000000-0000-0000-0000-000000000001"),
    ("get", "/api/v1/audit-logs"),
]


def _all_routes() -> set[str]:
    routes = set()

    def walk(patterns, prefix=""):
        for p in patterns:
            if hasattr(p, "url_patterns"):
                walk(p.url_patterns, prefix + str(p.pattern))
            else:
                routes.add("/" + prefix + str(p.pattern))

    walk(get_resolver().url_patterns)
    return routes


def test_every_route_is_covered_by_these_tests():
    """Rota nova sem teste de acesso anônimo quebra este teste (negação por padrão verificada)."""
    known = PUBLIC | {
        "/api/v1/auth/me",
        "/api/v1/auth/logout",
        "/api/v1/agency",
        "/api/v1/dashboard",
        "/api/v1/members",
        "/api/v1/members/<uuid:user_id>",
        "/api/v1/invitations",
        "/api/v1/invitations/<uuid:invitation_id>",
        "/api/v1/audit-logs",
        "/^.*$",
    }
    assert _all_routes() == known


@pytest.mark.parametrize(("method", "url"), PROTECTED)
def test_anonymous_access_is_denied_everywhere(api, owner, method, url):
    r = getattr(api, method)(url, {}, format="json")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "not_authenticated"


def test_unknown_routes_and_methods_answer_json(api, owner):
    for url in ("/", "/admin/", "/api/v1/nada", "/api/v1/../../etc/passwd", "/static/x.css"):
        r = api.get(url)
        assert r.status_code == 404
        assert r["Content-Type"] == "application/json"
    r = client_for(owner).put("/api/v1/dashboard", {}, format="json")
    assert r.status_code == 405


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_unsafe_methods_on_unknown_routes_are_json_404(api, owner, method):
    r = getattr(client_for(owner), method)("/api/v1/members/..%2F..%2Fagency", {}, format="json")
    assert r.status_code == 404
    assert r["Content-Type"] == "application/json"


def test_deeply_nested_json_is_400_not_500(api, owner):
    r = api.post("/api/v1/auth/login", "[" * 10_000 + "]" * 10_000, content_type="application/json")
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "malformed_json"


def test_trailing_slash_does_not_redirect(api, owner):
    r = api.post("/api/v1/auth/login/", {"email": owner.email, "password": owner.password}, format="json")
    assert r.status_code == 404  # nada de redirect que descartaria o corpo do POST


def test_never_html(api, owner):
    responses = [
        api.get("/nao-existe"),
        api.post("/api/v1/auth/login", "{", content_type="application/json"),
        api.post("/api/v1/auth/login", "x", content_type="text/html"),
        client_for(owner).get("/api/v1/dashboard", HTTP_ACCEPT="text/html"),
    ]
    for r in responses:
        assert "html" not in r.get("Content-Type", ""), r.status_code
        assert b"<html" not in r.content.lower()


def test_oversized_body_is_refused(api, owner):
    r = api.post(
        "/api/v1/auth/login", '{"email":"' + "a" * 40_000 + '@x.com","password":"x"}', content_type="application/json"
    )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"
    assert b"Traceback" not in r.content


def test_security_headers(api, owner):
    r = client_for(owner).get("/api/v1/dashboard")
    assert r["X-Frame-Options"] == "DENY"
    assert r["X-Content-Type-Options"] == "nosniff"
    assert r["Referrer-Policy"] == "no-referrer"
    assert "Server" not in r or "Django" not in r["Server"]


def test_errors_do_not_leak_internals(api, owner, make_member):
    seller = make_member("seller")
    samples = [
        api.post("/api/v1/auth/login", {"email": "' OR 1=1 --@x.com", "password": "x"}, format="json"),
        client_for(owner).patch(f"/api/v1/members/{seller.user.pk}", {"role": "x' OR '1'='1"}, format="json"),
        api.post("/api/v1/invitations/accept", {"token": "A" * 43, "full_name": "x", "password": "y"}, format="json"),
    ]
    for r in samples:
        text = r.content.decode().lower()
        for leak in ("traceback", "sqlite", "select ", "integrityerror", "/home/", "django."):
            assert leak not in text


def test_unhandled_exception_returns_generic_json(api, owner, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("segredo interno: SELECT * FROM accounts_user")

    monkeypatch.setattr("apps.agency.services.dashboard", boom)
    from rest_framework.test import APIClient

    client = APIClient(raise_request_exception=False)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {owner.access}")
    r = client.get("/api/v1/dashboard")
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "server_error", "message": "Erro interno. Tente novamente."}}


class TestLogRedaction:
    @pytest.mark.parametrize(
        "text",
        [
            'login {"email": "a@b.c", "password": "Segredo123!"}',
            "refresh_token=abcDEF123_-xyz",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
            "new_password: 'Outra-Senha'",
            "token=" + "Z" * 43,
        ],
    )
    def test_sensitive_values_are_masked(self, text):
        out = redact(text)
        for secret in ("Segredo123!", "abcDEF123_-xyz", "eyJhbGciOiJIUzI1NiJ9", "Outra-Senha", "Z" * 43):
            assert secret not in out

    def test_filter_rewrites_record(self):
        record = logging.LogRecord("x", logging.INFO, __file__, 1, "senha=%s", ("abc123",), None)
        RedactSensitiveFilter().filter(record)
        assert "abc123" not in record.getMessage()

    @pytest.mark.parametrize("name", ["django.server", "django.request", "django.security", "apps.api", "root"])
    def test_every_logger_path_goes_through_the_filter(self, name):
        """Todo handler alcançável a partir do logger mascara dados (exceto os que o pytest injeta)."""
        logger = logging.getLogger() if name == "root" else logging.getLogger(name)
        reached = []
        while logger is not None:
            reached += [h for h in logger.handlers if not type(h).__module__.startswith("_pytest")]
            logger = logger.parent if logger.propagate else None
        assert reached
        for handler in reached:
            assert any(isinstance(f, RedactSensitiveFilter) for f in handler.filters), (name, handler)

    def test_access_log_line_with_token_in_url_is_masked(self):
        line = '"GET /api/v1/dashboard?access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig HTTP/1.1" 401 91'
        assert "eyJhbGci" not in redact(line)

    def test_login_flow_logs_nothing_sensitive(self, api, owner, caplog):
        caplog.set_level(logging.DEBUG)
        api.post("/api/v1/auth/login", {"email": owner.email, "password": owner.password}, format="json")
        api.post("/api/v1/auth/login", {"email": owner.email, "password": "Errada-mas-secreta-1"}, format="json")
        assert owner.password not in caplog.text
        assert "Errada-mas-secreta-1" not in caplog.text


def _run_manage(*args, env_overrides=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DJANGO_", "JWT_", "AUDIT_", "SECURE_", "EMAIL_"))}
    env.update({"PYTHONPATH": str(ROOT), "DJANGO_SETTINGS_MODULE": "config.settings", "DJANGO_ENV_FILE": ""})
    env.update(env_overrides or {})
    return subprocess.run(  # noqa: S603 - comando fixo, sem entrada externa
        [
            sys.executable,
            "-c",
            "import sys; from django.core.management import execute_from_command_line;"
            " execute_from_command_line(['manage.py', *sys.argv[1:]])",
            *args,
        ],
        cwd="/",
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _keys(**overrides):
    import secrets

    base = {name: secrets.token_urlsafe(64) for name in ("DJANGO_SECRET_KEY", "JWT_SIGNING_KEY", "AUDIT_HMAC_KEY")}
    return {**base, **overrides}


class TestConfiguration:
    def test_refuses_to_start_without_secrets(self):
        r = _run_manage("check")
        assert r.returncode != 0
        assert "DJANGO_SECRET_KEY" in r.stderr

    def test_refuses_short_or_reused_keys(self):
        keys = _keys()
        assert "JWT_SIGNING_KEY" in _run_manage("check", env_overrides={**keys, "JWT_SIGNING_KEY": "curta"}).stderr
        same = _run_manage("check", env_overrides={**keys, "AUDIT_HMAC_KEY": keys["DJANGO_SECRET_KEY"]})
        assert same.returncode != 0
        assert "diferentes" in same.stderr

    def test_production_deploy_check_is_clean(self, tmp_path):
        r = _run_manage(
            "check",
            "--deploy",
            "--fail-level",
            "WARNING",
            # Configuração recomendada de produção (.env.example), incluindo HSTS preload.
            env_overrides={
                **_keys(),
                "DJANGO_ALLOWED_HOSTS": "api.agencia.example",
                "SECURE_HSTS_PRELOAD": "true",
                "SQLITE_PATH": str(tmp_path / "x.db"),
            },
        )
        assert r.returncode == 0, r.stdout + r.stderr

    def test_debug_is_off_by_default(self, tmp_path):
        from config import env

        assert env.boolean("VARIAVEL_QUE_NAO_EXISTE", False) is False
        r = _run_manage(
            "shell",
            "-c",
            "from django.conf import settings; print(settings.DEBUG)",
            env_overrides={**_keys(), "SQLITE_PATH": str(tmp_path / "x.db")},
        )
        assert r.stdout.strip().splitlines()[-1] == "False"
