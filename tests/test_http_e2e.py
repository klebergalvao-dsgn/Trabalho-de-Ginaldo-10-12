"""Ponta a ponta por HTTP real: servidor rodando numa porta, requisições com urllib, sem atalhos.

Percorre o ciclo de vida completo e tenta abusar de cada etapa.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

import pytest
from django.core import mail

from apps.audit.services import verify_chain
from tests.conftest import strong_password

pytestmark = pytest.mark.usefixtures("tx_db")


class Http:
    def __init__(self, base: str):
        self.base = base

    def call(
        self,
        method: str,
        path: str,
        body=None,
        token: str | None = None,
        raw: bytes | None = None,
        content_type: str = "application/json",
    ):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method)  # noqa: S310 - URL do live_server
        if data is not None:
            req.add_header("Content-Type", content_type)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                payload = resp.read()
                return resp.status, dict(resp.headers), json.loads(payload) if payload else None
        except urllib.error.HTTPError as err:
            payload = err.read()
            return err.code, dict(err.headers), json.loads(payload) if payload else None


def _token(to: str) -> str:
    body = [m for m in mail.outbox if to in m.to][-1].body
    return re.findall(r"\b[A-Za-z0-9_-]{43}\b", body)[-1]


def test_full_lifecycle_over_real_http(live_server, owner):
    http = Http(live_server.url)

    # 1. Sem token, nada.
    assert http.call("GET", "/api/v1/dashboard")[0] == 401
    status, headers, body = http.call("GET", "/qualquer-coisa")
    assert status == 404
    assert headers["Content-Type"] == "application/json"
    assert body["error"]["code"] == "not_found"

    # 2. Login do proprietário.
    status, _, tokens = http.call("POST", "/api/v1/auth/login", {"email": owner.email, "password": owner.password})
    assert status == 200
    boss = tokens["access_token"]

    # 3. Convite (e-mail sai depois do commit) e tentativas de abuso na criação.
    assert http.call("POST", "/api/v1/invitations", {"email": "x@a.test", "role": "owner"}, boss)[0] == 400
    assert (
        http.call("POST", "/api/v1/invitations", {"email": "x@a.test", "role": "seller", "status": "accepted"}, boss)[0]
        == 400
    )
    status, _, invite = http.call("POST", "/api/v1/invitations", {"email": "Bruno@Agencia.test", "role": "admin"}, boss)
    assert status == 201
    assert invite["email"] == "bruno@agencia.test"
    assert _token("bruno@agencia.test") == invite["token"]

    # 4. Aceite: tentar escolher o e-mail ou o papel não funciona; senha fraca não consome o convite.
    bruno_pw = strong_password()
    accept = {"token": invite["token"], "full_name": "Bruno Lima", "password": bruno_pw}
    assert http.call("POST", "/api/v1/invitations/accept", {**accept, "role": "owner"})[0] == 400
    assert http.call("POST", "/api/v1/invitations/accept", {**accept, "password": "123456789012"})[0] == 400
    status, _, bruno = http.call("POST", "/api/v1/invitations/accept", accept)
    assert status == 201
    assert http.call("POST", "/api/v1/invitations/accept", accept)[0] == 400  # uso único

    # 5. Bruno (admin) não consegue escalar: nem virar owner, nem mexer no owner, nem no próprio papel.
    b = bruno["access_token"]
    _, _, me = http.call("GET", "/api/v1/auth/me", token=b)
    assert me["role"] == "admin"
    assert http.call("PATCH", f"/api/v1/members/{me['id']}", {"role": "seller"}, b)[0] == 403
    assert http.call("PATCH", f"/api/v1/members/{owner.user.pk}", {"role": "seller"}, b)[0] == 403
    assert http.call("DELETE", f"/api/v1/members/{owner.user.pk}", token=b)[0] == 403
    assert http.call("POST", "/api/v1/invitations", {"email": "y@a.test", "role": "admin"}, b)[0] == 403

    # 6. Rotação de refresh e detecção de reuso.
    status, _, rotated = http.call("POST", "/api/v1/auth/refresh", {"refresh_token": bruno["refresh_token"]})
    assert status == 200
    assert http.call("POST", "/api/v1/auth/refresh", {"refresh_token": bruno["refresh_token"]})[0] == 401
    assert http.call("GET", "/api/v1/auth/me", token=rotated["access_token"])[0] == 401  # sessão inteira caiu

    # 7. Recuperação de senha: resposta idêntica para e-mail existente e inexistente.
    known = http.call("POST", "/api/v1/auth/password-reset", {"email": "bruno@agencia.test"})
    unknown = http.call("POST", "/api/v1/auth/password-reset", {"email": "fantasma@agencia.test"})
    assert known[0] == unknown[0] == 202
    assert known[2] == unknown[2]
    new_pw = strong_password()
    reset = {"token": _token("bruno@agencia.test"), "new_password": new_pw}
    assert http.call("POST", "/api/v1/auth/password-reset/confirm", reset)[0] == 204
    assert http.call("POST", "/api/v1/auth/password-reset/confirm", reset)[0] == 400
    assert http.call("POST", "/api/v1/auth/login", {"email": "bruno@agencia.test", "password": bruno_pw})[0] == 401
    status, _, again = http.call("POST", "/api/v1/auth/login", {"email": "bruno@agencia.test", "password": new_pw})
    assert status == 200

    # 8. Remoção: o acesso de Bruno cai na hora.
    assert http.call("DELETE", f"/api/v1/members/{me['id']}", token=boss)[0] == 204
    assert http.call("GET", "/api/v1/dashboard", token=again["access_token"])[0] == 401

    # 9. Entradas malformadas pela rede.
    assert http.call("POST", "/api/v1/auth/login", raw=b'{"email": ')[0] == 400
    assert (
        http.call(
            "POST", "/api/v1/auth/login", raw=b"email=a&password=b", content_type="application/x-www-form-urlencoded"
        )[0]
        == 415
    )
    assert http.call("POST", "/api/v1/auth/login", raw=b"{" + b"a" * 40_000 + b"}")[0] == 413

    # 10. Painel e auditoria refletem tudo, e a cadeia de integridade confere.
    _, _, dash = http.call("GET", "/api/v1/dashboard", token=boss)
    assert dash["member_count"] == 1
    assert dash["my_role"] == "owner"
    _, _, logs = http.call("GET", "/api/v1/audit-logs?page_size=100", token=boss)
    actions = {e["action"] for e in logs["results"]}
    assert {
        "invitation.created",
        "invitation.accepted",
        "auth.refresh_reuse_detected",
        "auth.password_reset_completed",
        "member.removed",
    } <= actions
    assert http.call("DELETE", "/api/v1/audit-logs", token=boss)[0] == 405
    assert verify_chain() == []
