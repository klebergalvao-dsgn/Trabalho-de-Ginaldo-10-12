"""Condições de corrida: várias requisições simultâneas disputando o mesmo recurso.

Cada thread usa a própria conexão com o SQLite (arquivo real), como requisições paralelas no servidor.
"""

from __future__ import annotations

import itertools
import threading

import pytest
from django.db import connection
from rest_framework.test import APIClient

from apps.accounts.models import AuthSession, User
from apps.agency.models import Invitation, Membership
from apps.agency.services import create_invitation
from tests.conftest import strong_password

pytestmark = pytest.mark.usefixtures("tx_db")
THREADS = 8


def _race(fn, n=THREADS):
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def worker(i):
        try:
            barrier.wait()
            results[i] = fn(i)
        finally:
            connection.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return results


def test_same_invitation_accepted_concurrently_only_once(owner):
    token = create_invitation(owner.user, "disputada@agencia.test", "seller").token

    def accept(i):
        return (
            APIClient()
            .post(
                "/api/v1/invitations/accept",
                {"token": token, "full_name": f"Pessoa {i}", "password": strong_password()},
                format="json",
                REMOTE_ADDR=f"10.1.0.{i}",
            )
            .status_code
        )

    codes = _race(accept)
    assert codes.count(201) == 1, codes
    assert set(codes) <= {201, 400}
    assert User.objects.filter(email="disputada@agencia.test").count() == 1
    assert Membership.objects.filter(user__email="disputada@agencia.test").count() == 1
    assert Invitation.objects.get().status == "accepted"


def test_same_refresh_token_used_concurrently(owner):
    def refresh(i):
        r = APIClient().post(
            "/api/v1/auth/refresh", {"refresh_token": owner.refresh}, format="json", REMOTE_ADDR=f"10.2.0.{i}"
        )
        return r.status_code, r.json()

    results = _race(refresh)
    codes = [c for c, _ in results]
    assert codes.count(200) == 1, codes
    # As demais tentativas são reuso: a sessão é revogada e até o par novo deixa de valer.
    session = AuthSession.objects.get(user=owner.user)
    assert session.revoked_at is not None
    assert session.revoke_reason == "refresh_reuse"
    winner = next(body for code, body in results if code == 200)
    me = APIClient().get("/api/v1/auth/me", HTTP_AUTHORIZATION=f"Bearer {winner['access_token']}")
    assert me.status_code == 401


def test_same_email_invited_concurrently_only_once(owner):
    def invite(i):
        c = APIClient()
        c.credentials(HTTP_AUTHORIZATION=f"Bearer {owner.access}")
        return c.post(
            "/api/v1/invitations", {"email": "unica@agencia.test", "role": "seller"}, format="json"
        ).status_code

    codes = _race(invite)
    assert codes.count(201) == 1, codes
    assert set(codes) <= {201, 409}
    assert Invitation.objects.filter(email="unica@agencia.test").count() == 1


def test_concurrent_role_changes_stay_consistent(owner, make_member):
    seller = make_member("seller")
    roles = ["manager", "admin"] * (THREADS // 2)

    def change(i):
        c = APIClient()
        c.credentials(HTTP_AUTHORIZATION=f"Bearer {owner.access}")
        return c.patch(f"/api/v1/members/{seller.user.pk}", {"role": roles[i]}, format="json").status_code

    codes = _race(change)
    assert set(codes) <= {200, 409}
    final = Membership.objects.get(user=seller.user).role
    from apps.audit.models import AuditLog
    from apps.audit.services import verify_chain

    changes = list(
        AuditLog.objects.filter(action="member.role_changed").order_by("id").values_list("metadata", flat=True)
    )
    assert changes
    assert changes[-1]["to"] == final
    assert all(a["to"] == b["from"] for a, b in itertools.pairwise(changes))  # histórico encadeado
    assert verify_chain() == []
