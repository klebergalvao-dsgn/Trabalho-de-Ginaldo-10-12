"""Inicialização, dados da agência e painel."""

from __future__ import annotations

import pytest
from django.core.management import CommandError, call_command
from django.db import IntegrityError, transaction

from apps.accounts.models import User
from apps.agency.models import Agency, Membership
from apps.audit.models import AuditLog
from tests.conftest import client_for, strong_password


class TestBootstrap:
    def _run(self, monkeypatch, password=None, **kwargs):
        monkeypatch.setenv("BOOTSTRAP_OWNER_PASSWORD", password or strong_password())
        args = {"agency_name": "Agência X", "owner_email": "Dono@X.test", "owner_name": "Dono X", **kwargs}
        call_command("bootstrap_agency", *[f"--{k.replace('_', '-')}={v}" for k, v in args.items()])

    def test_creates_agency_owner_and_audit(self, db, monkeypatch):
        self._run(monkeypatch)
        owner = User.objects.get(email="dono@x.test")
        assert owner.membership.role == "owner"
        assert Agency.objects.get().name == "Agência X"
        assert AuditLog.objects.filter(action="agency.bootstrapped").exists()

    def test_runs_only_once(self, db, monkeypatch):
        self._run(monkeypatch)
        with pytest.raises(CommandError, match="já foi inicializada"):
            self._run(monkeypatch, owner_email="outro@x.test")
        assert Membership.objects.filter(role="owner").count() == 1

    @pytest.mark.parametrize("password", ["curta", "123456789012345", "password12345678", "dono@x.test-dono"])
    def test_weak_password_is_refused_and_nothing_is_created(self, db, monkeypatch, password):
        with pytest.raises(CommandError, match="Senha recusada"):
            self._run(monkeypatch, password=password)
        assert not Agency.objects.exists()
        assert not User.objects.exists()

    @pytest.mark.parametrize(
        ("field", "value"), [("owner_email", "nao-e-email"), ("agency_name", " "), ("owner_name", "Nome\x07Sino")]
    )
    def test_invalid_data_is_refused(self, db, monkeypatch, field, value):
        with pytest.raises(CommandError):
            self._run(monkeypatch, **{field: value})
        assert not Agency.objects.exists()

    def test_second_agency_row_is_impossible(self, owner):
        with pytest.raises(IntegrityError), transaction.atomic():
            Agency.objects.create(id=2, name="Outra")


class TestAgency:
    def test_members_read_agency(self, owner, make_member):
        r = client_for(make_member("seller")).get("/api/v1/agency")
        assert r.status_code == 200
        assert r.json()["name"] == "Agência Criativa"

    @pytest.mark.parametrize(("role", "expected"), [("admin", 200), ("manager", 403), ("seller", 403)])
    def test_rename_permissions(self, owner, make_member, role, expected):
        r = client_for(make_member(role)).patch("/api/v1/agency", {"name": "Novo Nome"}, format="json")
        assert r.status_code == expected

    def test_rename_is_audited(self, owner):
        client_for(owner).patch("/api/v1/agency", {"name": "Agência Nova"}, format="json")
        assert AuditLog.objects.get(action="agency.renamed").metadata == {
            "from": "Agência Criativa",
            "to": "Agência Nova",
        }

    @pytest.mark.parametrize(
        "body",
        [
            {"name": ""},
            {"name": "x" * 121},
            {"name": "A\x1bB"},
            {"name": "Ok", "id": 2},
            {"name": "Ok", "created_at": "2000-01-01"},
            {},
        ],
    )
    def test_invalid_rename(self, owner, body):
        assert client_for(owner).patch("/api/v1/agency", body, format="json").status_code == 400
        assert Agency.objects.get().name == "Agência Criativa"


class TestDashboard:
    def test_manager_view(self, owner, make_member):
        make_member("seller")
        client_for(owner).post("/api/v1/invitations", {"email": "p@agencia.test", "role": "seller"}, format="json")
        body = client_for(owner).get("/api/v1/dashboard").json()
        assert body["agency"] == {"name": "Agência Criativa"}
        assert body["my_role"] == "owner"
        assert body["member_count"] == 2
        assert body["pending_invitations"] == 1
        assert body["recent_activity"][0]["label"] == "Convite criado"
        assert len(body["recent_activity"]) <= 8

    @pytest.mark.parametrize("role", ["manager", "seller"])
    def test_lower_roles_do_not_see_invitations_or_activity(self, owner, make_member, role):
        body = client_for(make_member(role)).get("/api/v1/dashboard").json()
        assert body["my_role"] == role
        assert body["pending_invitations"] is None
        assert body["recent_activity"] is None
