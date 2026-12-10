"""Convites: criação, permissões, aceite, expiração, revogação e reuso."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone

from apps.accounts.models import User
from apps.agency.models import Invitation, Membership
from apps.audit.models import AuditLog
from apps.common.crypto import hash_token
from tests.conftest import client_for, strong_password

INVITATIONS = "/api/v1/invitations"
ACCEPT = "/api/v1/invitations/accept"


def _invite(person, email="nova@agencia.test", role="seller"):
    return client_for(person).post(INVITATIONS, {"email": email, "role": role}, format="json")


def _accept(api, token, name="Nova Pessoa", password=None, **extra):
    return api.post(
        ACCEPT, {"token": token, "full_name": name, "password": password or strong_password(), **extra}, format="json"
    )


def _expire(invitation_id):
    now = timezone.now()
    # Os campos de validade são imutáveis por trigger; recriar a linha simula a passagem do tempo.
    inv = Invitation.objects.get(pk=invitation_id)
    Invitation.objects.filter(pk=inv.pk).delete()
    inv.created_at, inv.expires_at = now - timedelta(days=8), now - timedelta(seconds=1)
    inv.save(force_insert=True)


class TestCreate:
    def test_owner_invites_and_gets_token_once(self, owner, committed):
        r = committed(_invite, owner)
        assert r.status_code == 201
        body = r.json()
        assert set(body) == {"id", "email", "role", "status", "created_at", "expires_at", "expired", "token"}
        inv = Invitation.objects.get(pk=body["id"])
        assert inv.token_hash == hash_token(body["token"])
        assert body["token"] not in inv.token_hash
        assert body["token"] in mail.outbox[-1].body
        listed = client_for(owner).get(INVITATIONS).json()
        assert "token" not in listed[0]
        assert "token_hash" not in listed[0]

    def test_email_is_normalized(self, owner):
        assert _invite(owner, email="  NOVA@Agencia.TEST ").json()["email"] == "nova@agencia.test"

    @pytest.mark.parametrize(
        ("inviter", "role", "expected"),
        [
            ("admin", "admin", 403),
            ("admin", "manager", 201),
            ("admin", "seller", 201),
            ("manager", "seller", 403),
            ("seller", "seller", 403),
        ],
    )
    def test_role_hierarchy(self, make_member, inviter, role, expected):
        person = make_member(inviter)
        assert _invite(person, email=f"alvo-{role}@agencia.test", role=role).status_code == expected

    def test_owner_role_can_never_be_invited(self, owner):
        r = _invite(owner, role="owner")
        assert r.status_code == 400
        assert not Invitation.objects.filter(role="owner").exists()

    @pytest.mark.parametrize(
        "extra",
        [
            {"status": "accepted"},
            {"expires_at": "2999-01-01T00:00:00Z"},
            {"token_hash": "a" * 64},
            {"invited_by": None},
            {"id": "00000000-0000-0000-0000-000000000000"},
        ],
    )
    def test_mass_assignment_is_blocked(self, owner, extra):
        r = client_for(owner).post(INVITATIONS, {"email": "x@agencia.test", "role": "seller", **extra}, format="json")
        assert r.status_code == 400
        assert not Invitation.objects.exists()

    @pytest.mark.parametrize("email", ["sem-arroba", "a@b", "", "x" * 250 + "@a.com", "a@b.com\nBcc: c@d.com"])
    def test_invalid_emails(self, owner, email):
        assert _invite(owner, email=email).status_code == 400

    def test_duplicate_pending_is_conflict(self, owner):
        assert _invite(owner).status_code == 201
        r = _invite(owner)
        assert r.status_code == 409
        assert r.json()["error"]["code"] == "pending_invitation_exists"

    def test_existing_member_cannot_be_invited(self, owner, make_member):
        seller = make_member("seller")
        for email in (seller.email, owner.email):
            r = _invite(owner, email=email, role="manager")
            assert r.status_code == 409
            assert r.json()["error"]["code"] == "already_member"

    def test_expired_invitation_does_not_block_a_new_one(self, owner):
        first = _invite(owner).json()
        _expire(first["id"])
        assert _invite(owner).status_code == 201
        assert Invitation.objects.get(pk=first["id"]).status == "expired"
        assert AuditLog.objects.filter(action="invitation.expired", entity_id=first["id"]).exists()

    def test_only_managers_list_invitations(self, owner, make_member):
        for role in ("manager", "seller"):
            assert client_for(make_member(role)).get(INVITATIONS).status_code == 403
        assert client_for(owner).get(INVITATIONS).status_code == 200


class TestAccept:
    def test_accept_creates_account_and_membership(self, api, owner):
        token = _invite(owner, role="manager").json()["token"]
        password = strong_password()
        r = _accept(api, token, password=password)
        assert r.status_code == 201
        assert set(r.json()) >= {"access_token", "refresh_token"}
        user = User.objects.get(email="nova@agencia.test")
        assert user.membership.role == "manager"
        assert user.password.startswith("argon2")
        assert Invitation.objects.get().status == "accepted"
        assert Invitation.objects.get().accepted_by == user
        actions = set(AuditLog.objects.values_list("action", flat=True))
        assert {"invitation.accepted", "member.joined"} <= actions
        me = api.get("/api/v1/auth/me", HTTP_AUTHORIZATION=f"Bearer {r.json()['access_token']}")
        assert me.json()["role"] == "manager"

    def test_invitation_is_single_use(self, api, owner):
        token = _invite(owner).json()["token"]
        assert _accept(api, token).status_code == 201
        again = _accept(api, token, name="Outra Pessoa")
        assert again.status_code == 400
        assert again.json()["error"]["code"] == "invalid_invitation"
        assert Membership.objects.count() == 2

    def test_expired_invitation_cannot_be_accepted(self, api, owner):
        body = _invite(owner).json()
        _expire(body["id"])
        assert _accept(api, body["token"]).json()["error"]["code"] == "invalid_invitation"
        assert not User.objects.filter(email="nova@agencia.test").exists()

    def test_revoked_invitation_cannot_be_accepted(self, api, owner):
        body = _invite(owner).json()
        assert client_for(owner).delete(f"{INVITATIONS}/{body['id']}").status_code == 204
        assert _accept(api, body["token"]).status_code == 400

    def test_random_and_malformed_tokens(self, api, owner):
        _invite(owner)
        assert _accept(api, "B" * 43).status_code == 400
        assert _accept(api, "curto").status_code == 400
        assert _accept(api, None).status_code == 400
        assert not User.objects.filter(email="nova@agencia.test").exists()

    def test_weak_password_keeps_invitation_pending(self, api, owner):
        token = _invite(owner).json()["token"]
        r = _accept(api, token, password="123456789012")
        assert r.status_code == 400
        assert Invitation.objects.get().status == "pending"
        assert _accept(api, token).status_code == 201

    @pytest.mark.parametrize("extra", [{"email": "atacante@mal.test"}, {"role": "admin"}, {"is_active": True}])
    def test_invitee_cannot_choose_email_or_role(self, api, owner, extra):
        token = _invite(owner).json()["token"]
        assert _accept(api, token, **extra).status_code == 400
        assert Invitation.objects.get().status == "pending"

    @pytest.mark.parametrize("name", ["", "A", "x" * 121, "Nome\x00Nulo", "Nome‮Invertido"])
    def test_invalid_names(self, api, owner, name):
        token = _invite(owner).json()["token"]
        assert _accept(api, token, name=name).status_code == 400

    def test_name_with_sql_is_stored_literally(self, api, owner):
        token = _invite(owner).json()["token"]
        name = "Robert'); DROP TABLE accounts_user;--"
        assert _accept(api, token, name=name).status_code == 201
        assert User.objects.get(email="nova@agencia.test").full_name == name
        assert User.objects.count() == 2

    def test_accept_ignores_authorization_header(self, api, owner):
        token = _invite(owner).json()["token"]
        r = api.post(
            ACCEPT,
            {"token": token, "full_name": "Nova", "password": strong_password()},
            format="json",
            HTTP_AUTHORIZATION=f"Bearer {owner.access}",
        )
        assert r.status_code == 201
        assert owner.user.membership.role == "owner"

    def test_rate_limited(self, api, owner):
        codes = [_accept(api, "C" * 43).status_code for _ in range(12)]
        assert codes[:10] == [400] * 10
        assert codes[10] == 429

    def test_removed_member_can_be_reinvited_and_old_sessions_stay_dead(self, api, owner, make_member):
        seller = make_member("seller")
        old = client_for(seller)
        client_for(owner).delete(f"/api/v1/members/{seller.user.pk}")
        token = _invite(owner, email=seller.email, role="manager").json()["token"]
        password = strong_password()
        assert _accept(api, token, password=password).status_code == 201
        assert old.get("/api/v1/auth/me").status_code == 401
        seller.user.refresh_from_db()
        assert seller.user.is_active
        assert seller.user.membership.role == "manager"
        assert (
            api.post(
                "/api/v1/auth/login", {"email": seller.email, "password": seller.password}, format="json"
            ).status_code
            == 401
        )


class TestRevoke:
    def test_revoke_twice_is_conflict(self, owner):
        inv = _invite(owner).json()
        c = client_for(owner)
        assert c.delete(f"{INVITATIONS}/{inv['id']}").status_code == 204
        assert c.delete(f"{INVITATIONS}/{inv['id']}").status_code == 409
        assert c.get(INVITATIONS).json() == []

    def test_admin_cannot_revoke_admin_invitation(self, owner, make_member):
        admin = make_member("admin")
        inv = _invite(owner, email="futuro-admin@agencia.test", role="admin").json()
        assert client_for(admin).delete(f"{INVITATIONS}/{inv['id']}").status_code == 403
        assert Invitation.objects.get(pk=inv["id"]).status == "pending"

    def test_unknown_and_malformed_ids(self, owner):
        c = client_for(owner)
        assert c.delete(f"{INVITATIONS}/00000000-0000-0000-0000-000000000000").status_code == 404
        assert c.delete(f"{INVITATIONS}/nao-e-uuid").status_code == 404

    def test_seller_cannot_revoke(self, owner, make_member):
        inv = _invite(owner).json()
        assert client_for(make_member("seller")).delete(f"{INVITATIONS}/{inv['id']}").status_code == 403


class TestDatabaseGuards:
    """Defesa em profundidade: o banco recusa mesmo que o código tente."""

    def test_status_cannot_leave_a_closed_state(self, owner):
        from django.db import IntegrityError

        inv = Invitation.objects.get(pk=_invite(owner).json()["id"])
        Invitation.objects.filter(pk=inv.pk).update(status="revoked")
        with pytest.raises(IntegrityError, match="invitation_is_closed"):
            Invitation.objects.filter(pk=inv.pk).update(status="pending")

    @pytest.mark.parametrize(
        ("field", "value"), [("email", "outra@agencia.test"), ("role", "admin"), ("token_hash", "f" * 64)]
    )
    def test_immutable_fields(self, owner, field, value):
        from django.db import IntegrityError

        inv = Invitation.objects.get(pk=_invite(owner).json()["id"])
        with pytest.raises(IntegrityError, match="invitation_is_immutable"):
            Invitation.objects.filter(pk=inv.pk).update(**{field: value})

    def test_owner_role_and_bad_states_rejected_by_check_constraints(self, owner):
        from django.db import IntegrityError, transaction

        now = timezone.now()
        base = {
            "email": "c@agencia.test",
            "token_hash": "e" * 64,
            "created_at": now,
            "expires_at": now + timedelta(days=1),
        }
        for bad in (
            {"role": "owner"},
            {"role": "seller", "status": "accepted"},
            {"role": "seller", "email": "C@X.test"},
        ):
            with pytest.raises(IntegrityError), transaction.atomic():
                Invitation.objects.create(**{**base, **bad})
