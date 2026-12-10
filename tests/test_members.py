"""Equipe: listagem, alteração de papel, remoção e proteções do proprietário."""

from __future__ import annotations

import pytest
from django.db import IntegrityError, transaction

from apps.accounts.models import User
from apps.agency.models import Membership
from apps.audit.models import AuditLog
from tests.conftest import client_for, strong_password

MEMBERS = "/api/v1/members"


def _patch(actor, target, role, **extra):
    return client_for(actor).patch(f"{MEMBERS}/{target.user.pk}", {"role": role, **extra}, format="json")


def _delete(actor, target):
    return client_for(actor).delete(f"{MEMBERS}/{target.user.pk}")


class TestList:
    def test_any_member_lists_team_without_secrets(self, owner, make_member):
        seller = make_member("seller")
        r = client_for(seller).get(MEMBERS)
        assert r.status_code == 200
        assert {m["role"] for m in r.json()} == {"owner", "seller"}
        assert set(r.json()[0]) == {"user_id", "full_name", "email", "role", "joined_at"}
        assert "argon2" not in r.content.decode()


class TestChangeRole:
    @pytest.mark.parametrize(
        ("actor_role", "target_role", "new_role", "expected"),
        [
            ("owner", "seller", "manager", 200),
            ("owner", "seller", "admin", 200),
            ("owner", "admin", "seller", 200),
            ("admin", "seller", "manager", 200),
            ("admin", "manager", "seller", 200),
            ("admin", "seller", "admin", 403),  # admin não cria outro admin
            ("admin", "admin", "seller", 403),  # admin não mexe em admin
            ("manager", "seller", "manager", 403),
            ("seller", "seller", "manager", 403),
        ],
    )
    def test_hierarchy(self, owner, make_member, actor_role, target_role, new_role, expected):
        actor = owner if actor_role == "owner" else make_member(actor_role)
        target = make_member(target_role)
        r = _patch(actor, target, new_role)
        assert r.status_code == expected
        target.user.membership.refresh_from_db()
        assert target.user.membership.role == (new_role if expected == 200 else target_role)

    def test_change_is_audited_with_from_and_to(self, owner, make_member):
        seller = make_member("seller")
        _patch(owner, seller, "manager")
        entry = AuditLog.objects.filter(action="member.role_changed").get()
        assert entry.metadata == {"from": "seller", "to": "manager"}
        assert entry.actor_id == owner.user.pk

    def test_nobody_changes_own_role(self, owner, make_member):
        admin = make_member("admin")
        for person in (owner, admin):
            r = _patch(person, person, "seller")
            assert r.status_code == 403
            assert r.json()["error"]["code"] == "cannot_change_own_role"

    def test_owner_cannot_be_demoted(self, owner, make_member):
        admin = make_member("admin")
        r = _patch(admin, owner, "seller")
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "owner_is_protected"
        assert Membership.objects.get(user=owner.user).role == "owner"

    def test_owner_role_is_never_assignable(self, owner, make_member):
        seller = make_member("seller")
        assert _patch(owner, seller, "owner").status_code == 400
        assert Membership.objects.filter(role="owner").count() == 1

    @pytest.mark.parametrize("extra", [{"user_id": "x"}, {"email": "x@y.z"}, {"is_active": False}])
    def test_unexpected_fields(self, owner, make_member, extra):
        seller = make_member("seller")
        assert _patch(owner, seller, "manager", **extra).status_code == 400

    def test_unknown_and_malformed_targets(self, owner):
        c = client_for(owner)
        assert (
            c.patch(f"{MEMBERS}/00000000-0000-0000-0000-000000000000", {"role": "seller"}, format="json").status_code
            == 404
        )
        assert c.patch(f"{MEMBERS}/1 OR 1=1", {"role": "seller"}, format="json").status_code == 404

    def test_same_role_is_a_no_op(self, owner, make_member):
        seller = make_member("seller")
        assert _patch(owner, seller, "seller").status_code == 200
        assert not AuditLog.objects.filter(action="member.role_changed").exists()


class TestRemove:
    def test_removal_cuts_access_immediately(self, owner, make_member, api):
        admin = make_member("admin")
        old = client_for(admin)
        assert old.get("/api/v1/dashboard").status_code == 200
        assert _delete(owner, admin).status_code == 204
        assert old.get("/api/v1/dashboard").status_code == 401
        assert api.post("/api/v1/auth/refresh", {"refresh_token": admin.refresh}, format="json").status_code == 401
        user = User.objects.get(pk=admin.user.pk)
        assert not user.is_active
        assert not hasattr(user, "membership")
        assert AuditLog.objects.filter(action="member.removed", entity_id=str(admin.user.pk)).exists()

    @pytest.mark.parametrize(
        ("actor_role", "target_role", "expected"),
        [
            ("admin", "seller", 204),
            ("admin", "manager", 204),
            ("admin", "admin", 403),
            ("manager", "seller", 403),
            ("seller", "seller", 403),
        ],
    )
    def test_hierarchy(self, owner, make_member, actor_role, target_role, expected):
        assert _delete(make_member(actor_role), make_member(target_role)).status_code == expected

    def test_member_can_leave(self, owner, make_member):
        seller = make_member("seller")
        assert _delete(seller, seller).status_code == 204
        assert AuditLog.objects.filter(action="member.left").exists()
        assert client_for(seller).get("/api/v1/dashboard").status_code == 401

    def test_owner_can_neither_leave_nor_be_removed(self, owner, make_member):
        admin = make_member("admin")
        for actor in (owner, admin):
            r = _delete(actor, owner)
            assert r.status_code == 403
            assert r.json()["error"]["code"] == "owner_is_protected"
        assert Membership.objects.filter(user=owner.user, role="owner").exists()
        assert client_for(owner).get("/api/v1/dashboard").status_code == 200

    def test_removed_twice_is_404(self, owner, make_member):
        seller = make_member("seller")
        assert _delete(owner, seller).status_code == 204
        assert _delete(owner, seller).status_code == 404


class TestOwnerDatabaseGuards:
    """Mesmo um bug no código não consegue tirar a agência do proprietário."""

    def test_owner_membership_cannot_be_deleted(self, owner):
        with pytest.raises(IntegrityError, match="owner_membership_is_protected"), transaction.atomic():
            Membership.objects.filter(role="owner").delete()

    def test_owner_user_cannot_be_deleted(self, owner):
        with pytest.raises(IntegrityError, match="owner_membership_is_protected"), transaction.atomic():
            User.objects.filter(pk=owner.user.pk).delete()

    def test_owner_cannot_be_demoted_by_update(self, owner):
        with pytest.raises(IntegrityError, match="owner_membership_is_protected"), transaction.atomic():
            Membership.objects.filter(role="owner").update(role="seller")

    def test_nobody_is_promoted_to_owner_by_update(self, owner, make_member):
        seller = make_member("seller")
        with pytest.raises(IntegrityError), transaction.atomic():
            Membership.objects.filter(user=seller.user).update(role="owner")

    def test_second_owner_cannot_be_inserted(self, owner):
        other = User.objects.create_user("outro@agencia.test", "Outro Dono", strong_password())
        with pytest.raises(IntegrityError), transaction.atomic():
            Membership.objects.create(user=other, role="owner")

    def test_owner_account_cannot_be_deactivated(self, owner):
        with pytest.raises(IntegrityError, match="owner_account_is_protected"), transaction.atomic():
            User.objects.filter(pk=owner.user.pk).update(is_active=False)

    def test_membership_cannot_be_moved_to_another_user(self, owner, make_member):
        seller = make_member("seller")
        with pytest.raises(IntegrityError, match="membership_user_is_immutable"), transaction.atomic():
            Membership.objects.filter(role="owner").update(user=seller.user)

    def test_invalid_role_rejected_by_check_constraint(self, owner):
        other = User.objects.create_user("outro@agencia.test", "Outro", strong_password())
        with pytest.raises(IntegrityError), transaction.atomic():
            Membership.objects.create(user=other, role="superadmin")
