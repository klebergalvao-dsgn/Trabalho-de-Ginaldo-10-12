"""Auditoria: conteúdo, acesso, somente-inclusão (ORM e banco) e detecção de adulteração."""

from __future__ import annotations

import pytest
from django.core.management import CommandError, call_command
from django.db import IntegrityError, connection, transaction

from apps.audit import services as audit
from apps.audit.models import AppendOnlyError, AuditLog
from tests.conftest import client_for

AUDIT = "/api/v1/audit-logs"


@pytest.fixture
def busy_agency(owner, make_member):
    """Agência com alguns eventos reais registrados."""
    seller = make_member("seller")
    client_for(owner).patch(f"/api/v1/members/{seller.user.pk}", {"role": "manager"}, format="json")
    client_for(owner).post("/api/v1/invitations", {"email": "z@agencia.test", "role": "seller"}, format="json")
    return seller


class TestContent:
    def test_required_fields_are_recorded(self, busy_agency, owner):
        entry = AuditLog.objects.filter(action="member.role_changed").get()
        assert entry.actor_id == owner.user.pk
        assert entry.entity_type == "user"
        assert entry.entity_id == str(busy_agency.user.pk)
        assert entry.created_at is not None

    def test_no_secrets_or_hashes_in_metadata(self, busy_agency):
        dump = str(list(AuditLog.objects.values_list("metadata", flat=True)))
        for word in ("password", "token", "argon2", "@agencia.test"):
            assert word not in dump

    def test_service_refuses_sensitive_metadata_and_unknown_actions(self, owner):
        with pytest.raises(ValueError, match="sensível"):
            audit.record("auth.login", entity_type="user", metadata={"password": "x"})
        with pytest.raises(ValueError, match="desconhecida"):
            audit.record("qualquer.coisa", entity_type="user")


class TestApi:
    def test_managers_read_paginated_log(self, busy_agency, owner):
        r = client_for(owner).get(AUDIT)
        assert r.status_code == 200
        body = r.json()
        assert body["count"] == AuditLog.objects.count()
        assert body["results"][0]["id"] == AuditLog.objects.order_by("-id").first().id
        assert "entry_hash" not in body["results"][0]

    def test_page_size_is_capped(self, busy_agency, owner):
        assert len(client_for(owner).get(AUDIT, {"page_size": 100000}).json()["results"]) <= 100

    @pytest.mark.parametrize("role", ["manager", "seller"])
    def test_lower_roles_cannot_read(self, owner, make_member, role):
        assert client_for(make_member(role)).get(AUDIT).status_code == 403

    @pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
    def test_no_write_methods(self, busy_agency, owner, method):
        before = AuditLog.objects.count()
        r = getattr(client_for(owner), method)(AUDIT, {"action": "forjado"}, format="json")
        assert r.status_code == 405
        assert r.json()["error"]["code"] == "method_not_allowed"
        assert AuditLog.objects.count() == before
        assert client_for(owner).delete(f"{AUDIT}/1").status_code == 404


class TestAppendOnly:
    def test_orm_cannot_update_or_delete(self, busy_agency):
        entry = AuditLog.objects.first()
        entry.action = "forjado"
        with pytest.raises(AppendOnlyError):
            entry.save()
        with pytest.raises(AppendOnlyError):
            entry.delete()
        with pytest.raises(AppendOnlyError):
            AuditLog.objects.filter(pk=entry.pk).update(action="forjado")
        with pytest.raises(AppendOnlyError):
            AuditLog.objects.all().delete()

    @pytest.mark.parametrize(
        "sql",
        [
            "UPDATE audit_auditlog SET action = 'forjado'",
            "UPDATE audit_auditlog SET metadata = '{}' WHERE id = (SELECT max(id) FROM audit_auditlog)",
            "DELETE FROM audit_auditlog",
            "DELETE FROM audit_auditlog WHERE id = (SELECT max(id) FROM audit_auditlog)",
        ],
    )
    def test_database_triggers_block_raw_sql(self, busy_agency, sql):
        before = list(AuditLog.objects.values_list("id", "action", "metadata"))
        with (
            pytest.raises(IntegrityError, match="audit_log_is_append_only"),
            transaction.atomic(),
            connection.cursor() as cursor,
        ):
            cursor.execute(sql)
        assert list(AuditLog.objects.values_list("id", "action", "metadata")) == before


class TestTamperEvidence:
    """Se alguém desligar os triggers e mexer no arquivo do banco, a cadeia de HMAC denuncia."""

    def _drop_triggers(self):
        with connection.cursor() as cursor:
            cursor.execute("DROP TRIGGER audit_log_no_update")
            cursor.execute("DROP TRIGGER audit_log_no_delete")

    def test_clean_chain_verifies(self, busy_agency):
        assert audit.verify_chain() == []
        call_command("verify_audit")

    def test_edited_row_is_detected(self, busy_agency):
        target = AuditLog.objects.filter(action="member.role_changed").get()
        self._drop_triggers()
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE audit_auditlog SET metadata = %s WHERE id = %s", ['{"from":"seller","to":"admin"}', target.pk]
            )
        problems = audit.verify_chain()
        assert [(p.entry_id, p.reason) for p in problems] == [(target.pk, "conteúdo alterado")]
        with pytest.raises(CommandError, match="inconsistente"):
            call_command("verify_audit")

    def test_deleted_row_is_detected(self, busy_agency):
        ids = list(AuditLog.objects.order_by("id").values_list("id", flat=True))
        victim = ids[len(ids) // 2]
        self._drop_triggers()
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM audit_auditlog WHERE id = %s", [victim])
        problems = audit.verify_chain()
        assert problems
        assert problems[0].entry_id == ids[ids.index(victim) + 1]

    def test_forged_row_with_recomputed_sha256_is_detected(self, busy_agency):
        """Sem a chave HMAC, um atacante não consegue forjar um elo válido."""
        import hashlib

        last = AuditLog.objects.order_by("-id").first()
        fake_hash = hashlib.sha256(b"forjado").hexdigest()
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_auditlog (created_at, actor_id, action, entity_type, entity_id, metadata,"
                " prev_hash, entry_hash) VALUES (%s, NULL, 'agency.renamed', 'agency', '1', '{}', %s, %s)",
                [last.created_at.isoformat(), last.entry_hash, fake_hash],
            )
        assert any(p.reason == "conteúdo alterado" for p in audit.verify_chain())
