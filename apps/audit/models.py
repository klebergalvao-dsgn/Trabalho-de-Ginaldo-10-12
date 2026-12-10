"""Registro de auditoria somente-inclusão.

Três camadas:
1. ORM: save() só insere; update()/delete() em instância ou queryset levantam erro.
2. Banco: triggers do SQLite abortam qualquer UPDATE ou DELETE (migration 0002).
3. Integridade: cada linha guarda um HMAC encadeado ao da linha anterior. Quem altera o arquivo
   do banco por fora (ex.: removendo os triggers) quebra a cadeia, e `verify_audit` aponta onde.
"""

from __future__ import annotations

from django.db import models
from django.db.models import Q
from django.db.models.functions import Length
from django.db.models.lookups import Exact
from django.utils import timezone


class AppendOnlyError(RuntimeError):
    pass


class AuditQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise AppendOnlyError("Registros de auditoria não podem ser alterados.")

    def delete(self):
        raise AppendOnlyError("Registros de auditoria não podem ser excluídos.")

    def bulk_update(self, *args, **kwargs):
        raise AppendOnlyError("Registros de auditoria não podem ser alterados.")

    def bulk_create(self, *args, **kwargs):
        raise AppendOnlyError("Use apps.audit.services.record().")


class AuditLog(models.Model):
    id = models.BigAutoField(primary_key=True)
    created_at = models.DateTimeField(default=timezone.now)
    # Sem chave estrangeira de propósito: o registro sobrevive à conta e nunca é alterado por cascata.
    actor_id = models.UUIDField(null=True, blank=True)
    action = models.CharField(max_length=64)
    entity_type = models.CharField(max_length=32)
    entity_id = models.CharField(max_length=64, blank=True)
    metadata = models.JSONField(default=dict)
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64, unique=True)

    objects = AuditQuerySet.as_manager()

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["action"], name="audit_action")]
        constraints = [
            models.CheckConstraint(condition=Exact(Length("entry_hash"), 64), name="audit_entry_hash_length"),
            models.CheckConstraint(condition=Exact(Length("prev_hash"), 64), name="audit_prev_hash_length"),
            models.CheckConstraint(condition=~Q(action=""), name="audit_action_not_empty"),
        ]

    def __str__(self) -> str:
        return f"{self.id} {self.action}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AppendOnlyError("Registros de auditoria não podem ser alterados.")
        kwargs["force_insert"] = True
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyError("Registros de auditoria não podem ser excluídos.")
