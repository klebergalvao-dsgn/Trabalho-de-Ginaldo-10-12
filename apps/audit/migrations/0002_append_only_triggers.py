"""Auditoria somente-inclusão garantida pelo banco."""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("audit", "0001_initial")]

    operations = [
        migrations.RunSQL(
            sql=[
                """
                CREATE TRIGGER audit_log_no_update
                BEFORE UPDATE ON audit_auditlog
                BEGIN SELECT RAISE(ABORT, 'audit_log_is_append_only'); END
                """.strip(),
                """
                CREATE TRIGGER audit_log_no_delete
                BEFORE DELETE ON audit_auditlog
                BEGIN SELECT RAISE(ABORT, 'audit_log_is_append_only'); END
                """.strip(),
            ],
            reverse_sql=[
                "DROP TRIGGER IF EXISTS audit_log_no_update",
                "DROP TRIGGER IF EXISTS audit_log_no_delete",
            ],
        ),
    ]
