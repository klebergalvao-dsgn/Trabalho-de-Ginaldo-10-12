"""Regras que o banco garante sozinho, mesmo que um bug no código tente violá-las."""

from django.db import migrations

TRIGGERS = [
    # Proprietário: não pode ser removido, rebaixado nem trocado de usuário, e ninguém vira proprietário por UPDATE.
    """
    CREATE TRIGGER membership_owner_no_delete
    BEFORE DELETE ON agency_membership
    WHEN OLD.role = 'owner'
    BEGIN SELECT RAISE(ABORT, 'owner_membership_is_protected'); END
    """,
    """
    CREATE TRIGGER membership_owner_no_demote
    BEFORE UPDATE OF role ON agency_membership
    WHEN OLD.role = 'owner' AND NEW.role <> 'owner'
    BEGIN SELECT RAISE(ABORT, 'owner_membership_is_protected'); END
    """,
    """
    CREATE TRIGGER membership_no_promote_to_owner
    BEFORE UPDATE OF role ON agency_membership
    WHEN NEW.role = 'owner' AND OLD.role <> 'owner'
    BEGIN SELECT RAISE(ABORT, 'owner_role_not_assignable'); END
    """,
    """
    CREATE TRIGGER membership_user_immutable
    BEFORE UPDATE OF user_id ON agency_membership
    WHEN NEW.user_id <> OLD.user_id
    BEGIN SELECT RAISE(ABORT, 'membership_user_is_immutable'); END
    """,
    """
    CREATE TRIGGER owner_account_cannot_be_deactivated
    BEFORE UPDATE OF is_active ON accounts_user
    WHEN NEW.is_active = 0
     AND EXISTS (SELECT 1 FROM agency_membership m WHERE m.user_id = OLD.id AND m.role = 'owner')
    BEGIN SELECT RAISE(ABORT, 'owner_account_is_protected'); END
    """,
    # Convite: e-mail, papel, token e validade não mudam depois de criados; status fechado é definitivo.
    """
    CREATE TRIGGER invitation_immutable_fields
    BEFORE UPDATE OF email, role, token_hash, created_at, expires_at ON agency_invitation
    WHEN NEW.email <> OLD.email OR NEW.role <> OLD.role OR NEW.token_hash <> OLD.token_hash
      OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at
    BEGIN SELECT RAISE(ABORT, 'invitation_is_immutable'); END
    """,
    """
    CREATE TRIGGER invitation_closed_is_final
    BEFORE UPDATE OF status ON agency_invitation
    WHEN OLD.status <> 'pending' AND NEW.status <> OLD.status
    BEGIN SELECT RAISE(ABORT, 'invitation_is_closed'); END
    """,
]

NAMES = [
    "membership_owner_no_delete",
    "membership_owner_no_demote",
    "membership_no_promote_to_owner",
    "membership_user_immutable",
    "owner_account_cannot_be_deactivated",
    "invitation_immutable_fields",
    "invitation_closed_is_final",
]


class Migration(migrations.Migration):
    dependencies = [
        ("agency", "0001_initial"),
        ("accounts", "0001_initial"),
    ]

    operations = [
        migrations.RunSQL(
            sql=[t.strip() for t in TRIGGERS],
            reverse_sql=[f"DROP TRIGGER IF EXISTS {name}" for name in NAMES],
        ),
    ]
