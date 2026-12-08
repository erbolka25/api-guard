"""destructive membership and workspace actions: the grants, and three audit event types

Phase 3c-1. Creates no table. What it does is widen the runtime role's privileges on two tables
that already exist, and widen the `audit_events` event-type allow-list by three values.

Decision D10 says the migration that creates a table is the migration that grants on it. This
migration is the other half of that rule: **the migration that makes a privilege necessary is the
migration that grants it.** Phase 3a deliberately gave `workspaces` and `workspace_memberships`
only `SELECT, INSERT`, and migration 0009 said why - the endpoints that would need `UPDATE` and
`DELETE` did not exist, so a compromised application process could not promote anybody, evict
anybody or delete a tenant. Those endpoints arrive now, so the privileges do, and the widening is
a reviewable line in a diff rather than a surprise in a bootstrap script.

Every grant below is named to the endpoint that needs it
--------------------------------------------------------
``workspace_memberships``: ``UPDATE`` and ``DELETE``

    ``UPDATE`` - ``PATCH /api/v1/workspaces/{id}/members/{user_id}``: one column, ``role``.
    ``DELETE`` - ``DELETE /api/v1/workspaces/{id}/members/{user_id}``: removing a member, and a
    member removing themselves (leaving).

    ``UPDATE`` is **also what makes the last-owner lock possible**, and that was not obvious
    before it was measured. ``SELECT ... FOR UPDATE`` on this table is refused for a role holding
    only ``SELECT`` and ``INSERT`` - the probe is in `docs/DEVELOPMENT_LOG.md` (2026-12-07) - and
    so are ``FOR SHARE`` and ``FOR KEY SHARE``. PostgreSQL requires the ``UPDATE`` privilege
    specifically: granting ``DELETE`` alone does **not** satisfy a row lock, which is the
    expectation that the probe falsified. The lock therefore costs no privilege beyond the one the
    role change already needs - a fact worth having measured rather than assumed, because the
    alternative design (locking the `workspaces` row instead) *would* have needed ``UPDATE`` on
    `workspaces`, a privilege with no endpoint behind it.

``workspaces``: ``DELETE`` and nothing else

    ``DELETE`` - ``DELETE /api/v1/workspaces/{id}``.

    **No ``UPDATE``.** There is no rename endpoint, so an ``UPDATE`` privilege here would be a
    privilege with no caller - and with a very clear use for an attacker who obtained the
    application credential, since the workspace name is what the deletion endpoint's
    ``confirm_name`` check compares against.

What a cascade needs, measured rather than assumed
--------------------------------------------------
`workspace_memberships` and `notes` both reference `workspaces` with ``ON DELETE CASCADE``, so
``DELETE FROM workspaces`` removes rows from two tables the statement does not name. The probe
(same log entry) shows PostgreSQL runs those cascades through internal referential-integrity
triggers that **do not check the deleting role's privileges on the child tables**: with ``DELETE``
on `workspaces` alone and no ``DELETE`` on `workspace_memberships`, the cascade removed both the
memberships and the notes.

That is convenient and it is also the honest statement of what this grant buys an attacker: one
``DELETE`` on `workspaces` destroys every membership and every note in that tenant, whatever the
child grants say. It is recorded here because a reader of the grant map would otherwise conclude
that `notes` could only be emptied through the `notes` grant.

``audit_events`` stays ``SELECT, INSERT``, which is the bound that remains: the application role
can now delete a tenant and cannot delete the record that it did.

The three new event types
-------------------------
``member_role_changed``, ``member_removed``, ``workspace_deleted``. Written out literally for the
fourth time in this project, because a migration may not import application code - a migration has
to keep working when the code around it has moved on. `app/models/audit.py` holds the same list
derived from the constants, and `test_the_audit_event_types_match_the_model` keeps them in step.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-07 09:30:00.000000

"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0011'
down_revision: str | None = '0010'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


#: All TWELVE audit event types as of this migration. The CHECK is re-created with the full list
#: rather than widened, because PostgreSQL cannot alter a CHECK's expression in place.
AUDIT_EVENT_TYPES: tuple[str, ...] = (
    'user_registered',
    'login_succeeded',
    'login_failed',
    'logout',
    'refresh_reuse_detected',
    'workspace_created',
    'member_added',
    'note_deleted',
    'note_visibility_changed',
    'member_role_changed',
    'member_removed',
    'workspace_deleted',
)

#: The nine that existed before this migration, for the downgrade.
AUDIT_EVENT_TYPES_BEFORE: tuple[str, ...] = AUDIT_EVENT_TYPES[:9]

#: The BARE constraint name, without the `ck_<table>_` prefix - alembic applies the metadata
#: naming convention to `drop_constraint` too, so the prefixed name (the one `\d` shows) produces
#: `ck_audit_events_ck_audit_events_event_type_allowed` and the drop fails. Migrations 0009 and
#: 0010 carry the same constant for the same reason.
EVENT_TYPE_CONSTRAINT = 'event_type_allowed'


def _in_list(values: tuple[str, ...]) -> str:
    """Render values as a SQL IN list, refusing anything that is not a bare lowercase word.

    Copied from 0009 and 0010 rather than imported, for the reason the grants block below
    repeats: a migration is a frozen artifact. The validation is not decoration - these strings
    are interpolated into DDL, so the only safe version of this function is one that refuses
    anything it has not proved to be a bare lowercase word.
    """
    for value in values:
        if not re.fullmatch(r'[a-z][a-z_]{0,48}', value):
            raise RuntimeError(f'refusing to build a CHECK constraint from {value!r}')
    return ', '.join(f"'{value}'" for value in values)


# ----------------------------------------------------------------------------------- grants
#
# Repeated almost verbatim from migrations 0008, 0009 and 0010 rather than imported from a shared
# helper, for the reason 0008 sets out at length: a migration has to keep working when the code
# around it has moved on, so a shared "grants" module would be application code by another name
# and every past migration's behaviour would change with it.

#: The privileges this migration ADDS. Not the full map for these tables - `SELECT` and `INSERT`
#: were granted by 0009 and are deliberately not restated, so that this file's diff is exactly
#: the change in capability and the downgrade cannot revoke something it did not grant.
GRANTS: dict[str, str] = {
    # PATCH a member's role, and DELETE a membership (removal, and leaving). UPDATE is also what
    # makes `SELECT ... FOR UPDATE` on this table possible, which is the last-owner lock.
    'workspace_memberships': 'UPDATE, DELETE',
    # DELETE /workspaces/{id}. No UPDATE: there is no rename endpoint, and the name is what
    # `confirm_name` compares against.
    'workspaces': 'DELETE',
}

APP_ROLE_VARIABLE = 'APIGUARD_APP_ROLE'
DEFAULT_APP_ROLE = 'apiguard_app'
VALID_ROLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,62}$')
ALLOWED_PRIVILEGES = frozenset({'SELECT', 'INSERT', 'UPDATE', 'DELETE'})


def _app_role(bind: sa.engine.Connection) -> str:
    """The runtime role to grant to, validated and confirmed to exist. Refuses if it does not.

    Loud rather than skipped: a cluster with a migrated schema and an application that gets
    `permission denied for table workspace_memberships` on its first role change is the quiet
    failure this project keeps choosing against.
    """
    role = os.environ.get(APP_ROLE_VARIABLE, DEFAULT_APP_ROLE)
    if not VALID_ROLE_NAME.match(role):
        raise RuntimeError(f'{APP_ROLE_VARIABLE}={role!r} is not a valid PostgreSQL identifier.')
    if not bind.scalar(
        sa.text('SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :role)'), {'role': role}
    ):
        raise RuntimeError(
            f'the database role {role!r} does not exist, so this migration cannot grant on the '
            'tables it is responsible for. Create the roles first:\n'
            '    docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh'
        )
    return str(role)


def _grant_statement(bind: sa.engine.Connection, template: str, privileges: str, table: str,
                     role: str) -> str:
    """One GRANT/REVOKE, with both identifiers quoted by PostgreSQL rather than by us.

    `CAST(... AS text)` on every argument because `format()` is variadic `any` and PostgreSQL
    cannot otherwise infer a parameter's type.
    """
    unknown = {p.strip() for p in privileges.split(',')} - ALLOWED_PRIVILEGES
    if unknown:
        raise RuntimeError(f'unknown privilege(s) for {table!r}: {sorted(unknown)}')
    return str(
        bind.scalar(
            sa.text(
                f"SELECT format('{template}', CAST(:privileges AS text), "
                'CAST(:table AS text), CAST(:role AS text))'
            ),
            {'privileges': privileges, 'table': table, 'role': role},
        )
    )


def upgrade() -> None:
    """Widen the event-type allow-list, then widen the two grants."""
    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES)})',
    )

    bind = op.get_bind()
    role = _app_role(bind)
    for table, privileges in GRANTS.items():
        bind.execute(
            sa.text(
                _grant_statement(
                    bind, 'GRANT %s ON TABLE public.%I TO %I', privileges, table, role
                )
            )
        )


def downgrade() -> None:
    """Take the two grants back, and narrow the allow-list to nine values.

    After this the role change, the removal and the workspace deletion endpoints all answer 500:
    they are present in the application and the credential they run under may no longer do what
    they ask. That is the honest consequence of downgrading past the migration that granted the
    privilege, and it is the same shape as 0008's downgrade.

    The CHECK is narrowed back, which means any `member_role_changed`, `member_removed` or
    `workspace_deleted` row already written would violate it. PostgreSQL validates a new CHECK
    against existing rows, so **this downgrade fails loudly on a database that has recorded any of
    the three** rather than silently installing a constraint nothing satisfies. Failing is
    correct: the alternative is `NOT VALID`, which installs a constraint that is not enforced for
    existing rows and reports success.
    """
    bind = op.get_bind()
    role = _app_role(bind)
    for table, privileges in GRANTS.items():
        bind.execute(
            sa.text(
                _grant_statement(
                    bind, 'REVOKE %s ON TABLE public.%I FROM %I', privileges, table, role
                )
            )
        )

    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES_BEFORE)})',
    )
