"""notes: the first object with an author, plus its two audit event types

Phase 3b. Creates `notes`, widens the `audit_events` event_type allow-list by two values, and
GRANTS on the new table (decision D10 - the migration that creates a table is the migration that
grants on it).

The grant on this table is the first one that is not read-mostly
---------------------------------------------------------------
`workspaces` and `workspace_memberships` got `SELECT, INSERT` in migration 0009, and the comment
there said what the absence of UPDATE and DELETE bought: a compromised application process cannot
promote anybody or evict anybody, because the role it connects as has no privilege to do so.

`notes` gets all four privileges, because all four endpoints exist - and that means **this table
is where a compromised application process can destroy user data**. That is not a reason to
withhold the grant (an endpoint whose privilege is missing is an endpoint that 500s), it is a
reason to say out loud which table is the exposed one. The bound that remains is
`audit_events`, which holds `INSERT, SELECT` only: an attacker with the app role can delete every
note in the database and **cannot delete the record that they did**, because the append-only
trigger from migration 0005 refuses `DELETE` and no role but the owner could drop the trigger.
That asymmetry is the point of the privilege split - it does not prevent the damage, it prevents
the damage from being quiet.

Why `visibility` is a CHECK constraint and not a PostgreSQL ENUM
----------------------------------------------------------------
Same decision as `role` in 0009 and `event_type` in 0004, and the reasoning is unchanged: adding
a value to an ENUM is a catalog change that takes a lock, removing one is close to impossible, and
the type couples the vocabulary to a deployment step. A CHECK is dropped and re-added in a
reviewable migration.

The values are written out literally here, for the third time in this project, because a
migration may not import application code - a migration has to keep working when the code around
it has moved on. `app/models/note.py` holds the same list derived from the enum, and
`test_the_visibility_check_constraint_matches_the_enum` is what keeps them in step.

Why there is no index on `visibility`
-------------------------------------
The list endpoint's predicate is
`workspace_id = :w AND (visibility = 'workspace' OR owner_user_id = :me)`. The two indexes
created below serve the equality and the ordering (`ix_notes_workspace_created`) and the `users`
cascade (`ix_notes_owner_user_id`); the OR is filtered from the rows the first index returns.
Recorded because "the policy keys off `visibility`, why is it unindexed?" is the right question to
ask, and the answer is that an index exists for a *query*, not for a column's importance.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-03 04:10:00.000000

"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0010'
down_revision: str | None = '0009'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# The literal vocabularies, frozen into this migration. See the module docstring.
VISIBILITY_VALUES: tuple[str, ...] = ('private', 'workspace')

#: All NINE audit event types as of this migration. The CHECK is re-created with the full list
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
)

#: The seven that existed before this migration, for the downgrade.
AUDIT_EVENT_TYPES_BEFORE: tuple[str, ...] = AUDIT_EVENT_TYPES[:7]

#: The BARE constraint name, without the `ck_<table>_` prefix.
#:
#: Alembic applies the metadata naming convention to `drop_constraint` as well as to
#: `create_*`, so passing the already-prefixed name produces
#: `ck_audit_events_ck_audit_events_event_type_allowed` and the drop fails with "constraint does
#: not exist". Found by running this migration, which is the only way this gets found - the
#: prefixed name is what `\d audit_events` shows, so it is the name a person would naturally
#: write here. Migration 0009 has the same constant for the same reason.
EVENT_TYPE_CONSTRAINT = 'event_type_allowed'

NOTE_TITLE_MAX_LENGTH = 200
NOTE_CONTENT_MAX_LENGTH = 20_000


def _in_list(values: tuple[str, ...]) -> str:
    """Render values as a SQL IN list, refusing anything that is not a plain identifier.

    Copied from 0009 rather than imported, for the reason the grants block below repeats: a
    migration is a frozen artifact. The validation is not decoration - these strings are
    interpolated into DDL, so the only safe version of this function is one that refuses anything
    it has not proved to be a bare lowercase word, because "the linter did not complain" is not a
    reason.
    """
    for value in values:
        if not re.fullmatch(r'[a-z][a-z_]{0,48}', value):
            raise RuntimeError(f'refusing to build a CHECK constraint from {value!r}')
    return ', '.join(f"'{value}'" for value in values)


# ----------------------------------------------------------------------------------- grants
#
# Repeated almost verbatim from migrations 0008 and 0009 rather than imported from a shared
# helper, for the reason 0008 sets out at length: a migration has to keep working when the code
# around it has moved on, so a shared "grants" module would be application code by another name
# and every past migration's behaviour would change with it. ~15 lines of mechanics per migration
# buys a frozen artifact.

GRANTS: dict[str, str] = {
    # All four, and each one is named to an endpoint so that a privilege with no caller is
    # visible as such:
    #   SELECT - GET /api/v1/notes/{id} and the list endpoint, plus the scoped read that every
    #            PATCH and DELETE performs first (fetch-and-authorize is one query, and it is a
    #            SELECT).
    #   INSERT - POST /api/v1/notes.
    #   UPDATE - PATCH /api/v1/notes/{id}. The first UPDATE privilege the runtime role has been
    #            granted on any table in this project.
    #   DELETE - DELETE /api/v1/notes/{id}. The first DELETE, likewise.
    #
    # The last two are the reason the module docstring names this table as the exposed one. They
    # are granted because the endpoints exist; `audit_events` remaining INSERT+SELECT only is what
    # keeps their use recorded.
    'notes': 'SELECT, INSERT, UPDATE, DELETE',
}

APP_ROLE_VARIABLE = 'APIGUARD_APP_ROLE'
DEFAULT_APP_ROLE = 'apiguard_app'
VALID_ROLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,62}$')
ALLOWED_PRIVILEGES = frozenset({'SELECT', 'INSERT', 'UPDATE', 'DELETE'})


def _app_role(bind: sa.engine.Connection) -> str:
    """The runtime role to grant to, validated and confirmed to exist. Refuses if it does not.

    Loud rather than skipped: a cluster with a migrated schema and an application that gets
    `permission denied for table notes` on its first request is the quiet failure this project
    keeps choosing against.
    """
    role = os.environ.get(APP_ROLE_VARIABLE, DEFAULT_APP_ROLE)
    if not VALID_ROLE_NAME.match(role):
        raise RuntimeError(f'{APP_ROLE_VARIABLE}={role!r} is not a valid PostgreSQL identifier.')
    if not bind.scalar(
        sa.text('SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :role)'), {'role': role}
    ):
        raise RuntimeError(
            f'the database role {role!r} does not exist, so this migration cannot grant on the '
            'tables it creates. Create the roles first:\n'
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
    """Upgrade schema."""
    op.create_table(
        'notes',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('workspace_id', sa.UUID(), nullable=False),
        sa.Column('owner_user_id', sa.UUID(), nullable=False),
        sa.Column('title', sa.String(length=NOTE_TITLE_MAX_LENGTH), nullable=False),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('visibility', sa.String(length=20), nullable=False),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.CheckConstraint("btrim(title) <> ''", name=op.f('ck_notes_title_not_blank')),
        sa.CheckConstraint(
            f'char_length(content) <= {NOTE_CONTENT_MAX_LENGTH}',
            name=op.f('ck_notes_content_within_limit'),
        ),
        sa.CheckConstraint(
            f'visibility IN ({_in_list(VISIBILITY_VALUES)})',
            name=op.f('ck_notes_visibility_allowed'),
        ),
        sa.ForeignKeyConstraint(
            ['owner_user_id'],
            ['users.id'],
            name=op.f('fk_notes_owner_user_id_users'),
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['workspace_id'],
            ['workspaces.id'],
            name=op.f('fk_notes_workspace_id_workspaces'),
            ondelete='CASCADE',
        ),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_notes')),
    )

    # The list endpoint's exact predicate and ordering, and the workspaces cascade's index.
    op.create_index(
        'ix_notes_workspace_created',
        'notes',
        ['workspace_id', sa.text('created_at DESC'), sa.text('id DESC')],
        unique=False,
    )
    # The referencing side of the users foreign key, so a user deletion does not scan this table.
    op.create_index('ix_notes_owner_user_id', 'notes', ['owner_user_id'], unique=False)

    # Widen the audit event-type allow-list by two values. Drop-then-add, because PostgreSQL
    # cannot alter a CHECK's expression in place.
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
    """Downgrade schema.

    Dropping `notes` destroys every note in the database. The `audit_events` rows that reference
    them **survive** - `resource_id` is a recorded value and not a foreign key, the same design
    0009 documents for `workspace_id` - so after a downgrade those rows describe notes that no
    longer exist. That is an audit trail outliving its subject, which is the intended behaviour.

    The CHECK constraint is narrowed back to seven values, which means any `note_deleted` or
    `note_visibility_changed` row already written would violate it. PostgreSQL validates a new
    CHECK against existing rows, so **this downgrade fails loudly on a database that has recorded
    either event** rather than silently installing a constraint nothing satisfies. Failing is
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

    op.drop_index('ix_notes_owner_user_id', table_name='notes')
    op.drop_index('ix_notes_workspace_created', table_name='notes')
    op.drop_table('notes')
