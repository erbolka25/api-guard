"""workspaces and memberships: the tenant boundary, plus its two audit event types

Phase 3a. Creates `workspaces` and `workspace_memberships`, widens the `audit_events`
event_type allow-list by two values, and GRANTS on the new tables (decision D10 - the migration
that creates a table is the migration that grants on it).

`audit_events.workspace_id` gets NO foreign key, and that is a decision, not an omission
------------------------------------------------------------------------------------------
The column has existed since migration 0004 with a comment promising "Phase 3 adds the FK".
Phase 3a looked at it and added nothing. The reason is not that a foreign key would be
unnecessary; it is that **every available referential action either destroys evidence or breaks
workspace deletion outright**, because the append-only trigger from migration 0005 and a foreign
key want opposite things from the same rows.

Walk the three options against the trigger, which permits `INSERT` and exactly one shape of
`UPDATE` (`actor_user_id` going non-NULL -> NULL, with every other column unchanged and the user
gone), and refuses `DELETE` and `TRUNCATE` unconditionally:

- **CASCADE** - deleting a workspace would delete the record of what happened inside it, which
  turns workspace deletion into an evidence-destruction tool. It would not even do that: the
  cascade's `DELETE` is refused by the trigger, so `DELETE FROM workspaces` would fail forever.
  Wrong in intent *and* broken in mechanism.
- **RESTRICT / NO ACTION** - a workspace could never be deleted once an audit row referenced it,
  which is from the instant it exists, since `workspace_created` is itself an audit event. The
  owner-only "delete this workspace" action in Phase 3c would be unimplementable.
- **SET NULL** - the action issues `UPDATE audit_events SET workspace_id = NULL`. The trigger's
  permitted `UPDATE` requires `NEW.workspace_id IS NOT DISTINCT FROM OLD.workspace_id`, so this
  is refused too, and workspace deletion fails again.

The conflict underneath is general rather than a quirk of this trigger: **an audit row has to
outlive the thing it is about, and a foreign key exists precisely to stop a reference outliving
its referent.** A reference that must survive its target is not a foreign key - it is a recorded
value that happens to be an id.

Widening the trigger to allow `workspace_id -> NULL` was considered and rejected. The trigger is
narrow on purpose, and that specific mutation is the one an attacker would want: detaching
events from their workspace hides *which tenant* an action happened in while leaving the table
looking complete. A control with one documented exception is a control with one documented way
through it.

**The cost is stated and bounded, not waved away.** Nothing in the database stops a garbage
value in that column. What bounds it: `record_event` is the only writer, it is always called
with a workspace id resolved or created in the same transaction, and
`test_every_audit_workspace_id_refers_to_a_real_workspace` asserts that every row's
workspace_id resolves to an existing workspace. That test is vacuous for rows whose workspace
has since been deleted - which is the case the whole design exists to preserve.

Why the event_type CHECK is dropped and re-created
--------------------------------------------------
PostgreSQL has no `ALTER TABLE ... ALTER CONSTRAINT` for a CHECK's expression, so widening the
allow-list means dropping and re-adding it. That round trip is the price of a CHECK over a
PostgreSQL `ENUM` type, and it is the cheaper price: the ENUM alternative makes adding a value a
catalog change that takes a lock and makes removing one close to impossible, while this is two
reviewable lines in a migration. The seven values are written out literally here because a
migration may not import application code - `app/models/audit.py` holds the same list, and
`test_the_event_type_check_constraint_matches_the_model` is what keeps them in step.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-02 14:05:00.000000

"""
import os
import re
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0009'
down_revision: Union[str, Sequence[str], None] = '0008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# The role vocabulary, written out rather than imported from app.core.permissions for the reason
# in the docstring. tests/integration/test_workspaces.py asserts this list and the Role enum
# agree, which is the control that makes the duplication safe.
ROLE_VALUES = ('owner', 'admin', 'member')

# Every audit event type after this migration. The first five existed; the last two are new.
AUDIT_EVENT_TYPES = (
    'user_registered',
    'login_succeeded',
    'login_failed',
    'logout',
    'refresh_reuse_detected',
    'workspace_created',
    'member_added',
)

# The BARE name, not the rendered `ck_audit_events_...` one. Alembic applies the metadata's
# naming convention to `drop_constraint` as well as to `create_*`, so passing the full name here
# produces `ck_audit_events_ck_audit_events_event_type_allowed` and a confusing
# "constraint does not exist". Found by running the migration.
EVENT_TYPE_CONSTRAINT = 'event_type_allowed'


def _in_list(values: Sequence[str]) -> str:
    """A literal SQL IN-list for a CHECK constraint's expression.

    An f-string building SQL, which this project bans everywhere else (Ruff S608). It is
    acceptable here for a reason that has to hold rather than be asserted: a CHECK constraint's
    expression is DDL, not a query, and PostgreSQL has no parameter placeholders in DDL - there
    is no bound-parameter form of this statement to prefer. The values are module-level literal
    tuples in this file, so nothing external can reach the interpolation, and the regex below
    refuses anything that is not a bare lowercase identifier. `alembic/versions` is excluded
    from Ruff, so the rule would not have fired; the justification is written out anyway,
    because "the linter did not complain" is not a reason.
    """
    for value in values:
        if not re.fullmatch(r'[a-z][a-z_]{0,48}', value):
            raise RuntimeError(f'refusing to build a CHECK constraint from {value!r}')
    return ', '.join(f"'{value}'" for value in values)


# ----------------------------------------------------------------------------------- grants
#
# Repeated almost verbatim from migration 0008 rather than imported from a shared helper, for the
# reason 0008 sets out at length: a migration has to keep working when the code around it has
# moved on, so a shared "grants" module would be application code by another name and every past
# migration's behaviour would change with it. ~15 lines of mechanics per migration buys a frozen
# artifact.

GRANTS: dict[str, str] = {
    # SELECT: GET /api/v1/workspaces/{id} and the list endpoint's join. INSERT: creating one.
    # No UPDATE - renaming a workspace is not an endpoint yet (3c), and a privilege with no
    # caller is a privilege waiting for one. No DELETE - same, and deletion is the action most
    # worth making a reviewed grant when it arrives.
    'workspaces': 'SELECT, INSERT',
    # SELECT on every authorized request (`get_membership_or_404` is the hottest query in the
    # API). INSERT when a workspace is created and when a member is added. No UPDATE and no
    # DELETE: changing a role and removing a member are Phase 3c, and until those endpoints
    # exist the application has no reason to be able to do either - which means a compromised
    # application process cannot promote anybody or evict anybody. That is the privilege model
    # doing real work rather than mirroring the schema.
    'workspace_memberships': 'SELECT, INSERT',
}

APP_ROLE_VARIABLE = 'APIGUARD_APP_ROLE'
DEFAULT_APP_ROLE = 'apiguard_app'
VALID_ROLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,62}$')
ALLOWED_PRIVILEGES = frozenset({'SELECT', 'INSERT', 'UPDATE', 'DELETE'})


def _app_role(bind: sa.engine.Connection) -> str:
    """The runtime role to grant to, validated and confirmed to exist. Refuses if it does not.

    Loud rather than skipped: a cluster with a migrated schema and an application that gets
    `permission denied for table workspaces` on its first request is the quiet failure this
    project keeps choosing against.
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
        'workspaces',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.CheckConstraint("btrim(name) <> ''", name=op.f('ck_workspaces_name_not_blank')),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_workspaces')),
    )

    op.create_table(
        'workspace_memberships',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('workspace_id', sa.UUID(), nullable=False),
        sa.Column('role', sa.String(length=20), nullable=False),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            nullable=False,
        ),
        sa.CheckConstraint(
            f'role IN ({_in_list(ROLE_VALUES)})',
            name=op.f('ck_workspace_memberships_role_allowed'),
        ),
        sa.ForeignKeyConstraint(
            ['user_id'],
            ['users.id'],
            name=op.f('fk_workspace_memberships_user_id_users'),
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['workspace_id'],
            ['workspaces.id'],
            name=op.f('fk_workspace_memberships_workspace_id_workspaces'),
            ondelete='CASCADE',
        ),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_workspace_memberships')),
        sa.UniqueConstraint(
            'user_id', 'workspace_id', name='uq_workspace_memberships_user_workspace'
        ),
    )

    # The list endpoint's exact predicate and ordering: WHERE user_id = :me
    # ORDER BY created_at DESC, id DESC, with the keyset comparison on (created_at, id).
    op.create_index(
        'ix_workspace_memberships_user_created',
        'workspace_memberships',
        ['user_id', sa.text('created_at DESC'), sa.text('id DESC')],
        unique=False,
    )
    # The referencing side of the workspaces foreign key. PostgreSQL indexes the referenced
    # column (a primary key) and not this one, so without it every workspace deletion
    # sequentially scans this table to find the rows to cascade.
    op.create_index(
        'ix_workspace_memberships_workspace_id',
        'workspace_memberships',
        ['workspace_id'],
        unique=False,
    )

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

    Dropping `workspaces` and `workspace_memberships` destroys every tenant and every access
    grant in the database, which is worth knowing before running it. The `audit_events` rows
    that reference those workspaces **survive** - there is no foreign key, by the design above -
    so after a downgrade their `workspace_id` values point at workspaces that no longer exist.
    That is the intended behaviour of an audit trail outliving its subject, not debris, and it
    is exactly why `test_every_audit_workspace_id_refers_to_a_real_workspace` is written to be
    satisfiable only for workspaces that still exist.

    The CHECK constraint is narrowed back to five values, which means any `workspace_created` or
    `member_added` row already written would violate it. PostgreSQL validates a new CHECK against
    existing rows, so **this downgrade fails loudly on a database that has recorded either
    event** rather than silently leaving a constraint nothing satisfies. Failing is correct: the
    alternative is `NOT VALID`, which would install a constraint that is not actually enforced
    for the existing rows and reports success.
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
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES[:5])})',
    )

    op.drop_index('ix_workspace_memberships_workspace_id', table_name='workspace_memberships')
    op.drop_index('ix_workspace_memberships_user_created', table_name='workspace_memberships')
    op.drop_table('workspace_memberships')
    op.drop_table('workspaces')
