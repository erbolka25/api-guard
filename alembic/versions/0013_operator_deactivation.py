"""operator deactivation: two event types, and UPDATE (is_active) leaves the runtime role

Phase 4b, decision **D13**. Creates no table. It does two things, and the second is the point.

1. Two audit event types
------------------------
``user_deactivated`` and ``user_reactivated``, written by `app/scripts/user_status.py` with a
``NULL`` actor - the same shape as ``platform_admin_granted``, and for the same reason: the writer
is an operator at a terminal holding the schema owner's credential, not an authenticated API
caller, so there is no user id to attribute the event to and inventing one would put a false
attribution in an append-only table.

Written out literally for the sixth time in this project, because a migration may not import
application code - it has to keep working when the code around it has moved on.
`app/models/audit.py` holds the same list derived from the constants, and
`test_the_audit_event_types_match_the_model` keeps them in step.

2. ``UPDATE (is_active)`` is revoked from the runtime role - the deadline in D13
--------------------------------------------------------------------------------
Migration 0012 granted the application column-level ``UPDATE`` on ``users`` covering
``password_hash``, ``is_active`` and ``updated_at``, and named ``is_active`` out loud as **the
one entry in that inventory without a call site**:

    "``is_active`` is granted with no application writer, and that is a deliberate exception.
     [...] Removing it is therefore not a grant change; it is a decision to rebuild six tests."

That is what this migration and this phase do. After it, the full set of writes the runtime role
may make to ``users`` is:

=================  ==========  ==================================================================
Column             Privilege   The call site that needs it
=================  ==========  ==================================================================
``id``             INSERT      ``auth_service.register_user`` - the id is generated in Python
                               (``default=uuid.uuid4``), so the INSERT names the column.
``email``          INSERT      ``auth_service.register_user``.
``password_hash``  INSERT      ``auth_service.register_user``.
``password_hash``  UPDATE      ``auth_service.authenticate_user`` - the ``needs_rehash()``
                               upgrade. **The only write the application makes to an existing
                               user row**, which is now true without an exception beside it.
``updated_at``     UPDATE      Not a call site: ``User.updated_at`` carries
                               ``onupdate=func.now()``, so SQLAlchemy adds the column to every
                               UPDATE it emits on this table. Without it the ``password_hash``
                               upgrade above is refused. Found by probe in 3c-2, not by reading.
=================  ==========  ==================================================================

**What the revoke buys, precisely.** ``is_active`` is the flag every authenticated request reads:
`get_active_user` refuses a token whose subject has it false, so it is the switch that ends a
user's access immediately rather than at token expiry. While the application's own credential
could write it, a compromised application process - SQL injection, a deserialisation bug, a
malicious dependency, a handler somebody writes carelessly in a future phase - could:

- **reactivate an account an operator had switched off**, which is the interesting direction and
  the one that is easy to miss. Deactivation is what you do to a compromised or abusive account;
  a credential that can undo it means the containment is only as strong as the web process;
- **deactivate every account in the database** with one statement, which is a denial of service
  needing no volume at all and leaving the audit trail saying nothing happened (the application
  writes no event for a write it was never supposed to make).

After this migration both are ``permission denied for table users`` for the role every request
runs under, whatever code path reaches them, and switching an account off is an **operator act
performed with the operator's credential** - exactly the property D2 gave ``is_platform_admin``
in 0012. The two columns that decide *whether this account may act at all* are now both outside
the application's reach.

What this does **not** do, so the claim is no larger than the control: the schema owner can still
write the column, and must - that is how `app/scripts/user_status.py` works. It does nothing about
a compromised *owner* credential; that is D11's unfinished business, recorded there.

The cost, stated rather than discovered
----------------------------------------
Six test arrangements in `test_login.py` and `test_refresh.py` flipped ``is_active`` through the
application's own connection, inside the single rolled-back transaction the suite is built on.
They cannot simply escalate to the owner's engine in place: a second connection on another
credential cannot see an uncommitted row, which is why the ``db_owner`` marker swaps the whole
connection and why that marker is the wrong tool here (the rule at the top of
`tests/integration/conftest.py`: **escalate the setup step, not the test**). So the six move to
`tests/integration/test_deactivated_subject.py` as ``writes_committed`` tests, where the
arrangement commits through the owner's engine and the request under test runs as ``apiguard_app``
- the same rebuild the three deleted-subject tests got on 2026-12-02, for the same reason.

That is a real cost: those tests now commit and clean up after themselves, and two of them are the
byte-identical-response assertions that are this project's headline API2 evidence. It is paid
because the alternative is a permanent production privilege whose only consumer is a test fixture.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-08 14:05:00.000000

"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0013'
down_revision: str | None = '0012'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


#: All SEVENTEEN audit event types as of this migration. The CHECK is re-created with the full
#: list rather than widened, because PostgreSQL cannot alter a CHECK's expression in place.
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
    'platform_admin_granted',
    'platform_admin_revoked',
    'admin_audit_read',
    'user_deactivated',
    'user_reactivated',
)

#: The fifteen that existed before this migration, for the downgrade.
AUDIT_EVENT_TYPES_BEFORE: tuple[str, ...] = AUDIT_EVENT_TYPES[:15]

#: The BARE constraint name, without the `ck_<table>_` prefix - alembic applies the metadata
#: naming convention to `drop_constraint` too, so the prefixed name (the one `\d` shows) produces
#: `ck_audit_events_ck_audit_events_event_type_allowed` and the drop fails. Migrations 0009-0012
#: carry the same constant for the same reason.
EVENT_TYPE_CONSTRAINT = 'event_type_allowed'


def _in_list(values: tuple[str, ...]) -> str:
    """Render values as a SQL IN list, refusing anything that is not a bare lowercase word.

    Copied from 0009-0012 rather than imported, for the reason the grants block below repeats: a
    migration is a frozen artifact. The validation is not decoration - these strings are
    interpolated into DDL, so the only safe version of this function is one that refuses anything
    it has not proved to be a bare lowercase word.
    """
    for value in values:
        if not re.fullmatch(r'[a-z][a-z_]{0,48}', value):
            raise RuntimeError(f'refusing to build a CHECK constraint from {value!r}')
    return ', '.join(f"'{value}'" for value in values)


# ----------------------------------------------------------------------------------- grants
#
# Repeated almost verbatim from migrations 0008-0012 rather than imported from a shared helper,
# for the reason 0008 sets out at length: a migration has to keep working when the code around it
# has moved on, so a shared "grants" module would be application code by another name and every
# past migration's behaviour would change with it.

#: The column this migration takes away, and the privilege it takes it away from. A tuple of one,
#: written as a tuple so the statement builder below is the same one 0012 uses - a second,
#: single-column variant of it would be a second thing to get right.
REVOKED_COLUMNS: tuple[str, ...] = ('is_active',)
REVOKED_PRIVILEGE = 'UPDATE'

GRANT_TABLE = 'users'

APP_ROLE_VARIABLE = 'APIGUARD_APP_ROLE'
DEFAULT_APP_ROLE = 'apiguard_app'
VALID_ROLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,62}$')
ALLOWED_PRIVILEGES = frozenset({'SELECT', 'INSERT', 'UPDATE', 'DELETE'})
VALID_COLUMN_NAME = re.compile(r'^[a-z_][a-z0-9_]{0,62}$')


def _app_role(bind: sa.engine.Connection) -> str:
    """The runtime role to revoke from, validated and confirmed to exist. Refuses if it does not.

    Loud rather than skipped. A cluster where this migration silently did nothing would be a
    cluster whose schema version claims the privilege was removed while the role still holds it -
    which is worse than the privilege being there, because the inventory test would then be the
    only thing left disagreeing and somebody would "fix" the test.
    """
    role = os.environ.get(APP_ROLE_VARIABLE, DEFAULT_APP_ROLE)
    if not VALID_ROLE_NAME.match(role):
        raise RuntimeError(f'{APP_ROLE_VARIABLE}={role!r} is not a valid PostgreSQL identifier.')
    if not bind.scalar(
        sa.text('SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :role)'), {'role': role}
    ):
        raise RuntimeError(
            f'the database role {role!r} does not exist, so this migration cannot change the '
            'privileges it is responsible for. Create the roles first:\n'
            '    docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh'
        )
    return str(role)


def _column_statement(bind: sa.engine.Connection, action: str, privilege: str,
                      columns: tuple[str, ...], table: str, role: str) -> str:
    """One column-level GRANT/REVOKE: ``REVOKE UPDATE (a, b) ON TABLE t FROM r``.

    Identical to 0012's helper, and copied for the reason above. The column list cannot go through
    `format('%I')` as one argument - that would quote the whole parenthesised list as a single
    identifier - so each name is quoted by the server individually with `quote_ident` and the
    commas are added here. The privilege and the action come from the literal constants above and
    are checked against allow-lists first, so the only values that ever reach a statement are ones
    this file wrote.
    """
    if privilege not in ALLOWED_PRIVILEGES:
        raise RuntimeError(f'unknown privilege {privilege!r}')
    if action not in {'GRANT', 'REVOKE'}:
        raise RuntimeError(f'unknown action {action!r}')
    if not columns:
        raise RuntimeError(f'refusing to build a column grant with no columns for {table!r}')
    for column in columns:
        if not VALID_COLUMN_NAME.match(column):
            raise RuntimeError(f'refusing to build a column grant for {column!r}')

    quoted = ', '.join(
        str(bind.scalar(sa.text('SELECT quote_ident(CAST(:name AS text))'), {'name': column}))
        for column in columns
    )
    target = str(
        bind.scalar(sa.text("SELECT format('%I', CAST(:table AS text))"), {'table': table})
    )
    principal = str(
        bind.scalar(sa.text("SELECT format('%I', CAST(:role AS text))"), {'role': role})
    )
    preposition = 'TO' if action == 'GRANT' else 'FROM'
    return f'{action} {privilege} ({quoted}) ON TABLE public.{target} {preposition} {principal}'


def upgrade() -> None:
    """Widen the event-type allow-list, then narrow the `users` column grant."""
    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES)})',
    )

    bind = op.get_bind()
    role = _app_role(bind)
    bind.execute(
        sa.text(
            _column_statement(bind, 'REVOKE', REVOKED_PRIVILEGE, REVOKED_COLUMNS, GRANT_TABLE, role)
        )
    )


def downgrade() -> None:
    """Give the column grant back, then narrow the allow-list to fifteen.

    The grant is restored rather than left off, because the state before this migration included
    it and a downgrade that produced neither the old state nor the new one is not a downgrade. The
    honest consequence: downgrading makes ``is_active`` writable by the runtime role again, which
    is the capability this migration exists to remove - so a downgrade is a decision and not a
    cleanup.

    The CHECK is narrowed back, which means any ``user_deactivated`` or ``user_reactivated`` row
    already written would violate it. PostgreSQL validates a new CHECK against existing rows, so
    **this downgrade fails loudly on a database where anybody has been deactivated** rather than
    silently installing a constraint nothing satisfies. Failing is correct: the alternative is
    ``NOT VALID``, which installs a constraint that is not enforced for existing rows and reports
    success.
    """
    bind = op.get_bind()
    role = _app_role(bind)
    bind.execute(
        sa.text(
            _column_statement(bind, 'GRANT', REVOKED_PRIVILEGE, REVOKED_COLUMNS, GRANT_TABLE, role)
        )
    )

    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES_BEFORE)})',
    )
