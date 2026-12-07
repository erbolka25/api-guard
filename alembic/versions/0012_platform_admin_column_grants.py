"""platform administration: column-level grants on users, three event types, one index

Phase 3c-2. Creates no table. It does three things, and the first is the phase's main control.

1. The DB-level half of decision D2
-----------------------------------
D2 says ``users.is_platform_admin`` is **never settable via any API request**. Until this
migration that was enforced entirely in Python: the column appears in no input schema and every
input schema sets ``extra="forbid"``, so a request carrying it is a 422. That is a real control
and it is a control of **one layer**. The credential the application runs under held
``UPDATE`` and ``INSERT`` on the whole table, so the privilege model permitted exactly the
statement the schema layer forbids.

Both halves were measured as ``apiguard_app`` on the test database before this was written
(probe in `docs/DEVELOPMENT_LOG.md`, 2026-12-07), and **both were permitted**::

    UPDATE users SET is_platform_admin = true;                            -> ALLOWED
    INSERT INTO users (id, email, password_hash, is_platform_admin)
           VALUES (gen_random_uuid(), 'x@example.com', 'x', true);        -> ALLOWED

The second one is worth dwelling on, because it is the one that is easy to miss. An INSERT path
to the column is as much "settable" as an UPDATE path: a compromised application process does
not need to promote an existing account when it can create an account that is born promoted.
Nothing in the application emits either statement; the point is that the credential they run
under may not emit them either.

So this migration replaces table-level ``UPDATE`` and ``INSERT`` on ``users`` with
**column-level** grants naming exactly the columns the application writes:

===================  ==========  ==================================================================
Column               Privilege   The call site that needs it
===================  ==========  ==================================================================
``id``               INSERT      ``auth_service.register_user`` - the id is generated in Python
                                 (``default=uuid.uuid4``), so the INSERT names the column.
``email``            INSERT      ``auth_service.register_user``.
``password_hash``    INSERT      ``auth_service.register_user``.
``password_hash``    UPDATE      ``auth_service.authenticate_user`` - the ``needs_rehash()``
                                 upgrade, the one write the application makes to an existing row.
``is_active``        UPDATE      **No application writer today.** See the note below; it is the
                                 one entry in this table without a call site, and it is named as
                                 such rather than dressed up as one.
``updated_at``       UPDATE      Not a call site at all: ``User.updated_at`` carries
                                 ``onupdate=func.now()``, so SQLAlchemy adds the column to *every*
                                 UPDATE it emits on this table. Without it the ``password_hash``
                                 upgrade above is refused. Found by probe, not by reading.
===================  ==========  ==================================================================

Deliberately absent: ``is_platform_admin`` (the point of the migration), ``email`` on UPDATE
(there is no change-address endpoint, and an UPDATE privilege on it would be account takeover
for anybody holding the credential - the address is what login resolves), ``created_at`` and
``id`` on UPDATE (an immutable identity and an immutable creation time; nothing in the system
rewrites either), and ``is_active``/``is_platform_admin``/``created_at``/``updated_at`` on
INSERT (all four have server defaults, so the application's INSERT does not name them, and the
defaults are what make a new account non-admin and active by omission rather than by assertion).

Why this is stronger than ``extra="forbid"`` alone, precisely
-------------------------------------------------------------
``extra="forbid"`` refuses a *field in a request body*. It is the right control and it stops the
mass-assignment bug (T3.4) at the edge. What it cannot do is constrain code:

- a future ORM path that writes the column - a new admin endpoint, a management helper, a
  ``model_dump()`` into a ``User``, an innocent ``setattr`` in a service - passes through no
  Pydantic schema at all, so no amount of ``extra="forbid"`` is consulted;
- SQL reached through injection, or any statement a compromised process chooses to run, never
  sees a schema either.

After this migration both are refused by PostgreSQL, which is checking a privilege rather than
a declaration. The two layers fail independently: the schema layer stops the request, and the
privilege layer stops the statement. That is the same shape as the append-only audit trigger
(migration 0005) standing behind the absence of a ``DELETE`` grant - two mechanisms, neither
relying on the other being correct.

What this does **not** do, so the claim is not larger than the control: the schema owner
(``apiguard_owner``) can still set the column, and must be able to - that is how
``app/scripts/platform_admin.py`` works, and it is why promotion is an operator act performed
with the operator's credential. It also does nothing about a compromised *owner* credential;
that is D11's unfinished business, recorded there.

The cost, stated rather than discovered
----------------------------------------
``information_schema.table_privileges`` does **not** report column-level grants, so after this
migration ``users`` appears there with ``SELECT`` only. Anybody reading that view - including
``test_the_runtime_role_holds_exactly_the_expected_grants`` - will conclude the application
cannot write to ``users`` at all. The test is updated to assert **two** maps, the table-level one
and a column-level one from ``information_schema.column_privileges``, because a grant that is
invisible to the inventory is a grant nobody notices disappearing.

``is_active`` is granted with no application writer, and that is a deliberate exception
----------------------------------------------------------------------------------------
This project refuses "a privilege with no caller" elsewhere - migration 0011 withholds ``UPDATE``
on ``workspaces`` on exactly that ground. ``is_active`` is granted here anyway, and the reason is
not that the code needs it:

- The suite's deactivation arrangements write it **as the runtime role**, by the owner's decision
  of 2026-12-02, which drew the distinction out loud: deleting a user escalates to the owner
  because the application has no ``DELETE``, and deactivating one does not because
  ``UPDATE on users`` is "a privilege the application really has" (see the module docstring of
  `tests/integration/test_deleted_subject.py`). Six arrangements in `test_login.py` and
  `test_refresh.py` write it inside the single rolled-back transaction the whole suite is built
  on, and they cannot escalate: a second connection on the owner's credential cannot see an
  uncommitted row, which is the reason the ``db_owner`` marker swaps the whole connection.
- Removing it is therefore not a grant change; it is a decision to rebuild six tests - including
  the two byte-identical-response tests that are the headline API2 assertions - as committing
  tests. That is a bigger change than this phase, and making it quietly inside this phase is the
  opposite of how D10 wants grants to move.

So it stays, named as the one column here without a call site, and the follow-up is recorded in
`docs/ROADMAP.md` rather than implied. What matters for D2 is unaffected either way:
``is_platform_admin`` is not in the list.

2. Three audit event types
--------------------------
``platform_admin_granted``, ``platform_admin_revoked``, ``admin_audit_read``. Written out
literally for the fifth time in this project, because a migration may not import application
code - it has to keep working when the code around it has moved on. `app/models/audit.py` holds
the same list derived from the constants, and `test_the_audit_event_types_match_the_model` keeps
them in step.

The third one is the unusual member of this project's audit vocabulary: it records a **read**.
Every other event records a change. The reasoning is in `app/services/audit_service.py`; the
short version is that the whole point of the admin endpoint is to read everybody's events, so
the only thing that keeps the reader accountable is that the reading is itself an event.

3. An index for a query with no actor predicate
-----------------------------------------------
``ix_audit_events_actor_time`` is ``(actor_user_id, event_time DESC, id DESC)`` and it serves
``GET /users/me/security-events``, whose ``WHERE`` names the caller. The admin endpoint's query
has **no** ``actor_user_id`` predicate - it is deliberately cross-tenant - so that index cannot
be seeked into and the keyset page would be a sort of the whole table. ``ix_audit_events_time``
is ``(event_time DESC, id DESC)``, exactly the admin endpoint's ordering, so every page costs the
same however deep it is. It is declared in the model as well as here, because ``alembic check``
compares the two and an index that exists in one and not the other makes the next autogenerate
want to drop it.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-07 14:10:00.000000

"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0012'
down_revision: str | None = '0011'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


#: All FIFTEEN audit event types as of this migration. The CHECK is re-created with the full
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
)

#: The twelve that existed before this migration, for the downgrade.
AUDIT_EVENT_TYPES_BEFORE: tuple[str, ...] = AUDIT_EVENT_TYPES[:12]

#: The BARE constraint name, without the `ck_<table>_` prefix - alembic applies the metadata
#: naming convention to `drop_constraint` too, so the prefixed name (the one `\d` shows)
#: produces `ck_audit_events_ck_audit_events_event_type_allowed` and the drop fails. Migrations
#: 0009, 0010 and 0011 carry the same constant for the same reason.
EVENT_TYPE_CONSTRAINT = 'event_type_allowed'

#: The keyset index for the admin endpoint. Declared in `app/models/audit.py` too.
AUDIT_TIME_INDEX = 'ix_audit_events_time'


def _in_list(values: tuple[str, ...]) -> str:
    """Render values as a SQL IN list, refusing anything that is not a bare lowercase word.

    Copied from 0009, 0010 and 0011 rather than imported, for the reason the grants block below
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
# Repeated almost verbatim from migrations 0008-0011 rather than imported from a shared helper,
# for the reason 0008 sets out at length: a migration has to keep working when the code around it
# has moved on, so a shared "grants" module would be application code by another name and every
# past migration's behaviour would change with it.

#: The column-level grants this migration installs, privilege -> the columns it covers.
#: Each column is named to its call site in the module docstring above.
COLUMN_GRANTS: dict[str, tuple[str, ...]] = {
    # register_user: `id` because the UUID is generated in Python, `email` and `password_hash`
    # because they are the account. Nothing else - every other column has a server default, and
    # those defaults are what make a new account active and NON-ADMIN by omission.
    'INSERT': ('id', 'email', 'password_hash'),
    # `password_hash` is the needs_rehash() upgrade on a successful login. `updated_at` is
    # mechanical: onupdate=func.now() puts it in every UPDATE the ORM emits on this table.
    # `is_active` has no application writer - see the docstring, it is named as the exception.
    'UPDATE': ('password_hash', 'is_active', 'updated_at'),
}

#: Table-level privileges that are taken away and replaced by the column lists above. `SELECT`
#: is NOT here: the application reads every column, including `is_platform_admin`, which is how
#: `require_platform_admin` decides. Reading the flag is the control; writing it is the threat.
REPLACED_TABLE_PRIVILEGES: tuple[str, ...] = ('INSERT', 'UPDATE')

GRANT_TABLE = 'users'

APP_ROLE_VARIABLE = 'APIGUARD_APP_ROLE'
DEFAULT_APP_ROLE = 'apiguard_app'
VALID_ROLE_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_$]{0,62}$')
ALLOWED_PRIVILEGES = frozenset({'SELECT', 'INSERT', 'UPDATE', 'DELETE'})

#: PostgreSQL's identifier rules, applied to every column name before it reaches DDL. The names
#: are also quoted by the server (see `_column_grant_statement`), so this is defence in depth -
#: but a column name that cannot be an identifier is a programming error worth refusing by name
#: instead of as a syntax error from the server.
VALID_COLUMN_NAME = re.compile(r'^[a-z_][a-z0-9_]{0,62}$')


def _app_role(bind: sa.engine.Connection) -> str:
    """The runtime role to grant to, validated and confirmed to exist. Refuses if it does not.

    Loud rather than skipped: a cluster with a migrated schema and an application that gets
    `permission denied for table users` on its first registration is the quiet failure this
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
            'tables it is responsible for. Create the roles first:\n'
            '    docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh'
        )
    return str(role)


def _table_statement(bind: sa.engine.Connection, template: str, privileges: str, table: str,
                     role: str) -> str:
    """One table-level GRANT/REVOKE, with both identifiers quoted by PostgreSQL rather than us.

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


def _column_statement(bind: sa.engine.Connection, action: str, privilege: str,
                      columns: tuple[str, ...], table: str, role: str) -> str:
    """One column-level GRANT/REVOKE: ``GRANT UPDATE (a, b) ON TABLE t TO r``.

    The column list cannot go through `format('%I')` as one argument - that would quote the whole
    parenthesised list as a single identifier - so each name is quoted by the server individually
    with `quote_ident` and the commas are added here. The privilege and the action come from the
    literal constants above and are checked against allow-lists first, so the only values that
    ever reach a statement are ones this file wrote.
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
        bind.scalar(
            sa.text("SELECT format('%I', CAST(:table AS text))"), {'table': table}
        )
    )
    principal = str(
        bind.scalar(sa.text("SELECT format('%I', CAST(:role AS text))"), {'role': role})
    )
    preposition = 'TO' if action == 'GRANT' else 'FROM'
    return (
        f'{action} {privilege} ({quoted}) ON TABLE public.{target} {preposition} {principal}'
    )


def upgrade() -> None:
    """Widen the allow-list, add the index, then narrow the `users` grants to columns.

    Order matters for the last one only in the sense that it must be one transaction: between the
    REVOKE and the GRANT the application would hold no write privilege on `users` at all. Alembic
    runs a migration in a transaction and DDL is transactional in PostgreSQL, so there is no
    window - but it is worth saying, because the same two statements run by hand at a shell *do*
    have one.
    """
    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES)})',
    )

    # The admin endpoint's keyset index: (event_time DESC, id DESC), no actor predicate.
    op.create_index(
        AUDIT_TIME_INDEX,
        'audit_events',
        [sa.text('event_time DESC'), sa.text('id DESC')],
    )

    bind = op.get_bind()
    role = _app_role(bind)

    bind.execute(
        sa.text(
            _table_statement(
                bind,
                'REVOKE %s ON TABLE public.%I FROM %I',
                ', '.join(REPLACED_TABLE_PRIVILEGES),
                GRANT_TABLE,
                role,
            )
        )
    )
    for privilege, columns in COLUMN_GRANTS.items():
        bind.execute(
            sa.text(_column_statement(bind, 'GRANT', privilege, columns, GRANT_TABLE, role))
        )


def downgrade() -> None:
    """Put the table-level grants back, drop the index, narrow the allow-list to twelve.

    The grants are restored rather than merely revoked, because the state before this migration
    was ``SELECT, INSERT, UPDATE`` on the whole table and a downgrade that left the application
    with column grants only would be neither the old state nor the new one. The honest
    consequence of downgrading is therefore that ``is_platform_admin`` becomes writable by the
    runtime role again - which is the capability this migration exists to remove, so a downgrade
    is a decision and not a cleanup.

    The CHECK is narrowed back, which means any `platform_admin_granted`,
    `platform_admin_revoked` or `admin_audit_read` row already written would violate it.
    PostgreSQL validates a new CHECK against existing rows, so **this downgrade fails loudly on a
    database that has recorded any of the three** rather than silently installing a constraint
    nothing satisfies. Failing is correct: the alternative is `NOT VALID`, which installs a
    constraint that is not enforced for existing rows and reports success.
    """
    bind = op.get_bind()
    role = _app_role(bind)

    for privilege, columns in COLUMN_GRANTS.items():
        bind.execute(
            sa.text(_column_statement(bind, 'REVOKE', privilege, columns, GRANT_TABLE, role))
        )
    bind.execute(
        sa.text(
            _table_statement(
                bind,
                'GRANT %s ON TABLE public.%I TO %I',
                ', '.join(REPLACED_TABLE_PRIVILEGES),
                GRANT_TABLE,
                role,
            )
        )
    )

    op.drop_index(AUDIT_TIME_INDEX, table_name='audit_events')

    op.drop_constraint(EVENT_TYPE_CONSTRAINT, 'audit_events', type_='check')
    op.create_check_constraint(
        'event_type_allowed',
        'audit_events',
        f'event_type IN ({_in_list(AUDIT_EVENT_TYPES_BEFORE)})',
    )
