"""grants for the runtime role: one source of truth, versioned with the schema

Moves the `apiguard_app` table grants out of `docker/postgres/init/02-create-roles.sh` and into
the migration history (owner's decision, 2026-12-02, recorded as **D10**). From here on, a
migration that creates a table also grants on it, in the same file and the same transaction.

Why the grants belong here and not in the bootstrap script
----------------------------------------------------------
A grant is a property of a *table*, and a table is created by a migration. Keeping the two in
different files meant:

- **They could disagree and nothing said so.** The script's `wanted` list and the schema were
  two independent statements about the same thing, kept in step by a line in CLAUDE.md telling
  a human to re-run a script after every migration that adds a table. A control that depends on
  somebody remembering is the weakest kind - the same argument that moved `pip-audit` into CI.
- **The grant was invisible where it mattered.** A pull request adding `workspaces` showed the
  table, the index and the constraint; the privileges it would be queried with were in a shell
  script the diff did not touch. Now the two arrive together and a reviewer sees "this table
  exists" and "the application may SELECT and INSERT on it" as one change.
- **The ordering was a documented two-step.** Grants could only be made on tables that existed,
  so a fresh volume needed: bootstrap, migrate, bootstrap again. Here the grant runs in the
  same transaction as the `CREATE TABLE`, so either both happened or neither did.

What this costs, stated rather than discovered later
----------------------------------------------------
The script used to begin its grant section with `REVOKE ALL ON ALL TABLES ... FROM apiguard_app`
and then re-assert every intended privilege, so a role somebody had widened by hand at 2am was
*repaired* by a re-run. That property is gone: a migration runs once, so it cannot re-assert
anything, and the script no longer holds the list it would need to revoke against.

What replaces it is a test, not a hope:
`tests/integration/test_database_privileges.py::test_the_runtime_role_holds_exactly_the_expected_grants`
asserts the whole grant map as **equality**, so a privilege added by hand is a red test naming
the table, in exactly the same way a missing one already was. The repair is manual now (revoke
it, or add a migration if it was meant); the *detection* is automatic, and detection is the part
that was never going to survive being a human habit.

`ALTER DEFAULT PRIVILEGES ... REVOKE ALL ON TABLES` stays in the bootstrap script, and this
migration is why it is still right: new tables grant nothing by default, and every grant is an
explicit line in a migration somebody reviewed.

This migration is a no-op on any database the script has already bootstrapped - `GRANT` is
idempotent - and that is deliberate. It exists so the grants are *recorded* in the history that
builds the schema, which is what makes the next fresh volume come up correct without a second
bootstrap pass.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-02 11:40:00.000000

"""
import os
import re
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0008'
down_revision: Union[str, Sequence[str], None] = '0007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# The grant table. Each entry is derived from what the application code actually does, and the
# reasons are the same ones the bootstrap script used to carry - repeated here because this file
# is now where they live.
#
# WHY THIS IS NOT IMPORTED FROM A SHARED HELPER, even though the next migration will repeat the
# mechanics below almost verbatim. A migration has to keep working when the code around it has
# moved on - that is the whole reason this project refuses to let a migration import anything
# under `app/`. A shared `grants` module would be application code by another name: the day
# somebody changed its signature, every past migration would start behaving differently from the
# way it behaved when it was reviewed and run. The duplication is ~15 lines of mechanics per
# migration and it buys a frozen artifact, which is the same trade `AUDIT_EVENT_TYPES` already
# makes (declared in the model AND written into migration 0004, with a test asserting they
# agree).
GRANTS: dict[str, str] = {
    # SELECT: every login and every authenticated request resolves the subject.
    # INSERT: registration. UPDATE: the needs_rehash() upgrade on a successful login, and
    # is_active changes. No DELETE: no code path in the application deletes a user - account
    # deletion is an operator action performed as the owner, and migration 0005 exists so that
    # it anonymises audit rows instead of destroying them.
    "users": "SELECT, INSERT, UPDATE",
    # SELECT on every refresh (the revocation check). INSERT for a new session at login.
    # UPDATE to revoke a family on logout or reuse detection. DELETE for purge_expired_tokens,
    # which runs as this role (app/scripts/purge_tokens.py uses DATABASE_URL).
    "refresh_token_families": "SELECT, INSERT, UPDATE, DELETE",
    # The same four, for the same reasons: lookup by hash, mint on rotation, mark used or
    # revoked, and purge expired rows.
    "refresh_tokens": "SELECT, INSERT, UPDATE, DELETE",
    # No UPDATE: a deny-list row is written once and never changed, so the privilege to change
    # one would be privilege with no caller.
    "revoked_access_tokens": "SELECT, INSERT, DELETE",
    # INSERT and SELECT ONLY, and this entry is the one that matters most. INSERT writes the
    # event; SELECT serves GET /users/me/security-events. No UPDATE and no DELETE, so 2c-3's
    # append-only trigger is not the only thing standing between a compromised application
    # process and its own history - and because the role does not OWN the table, it cannot
    # disable that trigger either. Two independent mechanisms, which is the point.
    "audit_events": "SELECT, INSERT",
    # alembic_version is deliberately absent: the application never reads it. Only alembic does,
    # as the owner.
}

# The runtime role's name. An environment variable with a default rather than a hardcoded
# literal, because the bootstrap script already reads the same variable (APIGUARD_APP_ROLE) and
# a deployment that renamed the role would otherwise have a migration granting to a role that
# does not exist.
APP_ROLE_VARIABLE = "APIGUARD_APP_ROLE"
DEFAULT_APP_ROLE = "apiguard_app"

# PostgreSQL's own identifier rules, applied before the name reaches a statement. The name is
# ALSO quoted by the server (see `_statement`), so this is defence in depth - but a role name
# that cannot be an identifier is a configuration error worth refusing early and by name.
VALID_ROLE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")

# The privilege list is interpolated with format()'s `%s`, which does NOT quote - it cannot,
# because `SELECT, INSERT` is a privilege list and not an identifier. Every value comes from the
# literal dict above, so nothing external reaches it; this check is what makes that provable
# rather than asserted, and it also turns a typo ("SELCT") into a named failure here instead of
# a syntax error from the server.
ALLOWED_PRIVILEGES = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"})


def _app_role(bind: sa.engine.Connection) -> str:
    """The role to grant to, validated and confirmed to exist.

    Refusing on a missing role is deliberate. The alternative - skip the grant with a notice -
    would let a cluster come up with a migrated schema and an application that gets
    `permission denied for table users` on its first request, which is the quiet failure this
    project keeps choosing against. Loud, here, naming the script that fixes it.
    """
    role = os.environ.get(APP_ROLE_VARIABLE, DEFAULT_APP_ROLE)
    if not VALID_ROLE_NAME.match(role):
        raise RuntimeError(
            f"{APP_ROLE_VARIABLE}={role!r} is not a valid PostgreSQL identifier."
        )
    exists = bind.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :role)"),
        {"role": role},
    )
    if not exists:
        raise RuntimeError(
            f"the database role {role!r} does not exist, so this migration cannot grant on "
            "the tables it is responsible for. Create the roles first:\n"
            "    docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh\n"
            f"(or set {APP_ROLE_VARIABLE} if this deployment names the role differently)."
        )
    return str(role)


def _statement(bind: sa.engine.Connection, template: str, privileges: str, table: str,
               role: str) -> str:
    """One GRANT/REVOKE, with both identifiers quoted by PostgreSQL rather than by us.

    `format('... %I ... %I', table, role)` is the server's own identifier quoting. Building the
    statement text in Python with an f-string would be the string-built SQL this project bans
    (Ruff S608), and would be wrong for the same reason it is always wrong: the quoting rules
    belong to the database, not to a guess in the application.
    """
    unknown = {p.strip() for p in privileges.split(",")} - ALLOWED_PRIVILEGES
    if unknown:
        raise RuntimeError(f"unknown privilege(s) for {table!r}: {sorted(unknown)}")
    # CAST(... AS text) on every argument, not decoration: format() is variadic `any`, so
    # PostgreSQL cannot infer a parameter's type from the call and answers
    # "could not determine data type of parameter $1". The casts are what make the placeholders
    # usable, which is the point of going through the server rather than an f-string.
    built = bind.scalar(
        sa.text(
            f"SELECT format('{template}', CAST(:privileges AS text), "
            "CAST(:table AS text), CAST(:role AS text))"
        ),
        {"privileges": privileges, "table": table, "role": role},
    )
    return str(built)


def upgrade() -> None:
    """Grant the runtime role exactly what the application needs on each existing table."""
    bind = op.get_bind()
    role = _app_role(bind)
    for table, privileges in GRANTS.items():
        bind.execute(
            sa.text(_statement(bind, "GRANT %s ON TABLE public.%I TO %I", privileges, table, role))
        )


def downgrade() -> None:
    """Take the grants away again.

    After this the application can no longer read or write anything, which is the honest
    consequence of downgrading past the migration that gave it permission. It is reversible by
    re-upgrading, or by running the bootstrap script, which still creates the role.
    """
    bind = op.get_bind()
    role = _app_role(bind)
    for table, privileges in GRANTS.items():
        bind.execute(
            sa.text(
                _statement(bind, "REVOKE %s ON TABLE public.%I FROM %I", privileges, table, role)
            )
        )
