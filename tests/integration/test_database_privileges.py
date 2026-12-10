"""The runtime role's privileges, asserted against the real database (Phase 2e / D7).

Three groups, and the split matters:

**1. The attack re-run.** Phase 2c-3 shipped an append-only audit trigger and then
demonstrated, honestly, that it was *advisory*: the application connected as a superuser that
owned the table, so three statements erased the history -

    ALTER TABLE audit_events DISABLE TRIGGER ALL;
    DELETE FROM audit_events;
    TRUNCATE audit_events;

Every one of those is run here as the role the application actually connects as, and every one
must be refused **by privilege**. These are not trigger tests. The trigger tests live in
`test_audit_events.py` and are marked `db_owner`, because as `apiguard_app` the trigger never
even fires - permission is checked first. Two independent mechanisms, tested independently,
which is the only way to know you have two.

**2. The grant inventory.** The privileges each table grants to the runtime role, compared to
an explicit expected map. This is the control that makes "default privileges grant nothing"
survivable: a table added by a later migration whose grants nobody remembered to add shows up
here as a red test naming the table, rather than as a `permission denied` in production. It
fails in both directions - a table with too much is as much a finding as one with too little.

As of Phase 3c-2 the inventory is **two** maps, because PostgreSQL reports table-level and
column-level grants through different catalog views. `users` now grants `INSERT` and `UPDATE`
per column, so that `is_platform_admin` is unwritable by the credential the application runs
under (decision D2) - and `information_schema.table_privileges`, which this file used to read
alone, does not mention a column grant at all. A reader of that view by itself would conclude
the application cannot write to `users`. Both maps are asserted as equality, and the group is
rounded out by **behavioural** refusals: the forbidden `UPDATE` and `INSERT` statements are
really sent as `apiguard_app` and really refused, because a catalog assertion says the map has
the shape we wrote down while a refused statement is what an attacker actually meets.

**3. The start-up check.** That the application verifies its own role at boot, and that
production refuses while development warns.

What these tests do NOT prove
-----------------------------
That the privilege model is correct in production. They prove it is correct *in the test
database*, which is bootstrapped by the same script (`docker/postgres/init/02-create-roles.sh`)
and whose URL points at the same role name. A deployment that sets `DATABASE_URL` to a
different, wider credential is exactly the case these tests cannot see - which is why the
start-up check in `app/db/privileges.py` exists and is the subject of group 3.
"""

from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.orm import Session

from app.db.privileges import (
    ExcessiveDatabasePrivilegeError,
    RoleFacts,
    privilege_problems,
    read_role_facts,
)
from app.main import create_app
from app.models.user import User
from tests.conftest import make_settings

pytestmark = pytest.mark.integration


# The expected grants, table by table, with the code that needs each one. This list is the
# Python half of the pair; the SQL half is the `GRANTS` dict in the migration that creates each
# table - `alembic/versions/0008_grants_for_the_runtime_role.py` for the five below (decision
# D10, 2026-12-02: the migration that creates a table is the one that grants on it). They are
# deliberately written out twice rather than generated from one source: each is checkable on its
# own, and a disagreement between them fails this test, which is the direction the duplication is
# wanted in.
#
# This file carries more weight than it used to. The bootstrap script used to REVOKE ALL and
# re-assert every grant, so it repaired a role somebody had widened; a migration runs once and
# cannot. So the equality assertion below is now the only thing that notices an extra privilege.
EXPECTED_GRANTS: dict[str, set[str]] = {
    # **SELECT only, at table level, as of Phase 3c-2 (migration 0012).**
    #
    # This row used to read `{"SELECT", "INSERT", "UPDATE"}` and the change is the phase's main
    # control, not a narrowing of convenience: `INSERT` and `UPDATE` are now granted
    # **per column**, so `is_platform_admin` is unwritable by the credential the application runs
    # under. `information_schema.table_privileges` does not report column-level grants, so they
    # are asserted separately in EXPECTED_COLUMN_GRANTS below - and that pair of maps is now what
    # "the application may write to users" means.
    #
    # SELECT stays table-level deliberately. The application reads every column of `users`,
    # `is_platform_admin` included - that read is how `require_platform_admin` decides. Reading
    # the flag is the control; writing it is the threat.
    "users": {"SELECT"},
    # SELECT is the revocation check on every refresh, INSERT a new session, UPDATE a
    # revocation, DELETE the purge command.
    "refresh_token_families": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "refresh_tokens": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    # No UPDATE: a deny-list row is written once and never changed.
    "revoked_access_tokens": {"SELECT", "INSERT", "DELETE"},
    # The row Phase 2e existed for.
    "audit_events": {"SELECT", "INSERT"},
    # Phase 3a, granted by migration 0009. SELECT serves the read and list endpoints; INSERT
    # creates a workspace and adds a member.
    #
    #
    # **Phase 3c-1 widened both, by migration 0011.** The 3a comment that used to stand here said
    # that a compromised application process could not promote anybody, evict anybody or delete a
    # tenant, because the credential was not permitted to - and that when 3c landed, widening
    # these two lines would be "a reviewed change in a migration and a visible diff here". This
    # is that diff.
    #
    #   workspaces             + DELETE - DELETE /workspaces/{id}. Still NO UPDATE: there is no
    #                                     rename endpoint, so UPDATE would be a privilege with no
    #                                     caller - and with an obvious use for an attacker, since
    #                                     the name is what `confirm_name` is compared against.
    #   workspace_memberships  + UPDATE - PATCH .../members/{user_id}, one column.
    #                          + DELETE - DELETE .../members/{user_id} (removal, and leaving).
    #
    # UPDATE on `workspace_memberships` is ALSO what makes the last-owner row lock possible, and
    # that was measured rather than assumed: PostgreSQL refuses `SELECT ... FOR UPDATE` to a role
    # holding only SELECT, INSERT and DELETE (so does FOR SHARE, and FOR KEY SHARE). The probe is
    # in docs/DEVELOPMENT_LOG.md, 2026-12-07.
    #
    # The honest statement of what the `workspaces` DELETE buys an attacker who holds this
    # credential: a cascade is executed by internal referential-integrity triggers that do NOT
    # check the deleting role's privileges on the child tables, so ONE `DELETE FROM workspaces`
    # destroys every membership and every note in that tenant whatever the rows above say. Also
    # measured in the same probe. `audit_events` staying SELECT+INSERT is what keeps it from
    # being quiet.
    "workspaces": {"SELECT", "INSERT", "DELETE"},
    "workspace_memberships": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    # Phase 3b, granted by migration 0010. **All four, and this is the first table where the
    # runtime role can destroy user data.**
    #
    # Each privilege answers to an endpoint: SELECT is the scoped fetch that every read, edit and
    # delete performs first; INSERT is POST /notes; UPDATE is PATCH; DELETE is DELETE. Unlike the
    # two rows above, nothing is being withheld here - the endpoints exist, so the privileges do.
    #
    # Worth stating rather than passing over, because it is the honest limit of the privilege
    # split: an attacker holding the app credential can delete every note in the database. What
    # they cannot do is delete the record that they did - `audit_events` above is SELECT+INSERT,
    # and the append-only trigger refuses DELETE to any role that is not the schema owner. The
    # privilege model does not prevent this damage; it prevents the damage from being quiet.
    "notes": {"SELECT", "INSERT", "UPDATE", "DELETE"},
}

# Tables that must grant the runtime role NOTHING AT ALL. alembic_version is read only by
# alembic, as the owner; the application has no business knowing the schema version.
EXPECTED_NO_GRANTS = {"alembic_version"}


#: **The column-level grants** (Phase 3c-2, migration 0012): (table, privilege) -> columns.
#:
#: A separate map from EXPECTED_GRANTS because PostgreSQL exposes the two through different
#: catalog views, and that difference is a trap worth naming: a reader of
#: `information_schema.table_privileges` alone sees `users` with SELECT and concludes the
#: application cannot write to it at all. Both maps are asserted as equality, so the pair is the
#: inventory and neither half can drift unnoticed.
#:
#: Written out here as well as in the migration for the reason the table map is: each is
#: checkable on its own, and a disagreement between them fails a test, which is the direction
#: this duplication is wanted in.
EXPECTED_COLUMN_GRANTS: dict[tuple[str, str], set[str]] = {
    # `auth_service.register_user`. `id` is here because the UUID is generated in Python
    # (`default=uuid.uuid4`), so the INSERT names the column; `email` and `password_hash` are
    # the account. Nothing else: every other column has a server default, and those defaults are
    # what make a new account active and NON-ADMIN by omission rather than by assertion.
    ("users", "INSERT"): {"id", "email", "password_hash"},
    # `password_hash` is `auth_service.authenticate_user`'s needs_rehash() upgrade - the one
    # write the application makes to an existing user row.
    #
    # `updated_at` is not a call site at all: `User.updated_at` carries `onupdate=func.now()`, so
    # SQLAlchemy puts the column in **every** UPDATE it emits on this table. Without it the
    # password_hash upgrade above is refused. Measured, not reasoned - the probe is in
    # docs/DEVELOPMENT_LOG.md (2026-12-07).
    #
    # `is_active` was HERE until Phase 4b (migration 0013), as the one entry in this inventory
    # without a call site - granted only because six test arrangements wrote it as the runtime
    # role. Decision D13 set that deadline and 4b met it: deactivation is now an operator act
    # performed with the schema owner's credential (`app/scripts/user_status.py`), the six
    # arrangements moved to `test_deactivated_subject.py` as committing tests, and the column
    # appears below in UNWRITABLE_USER_COLUMNS instead. The two columns that decide whether an
    # account may act at all - `is_active` and `is_platform_admin` - are now both outside the
    # application's reach, and this map has no exception left in it.
    ("users", "UPDATE"): {"password_hash", "updated_at"},
}

#: Writes to `users` the runtime role may **never** make: the statement, and the reason the
#: privilege is withheld. Parametrised into a behavioural test below - each statement is really
#: run and really refused - because a catalog assertion and a refused statement are two different
#: claims, and only the second one is what an attacker meets.
#:
#: The statements are **literals**, like `ERASE_THE_AUDIT_TRAIL` above, rather than built from a
#: column name at test time. Partly because Ruff's `S608` is enabled and f-string SQL is banned
#: in this project whatever its source; mostly because a literal is what a reviewer can read and
#: compare against the migration's column lists without running anything.
#:
#: No `WHERE` clause on any of them, deliberately: each must be refused before it can match a
#: row, so a refusal cannot be mistaken for "there happened to be nothing to update".
#: `permission denied` is raised at planning time, and the transaction is rolled back regardless.
UNWRITABLE_USER_COLUMNS: dict[str, tuple[str, str]] = {
    # The phase's reason for existing (decision D2 / threat T3.4).
    "is_platform_admin": (
        "UPDATE users SET is_platform_admin = true",
        "decision D2: platform-admin privilege is granted only by a local operator command "
        "running as the schema owner, never by anything the API's credential can do",
    ),
    # Phase 4b / decision D13, and the newest member of this list. `is_active` is read by
    # `get_active_user` on EVERY authenticated request, so it is the switch that ends somebody's
    # access now rather than at token expiry - which makes both directions of writing it
    # dangerous for a compromised application process, and the second one is easy to miss:
    #
    #   deactivate  one statement with no WHERE switches off every account in the database. A
    #               denial of service needing no volume at all, and the application writes no
    #               audit event for a write it was never supposed to make.
    #   reactivate  undoes the containment step an operator took against a compromised or abusive
    #               account. A credential that can undo containment means the containment is only
    #               as strong as the web process - which is the thing that was compromised.
    #
    # The statement below is the deactivating direction because it is the one whose refusal is
    # unambiguous; the privilege is a single column grant, so refusing one UPDATE of it refuses
    # both.
    "is_active": (
        "UPDATE users SET is_active = false",
        "decision D13: an account is switched off and on by a local operator command running as "
        "the schema owner, so a compromised application process can neither deactivate every "
        "account in the database nor undo an operator's containment",
    ),
    # Not asked for by the brief and withheld on the same principle: there is no change-address
    # endpoint, and the address is what login resolves, so an UPDATE privilege on it would be
    # account takeover for anybody holding the application credential.
    "email": (
        "UPDATE users SET email = 'nobody@example.com'",
        "there is no change-address endpoint, and the address is what login resolves - so this "
        "privilege would be account takeover for anybody holding the credential",
    ),
    "created_at": (
        "UPDATE users SET created_at = now()",
        "an account's creation time is a recorded fact; nothing rewrites one",
    ),
    "id": (
        "UPDATE users SET id = gen_random_uuid()",
        "an identity is immutable; nothing in the system re-keys a user row",
    ),
}


# ------------------------------------------------------------------ 1. the attack, re-run
#
# Parametrised over the statements rather than written out, so the list reads as what it is: an
# inventory of what a compromised application process can no longer do. `id` on each case is
# the statement itself, so a failure names the statement in the summary line.

ERASE_THE_AUDIT_TRAIL = [
    # The exact statement that made 2c-3's trigger advisory. It needs no DML privilege at all -
    # only ownership - which is why ownership is checked separately from grants.
    ("ALTER TABLE audit_events DISABLE TRIGGER ALL", "must be owner of table audit_events"),
    ("DELETE FROM audit_events", "permission denied for table audit_events"),
    # TRUNCATE fires no row-level trigger, so before this phase it was the fastest erase.
    ("TRUNCATE audit_events", "permission denied for table audit_events"),
]

ESCALATE_OR_PERSIST = [
    # A staging table inside the database: somewhere to assemble data, or to shadow a table a
    # later query reads by name.
    ("CREATE TABLE exfil_staging (data text)", "permission denied for schema public"),
    ("DROP TABLE users", "must be owner of table users"),
    # Command execution as the database's OS user. The single largest escalation available
    # from a SQL injection, and it is a role attribute rather than a grant.
    (
        "COPY audit_events FROM PROGRAM 'id'",
        "permission denied to COPY to or from an external program",
    ),
    # Reading the server's filesystem through the catalog's helper functions.
    ("SELECT pg_read_file('/etc/passwd')", "permission denied for function pg_read_file"),
    # dblink / postgres_fdw would be a route to another database on the cluster.
    ("CREATE EXTENSION dblink", "permission denied to create extension"),
]

READ_WHAT_IT_SHOULD_NOT = [
    # The password verifiers for every role on the cluster, including the owner's.
    ("SELECT rolname, rolpassword FROM pg_authid", "permission denied for table pg_authid"),
    ("SELECT * FROM pg_shadow", "permission denied for view pg_shadow"),
]


@pytest.mark.parametrize(
    ("statement", "expected_error"),
    ERASE_THE_AUDIT_TRAIL + ESCALATE_OR_PERSIST + READ_WHAT_IT_SHOULD_NOT,
    ids=lambda value: value.split("(")[0].strip() if "permission" not in value else "",
)
def test_the_runtime_role_is_refused(
    db_session: Session, statement: str, expected_error: str
) -> None:
    """Each statement must fail, and fail for the stated reason.

    The message is asserted, not just the exception type. "It raised something" would pass if
    the statement failed because of a typo in the test, a missing table, or a syntax error on a
    future PostgreSQL version - and a privilege test that passes for the wrong reason is worse
    than no privilege test, because it reports a control that is not there.
    """
    with pytest.raises(DBAPIError) as raised:
        db_session.execute(text(statement))
    assert expected_error in str(raised.value), (
        f"{statement!r} failed, but not with a permission error: {raised.value}"
    )
    db_session.rollback()


def test_the_runtime_role_cannot_reach_the_maintenance_databases(
    runtime_database_url: SecretStr,
) -> None:
    """`CONNECT` on `postgres` and `template1` is revoked from `PUBLIC`.

    Every database grants `CONNECT` to `PUBLIC` by default, and `pg_catalog` is readable from
    inside any database you can reach - so without this revoke, a connection intended for one
    application database is also a reader of the cluster's catalog from a database nobody is
    watching. It cannot read another database's *tables* (PostgreSQL has no cross-database
    queries) but it can read the shape of the cluster, which is reconnaissance.
    """
    url = make_url(runtime_database_url.get_secret_value())
    for database in ("postgres", "template1"):
        probe = create_engine(
            url.set(database=database).render_as_string(hide_password=False),
            hide_parameters=True,
            connect_args={"connect_timeout": 3},
        )
        with pytest.raises(OperationalError) as raised:
            with probe.connect():
                pass
        assert "permission denied for database" in str(raised.value)
        probe.dispose()


def test_a_cross_database_reference_is_not_possible(db_session: Session) -> None:
    """Named for completeness, and honest about what refuses it.

    This one is refused by PostgreSQL's architecture rather than by any privilege we set: there
    are no cross-database queries. It is asserted so that the claim "the runtime role cannot
    read another database" has a test behind it, and so that the *reason* is recorded - if a
    later phase installs `postgres_fdw` or `dblink`, this test keeps passing while the claim
    stops being true, which is why the extension-creation case above is tested separately.
    """
    with pytest.raises(DBAPIError, match="cross-database references are not implemented"):
        db_session.execute(text("SELECT * FROM apiguard.public.users"))
    db_session.rollback()


# ------------------------------------------------------------------ 2. the grant inventory


def _granted(connection: Connection) -> dict[str, set[str]]:
    rows = connection.execute(
        text("""
            SELECT table_name, privilege_type
            FROM information_schema.table_privileges
            WHERE table_schema = 'public' AND grantee = current_user
        """)
    ).all()
    granted: dict[str, set[str]] = {}
    for table_name, privilege in rows:
        granted.setdefault(table_name, set()).add(privilege)
    return granted


def test_the_runtime_role_holds_exactly_the_expected_grants(connection: Connection) -> None:
    """The whole map at once, so the failure message shows the diff rather than one table.

    Asserted as equality and not as a subset in either direction. A subset check ("has at
    least what it needs") would pass for a role with `GRANT ALL`, and the opposite check
    ("nothing it does not need") would pass for a role with nothing at all, which also breaks
    nothing until the first request arrives.
    """
    assert _granted(connection) == EXPECTED_GRANTS


@pytest.mark.parametrize("table_name", sorted(EXPECTED_NO_GRANTS))
def test_the_runtime_role_has_no_grant_at_all_on(
    connection: Connection, table_name: str
) -> None:
    assert table_name not in _granted(connection)


def _granted_columns(connection: Connection) -> dict[tuple[str, str], set[str]]:
    """Column-level grants, from the view that reports them.

    `information_schema.column_privileges` lists a row per (column, privilege) - including the
    ones implied by a table-level grant, which is why this is filtered to the privileges that are
    granted per column and nowhere else. Without that filter, `SELECT` (still table-level on
    `users`) would appear here as seven column rows and the equality assertion would be comparing
    two different kinds of fact.
    """
    rows = connection.execute(
        text("""
            SELECT table_name, privilege_type, column_name
            FROM information_schema.column_privileges
            WHERE table_schema = 'public' AND grantee = current_user
        """)
    ).all()
    table_level = _granted(connection)
    granted: dict[tuple[str, str], set[str]] = {}
    for table_name, privilege, column_name in rows:
        if privilege in table_level.get(table_name, set()):
            # Implied by the table-level grant; it is asserted by EXPECTED_GRANTS instead.
            continue
        granted.setdefault((table_name, privilege), set()).add(column_name)
    return granted


def test_the_runtime_role_holds_exactly_the_expected_column_grants(
    connection: Connection,
) -> None:
    """The other half of the inventory (Phase 3c-2). Equality, in both directions.

    A column added to a grant by hand is as much a finding as a column missing from one: the
    whole purpose of migration 0012 is that `is_platform_admin` is not in the UPDATE list, and a
    subset check in either direction would pass for a role that had been widened back to the
    table.

    This test and `test_the_runtime_role_holds_exactly_the_expected_grants` are a **pair**. Either
    one alone can be satisfied by a privilege model that is wrong in the way the other one
    catches - table-level UPDATE restored would empty this map, and column grants revoked
    entirely would leave this map empty too while the table map still looked right.
    """
    assert _granted_columns(connection) == EXPECTED_COLUMN_GRANTS


@pytest.mark.parametrize(
    ("statement", "reason"),
    [UNWRITABLE_USER_COLUMNS[column] for column in sorted(UNWRITABLE_USER_COLUMNS)],
    ids=sorted(UNWRITABLE_USER_COLUMNS),
)
def test_the_runtime_role_cannot_update(
    db_session: Session, statement: str, reason: str
) -> None:
    """**The permanent test for decision D2, and the one an attacker would meet.**

    Behavioural rather than declarative: the statement is really sent, as `apiguard_app`, and
    PostgreSQL really refuses it. A catalog assertion says the grant map has the shape we wrote
    down; this says the database acts on it. Those are different claims, and the second is the
    one that matters - the first would still pass if PostgreSQL's column-privilege enforcement
    worked differently from the way we assumed.

    **Why this is stronger than `extra="forbid"` alone.** The schema layer refuses a *field in a
    request body*, which stops the mass-assignment bug (T3.4) at the edge and is the right
    control there. It cannot constrain code: a future ORM path that writes the column - a new
    admin endpoint, a management helper, a `model_dump()` into a `User`, an innocent `setattr` in
    a service - passes through no Pydantic model at all, so no amount of `extra="forbid"` is
    consulted. Nor does SQL reached through injection see a schema. Here the refusal comes from
    the privilege system, so it holds for **any** statement the process can be made to issue,
    whatever code path reached it.

    The two layers are independent, which is the point: neither relies on the other being
    correct. The same shape as migration 0005's append-only trigger standing behind the absence
    of a DELETE grant on `audit_events`.

    The message is asserted and not only the exception type, for the reason group 1 states: a
    statement that failed because of a typo, a missing column or a type mismatch would also
    "raise something", and a privilege test that passes for the wrong reason reports a control
    that is not there. Each value in the statement is a literal of the column's own type, so the
    only thing left to refuse it is the privilege.
    """
    with pytest.raises(DBAPIError) as raised:
        db_session.execute(text(statement))
    assert "permission denied for table users" in str(raised.value), (
        f"{statement!r} must be refused by privilege ({reason}), not by something else: "
        f"{raised.value}"
    )
    db_session.rollback()


def test_the_runtime_role_cannot_insert_a_platform_admin(db_session: Session) -> None:
    """The INSERT half of D2, which is as much "settable" as the UPDATE half.

    Not in the original brief for this phase, and closed anyway: a compromised application
    process does not need to promote an existing account when it can create an account that is
    **born** promoted. Before migration 0012 this statement succeeded as `apiguard_app` - the
    probe is in docs/DEVELOPMENT_LOG.md (2026-12-07) - and `extra="forbid"` had nothing to say
    about it, because no request body is involved.

    `id` is supplied because the column has no server default (the UUID is generated in Python),
    and without it this would be refused by a NOT NULL violation instead - a refusal for the
    wrong reason, which is the failure mode this file's docstring warns about.
    """
    with pytest.raises(DBAPIError) as raised:
        db_session.execute(
            text("""
                INSERT INTO users (id, email, password_hash, is_platform_admin)
                VALUES (gen_random_uuid(), 'minted-admin@example.com', 'x', true)
            """)
        )
    assert "permission denied for table users" in str(raised.value), (
        f"an INSERT naming is_platform_admin must be refused by privilege: {raised.value}"
    )
    db_session.rollback()


def test_the_writes_the_application_really_makes_are_still_permitted(
    db_session: Session, user: User
) -> None:
    """Non-vacuity, and the direction that is easy to forget.

    Every assertion above is a refusal, and a privilege model that granted the application
    *nothing* would satisfy all of them while breaking registration and login. So the two writes
    the code actually makes are exercised here through the **ORM**, which is what production
    emits - including the `updated_at` column that `onupdate=func.now()` adds to every UPDATE and
    that nothing in the application mentions by name.

    `user` comes from the `register` fixture, so the INSERT half has already happened through the
    real endpoint by the time this body runs; the assertion below is the UPDATE half.
    """
    user.password_hash = "$argon2id$v=19$m=19456,t=2,p=1$" + "x" * 22
    db_session.flush()  # the ORM's own UPDATE: SET password_hash=..., updated_at=now()
    db_session.rollback()


def test_every_table_in_the_schema_is_accounted_for(connection: Connection) -> None:
    """No table may exist that this file has not made a decision about.

    This is the test that makes "default privileges grant nothing" a safe choice rather than a
    trap. A migration in a later phase that adds `notes` and `workspaces` without granting
    anything fails here, by name, with the schema and the expectation side by side - in
    development, at the moment the migration lands, instead of as a 500 the first time a route
    touches the new table.
    """
    in_schema = {
        row[0]
        for row in connection.execute(
            text("""
                SELECT c.relname
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
            """)
        ).all()
    }
    assert in_schema == set(EXPECTED_GRANTS) | EXPECTED_NO_GRANTS


def test_the_runtime_role_owns_nothing_and_cannot_create_anything(
    connection: Connection,
) -> None:
    """Read from the catalog, as the role itself, rather than trusted from the bootstrap script.

    Ownership is the one that matters most and is easiest to lose: `ALTER TABLE ... OWNER TO`
    in a migration, a restore that reassigns, a managed provider that hands back an owner. None
    of those touch a single grant, and all of them put `DISABLE TRIGGER ALL` back within reach.
    """
    facts = read_role_facts(connection)
    assert privilege_problems(facts) == []
    assert facts.owned_table_count == 0
    assert not facts.is_superuser
    assert not facts.bypasses_rls
    assert not facts.can_create_in_schema


@pytest.mark.db_owner
def test_the_owner_role_is_the_one_that_owns_the_tables(connection: Connection) -> None:
    """The other half of the split, and a non-vacuity check on the test above.

    Without this, `owned_table_count == 0` would also pass in a database with no tables in it
    at all - a suite pointed at an unmigrated schema would report the privilege model as
    correct. Here the same query, on the same tables, through the owner's credential, must come
    back non-zero.
    """
    facts = read_role_facts(connection)
    assert facts.owned_table_count >= len(EXPECTED_GRANTS)
    assert facts.can_create_in_schema
    # And it is still not a superuser: the migration role is constrained too, just differently.
    assert not facts.is_superuser
    assert not facts.bypasses_rls
    assert not facts.can_create_roles
    assert not facts.can_create_databases


# ------------------------------------------------------------------ 3. the start-up check

class _Collector(logging.Handler):
    """Collect records from one logger, attached AFTER the application is built.

    Not `caplog`, and the reason is a trap worth naming. `create_app()` calls
    `configure_logging()`, which REPLACES the root logger's handlers - including the one
    pytest installs for `caplog` at the start of the call phase. So a test that builds an
    application in its own body and then asserts on `caplog` is asserting against an empty
    buffer, and it passes or fails for reasons that have nothing to do with the code. (The
    `rate_limited` fixture in conftest.py saves and restores the handlers for the same
    reason.) Attaching here to the module's own logger, after the app exists, is immune:
    handlers on a logger run before propagation to the root, so whatever `configure_logging`
    did to the root is irrelevant.
    """

    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def _collect_privilege_logs() -> _Collector:
    collector = _Collector()
    logging.getLogger("app.db.privileges").addHandler(collector)
    return collector




def test_the_application_starts_and_logs_the_verification(app: FastAPI) -> None:
    """The ordinary path: the app comes up as the runtime role and says so.

    Asserting on the log rather than on the absence of an exception, because "nothing was
    raised" is also exactly what a check that never ran looks like.
    """
    collector = _collect_privilege_logs()
    try:
        with TestClient(app):
            pass
    finally:
        logging.getLogger("app.db.privileges").removeHandler(collector)

    assert [record.msg for record in collector.records] == [
        "database_role_privileges_verified"
    ]


def test_production_refuses_to_start_on_an_over_privileged_role(
    owner_database_url: SecretStr, strong_secret: str
) -> None:
    """The control itself: a production app handed a credential that owns tables does not boot.

    The owner's credential is used as the stand-in for "too much privilege" because it is a
    real credential this project really has, and it fails the check for the real reason - it
    owns every table, so it can disable the audit triggers. No mocking, no synthetic role.
    """
    application = create_app(
        make_settings(
            environment="production",
            database_url=owner_database_url.get_secret_value(),
            secret_key=strong_secret,
        )
    )
    with pytest.raises(ExcessiveDatabasePrivilegeError) as raised:
        with TestClient(application):
            pass
    message = str(raised.value)
    assert "owns" in message
    # The refusal must name the problem and never the credential.
    assert "@" not in message, "the refusal must not be able to carry a connection URL"


def test_development_warns_loudly_and_still_starts(owner_database_url: SecretStr) -> None:
    """The deliberate asymmetry, and the reason it is this way round.

    A developer on a new machine starts the app before the bootstrap script has run. If that
    failed to boot, the lesson learned would be that the privilege model is an obstacle to be
    worked around. So it starts - and logs at ERROR, with every problem named, because a
    warning nobody can find is the same as no warning.
    """
    application = create_app(
        make_settings(
            environment="development", database_url=owner_database_url.get_secret_value()
        )
    )
    collector = _collect_privilege_logs()
    try:
        with TestClient(application) as development_client:
            assert development_client.get("/api/v1/health").status_code == 200
    finally:
        logging.getLogger("app.db.privileges").removeHandler(collector)

    records = [r for r in collector.records if r.msg == "over_privileged_database_role"]
    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    assert any("owns" in problem for problem in records[0].problems)  # type: ignore[attr-defined]


def test_an_unreachable_database_is_a_failed_check_in_production(strong_secret: str) -> None:
    """"Could not verify" must never read as "verified".

    Port 1, where nothing listens. The alternative - treating an unreachable database as a pass
    - would mean the check is skipped in exactly the situation where a deployment is least
    likely to be in a known state. The cost is stated in `app/db/privileges.py`: a database
    that is unreachable at deploy time now fails the deploy, which is correct, because an API
    whose database is unreachable is not serving anything.
    """
    application = create_app(
        make_settings(
            environment="production",
            database_url="postgresql+psycopg://nobody:nothing@127.0.0.1:1/nothing",
            secret_key=strong_secret,
        )
    )
    with pytest.raises(ExcessiveDatabasePrivilegeError, match="could not verify"):
        with TestClient(application):
            pass


def test_the_check_reads_the_live_catalog_rather_than_a_constant(
    engine: Engine, connection: Connection
) -> None:
    """Non-vacuity: the facts come from the database, and change when the database does.

    `read_role_facts` returning a hardcoded all-false `RoleFacts` would satisfy every assertion
    above. Here the same function is called on the owner's connection in the test next door and
    on the runtime role's here, and the two must disagree - which a constant cannot do.
    """
    runtime_facts = read_role_facts(connection)
    assert runtime_facts.role_name == make_url(str(engine.url)).username
    assert runtime_facts.owned_table_count == 0


# ------------------------------------------------------------------ the problem list itself
#
# Pure-function cases live in tests/unit/test_privilege_check.py. The one kept here is the
# bridge: that a RoleFacts read from the real database and the pure predicate agree.


def test_a_fact_set_with_one_bad_attribute_is_rejected(connection: Connection) -> None:
    facts = read_role_facts(connection)
    assert privilege_problems(facts) == []
    widened = RoleFacts(**{**vars(facts), "is_superuser": True})
    assert privilege_problems(widened) == [f"role {facts.role_name!r} is a SUPERUSER"]
