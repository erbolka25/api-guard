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
    # SELECT resolves the subject of every authenticated request; INSERT is registration;
    # UPDATE is the needs_rehash() upgrade on login. No DELETE - nothing in the application
    # deletes a user.
    "users": {"SELECT", "INSERT", "UPDATE"},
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
