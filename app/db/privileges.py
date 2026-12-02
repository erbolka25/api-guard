"""Start-up verification that the application's database role is actually constrained.

Phase 2e, decision D7. OWASP API8 (security misconfiguration), ASVS 5.0 V1/V13.

The threat this closes, and why a bootstrap script is not enough
---------------------------------------------------------------
``docker/postgres/init/02-create-roles.sh`` creates a role with exactly the privileges the
code needs. That script is a statement about one machine at one moment. It is not a property
of the running system, and every way the two can diverge is ordinary rather than exotic:

- a deployment sets ``DATABASE_URL`` to the credential that was already in the secret store,
  which is the superuser one, because that is the one that works;
- somebody debugging a ``permission denied`` at 3am runs ``GRANT ALL`` or
  ``ALTER ROLE ... SUPERUSER`` and never takes it back;
- a restore from a backup, or a managed-database provider, hands back an owner;
- a new environment is created by copying an old ``.env``.

In every one of those cases the privilege split silently stops existing while the whole system
reports healthy, which is the exact failure mode a "security misconfiguration" category is
about. So the application asks the database what it is actually allowed to do, on start-up, and
in production refuses to serve traffic if the answer is wrong.

The check is deliberately about PRIVILEGES and not about identity. Asserting
``current_user = 'apiguard_app'`` would pass for a role of that name which somebody had made a
superuser, and fail for a correctly constrained role that a deployment happened to name
something else. The name is a label; the privileges are the control.

What is checked, and why each one
---------------------------------
``SUPERUSER``
    Ends the discussion: every check below, every trigger, every grant and every future
    row-level security policy is advisory for a superuser.
``BYPASSRLS``
    Row-level security as defence in depth is Phase 7. A connection with this attribute would
    make those policies silently ineffective - the control would appear configured and do
    nothing, which is worse than not having it, because the configuration is the thing people
    read.
Owning any table
    An owner can ``ALTER TABLE ... DISABLE TRIGGER ALL`` and then rewrite the table freely.
    That is the single statement that turned 2c-3's append-only audit trail from enforced into
    advisory, and it needs no DML privilege at all. Ownership is therefore checked separately
    from grants - a role with no ``DELETE`` on ``audit_events`` but ownership of it can still
    erase its own history.

    Measured with ``pg_has_role(c.relowner, 'USAGE')`` rather than ``relowner = current_user``,
    because membership in the owning role is the same capability reached one step further
    round: a role that can ``SET ROLE`` to the owner is an owner whenever it wants to be.
``CREATEDB`` / ``CREATEROLE``
    ``CREATEROLE`` is an escalation path, not a convenience: a role with it can create a new
    role, grant it privileges, and log in as that. ``CREATEDB`` gives somebody who gets a
    connection a private database to stage data in.
``CREATE`` on the schema
    Not the same as ownership, and worth its own line. A role that can create a table has a
    place to write inside the database - a staging table for exfiltration, or a shadow copy of
    a table a later query reads by name.

What is NOT checked here, deliberately
--------------------------------------
The table-by-table grants. They are asserted by
``tests/integration/test_database_privileges.py``, which compares the catalog against an
explicit expected map, because that belongs in a test: it is a statement about the schema that
should fail a build, not a condition that should take a production deployment down on start-up
if somebody adds a harmless read grant. The attributes above are different in kind - each one
alone makes the whole model void.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

# One round trip. `current_user` is the role the connection is authenticated as, which is the
# question being asked - not `session_user`, which would miss a SET ROLE.
ROLE_FACTS_SQL = text("""
    SELECT
        r.rolname                                              AS role_name,
        r.rolsuper                                             AS is_superuser,
        r.rolbypassrls                                         AS bypasses_rls,
        r.rolcreatedb                                          AS can_create_databases,
        r.rolcreaterole                                        AS can_create_roles,
        has_schema_privilege(r.rolname, 'public', 'CREATE')     AS can_create_in_schema,
        (
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND pg_has_role(c.relowner, 'USAGE')
        )                                                      AS owned_table_count
    FROM pg_roles r
    WHERE r.rolname = current_user
""")


class ExcessiveDatabasePrivilegeError(RuntimeError):
    """The connection role holds a privilege that voids the privilege model.

    A ``RuntimeError`` rather than a ``ValueError``, for the same reason
    ``InsecureConfigurationError`` in ``app/core/config.py`` is: pydantic wraps a ``ValueError``
    raised during validation into a ``ValidationError`` whose text echoes the input, and the
    input here is reachable from a URL that contains a password.
    """


@dataclass(frozen=True)
class RoleFacts:
    """What the database says about the role this connection is authenticated as."""

    role_name: str
    is_superuser: bool
    bypasses_rls: bool
    can_create_databases: bool
    can_create_roles: bool
    can_create_in_schema: bool
    owned_table_count: int


def read_role_facts(connection: Connection) -> RoleFacts:
    row = connection.execute(ROLE_FACTS_SQL).one()
    return RoleFacts(
        role_name=row.role_name,
        is_superuser=row.is_superuser,
        bypasses_rls=row.bypasses_rls,
        can_create_databases=row.can_create_databases,
        can_create_roles=row.can_create_roles,
        can_create_in_schema=row.can_create_in_schema,
        owned_table_count=row.owned_table_count,
    )


def privilege_problems(facts: RoleFacts) -> list[str]:
    """Every reason this role is too powerful to run the application with.

    A list rather than a bool, and every problem rather than the first: a deployment that is
    handed one problem, fixes it, restarts and is handed the next has learned the control is
    adversarial. One restart should produce the whole list.

    The role NAME is included in the messages. It is not a secret - it travels in the
    connection handshake and is in ``.env.example`` - and without it the operator is told that
    "the role" is a superuser while holding four URLs.
    """
    problems: list[str] = []
    if facts.is_superuser:
        problems.append(f"role {facts.role_name!r} is a SUPERUSER")
    if facts.bypasses_rls:
        problems.append(f"role {facts.role_name!r} has BYPASSRLS")
    if facts.owned_table_count:
        problems.append(
            f"role {facts.role_name!r} owns (or can SET ROLE to the owner of) "
            f"{facts.owned_table_count} table(s); an owner can disable the triggers on them"
        )
    if facts.can_create_roles:
        problems.append(f"role {facts.role_name!r} has CREATEROLE")
    if facts.can_create_databases:
        problems.append(f"role {facts.role_name!r} has CREATEDB")
    if facts.can_create_in_schema:
        problems.append(f"role {facts.role_name!r} has CREATE on schema public")
    return problems


def verify_connection_privileges(engine: Engine, *, production: bool) -> None:
    """Refuse to start (production) or warn loudly (anywhere else).

    Why the two environments differ, and why the difference is this way round. In production an
    over-privileged connection is the finding: it voids the audit trail, it voids row-level
    security, and it is reached by a configuration mistake rather than by an attack, so refusing
    to serve is both cheap and correct. In development it must be a warning instead - the first
    thing somebody does on a new machine is start the app before the bootstrap script has run,
    and an app that cannot boot until the privilege model is perfect teaches the lesson that the
    privilege model is an obstacle. It is logged at ERROR with every problem named, because a
    warning nobody can find is the same as no warning.

    A connection FAILURE is treated as a failure of the check, not as a pass. In production that
    is a refusal: we cannot demonstrate the role is constrained, and "could not verify" must
    never be allowed to read as "verified". The cost is honest - a database that is unreachable
    at the moment of deployment now fails the deployment - and it is the right cost, because an
    API whose database is unreachable is not serving anything anyway.
    """
    try:
        with engine.connect() as connection:
            facts = read_role_facts(connection)
    except SQLAlchemyError as exc:
        # The exception TYPE only. A psycopg connection error can echo the connection string
        # back - host, user, database - and in this project a secret that reaches any output is
        # a secret that gets rotated.
        message = "could not verify the database role's privileges"
        if production:
            logger.error(message, extra={"error_type": type(exc).__name__})
            raise ExcessiveDatabasePrivilegeError(
                "Refusing to start in production: could not verify that the database role is "
                "constrained. 'Unverified' is not 'verified'."
            ) from exc
        logger.warning(message, extra={"error_type": type(exc).__name__})
        return

    problems = privilege_problems(facts)
    if not problems:
        logger.info(
            "database_role_privileges_verified",
            extra={"db_role": facts.role_name},
        )
        return

    if production:
        raise ExcessiveDatabasePrivilegeError(
            "Refusing to start in production with an over-privileged database role: "
            + "; ".join(problems)
            + "."
        )
    logger.error(
        "over_privileged_database_role",
        extra={"db_role": facts.role_name, "problems": problems},
    )
