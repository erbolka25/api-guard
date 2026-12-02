#!/bin/sh
# Least-privilege database roles (Phase 2e, decision D7).
#
# Creates and REPAIRS two roles, and the database/schema/table privileges around them:
#
#   apiguard_owner  owns the schema and every table in it. May run DDL. Used ONLY by alembic,
#                   through MIGRATION_DATABASE_URL. Not a superuser, no CREATEDB, no
#                   CREATEROLE, no BYPASSRLS, no REPLICATION.
#   apiguard_app    the role the application connects as, through DATABASE_URL. Owns nothing
#                   and may not create anything. Its TABLE privileges are NOT set here - see
#                   the next section.
#
# The image's POSTGRES_USER (a SUPERUSER, which is what the postgres image creates) is used by
# this script and by nothing else, ever.
#
# WHAT THIS SCRIPT NO LONGER DOES: TABLE GRANTS (decision D10, 2026-12-02)
# ------------------------------------------------------------------------
# Until 2026-12-02 this script also held the grant table - a `wanted` VALUES list naming each
# table and the privileges apiguard_app should have on it. Those grants now live in the
# MIGRATIONS, each table granted by the migration that creates it, starting with
# alembic/versions/0008_grants_for_the_runtime_role.py.
#
# The reason is that a grant is a property of a table, and a table is created by a migration.
# Keeping them apart made the privileges invisible in the pull request that added the table, and
# made correctness depend on a human re-running this script after every schema change.
#
# The cost is named rather than left to be discovered: this script used to REVOKE ALL from the
# app role and re-assert every intended privilege, so a role somebody had widened by hand was
# *repaired* by a re-run. It cannot do that any more - it no longer holds the list it would have
# to revoke against, and a migration runs once so it cannot re-assert anything. What replaces
# the repair is detection: tests/integration/test_database_privileges.py asserts the whole grant
# map as EQUALITY, so an extra privilege is a red test naming the table. Detection is automatic;
# the repair is a human revoking it, or writing the migration if it was meant.
#
# The ALTER DEFAULT PRIVILEGES block below stays, and this is why it is still right: a new table
# grants nothing until a migration says otherwise, in a line somebody reviewed.
#
# WHY THIS IS A .sh IN THE INIT DIRECTORY *AND* RUNNABLE BY HAND
# --------------------------------------------------------------
# /docker-entrypoint-initdb.d runs exactly ONCE, when the data directory is first initialised.
# Our volume already exists, so on every machine where this project has already been used the
# automatic run never happens - and a bootstrap that only worked on a fresh volume would mean
# the privilege split is real on a new clone and absent on the machine it was developed on.
# The script is therefore idempotent and re-runnable against an existing cluster:
#
#     docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh
#
# (The init directory is mounted read-only into the container regardless of whether the
# entrypoint decides to run it, so the file is always there to invoke.)
#
# Idempotent means more than "does not fail twice". Every attribute and every grant is
# re-asserted on each run, and privileges the app role must not hold are revoked before the
# intended ones are granted. So a role that somebody widened by hand at 2am - GRANT ALL, or
# ALTER ROLE ... SUPERUSER - is REPAIRED by re-running this, not merely tolerated.
#
# ORDERING ON A FRESH CLUSTER - NOW ONE PASS, NOT TWO
# ---------------------------------------------------
# This script used to need two runs, because table grants can only be made on tables that exist
# and the tables are created by alembic - which could not run until this script had created the
# owner role. With the grants in the migrations that second pass is gone, and the sequence is
# simply:
#
#     docker compose up -d
#     .venv\Scripts\alembic.exe upgrade head
#     .venv\Scripts\alembic.exe -x db=test upgrade head
#
# Re-running this script after a migration is no longer required. It is still safe, still
# idempotent, and still the way to repair roles, ownership or schema-level privileges somebody
# has changed by hand.
#
# PASSWORDS
# ---------
# Read from the environment with psql's \getenv, never passed on the command line: an argument
# would be visible in `ps` to anything else in the container's PID namespace. They still reach
# the server inside an ALTER ROLE statement, so the one residual exposure is the PostgreSQL log
# if log_statement is set to 'ddl' or 'all' (the default is 'none', which logs neither). Stated
# rather than hidden; closing it would mean computing the SCRAM verifier client-side, which is
# protocol crypto this project does not write by hand.
set -eu

: "${POSTGRES_USER:?POSTGRES_USER must be set}"
: "${POSTGRES_DB:?POSTGRES_DB must be set}"
: "${APIGUARD_OWNER_PASSWORD:?APIGUARD_OWNER_PASSWORD must be set (see .env.example)}"
: "${APIGUARD_APP_PASSWORD:?APIGUARD_APP_PASSWORD must be set (see .env.example)}"

# Role names are configurable but default to the names .env.example uses. Exported because psql
# reads them with \getenv, which reads the *environment* and not shell variables.
APIGUARD_OWNER_ROLE="${APIGUARD_OWNER_ROLE:-apiguard_owner}"
APIGUARD_APP_ROLE="${APIGUARD_APP_ROLE:-apiguard_app}"
export APIGUARD_OWNER_ROLE APIGUARD_APP_ROLE

# ON_ERROR_STOP: without it psql reports a failed statement and carries on to the next, exiting
# 0. A bootstrap that half-applied a privilege model and called itself successful is worse than
# one that fails loudly.
psql_admin() {
    psql --no-psqlrc -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" "$@"
}

# ------------------------------------------------------------------ 1. cluster-wide: the roles
#
# Roles are cluster objects, so this runs once, connected to any database.
#
# NOINHERIT on purpose. Neither role is a member of anything today. If one is ever granted
# membership in another, NOINHERIT means it does not silently acquire those privileges - it has
# to SET ROLE, which is a visible act. (The application's start-up check treats "can SET ROLE
# to a table owner" as ownership anyway, so this is defence in depth rather than the control.)
#
# Every NO* attribute is re-asserted rather than relied on as a default, which is what makes a
# hand-widened role get repaired by a re-run.
echo "--- roles (cluster-wide) ---"
psql_admin --dbname "$POSTGRES_DB" <<'SQL'
\getenv owner_role APIGUARD_OWNER_ROLE
\getenv app_role APIGUARD_APP_ROLE
\getenv owner_password APIGUARD_OWNER_PASSWORD
\getenv app_password APIGUARD_APP_PASSWORD

-- CREATE only when absent: \gexec runs the rows a query returns, and this one returns no row
-- when the role is already there. (CREATE ROLE IF NOT EXISTS does not exist in PostgreSQL.)
SELECT format('CREATE ROLE %I', :'owner_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner_role')
\gexec

SELECT format('CREATE ROLE %I', :'app_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_role')
\gexec

ALTER ROLE :"owner_role" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    NOREPLICATION NOINHERIT PASSWORD :'owner_password';
ALTER ROLE :"app_role" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    NOREPLICATION NOINHERIT PASSWORD :'app_password';

-- The maintenance databases. PUBLIC has CONNECT on every database by default, so without this
-- apiguard_app can connect to `postgres` and `template1` and read the whole catalog from
-- there - including the list of databases, roles and table definitions it is not supposed to
-- be able to reach. Nothing in this project connects to either.
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;

SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication, rolcanlogin
FROM pg_roles WHERE rolname IN (:'owner_role', :'app_role') ORDER BY rolname;
SQL

# ------------------------------------------------------- 2. per database: privileges and owners
#
# Everything below is a property of ONE database, so it runs once per database. The test
# database gets exactly the same treatment as the development one - a privilege model that is
# only true where the tests do not run is a privilege model nobody is testing.
for db in "$POSTGRES_DB" ${POSTGRES_TEST_DB:+"$POSTGRES_TEST_DB"}; do
    # Existence check, because 01-create-test-db.sh only runs at volume initialisation: on a
    # cluster where POSTGRES_TEST_DB was added to .env later, the test database may simply not
    # be there. The name is passed as a psql VARIABLE and expanded with :'db', which makes psql
    # quote it as a literal - no string-built SQL, even in setup scripts.
    # Fed on stdin, not with -c: psql does NOT interpolate variables into a -c argument, so
    # :'db' would reach the server literally and fail with a syntax error.
    exists=$(printf "%s\n" "SELECT count(*) FROM pg_database WHERE datname = :'db';" \
        | psql_admin --dbname "$POSTGRES_DB" -tA -v "db=$db")
    if [ "$exists" = "0" ]; then
        echo "--- $db: database does not exist, skipped ---"
        continue
    fi

    echo "--- $db: database, schema and ownership ---"
    psql_admin --dbname "$db" <<'SQL'
\getenv owner_role APIGUARD_OWNER_ROLE
\getenv app_role APIGUARD_APP_ROLE

-- Database level. REVOKE ALL FROM PUBLIC first, then grant back exactly what each role needs.
-- TEMPORARY is not granted back to either: nothing in this project creates a temporary table,
-- and the privilege is a writable foothold inside the database for anything that gets a
-- connection.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'owner_role')
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'app_role')
\gexec

-- Schema level. Since PostgreSQL 15 the `public` schema no longer grants CREATE to PUBLIC, so
-- the migration role needs CREATE explicitly or it cannot create a table at all. The REVOKE is
-- kept anyway: this cluster could have been upgraded in place from a version where PUBLIC did
-- have CREATE, and asserting it costs nothing.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO :"owner_role";
-- USAGE lets the app role look inside the schema and use the objects it has been granted. It
-- does NOT let it add anything: no CREATE, so no staging table to copy data into.
GRANT USAGE ON SCHEMA public TO :"app_role";

-- Ownership. On an existing volume every table is owned by the bootstrap superuser, and an
-- owner can disable the triggers on its own tables - so leaving ownership where it is would
-- leave the append-only audit trail advisory, which is the gap this whole phase closes.
-- Generated from the catalog rather than hardcoded, so it covers alembic_version and anything
-- a later migration adds.
SELECT format('ALTER TABLE public.%I OWNER TO %I', c.relname, :'owner_role')
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
  AND pg_get_userbyid(c.relowner) <> :'owner_role'
\gexec

SELECT format('ALTER SEQUENCE public.%I OWNER TO %I', c.relname, :'owner_role')
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'S'
  AND pg_get_userbyid(c.relowner) <> :'owner_role'
\gexec

-- Functions too: the append-only trigger functions must be replaceable by a future migration,
-- which means the migration role has to own them. Extension-owned functions are excluded -
-- those belong to the extension, and reassigning them would break DROP EXTENSION.
SELECT format('ALTER FUNCTION public.%I(%s) OWNER TO %I',
              p.proname, pg_get_function_identity_arguments(p.oid), :'owner_role')
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND pg_get_userbyid(p.proowner) <> :'owner_role'
  AND NOT EXISTS (
      SELECT 1 FROM pg_depend d
      WHERE d.objid = p.oid AND d.classid = 'pg_proc'::regclass AND d.deptype = 'e')
\gexec

-- Default privileges for tables the owner creates LATER.
--
-- Deliberately GRANT NOTHING, and said explicitly rather than left to PostgreSQL's default, so
-- that a stray `ALTER DEFAULT PRIVILEGES ... GRANT` someone added is removed by a re-run.
--
-- The choice is between two failure modes, and only one of them is visible. If future tables
-- were granted DML automatically, the `notes` table Phase 3 adds would be fully writable by the
-- application the moment it was created, and so would every table after it - the privilege
-- model would silently stop being a decision and become a default, and nobody would see that
-- happen. Granting nothing fails the other way: the first query against a new table raises
-- `permission denied for table notes`, in development, immediately, with the table named. A
-- missing grant is a loud bug; an unnoticed grant is a quiet one, and this control exists
-- precisely to stop the quiet one.
--
-- The cost is real and is paid on purpose: every migration that adds a table has to GRANT on it
-- explicitly (decision D10 - the migration that creates the table is the one that grants), and
-- tests/integration/test_database_privileges.py asserts the grants table-by-table so a
-- forgotten one is a red test rather than a 500 in production.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_role" IN SCHEMA public
    REVOKE ALL ON TABLES FROM :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_role" IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM :"app_role";
SQL

    # Table grants are NOT made here any more (decision D10). Each migration grants on the
    # tables it creates; alembic/versions/0008_grants_for_the_runtime_role.py carries the five
    # tables that existed when the grants moved. What this script still reports is what the
    # runtime role ACTUALLY holds, read back from the catalog - because an operator running this
    # wants to see the privilege model, and the script's own claim is not evidence.
    echo "--- $db: what the runtime role actually holds (granted by the migrations) ---"
    psql_admin --dbname "$db" <<'SQL'
\getenv app_role APIGUARD_APP_ROLE

SELECT table_name, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS granted
FROM information_schema.table_privileges
WHERE table_schema = 'public' AND grantee = :'app_role'
GROUP BY table_name ORDER BY table_name;
SQL
done

echo "--- bootstrap finished ---"
