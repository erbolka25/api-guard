#!/bin/sh
# Least-privilege database roles (Phase 2e, decision D7).
#
# Creates and REPAIRS two roles, and the database/schema/table privileges around them:
#
#   apiguard_owner  owns the schema and every table in it. May run DDL. Used ONLY by alembic,
#                   through MIGRATION_DATABASE_URL. Not a superuser, no CREATEDB, no
#                   CREATEROLE, no BYPASSRLS, no REPLICATION.
#   apiguard_app    the role the application connects as, through DATABASE_URL. Owns nothing,
#                   may not create anything, and holds exactly the table privileges the code
#                   actually uses - including INSERT and SELECT, and nothing else, on
#                   audit_events.
#
# The image's POSTGRES_USER (a SUPERUSER, which is what the postgres image creates) is used by
# this script and by nothing else, ever.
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
# ORDERING, AND WHY THIS SCRIPT IS EXPECTED TO RUN TWICE ON A FRESH CLUSTER
# ------------------------------------------------------------------------
# Table grants can only be made on tables that exist, and the tables are created by alembic
# running as apiguard_owner - which cannot happen until this script has created that role. So
# the first run (at volume initialisation) creates the roles and the database/schema-level
# privileges and REPORTS that the tables are not there yet; `alembic upgrade head` then creates
# them; a second run grants on them. That is a stated sequence, not a workaround:
#
#     docker compose up -d
#     .venv\Scripts\alembic.exe upgrade head
#     .venv\Scripts\alembic.exe -x db=test upgrade head
#     docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh
#
# The same applies after any migration that adds a table: re-run this, or the application gets
# a loud "permission denied for table ..." the first time it touches the new table. That noise
# is deliberate - see the ALTER DEFAULT PRIVILEGES block for why nothing is granted silently.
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
-- The cost is real and is paid on purpose: every migration that adds a table must be followed
-- by a re-run of this script, and tests/integration/test_database_privileges.py asserts the
-- grants table-by-table so a forgotten one is a red test rather than a 500 in production.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_role" IN SCHEMA public
    REVOKE ALL ON TABLES FROM :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_role" IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM :"app_role";
SQL

    echo "--- $db: table grants for the runtime role ---"
    psql_admin --dbname "$db" <<'SQL'
\getenv app_role APIGUARD_APP_ROLE

-- Start from nothing, every time. Without this, a privilege granted by hand (or by an earlier
-- version of this script) would survive forever, and "least privilege" would come to mean
-- "whatever has accumulated".
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM :"app_role";
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM :"app_role";

-- The grant table. Each row is derived from what the code actually does; the reason is in the
-- comment, and the same list is asserted table by table by
-- tests/integration/test_database_privileges.py.
--
-- Written as a VALUES list joined against the catalog so that a table which does not exist yet
-- is reported instead of failing the run (see the ordering note at the top of this file), and
-- so that a table in the schema which is NOT in this list gets nothing at all.
CREATE TEMP TABLE wanted (table_name text, privileges text);
INSERT INTO wanted VALUES
    -- SELECT: every login and every authenticated request resolves the subject.
    -- INSERT: registration. UPDATE: the needs_rehash() upgrade on a successful login, and
    -- is_active changes. No DELETE: no code path in the application deletes a user. Account
    -- deletion is an operator action performed as the owner, and migration 0005 exists so that
    -- it anonymises audit rows instead of destroying them.
    ('users', 'SELECT, INSERT, UPDATE'),
    -- SELECT on every refresh (the revocation check). INSERT for a new session at login.
    -- UPDATE to revoke a family on logout or reuse detection. DELETE for purge_expired_tokens,
    -- which runs as this role (app/scripts/purge_tokens.py uses DATABASE_URL).
    ('refresh_token_families', 'SELECT, INSERT, UPDATE, DELETE'),
    -- The same four, for the same reasons: lookup by hash, mint on rotation, mark used or
    -- revoked, and purge expired rows.
    ('refresh_tokens', 'SELECT, INSERT, UPDATE, DELETE'),
    -- SELECT on every authenticated request (the access-token deny-list), INSERT on logout,
    -- DELETE for the purge. NO UPDATE: a deny-list row is written once and never changed, so
    -- the privilege to change one would be privilege with no caller.
    ('revoked_access_tokens', 'SELECT, INSERT, DELETE'),
    -- INSERT and SELECT ONLY, and this row is the point of the phase. INSERT writes the event;
    -- SELECT serves GET /users/me/security-events. No UPDATE and no DELETE, so the append-only
    -- trigger from 2c-3 is no longer the only thing standing between a compromised application
    -- process and its own history - and because the role does not OWN the table, it cannot
    -- disable that trigger either. Two independent mechanisms, which is the point.
    ('audit_events', 'SELECT, INSERT');
    -- alembic_version is deliberately absent: the application never reads it. Only alembic
    -- does, as the owner.

SELECT format('GRANT %s ON TABLE public.%I TO %I', w.privileges, w.table_name, :'app_role')
FROM wanted w
WHERE EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relname = w.table_name AND c.relkind IN ('r', 'p'))
\gexec

-- Report, rather than fail, on a table that is not there yet. On a fresh volume this lists all
-- five, and the operator's next step is `alembic upgrade head` followed by a re-run.
SELECT w.table_name AS table_not_present_yet, w.privileges AS privileges_not_granted
FROM wanted w
WHERE NOT EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relname = w.table_name AND c.relkind IN ('r', 'p'))
ORDER BY 1;

DROP TABLE wanted;

-- What the role ACTUALLY has when this finishes, read back from the catalog. The script's own
-- claim is not evidence; this output is.
SELECT table_name, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS granted
FROM information_schema.table_privileges
WHERE table_schema = 'public' AND grantee = :'app_role'
GROUP BY table_name ORDER BY table_name;
SQL
done

echo "--- bootstrap finished ---"
