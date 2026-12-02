"""Alembic environment.

The database URL comes from app Settings (.env / environment), never from alembic.ini.

    alembic upgrade head               # dev database  (MIGRATION_DATABASE_URL)
    alembic -x db=test upgrade head    # test database (TEST_MIGRATION_DATABASE_URL)

Why alembic reads a DIFFERENT variable from the application (decision D7)
------------------------------------------------------------------------
Migrations need privileges the application must never have: CREATE and DROP TABLE, ownership of
every table, the ability to replace a trigger function. The application needs none of those,
and the only way to be sure it does not have them is for it to hold a credential that does not
carry them. So there are two roles, and - the part that makes it real rather than aspirational -
two separate environment variables. `alembic` reads `MIGRATION_DATABASE_URL` and refuses to run
without it; nothing under `app/` reads it at all.

There is deliberately NO fallback to `DATABASE_URL`. A fallback would mean that a machine which
forgot to set the migration URL still migrated successfully, as the runtime role, creating
tables owned by the runtime role - which is exactly the state this phase exists to remove, and
it would arrive silently with every command reporting success.
"""

from logging.config import fileConfig

from sqlalchemy import create_engine, pool

from alembic import context
from app.core.config import get_settings
from app.db.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Models register themselves on Base.metadata by being imported. Without this import
# autogenerate sees an empty schema and happily writes a migration that drops everything.
import app.models  # noqa: E402,F401  (import for side effect: model registration)

target_metadata = Base.metadata


def _database_url() -> str:
    settings = get_settings()
    target = context.get_x_argument(as_dictionary=True).get("db", "dev")
    if target not in ("dev", "test"):
        raise SystemExit(f"Unknown -x db={target!r}; use 'dev' or 'test'")

    variable, url = (
        ("TEST_MIGRATION_DATABASE_URL", settings.test_migration_database_url)
        if target == "test"
        else ("MIGRATION_DATABASE_URL", settings.migration_database_url)
    )
    if url is None:
        # Names the variable and nothing else. The value is a credential; the problem is its
        # absence, and an error message that helpfully printed what it found would print a
        # password the first time somebody set the wrong variable.
        raise SystemExit(
            f"{variable} is not set. Migrations run as the schema owner, never as the "
            "application's role - see .env.example and decision D7."
        )
    return url.get_secret_value()


def run_migrations_offline() -> None:
    """Emit SQL to stdout instead of executing it."""
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    # Build the engine directly instead of via config.set_main_option(): ConfigParser
    # would choke on a "%" in the password, and the URL never touches the ini file.
    connectable = create_engine(_database_url(), poolclass=pool.NullPool, hide_parameters=True)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
