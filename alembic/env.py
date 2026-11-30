"""Alembic environment.

The database URL comes from app Settings (.env / environment), never from alembic.ini.

    alembic upgrade head               # dev database (DATABASE_URL)
    alembic -x db=test upgrade head    # test database (TEST_DATABASE_URL)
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
    if target == "test":
        if settings.test_database_url is None:
            raise SystemExit("TEST_DATABASE_URL is not set")
        return settings.test_database_url.get_secret_value()
    if target != "dev":
        raise SystemExit(f"Unknown -x db={target!r}; use 'dev' or 'test'")
    return settings.database_url.get_secret_value()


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
