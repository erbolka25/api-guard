"""Engine and session management.

The engine is built inside ``create_app()`` and stored on ``app.state`` rather than at
import time. Importing a module then has no side effects, and each test can build an
app pointed at its own database (or at a closed port).
"""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings


def statement_options(settings: Settings) -> str:
    """The ``options`` connect parameter: per-connection ``statement_timeout`` / ``lock_timeout``.

    A separate function because two things need the same string and must not build it twice -
    the engine, and the unit test that asserts the configured milliseconds are the ones sent. A
    second copy in the test would pass while the engine sent something else.

    The format is libpq's: a space-separated list of ``-c name=value`` pairs, passed through to
    the backend at connection time as if they had been ``SET`` on the session. The values come
    straight from `Settings`, where they are bounded integers, so there is no path by which a
    string of someone's choosing reaches this line.
    """
    return (
        f"-c statement_timeout={settings.statement_timeout_ms}"
        f" -c lock_timeout={settings.lock_timeout_ms}"
    )


def build_engine(settings: Settings) -> Engine:
    """The application's engine. One per process, built in ``create_app()``.

    Why the timeouts are **connect options on this engine** and not ``ALTER ROLE apiguard_app
    SET statement_timeout`` (phase 4a; the roadmap asked for the choice to be made explicitly).

    Both work, and `ALTER ROLE` has one real advantage: it covers **every** connection that
    authenticates as the runtime role, including a `psql` session somebody opens with that
    credential and any future process that reuses it. These connect options cover exactly one
    engine, the application's.

    It was still the wrong default here, for the reason decision D10 gives about table grants:
    a setting that lives only inside the database is **invisible in a code review and absent
    from a fresh volume**. It would have to be applied by `02-create-roles.sh` or a migration,
    which means a developer who rebuilds their volume gets a different timeout from production
    until a script is re-run, and nobody finds out until something hangs. These two lines are
    versioned with the code, appear in the diff that introduced them, are configurable per
    deployment through `Settings`, and are asserted by a test that connects and reads the
    values back from PostgreSQL rather than from our own configuration.

    **The cost is named, not hidden:** a connection opened as `apiguard_app` by anything that is
    not this engine has no timeout at all. Today nothing does - the application is the only
    thing holding that credential, and alembic connects as the owner (D7). The day a worker,
    a cron job or a second service is added, `ALTER ROLE` becomes the right *additional* layer,
    because it is the only one that defends against a process that forgot. Recorded as
    hardening, not scheduled - the same shape as D11.

    Neither mechanism is a boundary against our own code: a connection can `SET
    statement_timeout = 0` at any time. These are ceilings on how long the *database* will wait
    for a statement this application issues, which is an availability control (T4.3), not an
    authorization one.
    """
    return create_engine(
        settings.database_url.get_secret_value(),
        pool_pre_ping=True,  # detect dead connections before handing them out
        # Bound parameters are NOT included in exception messages or logs. Stops query
        # values (e.g. a password hash, an email) from leaking via errors.
        hide_parameters=True,
        connect_args={
            # Fail fast when the DB is unreachable instead of hanging a worker thread.
            "connect_timeout": 3,
            # statement_timeout bounds how long ONE statement may run; lock_timeout bounds how
            # long it may *wait for a lock* before it starts. The second is not a special case
            # of the first: without it, 3c-1's `SELECT ... FOR UPDATE` on the owner memberships
            # makes a waiter block for as long as the holder is stuck - holding a connection, a
            # worker thread and an open transaction while it does - and the wait would then
            # surface as a statement timeout, indistinguishable in the log from a slow query.
            # lock_timeout is configured BELOW statement_timeout so a lock wait always loses
            # first and is always reported as itself (SQLSTATE 55P03, not 57014).
            "options": statement_options(settings),
        },
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    """FastAPI dependency: one session per request, always closed afterwards."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    with session_factory() as session:
        yield session
