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


def build_engine(settings: Settings) -> Engine:
    return create_engine(
        settings.database_url.get_secret_value(),
        pool_pre_ping=True,  # detect dead connections before handing them out
        # Bound parameters are NOT included in exception messages or logs. Stops query
        # values (e.g. a password hash, an email) from leaking via errors.
        hide_parameters=True,
        # Fail fast when the DB is unreachable instead of hanging a worker thread.
        connect_args={"connect_timeout": 3},
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    """FastAPI dependency: one session per request, always closed afterwards."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    with session_factory() as session:
        yield session
