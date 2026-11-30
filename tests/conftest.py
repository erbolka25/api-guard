from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from app.core import security
from app.core.config import Settings
from app.core.security import Argon2Params

# Never connected to by unit tests: the engine is lazy and no unit test touches the DB.
UNUSED_DB_URL = "postgresql+psycopg://unit:unit@127.0.0.1:1/unit"


def make_settings(**overrides: Any) -> Settings:
    """Build Settings without reading .env, so unit tests are hermetic.

    A fresh random SECRET_KEY is supplied by default, because as of Phase 2b Settings refuses
    to build without one (it signs access tokens). Generated per call rather than hardcoded,
    so no fake secret - which has a way of being copied into a real .env - lives in the repo,
    and so two tests can never accidentally share a signing key.
    """
    values: dict[str, Any] = {
        "environment": "test",
        "database_url": UNUSED_DB_URL,
        "secret_key": secrets.token_urlsafe(48),
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


@pytest.fixture
def strong_secret() -> str:
    # Generated per test run: no hardcoded secret in the repo, even a fake one.
    return secrets.token_urlsafe(48)


@pytest.fixture
def production_settings(strong_secret: str) -> Settings:
    return make_settings(environment="production", secret_key=strong_secret)


@pytest.fixture
def argon2_params() -> Iterator[Callable[[Argon2Params], None]]:
    """Temporarily install Argon2 parameters, restoring the originals afterwards.

    The hasher is process-wide module state (a documented trade-off in app/core/security.py),
    so a test that changes it would leak that change into every test that runs after it -
    including, in the worst case, making a later test pass for the wrong reason. The restore
    lives in a fixture's finally block so no individual test has to remember it.
    """
    original = security.current_params()

    def use(params: Argon2Params) -> None:
        security.configure_password_hashing(params)

    try:
        yield use
    finally:
        security.configure_password_hashing(original)
