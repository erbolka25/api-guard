from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from app.core import security
from app.core.config import Settings
from app.core.security import Argon2Params

#: Plugins loaded for the whole suite.
#:
#: ``tests.secret_leak_guard`` (Phase 5) fails the run if the current value of SECRET_KEY, a
#: database password or a database URL appears in any test's captured output or failure report.
#: It is loaded here, from the ROOT conftest, deliberately: a guard that each test module had to
#: opt into would be absent exactly where nobody thought about it, which is where a leak happens.
#:
#: ``pytester`` is pytest's own bundled plugin for running pytest inside a test. The guard's
#: non-vacuity proof needs it - the only honest way to assert "a run in which a secret is printed
#: FAILS" is to perform such a run - and it is not a new dependency: it ships with pytest.
pytest_plugins = ["tests.secret_leak_guard", "pytester"]

# Never connected to by unit tests: the engine is lazy and no unit test touches the DB.
UNUSED_DB_URL = "postgresql+psycopg://unit:unit@127.0.0.1:1/unit"


#: The `Host` header Starlette's TestClient sends on every request. Named rather than repeated,
#: because `make_settings` allow-lists exactly this value - see below.
TEST_CLIENT_HOST = "testserver"


def make_settings(**overrides: Any) -> Settings:
    """Build Settings without reading .env, so unit tests are hermetic.

    A fresh random SECRET_KEY is supplied by default, because as of Phase 2b Settings refuses
    to build without one (it signs access tokens). Generated per call rather than hardcoded,
    so no fake secret - which has a way of being copied into a real .env - lives in the repo,
    and so two tests can never accidentally share a signing key.

    ``allowed_hosts`` is set to the TestClient's own host (Phase 4b), and that is a decision
    rather than plumbing. The field's real default is ``["*"]``, which switches the Host check
    off; pinning it here means **every test in this suite runs with the allow-list enabled**, so
    a bug in the matcher fails hundreds of tests instead of only the dozen that are about it.
    The cost is that the shipped default is then exercised only by the tests that ask for it
    explicitly, which `tests/unit/test_host_allow_list.py` does by name.

    It also makes `production_settings` buildable at all: production refuses ``"*"`` and refuses
    an empty list, so a production `Settings` has to name a host.
    """
    values: dict[str, Any] = {
        "environment": "test",
        "database_url": UNUSED_DB_URL,
        "secret_key": secrets.token_urlsafe(48),
        "allowed_hosts": [TEST_CLIENT_HOST],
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
def hashing_concurrency() -> Iterator[Callable[[int, float], None]]:
    """Temporarily install a hashing capacity cap, restoring the original afterwards.

    Same shape and same reason as `argon2_params` below: the cap is process-wide module state
    (a documented trade-off in app/core/security.py), so a test that lowered it to 1 and did not
    put it back would leave every later test in the session sharing one hashing slot - which,
    with the cap's 250 ms wait, is a suite that intermittently 503s for reasons no test mentions.
    The restore lives in a finally block so no individual test has to remember.
    """
    original_max, original_timeout = security.current_hashing_concurrency()

    def use(max_concurrent: int, wait_timeout_seconds: float) -> None:
        security.configure_hashing_concurrency(max_concurrent, wait_timeout_seconds)

    try:
        yield use
    finally:
        security.configure_hashing_concurrency(original_max, original_timeout)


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
