"""Fixtures for tests that need the real PostgreSQL test database.

Isolation strategy: **one transaction per test, always rolled back.**

Each test runs inside an outer transaction on a single connection. The ``Session`` the
application uses is bound to that same connection with
``join_transaction_mode="create_savepoint"``, so the ``db.commit()`` inside the service only
releases a SAVEPOINT - it never commits the outer transaction. When the test ends we roll the
outer transaction back and the database is byte-for-byte unchanged.

Why this rather than TRUNCATE between tests: it is faster (no DDL, no disk writes to undo), it
cannot leave debris behind if a test crashes mid-way, and crucially it lets us assert on
*committed-looking* state - the service really does call commit, and the test still sees a
clean database afterwards. The alternative, letting tests commit and then truncating, means a
crashed test poisons every test after it.
"""

from __future__ import annotations

import io
import logging
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.orm import Session

from app.core import security
from app.core.config import Settings
from app.core.logging import build_handler
from app.db.session import get_db
from app.main import create_app
from app.models.user import User
from tests.conftest import make_settings
from tests.integration.auth_helpers import EMAIL, OTHER_EMAIL, PASSWORD, REGISTER_PATH


@pytest.fixture(scope="session")
def test_database_url() -> SecretStr:
    """TEST_DATABASE_URL from .env, with guards so tests can never hit the dev DB.

    Returned as SecretStr: pytest prints fixture values in failure reports, and a plain
    string would put the DB password into terminal/CI logs. (See the Phase 1 incident note
    in docs/DEVELOPMENT_LOG.md - this is the fix for it.)
    """
    settings = Settings()  # type: ignore[call-arg]  # reads .env
    if settings.test_database_url is None:
        pytest.fail("TEST_DATABASE_URL is not set in .env (see .env.example)")
    test_url = make_url(settings.test_database_url.get_secret_value())
    dev_url = make_url(settings.database_url.get_secret_value())
    assert test_url.database and test_url.database.endswith("_test"), (
        "TEST_DATABASE_URL must point to a database whose name ends in _test"
    )
    assert test_url.database != dev_url.database, "test and dev databases must differ"
    return SecretStr(test_url.render_as_string(hide_password=False))


@pytest.fixture(scope="session")
def engine(test_database_url: SecretStr) -> Iterator[Engine]:
    engine = create_engine(test_database_url.get_secret_value(), hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    """A connection with an outer transaction that is always rolled back."""
    conn = engine.connect()
    transaction = conn.begin()
    try:
        yield conn
    finally:
        # Roll back whatever the test (and the application code) did.
        if transaction.is_active:
            transaction.rollback()
        conn.close()


@pytest.fixture
def db_session(connection: Connection) -> Iterator[Session]:
    # create_savepoint: the app's commit() releases a savepoint instead of committing the
    # outer transaction, so service code can call commit() for real and stay isolated.
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def app_factory(
    test_database_url: SecretStr, db_session: Session
) -> Iterator[Callable[..., FastAPI]]:
    """Build an app with arbitrary settings overrides, still inside the test's transaction.

    A few tests need an app configured differently from the default - a different signing key,
    a different issuer, raised Argon2 parameters - and the point of those tests is that the
    *setting* is what changes the behaviour. Reaching into module state instead would prove
    something weaker.

    ``create_app()`` installs process-wide Argon2 parameters, so this fixture restores them
    afterwards: otherwise an app built with raised parameters would leave every later test in
    the session hashing at a cost it did not ask for.
    """
    original_params = security.current_params()

    def build(**overrides: object) -> FastAPI:
        application = create_app(
            make_settings(database_url=test_database_url.get_secret_value(), **overrides)
        )
        application.dependency_overrides[get_db] = lambda: db_session
        return application

    try:
        yield build
    finally:
        security.configure_password_hashing(original_params)


@pytest.fixture
def app(test_database_url: SecretStr, db_session: Session) -> FastAPI:
    """App wired to the test transaction.

    The dependency override is what keeps the request handler inside the test's transaction:
    without it, get_db() would open its own connection from the pool, commit for real, and
    leave rows behind.
    """
    application = create_app(
        make_settings(database_url=test_database_url.get_secret_value())
    )
    application.dependency_overrides[get_db] = lambda: db_session
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


# ------------------------------------------------------------------ auth test fixtures
# Shared by test_login.py and test_refresh.py, which test two halves of one flow. Fixtures have
# to live in a conftest: importing one by name from another test module looks like it works and
# then fails lint as a redefinition. The plain helpers live in tests/integration/auth_helpers.py.


@pytest.fixture
def captured_logs() -> Iterator[io.StringIO]:
    """Route every log record through the real handler into a buffer.

    The production handler, not a stub: its redaction filter is part of what these tests are
    checking, so replacing it with something simpler would make the assertions meaningless.
    """
    stream = io.StringIO()
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    root.handlers = [build_handler(stream)]
    root.setLevel(logging.DEBUG)
    try:
        yield stream
    finally:
        root.handlers, root.level = previous_handlers, previous_level


@pytest.fixture
def user(client: TestClient, db_session: Session) -> User:
    """A real, active, registered user - created through the API, not injected.

    Going through POST /auth/register means the stored hash is whatever registration really
    produces. A fixture that inserted a hand-made hash could pass while the two halves of the
    system disagreed about the format.
    """
    return register(client, db_session, EMAIL)


@pytest.fixture
def other_user(client: TestClient, db_session: Session) -> User:
    """A second registered user, for the cross-user tests."""
    return register(client, db_session, OTHER_EMAIL)


def register(client: TestClient, db_session: Session, email: str) -> User:
    response = client.post(REGISTER_PATH, json={"email": email, "password": PASSWORD})
    assert response.status_code == 201, response.text
    row = db_session.scalar(select(User).where(User.email == email))
    assert row is not None
    return row
