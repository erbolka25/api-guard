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
from contextlib import ExitStack
from dataclasses import dataclass

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.orm import Session

from app.api.deps import get_now
from app.core import security
from app.core.config import Settings
from app.core.logging import build_handler
from app.core.permissions import Role, Visibility
from app.core.rate_limit import InMemoryRateLimiter
from app.db.session import get_db
from app.main import create_app
from app.models.user import User
from tests.clock import FakeClock, FakeNow
from tests.conftest import make_settings
from tests.integration.auth_helpers import EMAIL, OTHER_EMAIL, PASSWORD, REGISTER_PATH
from tests.integration.note_helpers import NoteScenario, create_note, created_note_id
from tests.integration.rate_limit_helpers import TEST_LIMITS
from tests.integration.workspace_helpers import (
    GENEROUS_AUTH_LIMITS,
    TwoTenants,
    add_member,
    build_tenant,
    make_actor,
)


def _checked_url(url: SecretStr | None, variable: str, dev: SecretStr) -> SecretStr:
    """Guard a test URL so the suite can never touch the development database.

    Returned as SecretStr: pytest prints fixture values in failure reports, and a plain
    string would put the DB password into terminal/CI logs. (See the Phase 1 incident note
    in docs/DEVELOPMENT_LOG.md - this is the fix for it.)
    """
    if url is None:
        pytest.fail(f"{variable} is not set in .env (see .env.example)")
    test_url = make_url(url.get_secret_value())
    dev_url = make_url(dev.get_secret_value())
    assert test_url.database and test_url.database.endswith("_test"), (
        f"{variable} must point to a database whose name ends in _test"
    )
    assert test_url.database != dev_url.database, "test and dev databases must differ"
    return SecretStr(test_url.render_as_string(hide_password=False))


# ------------------------------------------------------------------ which role the tests use
#
# **The suite runs as `apiguard_app`, the role production runs as.** That is the point of
# Phase 2e: a grant the application needs and does not have is a failing test here, not a 500
# in production, and a grant it has and does not need is visible in
# `test_database_privileges.py` rather than inferred from a script.
#
# A handful of tests genuinely cannot run under those privileges, and they are marked
# `@pytest.mark.db_owner` to say so out loud. There is now exactly ONE reason for that marker,
# and two that are not reasons:
#
#   1. The test's SUBJECT is a database-level mechanism that only becomes operative for a role
#      which HAS the privilege. The append-only trigger is the example: as `apiguard_app`,
#      `DELETE FROM audit_events` is refused by a GRANT and the trigger never runs, so a test
#      asserting the trigger's message must connect as the owner. Those two layers are tested
#      separately and deliberately - see `test_database_privileges.py` for the privilege half.
#
#   NOT a reason: **the test's ARRANGEMENT needs a privilege the application does not have.**
#      This used to be reason 2, and it covered the three deleted-subject tests - deleting a
#      user is an operator's act, so they were marked and the whole connection moved to the
#      owner, *including the application's*. The marker was the wrong tool for it: the subject
#      of those tests is the request handler, which runs as `apiguard_app` in production, so
#      moving the application's own connection to escalate a setup step meant the only three
#      tests about a deleted subject were the three not exercising the runtime role's grants.
#      Fixed on 2026-12-02 by rebuilding them as `writes_committed` in
#      `test_deleted_subject.py`, where the arrangement uses the owner's engine on its own
#      connection and the request under test does not. **If a setup step needs a privilege the
#      application lacks, escalate the setup step - not the test.**
#
#   NOT a reason: the test fails and the marker makes it pass. A missing grant on a table the
#      code really uses is a finding about the grant, not about the test.
#
# Why a marker swapping the whole connection, rather than a second `owner_session` fixture used
# alongside the first. The suite's isolation comes from running each test inside ONE
# transaction on ONE connection that is rolled back at the end, and the application's session is
# deliberately bound to that same connection. A second connection on another role could not see
# anything the first one had done - every row in these tests is uncommitted - so the privileged
# statement would operate on an empty table and assert nothing. One connection per test is the
# design; this chooses which role it authenticates as.
@pytest.fixture(scope="session")
def runtime_database_url() -> SecretStr:
    """TEST_DATABASE_URL - the runtime role (`apiguard_app`). The default for every test."""
    settings = Settings()  # type: ignore[call-arg]  # reads .env
    return _checked_url(settings.test_database_url, "TEST_DATABASE_URL", settings.database_url)


@pytest.fixture(scope="session")
def owner_database_url() -> SecretStr:
    """TEST_MIGRATION_DATABASE_URL - the schema owner. Only for `db_owner`-marked tests."""
    settings = Settings()  # type: ignore[call-arg]  # reads .env
    return _checked_url(
        settings.test_migration_database_url,
        "TEST_MIGRATION_DATABASE_URL",
        settings.database_url,
    )


@pytest.fixture
def test_database_url(
    request: pytest.FixtureRequest,
    runtime_database_url: SecretStr,
    owner_database_url: SecretStr,
) -> SecretStr:
    if request.node.get_closest_marker("db_owner"):
        return owner_database_url
    return runtime_database_url


@pytest.fixture(scope="session")
def runtime_engine(runtime_database_url: SecretStr) -> Iterator[Engine]:
    engine = create_engine(runtime_database_url.get_secret_value(), hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def owner_engine(owner_database_url: SecretStr) -> Iterator[Engine]:
    """A pool on the schema owner's credential.

    Session-scoped and built lazily, so a run that uses no privileged test never opens it.
    Used by the `db_owner` marker below, and directly by the `writes_committed` modules, whose
    arrangement and cleanup create and delete committed `users` rows - an operator's privilege,
    which is why those steps escalate and the requests under test do not.
    """
    engine = create_engine(owner_database_url.get_secret_value(), hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture
def engine(
    request: pytest.FixtureRequest, runtime_engine: Engine, owner_engine: Engine
) -> Engine:
    if request.node.get_closest_marker("db_owner"):
        return owner_engine
    return runtime_engine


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

    ``create_app()`` installs process-wide Argon2 parameters **and** the process-wide hashing
    capacity cap, so this fixture restores both afterwards: otherwise an app built with raised
    parameters would leave every later test in the session hashing at a cost it did not ask for,
    and one built with a cap of 1 would leave them sharing a single hashing slot - which, with
    the cap's wait ceiling, is a suite that intermittently 503s for reasons no test mentions.
    """
    original_params = security.current_params()
    original_concurrency = security.current_hashing_concurrency()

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
        security.configure_hashing_concurrency(*original_concurrency)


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


# ------------------------------------------------------------------ freshness fixtures


@dataclass(frozen=True)
class ClockedApi:
    """A TestClient whose idea of "now" is a value the test assigns."""

    client: TestClient
    clock: FakeNow
    app: FastAPI


@pytest.fixture
def time_controlled(
    app_factory: Callable[..., FastAPI],
) -> Iterator[Callable[..., ClockedApi]]:
    """Build an app whose ``get_now`` dependency is a clock the test owns.

    Authentication freshness is measured in minutes, so the alternative is a suite that sleeps
    for them - which would either take real minutes or force the window down to a value nobody
    would deploy, and in that second case the thing under test stops being the thing that
    ships. The same argument the rate limiter's clock already makes, one dependency over.

    The substitution goes through ``dependency_overrides``, the seam this project already uses
    for the database session, rather than a ``clock=`` parameter on ``create_app``: production
    has exactly one correct clock, and a parameter that exists only to be overridden is the kind
    of seam that eventually gets used for something else.

    ``**overrides`` reaches ``Settings``, so a test can prove the *configured* window is the one
    enforced rather than asserting against a constant it also wrote.
    """
    stack = ExitStack()

    def build(**overrides: object) -> ClockedApi:
        application = app_factory(**overrides)
        clock = FakeNow()
        application.dependency_overrides[get_now] = clock
        client = stack.enter_context(TestClient(application))
        return ClockedApi(client=client, clock=clock, app=application)

    try:
        yield build
    finally:
        stack.close()


# ------------------------------------------------------------------ rate-limit fixtures


@dataclass(frozen=True)
class LimitedApi:
    """A TestClient whose limiter runs on a clock the test owns."""

    client: TestClient
    clock: FakeClock
    app: FastAPI


@pytest.fixture
def rate_limited(
    test_database_url: SecretStr, db_session: Session
) -> Iterator[Callable[..., LimitedApi]]:
    """Build an app with the tiny test limits and a controllable clock.

    Two things here are worth justifying.

    **The limits come from Settings**, through ``make_settings(**TEST_LIMITS)``, not from
    reaching into the limiter. That is the point of the tests that use this: they prove the
    *configured* numbers are the ones enforced. A test that constructed its own ``Rule`` would
    pass even if the route ignored the configuration entirely.

    **The clock is substituted by replacing ``app.state.rate_limiter``** after the app is
    built, rather than by threading a clock parameter through ``create_app``. Deliberate:
    production has exactly one correct clock, and a ``clock=`` parameter on the application
    factory would exist solely to be overridden in tests - the kind of seam that eventually
    gets used for something else. Swapping a whole object on ``app.state`` is the same seam
    ``dependency_overrides`` already is, and it is visible as a substitution rather than
    disguised as configuration.

    ``peer`` sets the address the ASGI transport reports, which is how the trusted-proxy tests
    arrange for ``request.client.host`` to be a proxy rather than ``testclient``.
    """
    original_params = security.current_params()
    original_concurrency = security.current_hashing_concurrency()
    stack = ExitStack()

    def build(*, peer: str | None = None, **overrides: object) -> LimitedApi:
        settings = make_settings(
            database_url=test_database_url.get_secret_value(),
            **{**TEST_LIMITS, **overrides},
        )
        # create_app() calls configure_logging(), which REPLACES the root logger's handlers.
        # This factory is called from inside the test body, so by then the captured_logs
        # fixture has already installed its buffer - and without this restore, building the app
        # would silently throw that buffer away and every log assertion below would be made
        # against an empty string. Same shape as the Argon2 restore in app_factory: building an
        # application must not reconfigure the test harness around it.
        root = logging.getLogger()
        previous_handlers, previous_level = root.handlers, root.level
        application = create_app(settings)
        root.handlers, root.level = previous_handlers, previous_level

        application.dependency_overrides[get_db] = lambda: db_session

        clock = FakeClock()
        application.state.rate_limiter = InMemoryRateLimiter(
            clock=clock, max_entries=settings.rate_limit_max_entries
        )

        client_kwargs = {"client": (peer, 44_321)} if peer is not None else {}
        client = stack.enter_context(TestClient(application, **client_kwargs))
        return LimitedApi(client=client, clock=clock, app=application)

    try:
        yield build
    finally:
        stack.close()
        # create_app installs process-wide Argon2 parameters and the hashing capacity cap;
        # restore both for the same reason app_factory does, so an app built here cannot change
        # what later tests pay per hash or how many of them may hash at once.
        security.configure_password_hashing(original_params)
        security.configure_hashing_concurrency(*original_concurrency)


# ------------------------------------------------- the committing modules' client (2e, 4b)
#
# Shared by `test_deleted_subject.py` and `test_deactivated_subject.py`, which are the two
# modules whose requests must really commit. It lived in the first of them until Phase 4b added
# the second; a fixture copied into two files is two definitions of "the application, connected
# as the runtime role, writing for real" that are free to drift - and the drift that matters here
# is which credential the application holds, which is the whole subject of both modules.


@pytest.fixture
def live_client(runtime_database_url: SecretStr) -> Iterator[Callable[[], TestClient]]:
    """Build a client whose requests really commit, connected as `apiguard_app`.

    The important thing is what is **absent**: there is no
    `app.dependency_overrides[get_db] = ...`. Without the override, `get_db` takes a session from
    the application's own factory on its own engine, so the handler's `commit()` is a real commit
    - which is what lets a second connection, in a different transaction, see the rows these
    requests create and change the user underneath them.

    Why these modules cannot use the rolled-back arrangement every other test uses: inserting a
    child row (a refresh token) takes a `FOR KEY SHARE` lock on its parent `users` row, so a
    statement issued on a *second* connection against that row would block until the first
    transaction ended - the test would wait on itself and then time out. Separate connections
    only see each other's committed work, so the arrangement and the application have to agree
    about what is committed.

    A factory rather than a client, so a test can open a second client after changing the
    database underneath the first and prove the behaviour on a *fresh* connection as well as a
    reused one.

    Two restores, both for reasons this suite has been bitten by before:

    - `create_app()` calls `configure_logging()`, which REPLACES the root logger's handlers. The
      `captured_logs` fixture installs its buffer there, so without the save/restore, building an
      application would throw that buffer away and every log assertion would be made against an
      empty string.
    - `create_app()` installs process-wide Argon2 parameters, so they are put back for the same
      reason `app_factory` does it: building an application must not change what later tests pay
      per hash.
    """
    original_params = security.current_params()
    clients: list[TestClient] = []

    def build() -> TestClient:
        root = logging.getLogger()
        previous_handlers, previous_level = root.handlers, root.level
        application = create_app(
            make_settings(database_url=runtime_database_url.get_secret_value())
        )
        root.handlers, root.level = previous_handlers, previous_level
        client = TestClient(application)
        client.__enter__()
        clients.append(client)
        return client

    try:
        yield build
    finally:
        for client in reversed(clients):
            client.__exit__(None, None, None)
        security.configure_password_hashing(original_params)


# ---------------------------------------------------- concurrent-request fixtures (4a)
#
# Every other integration test in this suite shares ONE `Session` on ONE connection, which is
# what makes it isolated: the outer transaction is rolled back and the database is unchanged.
# That arrangement cannot be used by a test whose subject is **concurrency over HTTP**. A
# `Session` is not thread-safe, and two simultaneous requests through the shared one fail with
# `This session is provisioning a new connection; concurrent operations are not permitted` -
# which is SQLAlchemy correctly refusing, not a bug in the application.
#
# So this fixture gives **each request its own connection, its own transaction and its own
# session**, and rolls every one of them back when the request ends. The isolation property is
# unchanged; what changes is that it is per request rather than per test.
#
# Why not simply let those requests commit (the `writes_committed` route). Because they do not
# need to: the requests in `test_hashing_capacity.py` are logins for addresses that do not exist
# and registrations refused before any row is built, so there is nothing to commit. Per-request
# rollback keeps that true by construction instead of by inspection - a test later edited to
# write something is still rolled back rather than silently leaving rows in a shared database.
#
# `test_last_owner_concurrency.py` is the other shape and is deliberately NOT changed to use
# this: a *race between two transactions* is invisible unless both really commit, so it has to.
# Here the concurrency is between two in-process semaphore waiters and the database is incidental.


@dataclass(frozen=True)
class ConcurrentApi:
    """A TestClient whose every request gets its own database session."""

    client: TestClient
    clock: FakeClock
    app: FastAPI


@pytest.fixture
def concurrent_api(
    test_database_url: SecretStr, runtime_engine: Engine
) -> Iterator[Callable[..., ConcurrentApi]]:
    """Build an app safe to hit from several threads at once.

    Carries the same rate-limit clock substitution as `rate_limited`, because a test about one
    resource ceiling usually has to hold the *other* one still - a concurrency test that tripped
    the per-IP login limit instead would pass while measuring the wrong control.

    ``**overrides`` reaches `Settings`, so these tests prove the **configured** cap is the one
    enforced rather than asserting against a constant they also wrote.
    """
    original_params = security.current_params()
    original_concurrency = security.current_hashing_concurrency()
    stack = ExitStack()
    opened: list[Connection] = []

    def build(**overrides: object) -> ConcurrentApi:
        settings = make_settings(
            database_url=test_database_url.get_secret_value(),
            **{**TEST_LIMITS, **overrides},
        )
        # Same reason as in `rate_limited`: create_app() replaces the root logger's handlers,
        # and this factory runs inside the test body, after `captured_logs` installed its buffer.
        root = logging.getLogger()
        previous_handlers, previous_level = root.handlers, root.level
        application = create_app(settings)
        root.handlers, root.level = previous_handlers, previous_level

        def per_request_session() -> Iterator[Session]:
            connection = runtime_engine.connect()
            opened.append(connection)
            transaction = connection.begin()
            session = Session(bind=connection, join_transaction_mode="create_savepoint")
            try:
                yield session
            finally:
                session.close()
                if transaction.is_active:
                    transaction.rollback()
                connection.close()

        application.dependency_overrides[get_db] = per_request_session

        clock = FakeClock()
        application.state.rate_limiter = InMemoryRateLimiter(
            clock=clock, max_entries=settings.rate_limit_max_entries
        )
        client = stack.enter_context(TestClient(application))
        return ConcurrentApi(client=client, clock=clock, app=application)

    try:
        yield build
    finally:
        stack.close()
        # A request abandoned mid-flight (a thread the test gave up on) would leave its
        # connection checked out of the pool for the rest of the session. Closing them here
        # makes that a bounded leak rather than an exhausted pool three test modules later.
        for connection in opened:
            if not connection.closed:
                connection.close()
        security.configure_password_hashing(original_params)
        security.configure_hashing_concurrency(*original_concurrency)


# ------------------------------------------------------------------ workspace fixtures (3a)
#
# Built here rather than in the test module so Phase 3b (notes) and 3c (role changes, removal)
# inherit one definition of "two tenants" instead of each inventing their own. Two files that
# each built their own idea of workspace A and workspace B would eventually disagree about who is
# in which, and a cross-tenant test is only meaningful if the tenants are certainly separate.


@pytest.fixture
def workspace_client(app_factory: Callable[..., FastAPI]) -> Iterator[TestClient]:
    """A client for the workspace tests, with the AUTH limits raised and the limiter still on.

    `two_tenants` registers six users from one address and the default is five registrations per
    IP per hour, so the auth limits have to be raised or the fixture fails at setup.

    Only those are raised. The member-add rule keeps its configured default, because the fixture
    makes four additions across two workspaces and two actors - comfortably inside 20/hour - so
    the rule this phase actually introduces is the one that is *not* adjusted to suit the
    harness. And the limiter stays enabled rather than being switched off: one override would be
    tidier and would mean every test built on this fixture ran against an application shaped
    differently from production in a way that is easy to forget.
    """
    with TestClient(app_factory(**GENEROUS_AUTH_LIMITS)) as client:
        yield client


@pytest.fixture
def two_tenants(workspace_client: TestClient) -> TwoTenants:
    """Workspace A and workspace B, each with an owner, an admin and a member. **Disjoint.**

    Six users, no overlap: no user is a member of both workspaces, which is the property every
    cross-tenant assertion rests on. An access by one tenant's user to the other's workspace is
    then unambiguously cross-tenant, rather than a legitimate access that happens to look like
    one.

    Both tenants carry all three roles. Symmetry costs one extra registration and buys the
    ability to assert the same matrix from both directions, which is what catches a scoping bug
    that is accidentally correct one way round.

    Everything is built through the real endpoints - register, create, add member - so the
    fixture cannot construct a state the API is unable to produce, and a break in the happy path
    shows up as a setup failure carrying the real status code rather than as a confusing
    assertion later.
    """
    return TwoTenants(
        a=build_tenant(workspace_client, "alpha"),
        b=build_tenant(workspace_client, "bravo"),
    )


@pytest.fixture
def note_scenario(workspace_client: TestClient, two_tenants: TwoTenants) -> NoteScenario:
    """`two_tenants`, plus a second member of A and two notes written by A's plain member.

    Built entirely through the real endpoints, like the fixture it extends: the extra member
    arrives through `POST /workspaces/{id}/members` and both notes through `POST /notes`, so the
    fixture cannot construct a state the API is unable to produce. If note creation ever broke,
    every test built on this fails at setup with the real status code in the message rather than
    as a confusing assertion later.

    **Both notes are authored by the least privileged actor in workspace A.** See
    `NoteScenario` for why that is load-bearing: it makes every other actor in A ask *uphill*,
    which is the direction the privacy promise has to hold in. Notes written by the owner would
    make a bug that lets a higher role reach a lower role's note invisible.
    """
    author = two_tenants.a.member

    other_member = make_actor(workspace_client, "alpha-member-2@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=other_member.email,
        role=Role.MEMBER,
    )
    assert response.status_code == 201, response.text

    private_note_id = created_note_id(
        create_note(
            workspace_client,
            author,
            two_tenants.a.workspace_id,
            title="A private note",
            content="only the author may read this",
            visibility=Visibility.PRIVATE.value,
        )
    )
    shared_note_id = created_note_id(
        create_note(
            workspace_client,
            author,
            two_tenants.a.workspace_id,
            title="A shared note",
            content="every member of A may read this",
            visibility=Visibility.WORKSPACE.value,
        )
    )

    return NoteScenario(
        tenants=two_tenants,
        other_member=other_member,
        private_note_id=private_note_id,
        shared_note_id=shared_note_id,
    )
