"""``statement_timeout`` and ``lock_timeout``: real timeouts, mapped to a clean 503 (API4/T4.3).

Four questions, and each needs a different arrangement:

1. **Does the configured value reach PostgreSQL?** Asserted by connecting through
   `build_engine()` and asking the *database* what it thinks the settings are. A test that
   checked `connect_args` would prove we built a string, not that libpq sent it or that the
   backend accepted it - and a typo in `-c statement_timeout=` is silently ignored by neither
   libpq nor PostgreSQL, but *is* silently ignored by a test that reads our own dictionary.
2. **Does a statement that overruns actually get cancelled?** A real `pg_sleep` against a real
   backend with a small timeout, asserting SQLSTATE 57014.
3. **Does a lock wait get cancelled, and reported as a lock wait?** Two connections, one holding
   `SELECT ... FOR UPDATE` on a committed row, the other asking for the same row. SQLSTATE 55P03
   and not 57014 - the distinction `lock_timeout < statement_timeout` exists to preserve.
4. **Does either become a 503 rather than a 500, with no SQL in the body?** A request through a
   real application, whose session is a real connection with a tiny timeout.

Nothing sleeps *waiting for an arrangement*. `pg_sleep` is not a test sleeping - it is the
subject: a statement that takes longer than it is allowed to. Every thread wait has a timeout, so
a lock that is never released fails the test instead of hanging CI.

Why the two lock tests are marked ``writes_committed``
------------------------------------------------------
A lock contended by two transactions is invisible from inside one, which is the same reason
`test_last_owner_concurrency.py` gives: a second session on the same connection sees the first's
uncommitted row and never contends. So the lock tests build a **really committed** user and wear
the marker that says so, which makes them selectable (`-m "not writes_committed"`) and flags them
for review. The row is created and purged as the schema **owner**, because `apiguard_app` holds
no `DELETE ON users` by design - only the arrangement escalates, and the waiter under test
connects as the runtime role.

The other seven tests here commit nothing and are not marked.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, delete, event, func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import (
    SERVICE_UNAVAILABLE_DETAIL,
    SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS,
    TIMEOUT_SQLSTATES,
)
from app.core.middleware import REQUEST_ID_HEADER
from app.core.security import hash_password
from app.db.session import build_engine, get_db, statement_options
from app.main import create_app
from app.models.user import User, normalize_email
from tests.conftest import make_settings
from tests.integration.auth_helpers import PASSWORD

pytestmark = pytest.mark.integration

#: SQLSTATEs, named so the assertions read as the protocol rather than as magic strings.
QUERY_CANCELED = "57014"
LOCK_NOT_AVAILABLE = "55P03"

#: Small enough that these tests take milliseconds, large enough not to fire on a connection
#: still being established. The *production* values (5 s / 2 s) are asserted in
#: `tests/unit/test_resource_limits_config.py`; using them here would make each test take 5 s.
TINY_STATEMENT_TIMEOUT_MS = 400
TINY_LOCK_TIMEOUT_MS = 200

#: How long a test will wait for a worker thread before declaring a deadlock. Failing on a
#: timeout is the point: a hanging test tells you nothing, and this is the guard that keeps the
#: lock tests from being able to hang CI.
JOIN_TIMEOUT_S = 15.0

#: Deliberately unlike any address used by the rolled-back modules: these rows really commit, so
#: a shared address would couple two files together through the database.
LOCK_SUBJECT_EMAIL = "db-timeout-lock@example.com"


def _timed_settings(url: SecretStr, **overrides: object) -> Settings:
    return make_settings(
        database_url=url.get_secret_value(),
        statement_timeout_ms=TINY_STATEMENT_TIMEOUT_MS,
        lock_timeout_ms=TINY_LOCK_TIMEOUT_MS,
        **overrides,
    )


# ============================================================ 1. the values reach PostgreSQL


def test_the_configured_timeouts_are_what_postgresql_reports(
    runtime_database_url: SecretStr,
) -> None:
    """Ask the **database**, not our own connect_args.

    `SHOW statement_timeout` is the backend answering about its own session, so this is the only
    form of this test that can fail when libpq drops the option, when a typo makes PostgreSQL
    ignore it, or when a pool setting resets it. Reading `engine.url.query` or
    `create_engine`'s arguments back would assert that we built a string correctly and nothing
    more - which is exactly the class of test that passes while the control is absent.

    PostgreSQL normalises the units, so 400 ms is reported as `400ms` and 5000 ms would be `5s`.
    The assertion is on the parsed milliseconds rather than the string, because the formatting is
    the database's business and a test that pinned it would fail on a version bump.
    """
    engine = build_engine(_timed_settings(runtime_database_url))
    try:
        with engine.connect() as connection:
            statement = connection.scalar(text("SHOW statement_timeout"))
            lock = connection.scalar(text("SHOW lock_timeout"))
    finally:
        engine.dispose()

    assert _as_milliseconds(statement) == TINY_STATEMENT_TIMEOUT_MS, statement
    assert _as_milliseconds(lock) == TINY_LOCK_TIMEOUT_MS, lock


def _as_milliseconds(shown: str | None) -> int:
    """Parse PostgreSQL's rendering of a timeout setting (``400ms``, ``2s``, ``1min``)."""
    assert shown is not None
    value = shown.strip()
    for suffix, factor in (("ms", 1), ("min", 60_000), ("s", 1_000)):
        if value.endswith(suffix):
            return int(float(value.removesuffix(suffix)) * factor)
    return int(value)  # a bare number is milliseconds


def test_the_production_defaults_reach_postgresql_too(
    runtime_database_url: SecretStr,
) -> None:
    """The same question asked of the **real** defaults, not the tiny test ones.

    Worth its own test because the tiny values above are passed as overrides, and an engine that
    silently dropped the option when it was *not* overridden - a plausible shape of bug if the
    options string were ever made conditional - would pass the test above and ship with no
    timeouts at all. 5 s and 2 s are the shipped numbers; this proves the shipped numbers arrive.
    """
    settings = make_settings(database_url=runtime_database_url.get_secret_value())
    engine = build_engine(settings)
    try:
        with engine.connect() as connection:
            statement = connection.scalar(text("SHOW statement_timeout"))
            lock = connection.scalar(text("SHOW lock_timeout"))
    finally:
        engine.dispose()

    assert _as_milliseconds(statement) == settings.statement_timeout_ms == 5_000
    assert _as_milliseconds(lock) == settings.lock_timeout_ms == 2_000
    assert "statement_timeout=5000" in statement_options(settings)


def test_a_connection_without_the_options_has_no_timeout(
    runtime_database_url: SecretStr,
) -> None:
    """**Non-vacuity for the whole file.** Without the connect options there is no timeout.

    PostgreSQL's default for both settings is `0`, which means *no limit* - not "time out
    immediately". That is the trap worth pinning: every test below would pass against a database
    that happened to have a cluster-wide timeout configured, and nothing would be proving that
    *our* engine is what sets it. This connects with a plain `create_engine`, the way the test
    harness itself does, and asserts the settings are off.
    """
    engine = create_engine(runtime_database_url.get_secret_value(), hide_parameters=True)
    try:
        with engine.connect() as connection:
            assert _as_milliseconds(connection.scalar(text("SHOW statement_timeout"))) == 0
            assert _as_milliseconds(connection.scalar(text("SHOW lock_timeout"))) == 0
    finally:
        engine.dispose()


# =========================================================== 2. a statement that overruns


def test_an_overrunning_statement_is_cancelled_with_57014(
    runtime_database_url: SecretStr,
) -> None:
    """A real `pg_sleep` past the limit, and the SQLSTATE the handler keys on.

    `pg_sleep` and not a contrived expensive query, because the subject is *duration* and nothing
    else: a query that was slow because of a missing index would make the test depend on the
    planner. The assertion is on `sqlstate`, which is the field `database_error_handler` matches -
    so if PostgreSQL ever reported a cancellation differently, this test fails rather than the
    mapping silently becoming a 500.
    """
    engine = build_engine(_timed_settings(runtime_database_url))
    try:
        with engine.connect() as connection:
            with pytest.raises(OperationalError) as caught:
                connection.execute(text("SELECT pg_sleep(5)"))
    finally:
        engine.dispose()

    assert caught.value.orig.sqlstate == QUERY_CANCELED  # type: ignore[union-attr]
    assert TIMEOUT_SQLSTATES[QUERY_CANCELED] == "statement_timeout"


def test_a_statement_inside_the_limit_still_runs(runtime_database_url: SecretStr) -> None:
    """The boundary from the other side: a short sleep completes.

    Without this, the test above would pass against a `statement_timeout` of 1 ms, which would
    make the API unable to run any query at all. A control that refuses everything is not a
    control - it is the outage the control is supposed to prevent.
    """
    engine = build_engine(_timed_settings(runtime_database_url))
    try:
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT pg_sleep(0.05), 1")) is not None
    finally:
        engine.dispose()


# =============================================================== 3. a lock wait that overruns


@pytest.fixture
def committed_lock_subject(owner_engine: Engine) -> Iterator[uuid.UUID]:
    """One really-committed user row to contend over, purged before and after.

    Committed, because a lock contended by two transactions is invisible from inside one - the
    reason `test_last_owner_concurrency.py` gives. Created and purged as the **schema owner**:
    `apiguard_app` deliberately holds no `DELETE ON users`, since no code path in the application
    deletes a user, and granting it so a fixture can tidy up would widen production's privileges
    to suit the harness. Only the arrangement escalates; the request under test does not.
    """

    def purge() -> None:
        with Session(owner_engine) as session:
            session.execute(delete(User).where(User.email == normalize_email(LOCK_SUBJECT_EMAIL)))
            session.commit()

    purge()
    with Session(owner_engine) as session:
        user = User(
            email=normalize_email(LOCK_SUBJECT_EMAIL), password_hash=hash_password(PASSWORD)
        )
        session.add(user)
        session.commit()
        user_id = user.id
    try:
        yield user_id
    finally:
        purge()
        with Session(owner_engine) as session:
            left = session.scalar(
                select(func.count())
                .select_from(User)
                .where(User.email == normalize_email(LOCK_SUBJECT_EMAIL))
            )
            assert left == 0, "the database-timeout tests left a user behind"


@pytest.mark.writes_committed
def test_a_blocked_lock_wait_is_cancelled_with_55P03_and_not_57014(
    runtime_database_url: SecretStr, committed_lock_subject: uuid.UUID
) -> None:
    """A held ``FOR UPDATE`` row, and a waiter that gives up as a **lock wait**.

    This is the one that matters for 3c-1. Its `_lock_owner_memberships` makes the second of two
    racing requests *block* on a row lock, which is the mechanism and is correct - but a waiter
    with no ceiling waits for as long as the holder is stuck, holding a connection, a worker
    thread and an open transaction the whole time. `lock_timeout` is the ceiling.

    The assertion is on **55P03 and not 57014**, which is the whole reason `lock_timeout` is
    configured below `statement_timeout`. With the values the other way round the waiter would
    hit the statement limit first and be logged as a slow query - and "a query is too slow" and
    "a lock is held too long" have different causes, different fixes and different people to
    call. They would become indistinguishable exactly when the difference matters.

    The holder runs on a thread and is released in a `finally`, so a failed assertion cannot
    leave a row locked for the rest of the session.
    """
    holder_has_the_lock = threading.Event()
    release_the_lock = threading.Event()
    holder_failure: list[str] = []

    def hold_the_lock() -> None:
        try:
            engine = create_engine(runtime_database_url.get_secret_value(), hide_parameters=True)
            try:
                with engine.connect() as connection, connection.begin():
                    connection.execute(
                        select(User).where(User.id == committed_lock_subject).with_for_update()
                    )
                    holder_has_the_lock.set()
                    assert release_the_lock.wait(timeout=JOIN_TIMEOUT_S), "never released"
            finally:
                engine.dispose()
        except BaseException as exc:  # noqa: BLE001  (reported by the assertion below)
            holder_failure.append(f"{type(exc).__name__}: {exc}")
        finally:
            holder_has_the_lock.set()

    holder = threading.Thread(target=hold_the_lock, daemon=True)
    holder.start()
    try:
        assert holder_has_the_lock.wait(timeout=JOIN_TIMEOUT_S), "the holder never took the lock"
        assert not holder_failure, holder_failure

        waiter = build_engine(_timed_settings(runtime_database_url))
        try:
            with waiter.connect() as connection, connection.begin():
                with pytest.raises(OperationalError) as caught:
                    connection.execute(
                        select(User).where(User.id == committed_lock_subject).with_for_update()
                    )
        finally:
            waiter.dispose()
    finally:
        release_the_lock.set()
        holder.join(timeout=JOIN_TIMEOUT_S)

    assert not holder_failure, holder_failure
    assert caught.value.orig.sqlstate == LOCK_NOT_AVAILABLE, (  # type: ignore[union-attr]
        "the waiter was cancelled, but not as a lock wait - check that lock_timeout is "
        "configured BELOW statement_timeout"
    )
    assert TIMEOUT_SQLSTATES[LOCK_NOT_AVAILABLE] == "lock_timeout"


@pytest.mark.writes_committed
def test_the_lock_test_is_not_vacuous(
    runtime_database_url: SecretStr, committed_lock_subject: uuid.UUID
) -> None:
    """**Remove ``lock_timeout`` and the waiter blocks instead of failing.** The probe.

    Run with `lock_timeout=0` - PostgreSQL's "wait forever" - and `statement_timeout` left small,
    so the waiter is still *bounded* and cannot hang CI. Without `lock_timeout` the waiter is
    cancelled by the **statement** timeout instead, reporting 57014. That is the bug this
    arrangement exists to catch: it looks like a success (something gave up) while being the
    wrong diagnosis in every log.

    The test-level guard that keeps this safe is `statement_timeout`: it is the reason this probe
    can be a test at all rather than something a human does by hand once and never again.
    """
    holder_has_the_lock = threading.Event()
    release_the_lock = threading.Event()

    def hold_the_lock() -> None:
        engine = create_engine(runtime_database_url.get_secret_value(), hide_parameters=True)
        try:
            with engine.connect() as connection, connection.begin():
                connection.execute(
                    select(User).where(User.id == committed_lock_subject).with_for_update()
                )
                holder_has_the_lock.set()
                release_the_lock.wait(timeout=JOIN_TIMEOUT_S)
        finally:
            engine.dispose()
            holder_has_the_lock.set()

    holder = threading.Thread(target=hold_the_lock, daemon=True)
    holder.start()
    try:
        assert holder_has_the_lock.wait(timeout=JOIN_TIMEOUT_S)
        settings = make_settings(
            database_url=runtime_database_url.get_secret_value(),
            statement_timeout_ms=TINY_STATEMENT_TIMEOUT_MS,
            lock_timeout_ms=50,
        )
        # Build the engine with lock_timeout disabled the way a deployment would lose it: the
        # option simply absent from the connect string.
        waiter = create_engine(
            settings.database_url.get_secret_value(),
            hide_parameters=True,
            connect_args={"options": f"-c statement_timeout={TINY_STATEMENT_TIMEOUT_MS}"},
        )
        try:
            with waiter.connect() as connection, connection.begin():
                with pytest.raises(OperationalError) as caught:
                    connection.execute(
                        select(User).where(User.id == committed_lock_subject).with_for_update()
                    )
        finally:
            waiter.dispose()
    finally:
        release_the_lock.set()
        holder.join(timeout=JOIN_TIMEOUT_S)

    assert caught.value.orig.sqlstate == QUERY_CANCELED, (  # type: ignore[union-attr]
        "without lock_timeout the waiter should have been cancelled as a slow STATEMENT"
    )


# ================================================= 4. the mapping to 503 through a real request


def _build_app_preserving_log_handlers(settings: Settings) -> FastAPI:
    """``create_app`` with the test harness's logging left alone.

    `configure_logging` replaces the root logger's handlers, and these tests build their app
    inside the test body - by which time pytest's `caplog` has already attached its own. Without
    this restore, building the application would silently throw that handler away and every log
    assertion below would be made against an empty record list. The same restore the
    `rate_limited` and `concurrent_api` fixtures perform, for the same reason.
    """
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    application = create_app(settings)
    root.handlers, root.level = previous_handlers, previous_level
    return application


#: The timeout the doomed session arms, in milliseconds, and the sleep that cannot finish inside
#: it. Two orders of magnitude apart on purpose: the gap is the margin by which this test stops
#: depending on how fast the machine running it happens to be.
DOOMED_TIMEOUT_MS = 50
DOOMED_SLEEP_SECONDS = 1.0


@contextmanager
def _app_whose_statements_cannot_finish(url: SecretStr) -> Iterator[TestClient]:
    """A real app whose request session cannot complete **any** statement.

    `SET LOCAL statement_timeout = 1` inside the request's own transaction, so the first query
    the route issues is cancelled with 57014. That is a blunter instrument than a slow query and
    it is the right one: the subject of this test is the *mapping* from a cancelled statement to
    a 503, and making a real endpoint genuinely slow would mean either adding a test-only route
    to the application - which this project does not do, because a seam that exists to be
    exercised by tests eventually gets used for something else - or depending on the planner.

    1 ms, not 0. In PostgreSQL `0` means **no limit**, so the value that looks like the harshest
    possible setting is the one that disables the control. It is the same trap the floors in
    `Settings` exist to keep out of a deployment's reach.

    **The 1 ms alone was not enough, and CI proved it rather than reasoning doing so.** On run
    48257407605 the login route's `SELECT ... FROM users WHERE email = ...` *completed* inside the
    millisecond - a tiny table, a warm index, a fast runner - so nothing was cancelled and the
    route answered `401 unknown_email`. The test had been passing on timing: it needed the real
    statement to be slower than the timeout, which is a property of the machine and not of the
    code under test. It passed locally (where every query crosses a WSL2 boundary) and on the
    previous CI run, which is exactly how a race hides.

    So the slowness is now **produced rather than hoped for**: a `do_orm_execute` listener runs
    `SELECT pg_sleep(...)` on the session's own connection before each ORM statement, and a sleep
    twenty times longer than the timeout cannot finish inside it. The timeout is also raised from
    1 ms to 50 ms, which widens the margin in **both** directions: the sleep is reliably too slow,
    and the arrangement's own `SET` and `SAVEPOINT` are reliably fast enough not to be cancelled
    by accident. A 1 ms budget risked the opposite flake.

    `do_orm_execute` and not `before_cursor_execute`, and the difference was measured rather than
    assumed. Both work. `before_cursor_execute` fires for **every** cursor execution, so the first
    thing it slows is the Session's own `SAVEPOINT sa_savepoint_1` - a direct probe confirmed the
    57014 then comes from the savepoint, before the route's query is ever built. `do_orm_execute`
    fires only for ORM executions, so the cancellation happens inside the route's own
    `db.scalar(select(User)...)` call, which is where this test wants it.

    What it still costs in fidelity, stated plainly: the statement PostgreSQL cancels is the
    sleep, not the `SELECT` itself. The subject of the test is unchanged - a statement cancelled
    *inside the route's database call* must become a clean 503 with the reason in the log - and
    the cancellation surfaces out of `authenticate_user` through the same handler with the same
    SQLSTATE. What is no longer claimed is that the route's specific query is the cancelled one,
    which the timing-based version never reliably achieved either.
    """
    application = _build_app_preserving_log_handlers(
        make_settings(database_url=url.get_secret_value())
    )
    engine = create_engine(url.get_secret_value(), hide_parameters=True)

    def doomed_session() -> Iterator[Session]:
        connection = engine.connect()
        transaction = connection.begin()
        connection.execute(text(f"SET LOCAL statement_timeout = {DOOMED_TIMEOUT_MS}"))
        session = Session(bind=connection, join_transaction_mode="create_savepoint")

        # `do_orm_execute`, not `before_cursor_execute`: the latter also works, but it fires for
        # every cursor execution, so the statement it gets cancelled on is the Session's own
        # SAVEPOINT rather than the route's query. See the docstring. `exec_driver_sql` is a Core
        # execution and does not re-fire this event, so there is no recursion to guard against.
        @event.listens_for(session, "do_orm_execute")
        def _outlast_the_timeout(state: object) -> None:
            state.session.connection().exec_driver_sql(  # type: ignore[attr-defined]
                f"SELECT pg_sleep({DOOMED_SLEEP_SECONDS})"
            )

        try:
            yield session
        finally:
            session.close()
            if transaction.is_active:
                transaction.rollback()
            connection.close()

    application.dependency_overrides[get_db] = doomed_session
    try:
        with TestClient(application) as client:
            yield client
    finally:
        engine.dispose()


def _assert_is_the_timeout_refusal(response) -> None:
    """The one 503, asserted whole - and asserted to carry **no SQL**.

    The leak list is the point of the test, not decoration. A psycopg error string carries the
    statement, which carries table and column names; for a connection failure it carries the host
    and the username. `detail=str(exc)` would have put all of that in a response body
    (OWASP API8), which is the entire reason the handler maps rather than echoes.
    """
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == str(SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS)
    body = response.json()
    assert set(body) == {"detail", "request_id"}
    assert body["detail"] == SERVICE_UNAVAILABLE_DETAIL
    assert body["request_id"] == response.headers[REQUEST_ID_HEADER]
    lowered = response.text.lower()
    for leak in ("select", "users", "statement", "timeout", "psycopg", "sqlstate", "57014"):
        assert leak not in lowered, f"the 503 body leaks {leak!r}"


def test_a_statement_timeout_during_a_request_is_a_503_and_not_a_500(
    runtime_database_url: SecretStr, caplog: pytest.LogCaptureFixture
) -> None:
    """A real route, a real cancellation, a clean 503, and the reason in the log.

    `POST /auth/login` rather than `GET /users/me`, because the route has to actually reach the
    database for this to be a test of anything: an invalid bearer token is refused by the token
    decode before any query runs, so `/users/me` would answer 401 and the arrangement would never
    be exercised. Login's first act after the rate-limit check is `SELECT ... FROM users`, which
    is the statement that gets cancelled.

    Two assertions, and both halves matter: the **response** says nothing (generic body, no SQL),
    and the **log** says everything (the SQLSTATE and which setting fired). That split is the
    same one decision D6 makes about authentication failures - the response is for the caller, the
    log is for us - applied to a capacity event.
    """
    with caplog.at_level(logging.WARNING):
        with _app_whose_statements_cannot_finish(runtime_database_url) as client:
            response = client.post(
                "/api/v1/auth/login",
                json={"email": "timeout-probe@example.com", "password": PASSWORD},
            )

    _assert_is_the_timeout_refusal(response)

    timeouts = [r for r in caplog.records if r.message == "database_timeout"]
    assert timeouts, "the 503 was sent but nothing was logged about why"
    assert timeouts[0].sqlstate == QUERY_CANCELED
    assert timeouts[0].timeout_setting == "statement_timeout"


def test_a_database_error_that_is_not_a_timeout_is_still_a_500(
    runtime_database_url: SecretStr, caplog: pytest.LogCaptureFixture
) -> None:
    """A missing table must **not** become a polite 503.

    The other half of the mapping, and the half that is easy to get wrong by being generous: a
    handler answering 503 for every `DBAPIError` would hide a migration that never ran, a genuine
    bug and a real outage behind a status that invites the client to retry forever. 500 is the
    status this project has promised means *a bug in our code*, and it has to keep meaning that.

    `UndefinedTable` because it is unambiguous - SQLSTATE 42P01, reachable from a hand-made
    statement, and exactly what a forgotten migration looks like in production.
    """
    application = _build_app_preserving_log_handlers(
        make_settings(database_url=runtime_database_url.get_secret_value())
    )
    engine = create_engine(runtime_database_url.get_secret_value(), hide_parameters=True)

    def session_on_a_missing_table() -> Iterator[Session]:
        with engine.connect() as connection:
            session = Session(bind=connection)
            try:
                # Raises DBAPIError (42P01) before the dependency ever yields, which is the
                # shortest honest way to get a non-timeout database error into a real request.
                session.execute(text("SELECT 1 FROM a_table_that_does_not_exist"))
                yield session
            finally:
                session.close()

    application.dependency_overrides[get_db] = session_on_a_missing_table
    try:
        with caplog.at_level(logging.ERROR), TestClient(application) as client:
            response = client.post(
                "/api/v1/auth/login",
                json={"email": "missing-table@example.com", "password": PASSWORD},
            )
    finally:
        engine.dispose()

    assert response.status_code == 500, response.text
    assert response.json()["detail"] == "Internal server error"
    assert "Retry-After" not in response.headers
    # The traceback went to the log, which is the point of keeping it a 500: a 503 would have
    # thrown away the only record of a real fault.
    assert any(record.message == "unhandled exception" for record in caplog.records)
