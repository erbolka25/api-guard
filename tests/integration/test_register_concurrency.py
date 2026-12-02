"""Concurrent duplicate registration: proving the UNIQUE constraint is the arbiter.

Phase 2a argued that `register_user()` must insert and catch `IntegrityError` rather than
check first, because check-then-insert is a time-of-check-to-time-of-use race. That argument
was *reasoned* and never *demonstrated* — these two tests close that gap from opposite ends.

Why these tests cannot use the `db_session` fixture
---------------------------------------------------
Every other integration test runs inside one transaction that is rolled back at the end, which
is why it leaves no rows behind. A race between two transactions is invisible from inside a
single transaction: uncommitted work is not visible across connections, so a second session
bound to the *same* connection would see the first session's row and never contend for the
constraint at all. These tests therefore open genuinely separate sessions and really commit,
then clean up after themselves (see the `clean_slate` fixture, which also asserts that nothing
was left behind).

Determinism
-----------
No `time.sleep` anywhere, in either direction. Test 1 synchronises two threads on a
`threading.Barrier` so both are poised to insert at the same moment, and asserts an outcome
that holds under *every* interleaving. Test 2 removes threads entirely and sequences two
sessions by hand, which is what actually proves the blocking behaviour. Every wait has a
timeout, so a deadlock fails the test instead of hanging the suite.
"""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.models.user import User, normalize_email
from app.schemas.user import UserCreate
from app.services.auth_service import EmailAlreadyRegisteredError, register_user

# writes_committed: unlike every other integration test, these two really commit. The marker
# makes that selectable (`-m "not writes_committed"`) and flags it for review; see pyproject.toml.
pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# Deliberately not the address used by the rolled-back tests in test_register.py. These tests
# really commit, so an overlapping address would couple two files together through the database.
RAW_EMAIL_A = "concurrent@example.com"
RAW_EMAIL_B = "CONCURRENT@Example.COM"  # same mailbox, different case
EMAIL = normalize_email(RAW_EMAIL_A)
PASSWORD = "correct horse battery staple"

# Test 2 is purely about database-level locking, so it inserts rows directly and does not need
# a real credential. A syntactically valid PHC string keeps the column honest without paying
# ~24 ms of Argon2 cost per insert. Test 1 goes through the real service and does hash properly.
PLACEHOLDER_HASH = "$argon2id$v=19$m=19456,t=2,p=1$" + "a" * 22 + "$" + "b" * 43

# If either of these fires, something is wrong (a deadlock, or a lock we did not expect to
# wait on). Failing on a timeout is the point: a hanging test tells you nothing.
BARRIER_TIMEOUT_S = 10.0
JOIN_TIMEOUT_S = 30.0


def _count(session: Session, email: str = EMAIL) -> int:
    return session.scalar(select(func.count()).select_from(User).where(User.email == email)) or 0


@pytest.fixture
def clean_slate(owner_engine: Engine) -> object:
    """Remove this module's rows before and after, and prove none were left behind.

    The post-condition is asserted, not assumed: these are the only tests in the suite that
    write committed rows, so if their cleanup ever regresses they must be the tests that say so
    rather than some unrelated test failing later with a mysterious duplicate.

    Connected as the **schema owner**, not as the runtime role the test bodies use. Deleting a
    `users` row needs `DELETE on users`, which `apiguard_app` deliberately does not hold - no
    code path in the application deletes a user, so granting it to make a cleanup fixture work
    would widen production's privileges to suit the test harness. Only the cleanup escalates;
    everything the tests actually assert still runs as `apiguard_app`.
    """

    def _purge() -> None:
        with Session(owner_engine) as session:
            session.execute(delete(User).where(User.email == EMAIL))
            session.commit()

    _purge()
    yield None
    _purge()
    with Session(owner_engine) as session:
        assert _count(session) == 0, "concurrency tests left rows behind in the test database"


# --------------------------------------------------------------- 1. two threads, one barrier


def _register_concurrently(
    engine: Engine,
    barrier: threading.Barrier,
    raw_email: str,
    outcomes: dict[int, str],
    index: int,
) -> None:
    """One competing registration. Records an outcome string instead of raising.

    An exception raised in a thread would otherwise vanish: pytest only sees the main thread,
    so a thread that died would silently look like "no outcome" rather than a failure.
    """
    try:
        # Built before the barrier so that the only work left after the barrier releases is the
        # hash and the insert. (Hashing stays inside the critical section on purpose: both
        # threads spend the same ~24 ms there, which widens the window in which they overlap.)
        payload = UserCreate(email=raw_email, password=PASSWORD)
        with Session(engine, autoflush=False, expire_on_commit=False) as session:
            barrier.wait(timeout=BARRIER_TIMEOUT_S)
            register_user(session, payload)
        outcomes[index] = "created"
    except EmailAlreadyRegisteredError:
        outcomes[index] = "conflict"
    except BaseException as exc:  # noqa: BLE001  (reported as a failure by the assertions below)
        outcomes[index] = f"unexpected {type(exc).__name__}: {exc}"


def test_two_simultaneous_registrations_of_one_mailbox_create_exactly_one_user(
    engine: Engine, clean_slate: object
) -> None:
    """Two registrations for the same mailbox in different cases, racing on purpose.

    The assertion holds under every interleaving, which is what makes this deterministic rather
    than lucky: whichever transaction reaches the unique index first wins, and the other is
    refused — either by blocking until the winner commits and then failing, or by failing
    immediately if the winner already committed. There is no ordering in which both succeed,
    and that is precisely the claim being tested.
    """
    barrier = threading.Barrier(2)
    outcomes: dict[int, str] = {}
    threads = [
        threading.Thread(
            target=_register_concurrently,
            args=(engine, barrier, raw_email, outcomes, index),
            # Daemon: a thread that somehow hangs must not keep the test session alive after
            # the join timeout below has already failed the test.
            daemon=True,
        )
        for index, raw_email in enumerate((RAW_EMAIL_A, RAW_EMAIL_B))
    ]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=JOIN_TIMEOUT_S)
        assert not thread.is_alive(), "a registration thread never finished (deadlock?)"

    results = sorted(outcomes.values())
    assert results == ["conflict", "created"], f"expected one of each, got {results}"

    with Session(engine) as session:
        assert _count(session) == 1
        user = session.scalar(select(User).where(User.email == EMAIL))
        assert user is not None
        # The survivor is stored in canonical form whichever casing won the race.
        assert user.email == EMAIL
        assert user.is_platform_admin is False


# ------------------------------------------- 2. two sessions, sequenced by hand (the real proof)


def test_second_insert_blocks_until_the_first_commits_then_fails(
    engine: Engine, clean_slate: object
) -> None:
    """The mechanism itself, with no threads and nothing left to scheduling.

    Test 1 proves the *outcome* but cannot prove *which* path produced it — if the winner
    happens to commit before the loser even issues its INSERT, the loser fails immediately and
    the interesting blocking path is never exercised. Here the interleaving is constructed:

    1. session A inserts and flushes, but does **not** commit — the row exists only inside A's
       transaction, and A holds the unique index entry speculatively;
    2. session B tries to insert the same address. It cannot be told "duplicate" yet (A may
       still roll back) and it cannot be told "fine" either, so PostgreSQL makes it **wait** on
       A's transaction. `lock_timeout` turns that wait into an error, which is the observable
       proof that B was blocked rather than simply being slow;
    3. A commits, making the row real;
    4. B retries and now gets a straightforward unique violation.

    Step 2 is the step that makes check-then-insert unsafe: at that moment a `SELECT` by B
    would have returned *no rows*, because A's row is invisible outside A's transaction. A
    pre-check cannot see the conflict it is meant to prevent.
    """
    with (
        Session(engine, autoflush=False) as session_a,
        Session(engine, autoflush=False) as session_b,
    ):
        session_a.add(User(email=EMAIL, password_hash=PLACEHOLDER_HASH))
        session_a.flush()

        # B cannot see A's uncommitted row: this is the time-of-check half of the race.
        assert _count(session_b) == 0

        # SET LOCAL, so both settings die with B's transaction and cannot leak back into the
        # connection pool and affect a later test.
        session_b.execute(text("SET LOCAL lock_timeout = '2s'"))
        session_b.execute(text("SET LOCAL statement_timeout = '10s'"))
        session_b.add(User(email=EMAIL, password_hash=PLACEHOLDER_HASH))

        # Blocked on A, then cancelled by the timeout. A trivial single-row INSERT has no other
        # reason to exceed two seconds, so this raising *is* the evidence of the wait.
        with pytest.raises(OperationalError) as blocked:
            session_b.flush()
        assert "timeout" in str(blocked.value).lower()
        session_b.rollback()

        session_a.commit()

        # Same statement, different answer, because the conflicting row is now committed.
        session_b.add(User(email=EMAIL, password_hash=PLACEHOLDER_HASH))
        with pytest.raises(IntegrityError) as conflict:
            session_b.flush()
        # The service keys its 409 translation off this constraint name; if the name ever
        # changes, register_user() would re-raise as a 500 and this assertion catches it.
        assert "uq_users_email" in str(conflict.value)
        session_b.rollback()

    with Session(engine) as session:
        assert _count(session) == 1
