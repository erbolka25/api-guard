"""Two simultaneous refreshes of one token: proving the conditional UPDATE is the arbiter.

``rotate_refresh_token`` claims a token with a single conditional statement::

    UPDATE refresh_tokens SET revoked_at = now()
     WHERE token_hash = :hash AND revoked_at IS NULL
    RETURNING ...

The claim is that this makes exactly one of two racing callers succeed, with the database doing
the arbitration rather than a lucky interleaving. These two tests close that from opposite
ends, the same way the registration-race tests do.

Why these cannot use the `db_session` fixture
---------------------------------------------
Every other integration test runs inside one transaction that is rolled back, which is why it
leaves no rows behind. A race between two transactions is invisible from inside a single one:
uncommitted work is not visible across connections, so a second session bound to the *same*
connection would see the first session's write and never contend at all. These tests open
genuinely separate sessions and really commit - hence the `writes_committed` marker - and the
`clean_slate` fixture purges before and after and then asserts nothing was left behind.

Determinism
-----------
No `time.sleep` anywhere. Test 1 synchronises two threads on a `threading.Barrier` so both are
poised to run the UPDATE at the same moment, and asserts an outcome that holds under *every*
interleaving. Test 2 removes threads entirely and sequences two sessions by hand, which is what
actually proves the blocking path. Every wait has a timeout, so a deadlock fails the test
instead of hanging the suite.
"""

from __future__ import annotations

import threading
import uuid

import pytest
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.security import TokenConfig, hash_refresh_token
from app.models.token import RefreshToken, RefreshTokenFamily
from app.models.user import User
from app.schemas.user import UserCreate
from app.services.auth_service import register_user
from app.services.token_service import (
    InvalidRefreshTokenError,
    rotate_refresh_token,
    start_session,
)

# writes_committed: unlike almost every other integration test, these really commit. The marker
# makes that selectable (`-m "not writes_committed"`) and flags it for review; see pyproject.toml.
pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# Deliberately not an address used by the rolled-back tests. These tests really commit, so an
# overlapping address would couple two files together through the database.
EMAIL = "refreshrace@example.com"
PASSWORD = "correct horse battery staple"

# If either of these fires, something is wrong (a deadlock, or a lock we did not expect to wait
# on). Failing on a timeout is the point: a hanging test tells you nothing.
BARRIER_TIMEOUT_S = 10.0
JOIN_TIMEOUT_S = 30.0


def _token_config(secret: str = "k" * 64) -> TokenConfig:
    from pydantic import SecretStr

    return TokenConfig(
        secret_key=SecretStr(secret),
        issuer="api-guard",
        audience="api-guard-api",
        access_token_expire_minutes=15,
        refresh_token_expire_days=7,
    )


@pytest.fixture
def clean_slate(owner_engine: Engine) -> object:
    """Remove this module's rows before and after, and prove none were left behind.

    Deleting the user cascades to their refresh tokens (ON DELETE CASCADE), so one statement
    is enough - and the post-condition asserts both tables, because relying on the cascade
    without checking it is how a leak survives.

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
        assert (
            session.scalar(select(func.count()).select_from(User).where(User.email == EMAIL)) == 0
        ), "concurrency tests left a user behind in the test database"
        orphans = session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(~RefreshToken.user_id.in_(select(User.id)))
        )
        assert orphans == 0, "concurrency tests left orphaned refresh tokens behind"
        orphan_families = session.scalar(
            select(func.count())
            .select_from(RefreshTokenFamily)
            .where(~RefreshTokenFamily.user_id.in_(select(User.id)))
        )
        assert orphan_families == 0, "concurrency tests left orphaned token families behind"


@pytest.fixture
def committed_session(engine: Engine, clean_slate: object) -> tuple[uuid.UUID, str]:
    """A really-committed user with one live refresh token. Returns (user_id, refresh_token)."""
    config = _token_config()
    with Session(engine, autoflush=False, expire_on_commit=False) as session:
        user = register_user(session, UserCreate(email=EMAIL, password=PASSWORD))
        issued = start_session(session, user, config)
        session.commit()
        return user.id, issued.refresh_token


# --------------------------------------------------------------- 1. two threads, one barrier


def _refresh_concurrently(
    engine: Engine,
    barrier: threading.Barrier,
    token: str,
    outcomes: dict[int, str],
    index: int,
) -> None:
    """One competing refresh. Records an outcome string instead of raising.

    An exception raised in a thread would otherwise vanish: pytest only watches the main
    thread, so a thread that died would look like "no outcome" rather than a failure.
    """
    config = _token_config()
    try:
        with Session(engine, autoflush=False, expire_on_commit=False) as session:
            barrier.wait(timeout=BARRIER_TIMEOUT_S)
            rotate_refresh_token(session, token, config)
        outcomes[index] = "rotated"
    except InvalidRefreshTokenError:
        outcomes[index] = "rejected"
    except BaseException as exc:  # noqa: BLE001  (reported as a failure by the assertions below)
        outcomes[index] = f"unexpected {type(exc).__name__}: {exc}"


def test_two_simultaneous_refreshes_of_one_token_yield_exactly_one_success(
    engine: Engine, committed_session: tuple[uuid.UUID, str]
) -> None:
    """The headline assertion, and it holds under every interleaving.

    Whichever transaction's UPDATE matches the row first wins; the other either blocks until
    the winner commits and then matches zero rows, or matches zero rows immediately because the
    winner already committed. There is no ordering in which both succeed - which is precisely
    the claim, and is why this is deterministic rather than lucky.

    Note what the losing caller then does: its failed claim lands in the reuse-detection branch,
    because from the database's point of view it presented an already-consumed token. So the
    family is revoked. That is the documented, accepted cost of reuse detection - a client that
    refreshes twice concurrently with the same token is indistinguishable from a thief, and the
    alternative is a grace window in which a replayed token is honoured. The end state is
    asserted below rather than glossed over.
    """
    _user_id, token = committed_session
    barrier = threading.Barrier(2)
    outcomes: dict[int, str] = {}
    threads = [
        threading.Thread(
            target=_refresh_concurrently,
            args=(engine, barrier, token, outcomes, index),
            # Daemon: a thread that somehow hangs must not keep the test session alive after
            # the join timeout below has already failed the test.
            daemon=True,
        )
        for index in range(2)
    ]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=JOIN_TIMEOUT_S)
        assert not thread.is_alive(), "a refresh thread never finished (deadlock?)"

    results = sorted(outcomes.values())
    assert results == ["rejected", "rotated"], f"expected one of each, got {results}"

    with Session(engine) as session:
        rows = list(session.scalars(select(RefreshToken)))
        # The presented token, plus the one the winner minted. The loser mints nothing.
        assert len(rows) == 2, [(str(r.id), r.revoked_at) for r in rows]
        presented = next(r for r in rows if r.token_hash == hash_refresh_token(token))
        assert presented.revoked_at is not None
        # And the accepted consequence: the loser's failed claim read as reuse, so the whole
        # family - including the winner's brand-new token - is now dead.
        assert all(r.revoked_at is not None for r in rows)


# --------------------------------------------- 2. two sessions, sequenced by hand (the proof)


def test_the_second_update_blocks_until_the_first_commits_then_matches_nothing(
    engine: Engine, committed_session: tuple[uuid.UUID, str]
) -> None:
    """The mechanism itself, with no threads and nothing left to the scheduler.

    Test 1 proves the *outcome* but cannot prove *which* path produced it - if the winner
    happens to commit before the loser even issues its UPDATE, the loser matches zero rows
    immediately and the interesting blocking path is never exercised. Here the interleaving is
    constructed:

    1. session A runs the conditional UPDATE and matches the row, but does **not** commit. It
       now holds a row lock, and the new ``revoked_at`` exists only inside A's transaction;
    2. session B is asserted to still see ``revoked_at IS NULL`` - this is the half that makes a
       read-then-write implementation unsafe: *a pre-check SELECT cannot see the conflict it
       exists to prevent*, because A's write is invisible outside A's transaction;
    3. B runs the same conditional UPDATE. PostgreSQL makes it **wait**: it cannot answer "no
       rows" (A may roll back) and it cannot answer "one row" either. ``lock_timeout`` turns
       that wait into an observable error, which is the evidence that B was blocked rather than
       merely slow;
    4. A commits. B retries, PostgreSQL re-evaluates ``revoked_at IS NULL`` against the new row
       version, and B matches **zero** rows - the loser's result, reached through the lock.

    Step 2 is the whole argument for putting the check and the set in one statement. Step 4 is
    the proof that the predicate is re-evaluated after the wait rather than being answered from
    B's original snapshot, which is what makes a single conditional UPDATE sufficient.
    """
    _user_id, token = committed_session
    token_hash = hash_refresh_token(token)
    claim = text(
        "UPDATE refresh_tokens SET revoked_at = now() "
        "WHERE token_hash = :hash AND revoked_at IS NULL RETURNING id"
    )

    with (
        Session(engine, autoflush=False) as session_a,
        Session(engine, autoflush=False) as session_b,
    ):
        # 1. A claims the token and holds the lock.
        claimed = session_a.execute(claim, {"hash": token_hash}).fetchall()
        assert len(claimed) == 1

        # 2. B still sees the row as live: the time-of-check half of the race.
        live_for_b = session_b.scalar(
            select(RefreshToken.revoked_at).where(RefreshToken.token_hash == token_hash)
        )
        assert live_for_b is None

        # SET LOCAL, not SET, so both settings die with B's transaction and cannot leak back
        # through the connection pool into a later test.
        session_b.execute(text("SET LOCAL lock_timeout = '2s'"))
        session_b.execute(text("SET LOCAL statement_timeout = '10s'"))

        # 3. B blocks on A, then is cancelled by the timeout. A single-row UPDATE on an indexed
        #    column has no other reason to exceed two seconds, so this raising IS the evidence.
        with pytest.raises(OperationalError) as blocked:
            session_b.execute(claim, {"hash": token_hash})
        assert "lock timeout" in str(blocked.value).lower()
        session_b.rollback()

        # 4. A commits; B's retry now matches nothing, because the predicate is re-evaluated
        #    against the committed row version.
        session_a.commit()
        retried = session_b.execute(claim, {"hash": token_hash}).fetchall()
        assert retried == []
        session_b.commit()
