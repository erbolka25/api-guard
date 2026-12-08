"""The bounded cap on concurrent Argon2 work (Phase 4a, OWASP API4 / T4.3).

The gap this closes, in one sentence: the rate limiter bounds requests *per key per window* and
therefore cannot see ten permitted logins arriving in the same millisecond from ten different
source addresses as one event - which it is, because each one really allocates
`ARGON2_MEMORY_KIB`.

**Nothing in this file sleeps.** Every test that needs N threads to be simultaneously inside the
hasher synchronises them on a `threading.Barrier` or a `threading.Event`, so the arrangement is
*waited for* rather than guessed at by a duration. A test that slept would be a test that passes
on a fast machine and flakes on a loaded CI runner, and a flaky security test is a deleted
security test. Every wait carries a timeout, so a deadlock fails the test instead of hanging the
suite.

The slow hasher is a fake because the real one is fast. A genuine Argon2 verify takes ~24 ms,
which is long enough to be a nuisance and far too short to hold a slot open while the main
thread checks what the cap does to the next caller. The fake blocks on an `Event` until released,
which makes "N hashes are in flight" a state the test can assert rather than a race it can lose.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.core import security
from app.core.security import (
    HashingCapacityExceeded,
    hash_password,
    hashing_slot,
    verify_password,
)

#: Any wait longer than this means something is wrong (a deadlock, a slot never released), and
#: failing is the point: a hanging test tells you nothing.
WAIT_TIMEOUT_S = 10.0

PASSWORD = "correct horse battery staple"


class BlockingHasher:
    """A stand-in for ``PasswordHasher`` whose ``hash``/``verify`` block until released.

    It records arrivals so a test can wait for exactly N threads to be inside it. ``arrived`` is
    a counting semaphore rather than an int: the main thread needs to *wait* for the Nth arrival
    without polling, and `Semaphore.acquire` is that wait.
    """

    def __init__(self) -> None:
        self.release = threading.Event()
        self.arrived = threading.Semaphore(0)
        self.in_flight = 0
        self.peak_in_flight = 0
        self.calls: list[str] = []
        self._lock = threading.Lock()

    def _enter(self, what: str) -> None:
        with self._lock:
            self.calls.append(what)
            self.in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
        self.arrived.release()
        assert self.release.wait(timeout=WAIT_TIMEOUT_S), "hasher was never released"
        with self._lock:
            self.in_flight -= 1

    def hash(self, password: str) -> str:
        self._enter("hash")
        return "$argon2id$fake"

    def verify(self, password_hash: str, password: str) -> bool:
        self._enter("verify")
        return True

    def check_needs_rehash(self, password_hash: str) -> bool:
        return False

    def wait_for(self, count: int) -> None:
        """Block until ``count`` threads are inside the hasher. The barrier, not a sleep."""
        for _ in range(count):
            assert self.arrived.acquire(timeout=WAIT_TIMEOUT_S), (
                f"fewer than {count} threads reached the hasher"
            )


@pytest.fixture
def blocking_hasher(monkeypatch: pytest.MonkeyPatch) -> Iterator[BlockingHasher]:
    """Substitute the process-wide hasher, releasing it afterwards whatever the test did.

    The release in the `finally` is load-bearing: a test that failed an assertion while threads
    were parked inside the fake would otherwise leave them there, and the threadpool shutdown at
    the end of the test would block for `WAIT_TIMEOUT_S` per thread.
    """
    hasher = BlockingHasher()
    monkeypatch.setattr(security, "_hasher", hasher)
    try:
        yield hasher
    finally:
        hasher.release.set()


def test_the_cap_admits_exactly_its_number_and_refuses_the_next(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """Three slots, three threads inside the hasher, and the fourth caller is refused.

    The assertion that makes this a test of the *cap* rather than of the fake: `peak_in_flight`
    never exceeds 3. Without the semaphore all four would be inside at once, and the refusal
    below would never happen.
    """
    cap = 3
    hashing_concurrency(cap, 0.0)

    with ThreadPoolExecutor(max_workers=cap) as pool:
        holders = [pool.submit(verify_password, "$argon2id$stored", PASSWORD) for _ in range(cap)]
        blocking_hasher.wait_for(cap)

        # Every slot is now held by a thread parked inside the hasher.
        with pytest.raises(HashingCapacityExceeded):
            verify_password("$argon2id$stored", PASSWORD)

        blocking_hasher.release.set()
        assert all(future.result(timeout=WAIT_TIMEOUT_S) for future in holders)

    assert blocking_hasher.peak_in_flight == cap, (
        f"{blocking_hasher.peak_in_flight} hashes were in flight at once with a cap of {cap}"
    )


def test_a_waiting_caller_is_admitted_as_soon_as_a_slot_is_released(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """The cap makes callers **wait**, and waiting is not the same as refusing.

    This is the half that stops the cap being a throughput ceiling. With a wait ceiling of
    `WAIT_TIMEOUT_S` the second caller blocks while the first holds the only slot, and is served
    the moment it is released - no 503, no error. If this test ever failed while the one above
    passed, the cap would have become "one request at a time, everybody else gets a 503", which
    would 503 an honest burst of logins and be switched off within a week.
    """
    hashing_concurrency(1, WAIT_TIMEOUT_S)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(verify_password, "$argon2id$stored", PASSWORD)
        blocking_hasher.wait_for(1)
        second = pool.submit(verify_password, "$argon2id$stored", PASSWORD)

        blocking_hasher.release.set()
        assert first.result(timeout=WAIT_TIMEOUT_S) is True
        assert second.result(timeout=WAIT_TIMEOUT_S) is True

    assert blocking_hasher.calls == ["verify", "verify"], "the waiting caller was never served"
    assert blocking_hasher.peak_in_flight == 1


def test_hashing_a_new_password_takes_a_slot_too(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """Registration is capped, not only login.

    `hash_password` allocates exactly as much memory as `verify_password` - it is the same Argon2
    invocation with the same parameters - so a cap that covered verification alone would leave
    `POST /auth/register` as an uncapped way to demand the same resource. The rate limiter is
    tighter there (5/hour per IP), which bounds one address and not the total.
    """
    hashing_concurrency(1, 0.0)

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = pool.submit(hash_password, PASSWORD)
        blocking_hasher.wait_for(1)

        with pytest.raises(HashingCapacityExceeded):
            hash_password(PASSWORD)

        blocking_hasher.release.set()
        assert holder.result(timeout=WAIT_TIMEOUT_S) == "$argon2id$fake"


def test_a_capacity_refusal_is_not_reported_as_a_wrong_password(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """``verify_password`` raises rather than returning False, and the distinction is the point.

    `verify_password` documents that it never raises, which is deliberate: a wrong password and a
    corrupt stored hash both collapse to False so that no caller can tell them apart. Capacity is
    different in kind - it is a fact about the process and about no credential at all - and
    returning False for it would report a failed authentication that was never attempted. That
    would write a `login_failed` audit row against an innocent account, spend that account's
    per-email failure allowance, and tell the caller their password was wrong when the server had
    not looked. This test is what stops a future "simplification" from folding the exception into
    the `except` clause two lines below it.
    """
    hashing_concurrency(1, 0.0)

    with hashing_slot():
        with pytest.raises(HashingCapacityExceeded):
            verify_password("$argon2id$stored", PASSWORD)


def test_the_refusal_carries_the_wait_ceiling_and_nothing_else(
    hashing_concurrency: Callable[[int, float], None],
) -> None:
    """``waited_ms`` is the configured ceiling, for the log.

    The one number that distinguishes "refused instantly because the ceiling is zero" from
    "refused after waiting", which is the first thing to check when a deployment starts answering
    503. Asserted because it reaches a log line, and a log field that is silently always 0 is
    worse than no field.
    """
    hashing_concurrency(1, 0.05)
    with hashing_slot():
        with pytest.raises(HashingCapacityExceeded) as caught:
            with hashing_slot():
                pass
    assert caught.value.waited_ms == 50


def test_a_slot_is_released_even_when_the_hasher_raises(
    hashing_concurrency: Callable[[int, float], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A leaked slot would make the cap tighten permanently, one failed hash at a time.

    The worst failure mode this code has: an exception escaping without releasing its permit
    would lower the effective cap by one for the life of the process, so a deployment would
    gradually stop being able to authenticate anybody and the cause would be invisible. The
    `finally` in `hashing_slot` is what prevents it; this is what proves the `finally` is there.
    """

    class ExplodingHasher:
        def verify(self, password_hash: str, password: str) -> bool:
            raise RuntimeError("boom")

    hashing_concurrency(1, 0.0)
    monkeypatch.setattr(security, "_hasher", ExplodingHasher())

    for _ in range(3):
        with pytest.raises(RuntimeError, match="boom"):
            verify_password("$argon2id$stored", PASSWORD)

    # Still exactly one slot available, three failures later.
    with hashing_slot():
        pass


def test_reconfiguring_the_cap_does_not_strand_an_in_flight_hash(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """A hash admitted under the old ceiling releases to the old semaphore.

    `configure_hashing_concurrency` replaces the semaphore object rather than adjusting a count,
    because a `BoundedSemaphore` cannot be shrunk while permits are held. The hazard is the
    mirror image: a holder that released to the *new* object would raise `ValueError` (a release
    without a matching acquire on a bounded semaphore) and the request would 500. `hashing_slot`
    captures the object before acquiring, which is what this asserts.
    """
    hashing_concurrency(2, 0.0)

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = pool.submit(verify_password, "$argon2id$stored", PASSWORD)
        blocking_hasher.wait_for(1)

        # The reconfiguration happens while a hash is in flight.
        hashing_concurrency(1, 0.0)

        blocking_hasher.release.set()
        assert holder.result(timeout=WAIT_TIMEOUT_S) is True, (
            "an in-flight hash failed when the cap was replaced under it"
        )

    # And the new cap is the one in force.
    assert security.current_hashing_concurrency() == (1, 0.0)


def test_the_cap_is_not_vacuous(
    hashing_concurrency: Callable[[int, float], None], blocking_hasher: BlockingHasher
) -> None:
    """**A cap larger than the load refuses nothing.** The probe, run as a test.

    Every test above would pass against a `hashing_slot` that refused on some *other* condition -
    a thread count, a call count, anything incidental. This runs the same arrangement with a cap
    of 4 and four concurrent hashes, and asserts all four are inside the hasher at once and none
    is refused. So the refusals above are caused by the cap being reached, and not by concurrency
    as such.
    """
    cap = 4
    hashing_concurrency(cap, 0.0)

    with ThreadPoolExecutor(max_workers=cap) as pool:
        futures = [
            pool.submit(verify_password, "$argon2id$stored", PASSWORD) for _ in range(cap)
        ]
        blocking_hasher.wait_for(cap)
        assert blocking_hasher.peak_in_flight == cap, "the cap refused work it had room for"
        blocking_hasher.release.set()
        assert all(future.result(timeout=WAIT_TIMEOUT_S) for future in futures)
