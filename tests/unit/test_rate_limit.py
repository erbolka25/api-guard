"""Unit tests for the sliding-window limiter.

No sleeping anywhere in this file. The clock is injected (``app.core.rate_limit.Clock``), so
crossing a window boundary is an assignment. A test that slept for the window would either take
a real minute or force the window down to a value nobody would deploy - and in the second case
the thing under test stops being the thing that ships.
"""

from __future__ import annotations

import threading

import pytest

from app.core.rate_limit import (
    DEFAULT_MAX_ENTRIES,
    Decision,
    InMemoryRateLimiter,
    Rule,
    email_key,
    ip_key,
)


class FakeClock:
    """A monotonic clock under the test's control."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


RULE = Rule(limit=5, window_seconds=60)
KEY = "login:ip:198.51.100.7"


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def limiter(clock: FakeClock) -> InMemoryRateLimiter:
    return InMemoryRateLimiter(clock=clock)


# ------------------------------------------------------------------ the basic contract


def test_exactly_the_limit_is_allowed_and_the_next_one_is_not(
    limiter: InMemoryRateLimiter,
) -> None:
    for attempt in range(RULE.limit):
        assert limiter.hit(KEY, RULE).allowed, f"attempt {attempt + 1} should be allowed"

    refused = limiter.hit(KEY, RULE)
    assert refused.allowed is False
    assert refused.retry_after_seconds > 0


def test_retry_after_counts_down_to_when_the_oldest_attempt_rolls_off(
    limiter: InMemoryRateLimiter, clock: FakeClock
) -> None:
    """The window frees up when its *oldest* attempt leaves, not a whole window later.

    Getting this wrong by returning ``window_seconds`` flat is the common bug: it tells a
    client to wait 60 seconds when the truthful answer is 11, which trains clients to ignore
    the header.
    """
    for _ in range(RULE.limit):
        limiter.hit(KEY, RULE)

    clock.advance(49)
    assert limiter.check(KEY, RULE).retry_after_seconds == 11


def test_retry_after_is_never_zero(limiter: InMemoryRateLimiter, clock: FakeClock) -> None:
    """A Retry-After of 0 invites an immediate retry that is certain to be refused."""
    for _ in range(RULE.limit):
        limiter.hit(KEY, RULE)

    clock.advance(59.9)
    assert limiter.check(KEY, RULE).retry_after_seconds == 1


def test_the_window_rolling_off_restores_the_allowance(
    limiter: InMemoryRateLimiter, clock: FakeClock
) -> None:
    for _ in range(RULE.limit):
        limiter.hit(KEY, RULE)
    assert limiter.hit(KEY, RULE).allowed is False

    clock.advance(RULE.window_seconds + 1)
    assert limiter.hit(KEY, RULE).allowed is True


def test_the_window_slides_rather_than_resetting_in_one_step(
    limiter: InMemoryRateLimiter, clock: FakeClock
) -> None:
    """The property a fixed-window counter does **not** have.

    Five attempts at t=0..4. A fixed window anchored at t=0 would reset wholesale at t=60 and
    permit five more immediately - 10 attempts in 61 seconds against a limit of 5 per 60. A
    sliding window releases the allowance one attempt at a time, so just past t=60 exactly one
    slot has opened, and the sixth attempt of that burst is still refused.
    """
    for _ in range(RULE.limit):
        limiter.hit(KEY, RULE)
        clock.advance(1)

    # t=5. Nothing has rolled off yet.
    assert limiter.hit(KEY, RULE).allowed is False

    # t=60.5: only the attempt made at t=0 has left the window.
    clock.advance(55.5)
    assert limiter.hit(KEY, RULE).allowed is True
    assert limiter.hit(KEY, RULE).allowed is False, "a fixed window would allow a second here"


def test_separate_keys_do_not_share_an_allowance(limiter: InMemoryRateLimiter) -> None:
    for _ in range(RULE.limit):
        limiter.hit("login:ip:198.51.100.7", RULE)

    assert limiter.hit("login:ip:198.51.100.7", RULE).allowed is False
    assert limiter.hit("login:ip:203.0.113.9", RULE).allowed is True


# ------------------------------------------------------- check / record / hit are distinct


def test_check_does_not_consume_the_allowance(limiter: InMemoryRateLimiter) -> None:
    """``check`` is what the per-email rule calls *before* it knows the login's outcome.

    If it consumed, a user logging in successfully would be counted as a failed attempt against
    their own account, and the per-email rule would throttle exactly the people it exists to
    protect.
    """
    for _ in range(50):
        assert limiter.check(KEY, RULE) == Decision(allowed=True)

    for _ in range(RULE.limit):
        assert limiter.hit(KEY, RULE).allowed is True


def test_record_consumes_without_refusing(limiter: InMemoryRateLimiter) -> None:
    """``record`` is called after a failure is known. It never raises and never refuses."""
    for _ in range(RULE.limit * 3):
        assert limiter.record(KEY, RULE) is None

    assert limiter.check(KEY, RULE).allowed is False


def test_a_refused_hit_is_not_counted(limiter: InMemoryRateLimiter, clock: FakeClock) -> None:
    """No penalty box: refusing does not push the window further out.

    This is the accepted behavioural cost of the sliding log (module docstring). It is asserted
    rather than left implicit, because the alternative - extending on every refusal - would let
    anyone who knows a victim's email keep that victim's counter permanently saturated.
    """
    for _ in range(RULE.limit):
        limiter.hit(KEY, RULE)
    for _ in range(100):
        limiter.hit(KEY, RULE)

    clock.advance(RULE.window_seconds + 1)
    assert limiter.hit(KEY, RULE).allowed is True


# ------------------------------------------------------------------ memory bounds


def test_one_key_never_holds_more_than_limit_timestamps(limiter: InMemoryRateLimiter) -> None:
    """A single key's memory is bounded by the rule, not by the length of the flood."""
    for _ in range(10_000):
        limiter.hit(KEY, RULE)

    entry = limiter._entries[KEY]  # noqa: SLF001 - asserting an internal memory bound
    assert len(entry.hits) == RULE.limit


def test_the_number_of_tracked_keys_is_capped(clock: FakeClock) -> None:
    """The attack this bound exists for: a caller cycling through distinct addresses.

    Without a cap, the structure that exists to prevent resource exhaustion becomes the
    cheapest way to exhaust the process's memory (T4.3).
    """
    limiter = InMemoryRateLimiter(clock=clock, max_entries=100)

    for n in range(50_000):
        limiter.hit(email_key("login", f"victim{n}@example.com"), RULE)

    assert limiter.entry_count() <= 100


def test_expired_entries_are_swept_rather_than_evicting_live_ones(clock: FakeClock) -> None:
    """In ordinary traffic the sweep is the only step that runs, so nothing live is discarded."""
    limiter = InMemoryRateLimiter(clock=clock, max_entries=10)

    for n in range(10):
        limiter.hit(f"login:ip:10.0.0.{n}", RULE)
    assert limiter.entry_count() == 10

    # Every window has rolled off, so every entry is dead weight.
    clock.advance(RULE.window_seconds + 1)
    limiter.hit("login:ip:10.0.0.99", RULE)

    assert limiter.entry_count() == 1


def test_the_hottest_key_survives_a_flood_of_distinct_keys(clock: FakeClock) -> None:
    """Why eviction is LRU, and the reason the per-IP rule survives a key-flood.

    Eviction really is an attack on the limiter: flood enough distinct emails and some
    counter gets discarded. What makes it survivable is that the attacker's **own** per-IP key
    is touched on every request they send, so it is always the most recently used key in the
    table - the last thing eviction reaches. They would have to evict their own counter to
    clear it.

    Simulated here: an attacker's IP hits once per flooded email, and is still throttled at the
    end.
    """
    limiter = InMemoryRateLimiter(clock=clock, max_entries=50)
    attacker = ip_key("login", "198.51.100.7")

    for n in range(5_000):
        limiter.hit(attacker, RULE)
        limiter.record(email_key("login", f"victim{n}@example.com"), RULE)

    assert limiter.check(attacker, RULE).allowed is False, (
        "the attacker's own key must not be evictable by their own flood"
    )


# ------------------------------------------------------------------ keys


def test_the_same_address_in_a_different_case_shares_one_bucket() -> None:
    """What actually stops ``normalize_email`` and the limiter's keyspace from drifting apart.

    If a caller forgot to normalise, every capitalisation of one address would get its own
    allowance - a trivially free multiplier on the per-email limit. A comment would not catch
    that; this does.
    """
    from app.models.user import normalize_email

    assert email_key("login", normalize_email("  Erbol@Example.COM ")) == email_key(
        "login", "erbol@example.com"
    )


def test_a_key_does_not_contain_the_plaintext_address() -> None:
    """Data minimisation: the keyspace must not be a readable directory of attempted addresses.

    Not a secrecy claim - the digest is unkeyed and email addresses are guessable, so anyone
    who can read the keys can confirm a specific address by hashing it. What it removes is the
    bulk-readable list sitting in process memory, a heap dump or a core file.
    """
    key = email_key("login", "erbol@example.com")
    assert "erbol" not in key
    assert "example.com" not in key


def test_the_same_identity_on_different_endpoints_does_not_share_a_bucket() -> None:
    """Otherwise the effective limit on each endpoint would depend on traffic to the other."""
    assert ip_key("login", "198.51.100.7") != ip_key("register", "198.51.100.7")
    assert email_key("login", "e@example.com") != email_key("register", "e@example.com")


# ------------------------------------------------------------------ configuration guards


@pytest.mark.parametrize(("limit", "window"), [(0, 60), (-1, 60), (5, 0), (5, -1)])
def test_a_nonsensical_rule_is_refused_at_construction(limit: int, window: int) -> None:
    """A limit of 0 is an outage dressed as a control; a window of 0 permits everything.

    Both are configuration mistakes, and both must fail at construction rather than at the
    first request - where the first would look like an outage and the second like nothing.
    """
    with pytest.raises(ValueError, match="limit >= 1"):
        Rule(limit=limit, window_seconds=window)


def test_a_limiter_with_no_room_is_refused() -> None:
    with pytest.raises(ValueError, match="max_entries"):
        InMemoryRateLimiter(max_entries=0)


def test_the_default_cap_is_finite() -> None:
    assert 0 < DEFAULT_MAX_ENTRIES < 10_000_000


# ------------------------------------------------------------------ concurrency


def test_concurrent_hits_on_one_key_allow_exactly_the_limit() -> None:
    """FastAPI runs sync routes in a thread pool, so this object really is shared.

    Without the lock, two threads can both read ``limit - 1`` and both be allowed. That race
    produces a limit which is occasionally off by one under precisely the load an attacker
    generates, and never in a single-threaded test - so it is worth one test with real threads.

    A ``Barrier`` rather than a sleep, and the barrier has a timeout, so a deadlock fails the
    test instead of hanging the suite.
    """
    limiter = InMemoryRateLimiter()
    rule = Rule(limit=10, window_seconds=60)
    contenders = 40
    barrier = threading.Barrier(contenders, timeout=10)
    results: list[bool] = []
    guard = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        allowed = limiter.hit("login:ip:concurrent", rule).allowed
        with guard:
            results.append(allowed)

    threads = [threading.Thread(target=attempt) for _ in range(contenders)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
        assert not thread.is_alive(), "a thread did not finish: suspected deadlock"

    assert sum(results) == rule.limit
    assert len(results) == contenders
