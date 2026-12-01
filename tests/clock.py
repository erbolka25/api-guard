"""A monotonic clock the test controls.

Shared by the limiter's unit tests and its integration tests, in one module rather than one
copy each, because the two suites must agree about what "the window has passed" means. Two
copies would be free to drift, and the drift would show up as an integration test that passes
against a boundary the unit tests never exercise.

Why this exists at all: the limiter takes its clock as a parameter (``app.core.rate_limit.Clock``)
so that crossing a window boundary is an assignment rather than a sleep. A suite that slept for
the window would either take real minutes or force the windows down to values nobody would
deploy - and in the second case the thing under test stops being the thing that ships.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta


class FakeClock:
    """Returns ``now`` until a test moves it. Never goes backwards unless asked to."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeNow:
    """A UTC ``datetime`` the test controls, substituted for ``app.api.deps.get_now``.

    A second clock class rather than a reuse of ``FakeClock``: the rate limiter measures
    *elapsed seconds* and wants a monotonic float, while authentication freshness compares a
    stored timestamp against the present instant and wants a real ``datetime``. One class
    serving both would have to convert at every call site, and the conversion is where an
    off-by-a-timezone lives.

    **What it does and does not move.** Advancing it ages the *session* - the gate compares
    ``refresh_token_families.auth_time`` against this value - and leaves the *tokens* untouched,
    which is exactly the state a freshness test needs: a credential that is beyond reproach and
    a password proof that is too old. An earlier version of this threaded the same instant into
    token minting and the suite rejected it on the first run: an ``iat`` in the future is an
    ``ImmatureSignatureError`` from PyJWT, so the tests were failing on token validity while
    claiming to measure freshness. The two clocks are one reading in production and are kept
    apart here on purpose.

    **It starts well BEHIND the wall clock, and that is a non-vacuity measure rather than a
    detail.** The bug these tests exist to catch is a rotation that stamps a new ``auth_time``.
    A buggy rotation would most naturally write ``datetime.now(tz=UTC)`` - the wall clock - and
    with this clock starting *at* the wall clock that write would be invisible: the bug's
    instant and the login's instant would be the same, so advancing this clock would leave the
    session stale either way and every rotation test would pass while the gate was wide open.
    Starting ``OFFSET_BEHIND_WALL_CLOCK`` in the past makes such a write land in this clock's
    *future*, which reads as fresh and fails the rotation tests loudly. A write from this clock
    fails them too. Either way the bug is caught, which is the property the probe in
    DEVELOPMENT_LOG.md verified by introducing it.

    The offset therefore has to exceed the total time any single test advances (the longest
    today advances ~71 minutes), or the clock would catch up with the wall clock and the
    property above would quietly stop holding.
    """

    #: Far enough behind the wall clock to stay behind it for the whole of any one test.
    OFFSET_BEHIND_WALL_CLOCK = timedelta(hours=12)

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or datetime.now(tz=UTC) - self.OFFSET_BEHIND_WALL_CLOCK

    def __call__(self) -> datetime:
        return self.now

    def advance(self, *, minutes: float = 0, seconds: float = 0) -> None:
        self.now += timedelta(minutes=minutes, seconds=seconds)
