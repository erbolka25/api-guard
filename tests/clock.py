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

    **It starts at the real current time**, not at a convenient epoch. Tokens are stamped from
    the wall clock and verified against it, so a clock parked in 1970 would put this clock's
    world and the token's world days apart for no reason; starting from now keeps every
    assertion about the gate and nothing about expiry.

    **What it does and does not move.** Advancing it ages the *session* - the gate compares
    ``refresh_token_families.auth_time`` against this value - and leaves the *tokens* untouched,
    which is exactly the state a freshness test needs: a credential that is beyond reproach and
    a password proof that is too old. An earlier version of this threaded the same instant into
    token minting and the suite rejected it on the first run: an ``iat`` in the future is an
    ``ImmatureSignatureError`` from PyJWT, so the tests were failing on token validity while
    claiming to measure freshness. The two clocks are one reading in production and are kept
    apart here on purpose.
    """

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now or datetime.now(tz=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, *, minutes: float = 0, seconds: float = 0) -> None:
        self.now += timedelta(minutes=minutes, seconds=seconds)
