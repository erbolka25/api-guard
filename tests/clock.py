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


class FakeClock:
    """Returns ``now`` until a test moves it. Never goes backwards unless asked to."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds
