"""The only way this tool opens a socket, and the only place the request budget is enforced.

WHY THE BUDGET LIVES HERE AND NOT IN THE CHECKS
-----------------------------------------------
A budget enforced by the caller is a budget enforced by whoever remembered. Each check would hold
its own counter, a new check would hold none, and a loop with an `except` in the wrong place would
hold the counter and spend the requests anyway. Putting it in the client makes the limit a
property of the *pipe*: a check cannot exceed it, because a check cannot send a request except
through this object.

The same argument puts the **rate** here, and the **per-request timeout**, and the refusal to
follow redirects.

WHAT THE THREE BOUNDS ARE FOR
-----------------------------
They are not performance tuning. They are what keeps this a *diagnostic* tool and stops it
becoming the thing `CLAUDE.md` permanently forbids - brute force, spraying, flooding:

  requests per run   300 by default. A fixed, small number of requests is the difference between
                     "a handful of probes per scenario" and a scan. When it runs out the run
                     STOPS and the remaining checks are reported as **Not tested** - never
                     silently skipped, because a check that did not run must not look like a
                     check that passed.
  requests/second    5 by default. Serialised with a real sleep between requests. Against a
                     localhost target this is almost entirely self-restraint rather than
                     protection, and it is kept anyway: a tool whose only safety property is
                     where it points is one edit away from being a load generator.
  timeout            5 s per request. A tool that can hang forever is a tool that gets run with
                     a kill signal and no report.

REDIRECTS ARE NEVER FOLLOWED
----------------------------
`follow_redirects=False`, and the client refuses an absolute URL as a path. Following a redirect
would let the **target** choose the next target, which is the scope control handing its decision
to the thing it is checking. A `3xx` is returned to the check, which reports it with its
`Location` as evidence.

That is also why this module takes a resolved `ScopeEntry` rather than a URL string: there is no
constructor that accepts an unchecked target, so "I forgot to call the scope check" is not a
mistake that is available.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import TracebackType

import httpx2

from api_guard.target_scope import ScopeEntry

#: Defaults, named rather than inline so `scope show` can print them and a test can assert them.
DEFAULT_MAX_REQUESTS = 300
DEFAULT_MAX_REQUESTS_PER_SECOND = 5.0
DEFAULT_TIMEOUT_SECONDS = 5.0

#: Hard ceilings on what `--max-requests` and `--rate` may be set to. The flags exist to make a
#: run *smaller*, which is why the floor is 1 and the ceiling is low: a budget that can be raised
#: without limit is not a budget, it is a default.
MAX_ALLOWED_REQUESTS = 2000
MAX_ALLOWED_RATE = 20.0


class BudgetExhausted(Exception):
    """The run has spent its request allowance. Not an error in the target - a stop condition."""


class ServiceUnavailable(Exception):
    """The target did not answer: refused, timed out, or closed the connection.

    Its own exception, and not a finding: "nothing is listening on 127.0.0.1:8000" is a fact about
    the operator's machine, and reporting it as a weakness in an API that was never reached would
    be inventing a finding.
    """


@dataclass(frozen=True)
class Budget:
    max_requests: int = DEFAULT_MAX_REQUESTS
    max_requests_per_second: float = DEFAULT_MAX_REQUESTS_PER_SECOND
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not 1 <= self.max_requests <= MAX_ALLOWED_REQUESTS:
            raise ValueError(
                f"max_requests must be between 1 and {MAX_ALLOWED_REQUESTS}, not "
                f"{self.max_requests}"
            )
        if not 0 < self.max_requests_per_second <= MAX_ALLOWED_RATE:
            raise ValueError(
                f"the rate must be above 0 and at most {MAX_ALLOWED_RATE} requests/second, not "
                f"{self.max_requests_per_second}"
            )
        if not 0 < self.timeout_seconds <= 60:
            raise ValueError(f"the timeout must be in (0, 60] seconds, not {self.timeout_seconds}")

    @property
    def minimum_interval_seconds(self) -> float:
        return 1.0 / self.max_requests_per_second

    def describe(self) -> str:
        return (
            f"at most {self.max_requests} requests, at most "
            f"{self.max_requests_per_second:g}/second, {self.timeout_seconds:g}s per request"
        )


class BoundedClient:
    """An HTTP client that cannot exceed its budget, its rate, or its scope.

    The clock and the sleep are injected so the rate limiter can be tested **without waiting**.
    A test that proved a 5-per-second cap by taking two seconds would be a test nobody runs, and
    one that proved it by patching `time` globally would prove something about the patch.
    """

    def __init__(
        self,
        entry: ScopeEntry,
        budget: Budget | None = None,
        *,
        now: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        self.entry = entry
        self.budget = budget or Budget()
        self._now = now
        self._sleep = sleep
        self._requests_made = 0
        self._last_request_at: float | None = None
        self._slept_seconds = 0.0
        self._client = httpx2.Client(
            base_url=entry.base_url,
            # The single most important argument in this file. See the module docstring.
            follow_redirects=False,
            timeout=self.budget.timeout_seconds,
            transport=transport,
        )

    # ---------------------------------------------------------------- bookkeeping, for the report

    @property
    def requests_made(self) -> int:
        return self._requests_made

    @property
    def requests_remaining(self) -> int:
        return self.budget.max_requests - self._requests_made

    @property
    def slept_seconds(self) -> float:
        """How long the rate cap held the run up. Printed in the report, so the cost is visible."""
        return self._slept_seconds

    def has_budget_for(self, count: int = 1) -> bool:
        """Asked by a check *before* it starts, so a scenario is skipped whole.

        A scenario that spent two of its four requests and then ran out would report a partial
        result, and a partial result from an authorization check is worse than none: "the status
        was right" without the side-effect read is exactly the half that can be true while the
        data has been modified.
        """
        return self.requests_remaining >= count

    # ---------------------------------------------------------------------------------- requesting

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        json: object | None = None,
        content: bytes | None = None,
    ) -> httpx2.Response:
        if "://" in path or path.startswith("//"):
            raise ValueError(
                f"{path!r} is an absolute URL. A check names a path on the resolved target; "
                "accepting a URL here would let a check reach a host the scope control never saw."
            )
        if not path.startswith("/"):
            raise ValueError(f"{path!r} must start with '/'")

        if self._requests_made >= self.budget.max_requests:
            raise BudgetExhausted(
                f"the run's budget of {self.budget.max_requests} requests is spent; the "
                "remaining checks are reported as Not tested"
            )

        self._wait_for_the_rate_cap()
        self._requests_made += 1
        self._last_request_at = self._now()
        try:
            return self._client.request(
                method.upper(), path, headers=dict(headers or {}), json=json, content=content
            )
        except httpx2.TimeoutException as exc:
            raise ServiceUnavailable(
                f"{method.upper()} {path} did not answer within "
                f"{self.budget.timeout_seconds:g}s"
            ) from exc
        except httpx2.TransportError as exc:
            # ConnectError, ReadError, RemoteProtocolError, ... - every "the target is not
            # answering" case, and deliberately not `Exception`: a bug in this tool must still
            # surface as a bug and not be relabelled as the target's fault.
            raise ServiceUnavailable(
                f"{method.upper()} {path} could not be completed: {type(exc).__name__}: {exc}"
            ) from exc

    def _wait_for_the_rate_cap(self) -> None:
        if self._last_request_at is None:
            return
        elapsed = self._now() - self._last_request_at
        shortfall = self.budget.minimum_interval_seconds - elapsed
        if shortfall > 0:
            self._slept_seconds += shortfall
            self._sleep(shortfall)

    # ------------------------------------------------------------------------------- lifecycle

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> BoundedClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
