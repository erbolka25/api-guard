"""The bounded client: the budget, the rate cap, the timeout, and the refusal to follow a 3xx.

**No test in this file opens a socket.** Every request goes through `httpx2.MockTransport`, which
answers in-process from a handler the test writes. That is not only speed: the point of these
tests is what the *client* does with a response, and a real server would make each one depend on
something else being up.

The clock and the sleep are injected, so the 5-per-second cap is asserted in milliseconds. A test
that proved a rate limit by taking two seconds is a test somebody eventually marks skip.
"""

from __future__ import annotations

import httpx2
import pytest

from api_guard.http_client import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_REQUESTS_PER_SECOND,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_ALLOWED_RATE,
    MAX_ALLOWED_REQUESTS,
    BoundedClient,
    Budget,
    BudgetExhausted,
    ServiceUnavailable,
)
from api_guard.target_scope import built_in_entry
from tests.clock import FakeClock

ENTRY = built_in_entry("http://127.0.0.1:8000")


class SleepRecorder:
    """Records what it was asked to sleep for, and advances the clock as a real sleep would.

    Advancing matters: a recorder that only recorded would leave the clock frozen, so the next
    request would compute the same shortfall and the test would pass while the limiter looped.
    """

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        self.clock.advance(seconds)


def client_with(handler, *, budget: Budget | None = None, clock: FakeClock | None = None):
    clock = clock or FakeClock(now=0.0)
    sleeper = SleepRecorder(clock)
    client = BoundedClient(
        ENTRY,
        budget,
        now=clock,
        sleep=sleeper,
        transport=httpx2.MockTransport(handler),
    )
    return client, clock, sleeper


def ok(request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json={"status": "ok"})


# ----------------------------------------------------------------------------- the budget


def test_the_defaults_are_small_and_named() -> None:
    """Asserted by value, because these four numbers are the difference between a handful of
    probes and a scan, and a silent change to one of them changes what this tool is."""
    assert DEFAULT_MAX_REQUESTS == 300
    assert DEFAULT_MAX_REQUESTS_PER_SECOND == 5.0
    assert DEFAULT_TIMEOUT_SECONDS == 5.0
    assert MAX_ALLOWED_REQUESTS == 2000
    assert MAX_ALLOWED_RATE == 20.0


def test_the_budget_stops_the_run_at_the_limit() -> None:
    client, _, _ = client_with(ok, budget=Budget(max_requests=3))
    with client:
        for _ in range(3):
            assert client.request("GET", "/api/v1/health").status_code == 200
        with pytest.raises(BudgetExhausted, match="budget of 3 requests is spent"):
            client.request("GET", "/api/v1/health")
    assert client.requests_made == 3
    assert client.requests_remaining == 0


def test_a_refused_request_does_not_consume_more_of_the_budget() -> None:
    """The counter is the record the report prints. One over-budget attempt must not read as
    one more request made, or `requests_made` stops being a count of what was sent."""
    client, _, _ = client_with(ok, budget=Budget(max_requests=1))
    with client:
        client.request("GET", "/api/v1/health")
        for _ in range(3):
            with pytest.raises(BudgetExhausted):
                client.request("GET", "/api/v1/health")
    assert client.requests_made == 1


def test_has_budget_for_lets_a_check_skip_a_whole_scenario() -> None:
    """A scenario that spent two of its four requests and then ran out would report a partial
    result, and half an authorization check - the status without the side-effect read - is
    exactly the half that can be true while the data has been modified."""
    client, _, _ = client_with(ok, budget=Budget(max_requests=4))
    with client:
        assert client.has_budget_for(4) is True
        assert client.has_budget_for(5) is False
        client.request("GET", "/api/v1/health")
        assert client.has_budget_for(4) is False
        assert client.has_budget_for(3) is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_requests": 0},
        {"max_requests": -1},
        {"max_requests": MAX_ALLOWED_REQUESTS + 1},
        {"max_requests_per_second": 0},
        {"max_requests_per_second": -1.0},
        {"max_requests_per_second": MAX_ALLOWED_RATE + 0.1},
        {"timeout_seconds": 0},
        {"timeout_seconds": 61},
    ],
)
def test_a_budget_outside_the_hard_ceilings_is_refused(kwargs: dict[str, float]) -> None:
    """The flags exist to make a run SMALLER. A budget that can be raised without limit is not
    a budget, it is a default."""
    with pytest.raises(ValueError, match="must be|must be above|must be in"):
        Budget(**kwargs)  # type: ignore[arg-type]


def test_the_budget_describes_itself_for_the_report_header() -> None:
    assert Budget(max_requests=10, max_requests_per_second=2.0, timeout_seconds=3.0).describe() == (
        "at most 10 requests, at most 2/second, 3s per request"
    )


# ------------------------------------------------------------------------------ the rate cap


def test_the_first_request_does_not_wait() -> None:
    client, clock, sleeper = client_with(ok)
    with client:
        client.request("GET", "/api/v1/health")
    assert sleeper.calls == []
    assert clock.now == 0.0


def test_consecutive_requests_are_spaced_by_the_rate_cap() -> None:
    """5 per second means a fifth of a second between requests, asserted with a fake clock in
    microseconds rather than proved by taking a second."""
    client, clock, sleeper = client_with(ok, budget=Budget(max_requests_per_second=5.0))
    with client:
        for _ in range(4):
            client.request("GET", "/api/v1/health")
    assert sleeper.calls == pytest.approx([0.2, 0.2, 0.2])
    assert clock.now == pytest.approx(0.6)
    assert client.slept_seconds == pytest.approx(0.6)


def test_a_slow_target_pays_no_rate_delay() -> None:
    """The cap is a MINIMUM interval, not a fixed delay: if the target took longer than the
    interval to answer, the next request goes immediately. A tool that slept anyway would be
    serialising twice over and the report's wait time would be fiction."""
    clock = FakeClock(now=0.0)

    def slow(request: httpx2.Request) -> httpx2.Response:
        clock.advance(1.0)
        return httpx2.Response(200)

    client, _, sleeper = client_with(slow, clock=clock)
    with client:
        client.request("GET", "/api/v1/health")
        client.request("GET", "/api/v1/health")
    assert sleeper.calls == []
    assert client.slept_seconds == 0.0


def test_the_rate_cap_interval_follows_the_configured_rate() -> None:
    client, _, sleeper = client_with(ok, budget=Budget(max_requests_per_second=2.0))
    with client:
        client.request("GET", "/api/v1/health")
        client.request("GET", "/api/v1/health")
    assert sleeper.calls == pytest.approx([0.5])


# ------------------------------------------------------------------------------- redirects


def test_a_redirect_is_returned_and_never_followed() -> None:
    """Following one would let the TARGET choose the next target, which is the scope control
    handing its decision to the thing it is checking."""
    seen: list[str] = []

    def redirecting(request: httpx2.Request) -> httpx2.Response:
        seen.append(str(request.url))
        return httpx2.Response(302, headers={"Location": "http://evil.example/next"})

    client, _, _ = client_with(redirecting)
    with client:
        response = client.request("GET", "/api/v1/notes")
    assert response.status_code == 302
    assert response.headers["Location"] == "http://evil.example/next"
    assert seen == ["http://127.0.0.1:8000/api/v1/notes"], "the client followed the redirect"


def test_follow_redirects_is_off_on_the_underlying_client() -> None:
    """The mechanism, asserted separately from the behaviour. The test above would also pass if
    `MockTransport` happened not to re-enter, so the flag itself is checked."""
    client, _, _ = client_with(ok)
    with client:
        assert client._client.follow_redirects is False


@pytest.mark.parametrize(
    "path",
    [
        "http://evil.example/next",
        "https://127.0.0.1:8000/api/v1/health",
        "//evil.example/next",
    ],
)
def test_a_check_cannot_pass_an_absolute_url_as_a_path(path: str) -> None:
    """Accepting a URL here would let a check reach a host the scope control never saw - which
    is the same hole as following a redirect, opened from the inside."""
    client, _, _ = client_with(ok)
    with client, pytest.raises(ValueError, match="absolute URL"):
        client.request("GET", path)


def test_a_path_must_start_with_a_slash() -> None:
    client, _, _ = client_with(ok)
    with client, pytest.raises(ValueError, match="must start with"):
        client.request("GET", "api/v1/health")


def test_a_refused_path_consumes_no_budget() -> None:
    client, _, _ = client_with(ok, budget=Budget(max_requests=1))
    with client:
        with pytest.raises(ValueError):
            client.request("GET", "http://evil.example/")
        assert client.requests_made == 0
        assert client.request("GET", "/api/v1/health").status_code == 200


# -------------------------------------------------------------- the target does not answer


def test_a_refused_connection_becomes_service_unavailable() -> None:
    """Nothing listening on 127.0.0.1:8000 is a fact about the operator's machine. Reporting it
    as a weakness in an API that was never reached would be inventing a finding."""

    def refused(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("[Errno 111] Connection refused", request=request)

    client, _, _ = client_with(refused)
    with client, pytest.raises(ServiceUnavailable, match="ConnectError"):
        client.request("GET", "/api/v1/health")


def test_a_timeout_becomes_service_unavailable_and_names_the_timeout() -> None:
    def hangs(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("timed out", request=request)

    client, _, _ = client_with(hangs, budget=Budget(timeout_seconds=5.0))
    with client, pytest.raises(ServiceUnavailable, match="did not answer within 5s"):
        client.request("GET", "/api/v1/health")


def test_a_bug_in_this_tool_is_not_relabelled_as_the_targets_fault() -> None:
    """The `except` clauses name transport errors and deliberately not `Exception`. A
    `TypeError` in a check must surface as a bug here, not as 'the target did not answer'."""

    def broken(request: httpx2.Request) -> httpx2.Response:
        raise TypeError("a bug in the tool, not in the target")

    client, _, _ = client_with(broken)
    with client, pytest.raises(TypeError, match="a bug in the tool"):
        client.request("GET", "/api/v1/health")


# ------------------------------------------------------------------------------ plumbing


def test_the_timeout_reaches_the_underlying_client() -> None:
    client, _, _ = client_with(ok, budget=Budget(timeout_seconds=1.5))
    with client:
        assert client._client.timeout.connect == 1.5
        assert client._client.timeout.read == 1.5


def test_the_method_is_upper_cased_and_the_path_is_joined_to_the_base_url() -> None:
    seen: list[tuple[str, str]] = []

    def record(request: httpx2.Request) -> httpx2.Response:
        seen.append((request.method, str(request.url)))
        return httpx2.Response(200)

    client, _, _ = client_with(record)
    with client:
        client.request("get", "/api/v1/health")
        client.request("delete", "/api/v1/notes/1")
    assert seen == [
        ("GET", "http://127.0.0.1:8000/api/v1/health"),
        ("DELETE", "http://127.0.0.1:8000/api/v1/notes/1"),
    ]


def test_headers_and_a_json_body_are_passed_through() -> None:
    seen: list[httpx2.Request] = []

    def record(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(201)

    client, _, _ = client_with(record)
    with client:
        client.request(
            "POST", "/api/v1/notes", headers={"X-Probe": "api-guard"}, json={"title": "t"}
        )
    assert seen[0].headers["X-Probe"] == "api-guard"
    assert seen[0].read() == b'{"title":"t"}'


def test_the_client_is_closed_by_the_context_manager() -> None:
    client, _, _ = client_with(ok)
    with client:
        pass
    assert client._client.is_closed is True


def test_the_client_carries_the_scope_entry_that_authorised_it() -> None:
    """The constructor takes a resolved `ScopeEntry`, not a URL string: there is no way to build
    one for a target the scope control never saw, so "I forgot to call it" is not available."""
    client, _, _ = client_with(ok)
    with client:
        assert client.entry is ENTRY
        assert client.entry.base_url == "http://127.0.0.1:8000"
