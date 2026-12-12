"""Module C's configuration checks, each driven by a target built to behave a certain way.

Six checks, and the one that reports nothing is as carefully tested as the five that can report
something: `transport` must end as `Not tested` with a reason naming what it could not see, and a
test asserts that reason rather than merely asserting the status.

No socket is opened. `httpx2.MockTransport` answers in-process.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx2
import pytest

from api_guard.config_checks import (
    BODY_PROBE_HARD_MAX,
    CHECK_BODY_CEILING,
    CHECK_CORS_PREFLIGHT,
    CHECK_ERROR_DISCLOSURE,
    CHECK_PAGE_CAPS,
    CHECK_SECURITY_HEADERS,
    CHECK_TRANSPORT,
    EXPECTED_HEADERS,
    FOREIGN_ORIGIN,
    HEADER_SAMPLE,
    check_body_ceiling,
    check_cors_preflight,
    check_error_disclosure,
    check_page_caps,
    check_security_headers,
    check_transport,
    run_config_checks,
)
from api_guard.findings import Status, Subject
from api_guard.http_client import MAX_ALLOWED_RATE, BoundedClient, Budget
from api_guard.probes import SEED_COST_PER_PROBE
from api_guard.target_scope import ScopeEntry


def entry(base_url: str = "http://127.0.0.1:8000") -> ScopeEntry:
    return ScopeEntry(
        base_url=base_url, authorized_by="built-in", purpose="the tool's own tests",
        expires=None, source="built-in",
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def client_with(handler: Callable[[httpx2.Request], httpx2.Response], **kw) -> BoundedClient:
    budget = kw.pop("budget", Budget(max_requests=200, max_requests_per_second=MAX_ALLOWED_RATE))
    clock = FakeClock()
    return BoundedClient(
        entry(), budget, now=clock, sleep=clock.sleep,
        transport=httpx2.MockTransport(handler), **kw,
    )


#: What the reference API really sends, copied from a live response rather than imagined.
GOOD_HEADERS = {
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def hardened(request: httpx2.Request) -> httpx2.Response:
    path = request.url.path
    # Enough of the API for `check_page_caps` to seed a probe; everything else answers 200 or 404
    # with the full header set.
    if path == "/api/v1/auth/register":
        return httpx2.Response(201, json={"id": "1"}, headers=GOOD_HEADERS)
    if path == "/api/v1/auth/login":
        return httpx2.Response(200, json={"access_token": "t"}, headers=GOOD_HEADERS)
    if path in ("/api/v1/workspaces", "/api/v1/notes") and request.method == "POST":
        return httpx2.Response(201, json={"id": "2"}, headers=GOOD_HEADERS)
    status = 404 if "does-not-exist" in path else 200
    return httpx2.Response(status, json={"detail": "x"}, headers=GOOD_HEADERS)


# ------------------------------------------------------------------------- security headers


def test_a_target_sending_every_expected_header_passes() -> None:
    result = check_security_headers(client_with(hardened))
    assert result.status is Status.PASSED
    assert result.requests_spent == len(HEADER_SAMPLE)


@pytest.mark.parametrize("dropped", sorted(EXPECTED_HEADERS))
def test_each_expected_header_is_really_checked_for(dropped: str) -> None:
    """Parametrised over the whole set, so a header cannot be added to `EXPECTED_HEADERS` with
    no code that looks for it - which is how a check list grows items that do nothing."""
    def missing_one(request: httpx2.Request) -> httpx2.Response:
        headers = {k: v for k, v in GOOD_HEADERS.items() if k != dropped}
        return httpx2.Response(200, json={}, headers=headers)

    result = check_security_headers(client_with(missing_one))
    assert result.status is Status.CONFIRMED
    assert all(dropped in finding.title for finding in result.findings)
    assert all(finding.subject is Subject.LIVE_TARGET for finding in result.findings)


def test_the_header_sample_includes_an_error_response() -> None:
    """The reference API's design claim is that EVERY response carries the headers, errors
    included. A sample of only 200s would not test that claim at all."""
    def only_errors_are_bare(request: httpx2.Request) -> httpx2.Response:
        if "does-not-exist" in request.url.path:
            return httpx2.Response(404, json={"detail": "Not found"})
        return httpx2.Response(200, json={}, headers=GOOD_HEADERS)

    result = check_security_headers(client_with(only_errors_are_bare))
    assert result.status is Status.CONFIRMED, (
        "a target that drops the headers only on errors must still be reported"
    )
    assert len(result.findings) == 1
    assert "404" in result.findings[0].title


def test_header_names_are_compared_case_insensitively() -> None:
    def shouty(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={}, headers={k.upper(): v for k, v in GOOD_HEADERS.items()}
        )

    assert check_security_headers(client_with(shouty)).status is Status.PASSED


def test_hsts_is_not_expected_so_a_loopback_target_is_not_reported_for_lacking_it() -> None:
    """HSTS over plain HTTP is meaningless, and this tool may only target loopback. Requiring it
    would mean reporting a finding on every correct run, which trains a reader to ignore the
    check. The same reasoning excludes `x-frame-options`, which CSP's `frame-ancestors`
    supersedes - requiring both would report a finding against a deployment that did the modern
    thing."""
    assert "strict-transport-security" not in EXPECTED_HEADERS
    assert "x-frame-options" not in EXPECTED_HEADERS


def test_the_finding_calls_missing_headers_a_missing_mitigation_not_a_way_in() -> None:
    def bare(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={})

    (finding, *_) = check_security_headers(client_with(bare)).findings
    assert "defences in depth" in finding.does_not_establish
    assert "missing mitigation rather than a way in" in finding.does_not_establish


# -------------------------------------------------------------------------------- CORS


def test_an_origin_echo_is_confirmed() -> None:
    def echoes(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers={
            "access-control-allow-origin": request.headers.get("origin", ""),
            "access-control-allow-credentials": "true",
        })

    result = check_cors_preflight(client_with(echoes))
    assert result.status is Status.CONFIRMED
    assert "echoed the origin back" in result.findings[0].title


def test_a_target_that_ignores_the_foreign_origin_passes() -> None:
    def ignores(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(400)

    assert check_cors_preflight(client_with(ignores)).status is Status.PASSED


def test_a_wildcard_without_credentials_is_passed_rather_than_reported() -> None:
    """`*` with no credentials is a deliberate choice for a public API, not a weakness. Reporting
    it would be reporting a design decision as a finding."""
    def wildcard(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers={"access-control-allow-origin": "*"})

    result = check_cors_preflight(client_with(wildcard))
    assert result.status is Status.PASSED
    assert "not with credentials" in result.description


def test_a_wildcard_with_credentials_is_confirmed() -> None:
    def both(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers={
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        })

    result = check_cors_preflight(client_with(both))
    assert result.status is Status.CONFIRMED
    assert "wildcard" in result.findings[0].title


def test_the_probe_origin_can_never_be_anybodys_approved_origin() -> None:
    assert FOREIGN_ORIGIN.endswith(".invalid")


# --------------------------------------------------------------------- error disclosure


@pytest.mark.parametrize(
    ("leak", "expected"),
    [
        ("Traceback (most recent call last):\n  File \"/app/x.py\"", "a Python traceback"),
        ("/usr/lib/python3.13/site-packages/x.py", "installed environment"),
        ("psycopg.errors.UndefinedColumn", "database driver"),
        ("SELECT notes.id FROM notes", "a SQL statement"),
        ("column users.password_hash does not exist", "stores a credential"),
    ],
)
def test_each_disclosure_marker_is_detected(leak: str, expected: str) -> None:
    def leaks(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(500, json={"detail": leak})

    result = check_error_disclosure(client_with(leaks))
    assert result.status is Status.CONFIRMED
    assert any(expected in finding.title or expected in finding.detail
               for finding in result.findings), result.findings[0].title


def test_a_clean_error_body_passes() -> None:
    def clean(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(404, json={"detail": "Not found", "request_id": "abc123"})

    assert check_error_disclosure(client_with(clean)).status is Status.PASSED


def test_the_finding_admits_it_only_looks_for_a_fixed_list_of_markers() -> None:
    """Without this sentence the check reads as "the error bodies are clean", which it cannot
    support: a body disclosing something not on the list passes it."""
    def leaks(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(500, json={"detail": "Traceback (most recent call last):"})

    (finding, *_) = check_error_disclosure(client_with(leaks)).findings
    assert "fixed list of markers" in finding.does_not_establish
    assert "reconnaissance" in finding.does_not_establish


# ------------------------------------------------------------------------------ page caps

def seeding(list_response: Callable[[httpx2.Request], httpx2.Response]):
    """A target that lets a probe be seeded, then answers the list request as given.

    `check_page_caps` needs a token - against the reference API an anonymous list request is a
    401, so the first version of the check reported `Not tested` on every run. These tests
    therefore have to let it register, log in and create a workspace before the question under
    test is even asked.
    """
    def handler(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/api/v1/auth/register":
            return httpx2.Response(201, json={"id": "11111111-1111-1111-1111-111111111111"})
        if path == "/api/v1/auth/login":
            return httpx2.Response(200, json={"access_token": "t", "token_type": "bearer"})
        if path == "/api/v1/workspaces":
            return httpx2.Response(201, json={"id": "22222222-2222-2222-2222-222222222222"})
        if path == "/api/v1/notes" and request.method == "POST":
            return httpx2.Response(201, json={"id": "33333333-3333-3333-3333-333333333333"})
        return list_response(request)

    return handler




def test_an_unenforced_page_cap_is_confirmed() -> None:
    def ignores_the_limit(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": [{"id": n} for n in range(500)]})

    result = check_page_caps(client_with(seeding(ignores_the_limit)))
    assert result.status is Status.CONFIRMED
    assert "returned 500 items" in result.findings[0].title
    assert result.requests_spent == SEED_COST_PER_PROBE + 1


def test_a_validation_refusal_passes() -> None:
    def refuses(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(422, json={"detail": [{"type": "less_than_equal"}]})

    assert check_page_caps(client_with(seeding(refuses))).status is Status.PASSED


def test_a_target_that_will_not_issue_a_token_is_not_tested() -> None:
    """Without a token the question cannot be asked at all, so the honest status is Not tested.

    This replaces a test that asserted the same status for a 401 on the list request - which was
    the symptom of the check being unauthenticated, not a property worth keeping.
    """
    def refuses_to_register(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(403, json={"detail": "registration is closed"})

    result = check_page_caps(client_with(refuses_to_register))
    assert result.status is Status.NOT_TESTED
    assert "no token could be obtained" in (result.not_tested_because or "")
    assert result.findings == []


def test_a_401_on_the_list_request_is_not_tested_rather_than_passed() -> None:
    """A token was obtained and the list request was still refused: nothing was established
    about the cap, and a green line there would be a green line for having learned nothing."""
    def unauthenticated(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(401, json={"detail": "Could not validate credentials"})

    result = check_page_caps(client_with(seeding(unauthenticated)))
    assert result.status is Status.NOT_TESTED
    assert "rather than a validation refusal or a page" in (result.not_tested_because or "")


def test_the_page_cap_request_is_scoped_to_the_probes_own_workspace() -> None:
    """The reference API requires `workspace_id` on the list endpoint, so a request without one
    is a 422 about the missing parameter rather than about the limit - which would make the check
    pass for entirely the wrong reason."""
    seen: list[str] = []

    def record(request: httpx2.Request) -> httpx2.Response:
        seen.append(str(request.url))
        return httpx2.Response(422, json={"detail": []})

    check_page_caps(client_with(seeding(record)))
    assert seen, "the list request was never made"
    assert "workspace_id=22222222-2222-2222-2222-222222222222" in seen[0]
    assert "limit=10000" in seen[0]


def test_an_oversized_limit_that_does_not_widen_the_page_passes() -> None:
    def clamps(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": [{"id": n} for n in range(20)]})

    result = check_page_caps(client_with(seeding(clamps)))
    assert result.status is Status.PASSED
    assert "did not widen the page" in result.description


# --------------------------------------------------------------------------- body ceiling


def test_a_413_passes_and_costs_exactly_one_request() -> None:
    sent: list[int] = []

    def refuses(request: httpx2.Request) -> httpx2.Response:
        sent.append(len(request.content))
        return httpx2.Response(413, json={"detail": "Request body too large"})

    result = check_body_ceiling(client_with(refuses))
    assert result.status is Status.PASSED
    assert result.requests_spent == 1
    assert len(sent) == 1, "this check must send exactly one large body, never a series"


def test_a_target_with_no_ceiling_is_confirmed() -> None:
    def accepts(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(401, json={"detail": "Could not validate credentials"})

    result = check_body_ceiling(client_with(accepts))
    assert result.status is Status.CONFIRMED
    assert "was not refused" in result.findings[0].title
    assert "one request was sent" in result.findings[0].does_not_establish


def test_a_422_is_a_weaker_pass_and_says_so() -> None:
    """Field validation refused it, which means the body was read and parsed first - the work was
    done before anything decided it was unwanted. A refusal, and a weaker one worth naming."""
    def validates(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(422, json={"detail": [{"type": "string_too_long"}]})

    result = check_body_ceiling(client_with(validates))
    assert result.status is Status.PASSED
    assert "rather than 413" in result.description


def test_the_probe_size_is_clamped_so_no_configuration_can_make_this_a_flood() -> None:
    """Sending many large bodies, or one enormous one, is load-flooding - permanently out of
    scope for this project. The bound is in the code, not in a caller's discretion."""
    sizes: list[int] = []

    def measure(request: httpx2.Request) -> httpx2.Response:
        sizes.append(len(request.content))
        return httpx2.Response(413)

    check_body_ceiling(client_with(measure), probe_bytes=500 * 1024 * 1024)
    assert len(sizes) == 1
    assert sizes[0] <= BODY_PROBE_HARD_MAX + 200, sizes


# ------------------------------------------------------------------------------- transport


def test_transport_is_not_tested_on_a_loopback_http_target_and_says_what_it_missed() -> None:
    """The check exists precisely because it reports nothing.

    Omitting it would leave a reader unable to tell a clean section from an absent one, which is
    the failure this project's honesty rules are mostly about. So the reason is asserted, not
    just the status: it has to name HSTS, the redirect and the certificate as things NOT checked.
    """
    result = check_transport(entry("http://127.0.0.1:8000"))
    assert result.status is Status.NOT_TESTED
    reason = result.not_tested_because or ""
    assert "not expected" in reason
    assert "CANNOT be determined" in reason
    assert "Strict-Transport-Security" in reason
    assert "redirects HTTP to HTTPS" in reason
    assert result.requests_spent == 0


def test_transport_is_also_not_tested_on_a_loopback_https_target() -> None:
    result = check_transport(entry("https://localhost:8443"))
    assert result.status is Status.NOT_TESTED
    assert "says nothing about the certificate a deployment would present" in (
        result.not_tested_because or ""
    )


# ------------------------------------------------------------------------------- the runner


def test_the_runner_reports_every_check_including_the_one_that_cannot_run() -> None:
    results = run_config_checks(client_with(hardened), entry())
    names = [result.check for result in results]
    assert names == [
        CHECK_SECURITY_HEADERS, CHECK_CORS_PREFLIGHT, CHECK_ERROR_DISCLOSURE,
        CHECK_PAGE_CAPS, CHECK_BODY_CEILING, CHECK_TRANSPORT,
    ]
    assert results[-1].status is Status.NOT_TESTED


def test_the_runner_can_select_one_check() -> None:
    results = run_config_checks(
        client_with(hardened), entry(), only=(CHECK_SECURITY_HEADERS,)
    )
    assert [result.check for result in results] == [CHECK_SECURITY_HEADERS]


def test_a_dead_target_mid_run_ends_cleanly_with_the_rest_not_tested() -> None:
    """A target that stops answering is not a finding about the target's security. The checks
    that did run keep their results; the rest say why they did not."""
    calls = {"n": 0}

    def dies(request: httpx2.Request) -> httpx2.Response:
        calls["n"] += 1
        if calls["n"] > len(HEADER_SAMPLE):
            raise httpx2.ConnectError("connection refused")
        return httpx2.Response(200, json={}, headers=GOOD_HEADERS)

    results = run_config_checks(client_with(dies), entry())
    by_name = {result.check: result for result in results}
    assert by_name[CHECK_SECURITY_HEADERS].status is Status.PASSED
    assert by_name[CHECK_CORS_PREFLIGHT].status is Status.NOT_TESTED
    assert "stopped answering" in (by_name[CHECK_CORS_PREFLIGHT].not_tested_because or "")
    assert by_name[CHECK_BODY_CEILING].status is Status.NOT_TESTED
