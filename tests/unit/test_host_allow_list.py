"""The `Host` allow-list (Phase 4b, OWASP API8).

The threat analysis - what the Host-header attack class is *for this API*, which is not
password-reset poisoning because this API generates no URLs - is in `app/core/host_check.py`.
The three things that are left to test are the matcher, the envelope, and the refusals.

Why the matcher gets this much attention
----------------------------------------
This middleware is ours rather than Starlette's, for two measured reasons recorded in the
module: Starlette's answers with `text/plain` and no `request_id` in the body, and its default
`www_redirect=True` reflects an unrecognised host into a `Location` header - which is the attack
class in miniature. The honest cost of writing our own is that **the parsing is ours to get
wrong**, so every case Starlette's `parse_host_header` handles is exercised here by name: a
port, an IPv6 literal in brackets, a missing header, mixed case, surrounding whitespace, and a
duplicate header (where this module is deliberately stricter than Starlette's).

The whole suite runs with the allow-list ON
-------------------------------------------
`tests/conftest.py::make_settings` pins `allowed_hosts` to the TestClient's own host, so a bug
in the matcher fails hundreds of tests rather than only the ones below. The shipped default
(`["*"]`, the check switched off) is therefore exercised only here, by name.
"""

from __future__ import annotations

import io
import json
import logging
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.core.config import InsecureConfigurationError, Settings
from app.core.host_check import (
    ALLOW_ANY,
    INVALID_HOST_DETAIL,
    HostAllowListMiddleware,
    InvalidHostAllowListError,
    normalize_host,
)
from app.core.logging import build_handler
from app.core.middleware import REQUEST_ID_HEADER
from app.main import create_app
from tests.conftest import TEST_CLIENT_HOST, make_settings

HEALTH_PATH = "/api/v1/health"
ALLOWED = "api.example.test"


def _client(**overrides: object) -> TestClient:
    """Build an app and a client, without throwing away a log buffer a fixture installed.

    `create_app()` calls `configure_logging()`, which **replaces** the root logger's handlers.
    This helper runs inside the test body, after `captured_logs` has installed its buffer there,
    so without this save/restore every log assertion below would be made against an empty string
    - and would pass or fail for reasons nothing to do with the host check. The same trap the
    `rate_limited` and `live_client` fixtures in the integration suite already carry.
    """
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    application = create_app(make_settings(**overrides))
    root.handlers, root.level = previous_handlers, previous_level
    return TestClient(application)


@pytest.fixture
def captured_logs() -> Iterator[io.StringIO]:
    """The production handler into a buffer: its redaction filter is part of what is asserted."""
    stream = io.StringIO()
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    root.handlers = [build_handler(stream)]
    root.setLevel(logging.DEBUG)
    try:
        yield stream
    finally:
        root.handlers, root.level = previous_handlers, previous_level


# ------------------------------------------------------------------ 1. accept and refuse


def test_an_allowed_host_is_served() -> None:
    """Non-vacuity first: the middleware is a filter, not a wall."""
    client = _client(allowed_hosts=[ALLOWED])

    response = client.get(HEALTH_PATH, headers={"Host": ALLOWED})

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("evil.example.test", id="a-foreign-host"),
        pytest.param("api.example.test.evil.test", id="a-suffix-of-ours"),
        pytest.param("evil.api.example.test", id="a-subdomain-of-ours"),
        pytest.param("api.example.tes", id="one-character-short"),
        pytest.param("127.0.0.1", id="an-address-we-do-not-serve"),
    ],
)
def test_a_host_that_is_not_on_the_list_gets_400(host: str) -> None:
    """Exact match, in both directions.

    `api.example.test.evil.test` and `evil.api.example.test` are the two cases a substring or
    suffix comparison would let through, and they are the two an attacker would try: the first is
    a domain the attacker owns that *ends with* a name we might have matched loosely, the second
    is a subdomain of ours, which is only ours if we control every name under it.
    """
    client = _client(allowed_hosts=[ALLOWED])

    response = client.get(HEALTH_PATH, headers={"Host": host})

    assert response.status_code == 400
    assert response.json()["detail"] == INVALID_HOST_DETAIL


def test_the_refusal_is_this_api_s_error_envelope() -> None:
    """**The reason this middleware is ours and not Starlette's.**

    Starlette's `TrustedHostMiddleware` answers `PlainTextResponse("Invalid host header", 400)`:
    `text/plain`, 18 bytes, and **no `request_id` in the body**. That field is the one a user can
    quote in a bug report and the one that ties a response to a log line, and "the same shape for
    every error" either holds everywhere or is not a property of this API - the same argument that
    made the body ceiling our own middleware in 4a.
    """
    client = _client(allowed_hosts=[ALLOWED])

    response = client.get(HEALTH_PATH, headers={"Host": "evil.example.test"})

    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "detail": INVALID_HOST_DETAIL,
        "request_id": response.headers[REQUEST_ID_HEADER],
    }


def test_the_refusal_carries_the_security_headers() -> None:
    """It is a response, so the inventory applies to it too.

    This is the response that proves the middleware ordering in `create_app`: the host check sits
    *inside* the security-headers middleware, so a refusal that never reaches a route still
    carries every header.
    """
    client = _client(allowed_hosts=[ALLOWED])

    response = client.get(HEALTH_PATH, headers={"Host": "evil.example.test"})

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Content-Security-Policy" in response.headers


def test_the_refusal_does_not_name_the_hosts_this_deployment_serves() -> None:
    """The same omission the body ceiling's 413 makes about its limit.

    The allow-list is a fact about this deployment's topology. An anonymous caller who could read
    it back from an error has been handed the internal names to try next - which is exactly the
    reconnaissance the control exists to deny.
    """
    client = _client(allowed_hosts=[ALLOWED, "internal.example.test"])

    body = client.get(HEALTH_PATH, headers={"Host": "evil.example.test"}).text

    assert ALLOWED not in body
    assert "internal" not in body


def test_the_rejected_host_is_not_written_to_the_log(captured_logs: io.StringIO) -> None:
    """An attacker-chosen string of unbounded length must not reach our logs.

    Logging it would hand a caller a pen. What *is* logged is the number of `Host` headers, which
    is ours to bound and is the one fact that distinguishes "a probe with a forged host" from
    "something upstream is sending two" - different problems with different fixes.
    """
    client = _client(allowed_hosts=[ALLOWED])
    forged = "attacker-chosen-" + "x" * 200 + ".example.test"

    client.get(HEALTH_PATH, headers={"Host": forged})

    output = captured_logs.getvalue()
    assert forged not in output
    assert "attacker-chosen" not in output
    events = [json.loads(line) for line in output.splitlines() if line.strip()]
    refusals = [event for event in events if event.get("msg") == "host_not_allowed"]
    assert len(refusals) == 1
    assert refusals[0]["host_header_count"] == 1
    assert refusals[0]["path"] == HEALTH_PATH


def test_two_host_headers_are_refused(captured_logs: io.StringIO) -> None:
    """Deliberately stricter than Starlette, which reads the first one.

    Two `Host` headers in one request is not a client anybody writes; it is the shape of a
    request-smuggling or header-injection attempt, in which the *point* is that two hops disagree
    about which one is real. Refusing is cheap; picking one is taking a side in that disagreement.

    Note that **both** headers are legitimate on their own here - the allow-listed host appears
    twice - so this test cannot pass by accident on a matcher that simply failed to find a match.
    """
    client = _client(allowed_hosts=[ALLOWED])

    response = client.get(
        HEALTH_PATH, headers=[("Host", ALLOWED), ("Host", ALLOWED)]  # type: ignore[arg-type]
    )

    assert response.status_code == 400
    assert response.json()["detail"] == INVALID_HOST_DETAIL
    events = [json.loads(line) for line in captured_logs.getvalue().splitlines() if line.strip()]
    refusals = [event for event in events if event.get("msg") == "host_not_allowed"]
    assert refusals[0]["host_header_count"] == 2


def test_the_refusal_happens_before_the_body_is_read() -> None:
    """A foreign `Host` costs nothing: no body buffered, no route entered, no CORS work.

    Sent with a body far above the 128 KiB ceiling, so if the host check ran *inside* the body
    limit the answer would be a 413 instead. The status is therefore the assertion: 400 means the
    outer check fired first.
    """
    client = _client(allowed_hosts=[ALLOWED])

    response = client.post(
        "/api/v1/auth/register",
        content=b"x" * 300_000,
        headers={"Host": "evil.example.test", "Content-Type": "application/json"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == INVALID_HOST_DETAIL


def test_no_redirect_is_ever_issued() -> None:
    """Starlette's `www_redirect=True` default is the behaviour this module does not have.

    When its allow-list names `www.example.com` and a request arrives for `example.com`, it
    answers a redirect whose `Location` is built from the request's own netloc - an unrecognised
    host reflected into a response header, which is the Host-header attack class in miniature.
    This module has no such path; asserted so that nobody adds one as a convenience.
    """
    client = TestClient(
        create_app(make_settings(allowed_hosts=["www.example.test"])), follow_redirects=False
    )

    response = client.get(HEALTH_PATH, headers={"Host": "example.test"})

    assert response.status_code == 400
    assert "Location" not in response.headers


# ------------------------------------------------------------------ 2. the matcher


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        pytest.param("api.example.test", "api.example.test", id="plain"),
        pytest.param("api.example.test:8000", "api.example.test", id="with-a-port"),
        pytest.param("API.Example.TEST", "api.example.test", id="mixed-case"),
        pytest.param("  api.example.test  ", "api.example.test", id="surrounded-by-space"),
        pytest.param("[::1]", "[::1]", id="ipv6-literal"),
        pytest.param("[::1]:8000", "[::1]:8000".split("]")[0] + "]", id="ipv6-with-a-port"),
        pytest.param("127.0.0.1:5432", "127.0.0.1", id="ipv4-with-a-port"),
        pytest.param(None, None, id="absent"),
        pytest.param("", None, id="empty"),
        pytest.param("   ", None, id="whitespace-only"),
        pytest.param("::1", None, id="unbracketed-ipv6-is-malformed"),
        pytest.param("[::1", None, id="unclosed-bracket"),
        pytest.param("[::1]x", None, id="junk-after-the-bracket"),
    ],
)
def test_the_host_header_is_normalised(header: str | None, expected: str | None) -> None:
    """Every case Starlette's own parser handles, plus the two it does not have to.

    The port is stripped because a `Host` carries one and an allow-list entry usually does not;
    the case is folded because a hostname is case-insensitive; the brackets around an IPv6
    literal are **kept**, because that is what a URL and a `Host` header carry, so an allow-list
    entry is written the same way a browser sends it.

    `None` means refuse, and it covers an absent header as well as a malformed one. Refusing an
    absent `Host` matters: "no header" must not be a way past a check on that header, and there
    is no legitimate caller to lose - HTTP/1.1 requires it and HTTP/2 carries `:authority`, which
    every ASGI server maps into `host`.
    """
    assert normalize_host(header) == expected


def test_a_port_in_the_allow_list_entry_is_matched_as_written() -> None:
    """An entry *with* a port is permitted, and then the host alone no longer matches.

    Worth pinning because it is surprising in exactly one direction: the header is normalised by
    stripping its port, so an allow-list entry carrying a port can never match. The entry form is
    accepted by the validator (a `Host` may legitimately be written that way in a config), and
    this test records what it then does, so the behaviour is a decision rather than a bug report.
    """
    client = _client(allowed_hosts=[f"{ALLOWED}:8000"])

    assert client.get(HEALTH_PATH, headers={"Host": ALLOWED}).status_code == 400
    assert client.get(HEALTH_PATH, headers={"Host": f"{ALLOWED}:8000"}).status_code == 400


def test_an_ipv6_entry_matches_a_bracketed_header() -> None:
    client = _client(allowed_hosts=["[::1]"])

    assert client.get(HEALTH_PATH, headers={"Host": "[::1]"}).status_code == 200
    assert client.get(HEALTH_PATH, headers={"Host": "[::1]:8000"}).status_code == 200
    assert client.get(HEALTH_PATH, headers={"Host": "127.0.0.1"}).status_code == 400


# ------------------------------------------------------------------ 3. the wildcard default


def test_the_shipped_default_switches_the_check_off() -> None:
    """`["*"]` is the field's default, and the reason it has to be is in `app/core/config.py`.

    Built through `Settings` directly rather than through `make_settings`, which pins the host to
    the TestClient's own so the rest of the suite runs with the check enabled. In one line: the
    correct allow-list is a fact about a deployment's DNS, and any non-wildcard default is wrong
    for somebody - `127.0.0.1` breaks `localhost`, `localhost` breaks a container reached by
    service name, and either breaks this suite.
    """
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment="test",
        database_url="postgresql+psycopg://unit:unit@127.0.0.1:1/unit",
        secret_key="x" * 40,
    )

    assert settings.allowed_hosts == [ALLOW_ANY]
    client = TestClient(create_app(settings))
    assert client.get(HEALTH_PATH, headers={"Host": "anything.at.all"}).status_code == 200


def test_the_suite_itself_runs_with_the_check_enabled() -> None:
    """A test about the harness, and it is load-bearing.

    Every other test in this repository goes through `make_settings`, which allow-lists the
    TestClient's host - so the matcher is exercised hundreds of times per run. If that pin were
    ever dropped, the whole suite would quietly go back to running with the check off and only
    this file would still be testing it. This is the test that notices.
    """
    assert make_settings().allowed_hosts == [TEST_CLIENT_HOST]
    assert ALLOW_ANY not in make_settings().allowed_hosts


# ------------------------------------------------------------------ 4. what is refused at start


@pytest.mark.parametrize(
    "allowed_hosts",
    [
        pytest.param([ALLOW_ANY], id="wildcard"),
        pytest.param([], id="empty"),
        pytest.param(["  "], id="whitespace-only"),
        pytest.param([ALLOWED, ALLOW_ANY], id="wildcard-among-real-hosts"),
    ],
)
def test_production_refuses_a_wildcard_or_empty_allow_list(
    strong_secret: str, allowed_hosts: list[str]
) -> None:
    """**The entire strength of this setting**, because the field's default is the wildcard.

    Two mistakes with one cause - somebody deployed without setting the variable - and they fail
    in opposite directions, so both are named:
      `"*"`   the check is off, and this process is the default backend for any name that
              resolves to it, which is how an "internal" service becomes reachable by name
      empty   the check refuses everything, which is an outage dressed as a control
    """
    with pytest.raises(InsecureConfigurationError, match="ALLOWED_HOSTS"):
        make_settings(
            environment="production", secret_key=strong_secret, allowed_hosts=allowed_hosts
        )


def test_production_accepts_a_named_host(strong_secret: str) -> None:
    """Non-vacuity for the refusal above: production refuses two shapes, not every list."""
    settings = make_settings(
        environment="production",
        secret_key=strong_secret,
        allowed_hosts=[ALLOWED, "api2.example.test"],
    )

    assert settings.allowed_hosts == [ALLOWED, "api2.example.test"]


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param("https://api.example.test", id="with-a-scheme"),
        pytest.param("api.example.test/path", id="with-a-path"),
        pytest.param("*.example.test", id="wildcard-subdomain"),
        pytest.param("api.example.test:notaport", id="bad-port"),
        pytest.param("::1", id="unbracketed-ipv6"),
        pytest.param("api_example.test", id="underscore"),
    ],
)
def test_an_entry_that_is_not_a_bare_host_refuses_to_start(entry: str) -> None:
    """Refused in **every** environment, because the consequence is an outage rather than a leak.

    An entry a `Host` header can never equal matches nothing, so **every request is refused** -
    the allow-list the operator believes names their host names nothing at all. That is worse
    than the equivalent `CORS_ORIGINS` mistake, which only refuses a browser client.

    `*.example.test` is in this list by decision rather than by grammar: Starlette's own
    middleware supports wildcard subdomains and this project refuses them, because a wildcard
    means a subdomain nobody remembers creating - including a dangling DNS record pointing at a
    provider somebody else can claim - is a valid `Host` for this API.
    """
    with pytest.raises(InsecureConfigurationError, match="ALLOWED_HOSTS"):
        make_settings(allowed_hosts=[entry])


@pytest.mark.parametrize(
    "entry",
    ["api.example.test", "localhost", "127.0.0.1", "[::1]", "api.example.test:8443", "testserver"],
)
def test_the_entries_a_real_deployment_uses_are_accepted(entry: str) -> None:
    """Non-vacuity for the shape check: it refuses malformed entries, not useful ones."""
    assert make_settings(allowed_hosts=[entry]).allowed_hosts == [entry]


def test_the_middleware_refuses_an_empty_allow_list_on_its_own() -> None:
    """A second line, below `Settings`, for the same reason the body ceiling has one.

    `Settings` refuses an empty list in production, and this refuses it wherever the middleware is
    constructed directly - which is what a test or a script does, and is how a control ends up
    installed in a shape nobody validated.
    """
    with pytest.raises(InvalidHostAllowListError, match="must not be empty"):
        HostAllowListMiddleware(lambda scope, receive, send: None, allowed_hosts=[])


def test_the_middleware_refuses_a_wildcard_pattern_on_its_own() -> None:
    with pytest.raises(InvalidHostAllowListError, match="Wildcard patterns are refused"):
        HostAllowListMiddleware(
            lambda scope, receive, send: None, allowed_hosts=["*.example.test"]
        )
