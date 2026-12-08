"""The security headers, and the inventory that proves no response type escapes them.

Phase 4b, OWASP API8 / threat T8.4. The reasoning for each header is in
`app/core/headers.py`; this file is about coverage and about non-vacuity.

Why the inventory is the headline test
--------------------------------------
A security header is not a property of a route, it is a property of **every byte this
application sends**. The failure mode worth testing for is therefore not "the header is missing"
- a single assertion on a 200 catches that - it is "the header is missing on the responses
nobody looked at", which in practice means the error paths. Those are written by five different
mechanisms here, and only one of them is a route:

    200  a route function
    401  `http_exception_handler`, from a dependency raising HTTPException
    404  the same handler, from Starlette's router for a path that matches nothing
    409  the same handler, from a route raising HTTPException
    413  `RequestBodySizeLimitMiddleware`, which answers **before the application is entered**
    422  `validation_exception_handler`, before the route function runs
    429  the same HTTPException handler, with a `Retry-After` header of its own
    500  `unhandled_exception_handler`, installed OUTSIDE every middleware (see below)
    503  `hashing_capacity_handler` and `database_error_handler`

The 500 is the one that was really broken, and it was found by probing rather than by reading.
Starlette builds its stack as `ServerErrorMiddleware -> user middleware -> ExceptionMiddleware ->
router`, and a handler registered for `Exception` goes on the **outermost** of those. So a route
that raises propagates *past* `SecurityHeadersMiddleware` - its wrapped `send` is never called -
and the 500 is written by code the middleware never sees. A marker header proved it on
2026-12-08: present on the 200 and the 404, absent on the 500. The fix is that the 500 handler
reads the same `SecurityHeaderPolicy` off `app.state` and adds the headers itself, which is why
`test_every_response_type_carries_the_headers` includes 500 as a case rather than as a footnote.

Real routes where the status can be reached without a database, synthetic ones where it cannot
-----------------------------------------------------------------------------------------------
This is a **unit** module: no Docker, no PostgreSQL. Five of the nine statuses are reachable
from the real routes without touching the database, and they are taken from there - a 401 from
`GET /users/me` with a bad token, a 422 and a 413 at `POST /auth/register`, a 404 from an
unmatched path, a 200 from `/health`.

The other four (409, 429, 500, 503) have real producers that all need a database - a duplicate
registration, a tripped rate limit, a statement timeout - so here they are raised from routes
added to the real application in the test. **What is under test is the response-producing
mechanism, not the route**: a 409 from a synthetic route and a 409 from
`POST /auth/register` are the same `HTTPException` through the same registered handler, and that
handler is what either carries the headers or does not. The real paths are covered over HTTP in
`tests/integration/test_security_headers_over_http.py`, which trips the real rate limiter and
the real body ceiling against the real routes.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator

import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from sqlalchemy.exc import DBAPIError

from app.core.config import MIN_HSTS_MAX_AGE_SECONDS, InsecureConfigurationError, Settings
from app.core.headers import (
    CONSTANT_HEADERS,
    DOCS_CSP,
    DOCS_PATHS,
    STRICT_CSP,
    SecurityHeaderPolicy,
    SecurityHeadersMiddleware,
    hsts_value,
)
from app.core.security import HashingCapacityExceeded
from app.main import create_app
from tests.conftest import make_settings

REGISTER_PATH = "/api/v1/auth/register"
ME_PATH = "/api/v1/users/me"
HEALTH_PATH = "/api/v1/health"

#: Long enough to be refused by the default 128 KiB ceiling without being large enough to be
#: slow. The content is irrelevant - the middleware counts bytes and never parses them.
OVERSIZED_BODY = b'{"padding": "' + b"x" * 200_000 + b'"}'

#: The headers every response must carry, whatever produced it. `Content-Security-Policy` is
#: asserted separately because its value depends on the path.
REQUIRED_HEADERS = (*CONSTANT_HEADERS, "Content-Security-Policy")


class _Timeout(Exception):
    """Stands in for a psycopg error, which is matched on its SQLSTATE and nothing else.

    `database_error_handler` reads `exc.orig.sqlstate` and looks it up in `TIMEOUT_SQLSTATES`;
    57014 is `query_canceled`, what `statement_timeout` raises. Deliberately not a psycopg class:
    the handler is written to match the **protocol's** code rather than a driver class precisely
    so that it does not depend on one, and a test that used the real class would be asserting
    less than the code promises. The real path is covered against a real PostgreSQL in
    `tests/integration/test_database_timeouts.py`.
    """

    sqlstate = "57014"


def _app_with_error_routes(**overrides: object) -> FastAPI:
    """The real application, plus one route per status that needs a database to reach honestly.

    Built with `create_app`, so the middleware stack, the exception handlers and the policy are
    the production ones. The routes are added afterwards and raise; nothing in them touches a
    session.
    """
    application = create_app(make_settings(**overrides))

    @application.get("/_test/conflict")
    def conflict() -> None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Conflict")

    @application.get("/_test/throttled")
    def throttled() -> None:
        # Shaped exactly like the rate limiter's refusal, `Retry-After` included: a response that
        # carries a header of its own is the case where a middleware that *replaced* the header
        # map rather than adding to it would be caught.
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests",
            headers={"Retry-After": "1"},
        )

    @application.get("/_test/no-hashing-capacity")
    def no_hashing_capacity() -> None:
        raise HashingCapacityExceeded(waited_ms=250)

    @application.get("/_test/statement-timeout")
    def statement_timeout() -> None:
        raise DBAPIError("SELECT 1", {}, _Timeout())

    @application.get("/_test/boom")
    def boom() -> None:
        raise ZeroDivisionError("forced, to reach the 500 handler")

    @application.get("/_test/own-server-header")
    def own_server_header() -> dict[str, str]:
        from fastapi.responses import JSONResponse

        return JSONResponse({"ok": True}, headers={"Server": "something-that-names-the-stack"})

    return application


@pytest.fixture
def quiet_logs() -> Iterator[None]:
    """Silence the 500's traceback. The log content is `test_errors.py`'s subject, not this one.

    Without it, every parametrised 500 case prints a full traceback into the test output, which
    buries real failures in this file under expected noise.
    """
    logging.disable(logging.ERROR)
    try:
        yield
    finally:
        logging.disable(logging.NOTSET)


# ----------------------------------------------------------------------- 1. the inventory


#: (status, how to produce it). One row per response type the roadmap's DoD names.
RESPONSE_TYPES: list[tuple[int, str, str, dict[str, object]]] = [
    (200, "GET", HEALTH_PATH, {}),
    (401, "GET", ME_PATH, {"headers": {"Authorization": "Bearer not-a-token"}}),
    (404, "GET", "/no-such-path-exists", {}),
    (409, "GET", "/_test/conflict", {}),
    (413, "POST", REGISTER_PATH, {"content": OVERSIZED_BODY}),
    (422, "POST", REGISTER_PATH, {"json": {}}),
    (429, "GET", "/_test/throttled", {}),
    (500, "GET", "/_test/boom", {}),
    (503, "GET", "/_test/no-hashing-capacity", {}),
    (503, "GET", "/_test/statement-timeout", {}),
]


@pytest.mark.parametrize(
    ("expected_status", "method", "path", "kwargs"),
    RESPONSE_TYPES,
    ids=[f"{row[0]}-{row[2].rsplit('/', 1)[-1] or 'root'}" for row in RESPONSE_TYPES],
)
def test_every_response_type_carries_the_headers(
    quiet_logs: None, expected_status: int, method: str, path: str, kwargs: dict[str, object]
) -> None:
    """**The phase's headline assertion.** Nine response types, four distinct producers.

    The status is asserted first, and that is not decoration: if a case stopped producing the
    status it is named for - a route renamed, a ceiling raised, a handler unregistered - the
    header assertions below would pass against whatever came back instead, and the row would
    silently stop covering what it claims to cover.
    """
    client = TestClient(_app_with_error_routes(), raise_server_exceptions=False)

    response = client.request(method, path, **kwargs)  # type: ignore[arg-type]

    assert response.status_code == expected_status, response.text
    missing = [name for name in REQUIRED_HEADERS if name not in response.headers]
    assert not missing, f"{expected_status} from {path} is missing {missing}"
    assert response.headers["Content-Security-Policy"] == STRICT_CSP
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_the_throttled_response_keeps_its_own_retry_after(quiet_logs: None) -> None:
    """A response that already carries a header of its own must keep it.

    Non-vacuity in the other direction for the inventory above: a middleware that *assigned* a
    fresh header map instead of adding to the existing one would satisfy every assertion in
    `test_every_response_type_carries_the_headers` while deleting `Retry-After` from the 429 and
    the 503 - turning two responses that exist to shed load into responses a well-behaved client
    retries immediately.
    """
    client = TestClient(_app_with_error_routes(), raise_server_exceptions=False)

    throttled = client.get("/_test/throttled")
    unavailable = client.get("/_test/no-hashing-capacity")

    assert throttled.headers["Retry-After"] == "1"
    assert unavailable.headers["Retry-After"] == "1"
    assert throttled.headers["Cache-Control"] == "no-store"
    assert unavailable.headers["Cache-Control"] == "no-store"


def test_the_500_body_still_carries_no_traceback(quiet_logs: None) -> None:
    """The 4b DoD item, asserted on the response that bypasses the middleware.

    Worth its own test rather than an extra line above, because the 500 is now assembled in two
    places - the generic body in `errors.py` and the headers from the policy - and a future edit
    that passed the exception through to make the headers available is exactly the edit that would
    put a traceback in the body.
    """
    client = TestClient(_app_with_error_routes(), raise_server_exceptions=False)

    response = client.get("/_test/boom")

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Internal server error",
        "request_id": response.headers["X-Request-ID"],
    }
    body = response.text.lower()
    for leak in ("traceback", "zerodivision", "forced", ".py", "line ", "app/", "app\\"):
        assert leak not in body, f"the 500 body leaks {leak!r}: {response.text}"


def test_a_preflight_response_carries_the_headers() -> None:
    """A CORS preflight is answered by `CORSMiddleware`, not by a route - and it is a response.

    It is the only response in this application produced by a *dependency's* middleware rather
    than by our code at all, which makes it the clearest case for why the header middleware is
    outermost: anywhere further in and this response would have none of the headers.
    """
    origin = "https://app.example.test"
    client = TestClient(_app_with_error_routes(cors_origins=[origin]))

    response = client.options(
        "/api/v1/auth/login",
        headers={"Origin": origin, "Access-Control-Request-Method": "POST"},
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == origin
    for name in REQUIRED_HEADERS:
        assert name in response.headers, f"the preflight response is missing {name}"


def test_a_response_that_names_the_stack_has_the_server_header_removed() -> None:
    """`Server` is stripped, and the honest limit of that is stated in the assertion's comment."""
    client = TestClient(_app_with_error_routes())

    response = client.get("/_test/own-server-header")

    assert response.status_code == 200
    # Removed by the middleware. What this CANNOT remove is uvicorn's own `Server: uvicorn`,
    # which is added in its HTTP protocol layer below ASGI and after the application has
    # returned - `--no-server-header` on the run command is the control for that one, and it is
    # in the README's step 6 and in the module docstring. TestClient adds no Server header, so
    # this test can only cover the half that middleware can reach.
    assert "Server" not in response.headers


# ----------------------------------------------------------------------- 2. non-vacuity


def _without_the_header_middleware(application: FastAPI) -> FastAPI:
    """Remove `SecurityHeadersMiddleware` and rebuild the stack. The control, taken away.

    Done by editing `user_middleware` and rebuilding rather than by constructing a second
    application without it, because the point is to change **one** thing: the same routes, the
    same handlers, the same policy, minus the middleware. `add_middleware` refuses once the stack
    is built, so the rebuild is explicit.
    """
    application.user_middleware = [
        middleware
        for middleware in application.user_middleware
        if middleware.cls is not SecurityHeadersMiddleware
    ]
    application.middleware_stack = application.build_middleware_stack()
    return application


def test_removing_the_middleware_removes_the_headers() -> None:
    """**Non-vacuity.** Without the middleware the headers are gone from every ordinary response.

    This is the test that makes every assertion above mean something. A suite that only ever
    checked for the presence of headers would pass just as happily if some dependency in the
    stack happened to be adding them, or if a future refactor moved them somewhere that only
    looks like it covers everything.
    """
    client = TestClient(_without_the_header_middleware(_app_with_error_routes()))

    for path in (HEALTH_PATH, "/no-such-path-exists", "/_test/conflict"):
        response = client.get(path)
        present = [name for name in REQUIRED_HEADERS if name in response.headers]
        assert not present, f"{path} still carries {present} with the middleware removed"


def test_removing_the_policy_removes_the_headers_from_the_500(quiet_logs: None) -> None:
    """The second half of non-vacuity, and the one that proves the 500 is a separate mechanism.

    Removing the **middleware** does not change the 500 at all, because the 500 never passed
    through it. Removing the **policy** from `app.state` is what takes the headers off the 500 -
    and the fact that these two are different levers is precisely the finding this phase made.
    """
    application = _app_with_error_routes()
    client = TestClient(application, raise_server_exceptions=False)

    # With the middleware gone, the 500 still has its headers: they come from the policy.
    _without_the_header_middleware(application)
    assert "Content-Security-Policy" in client.get("/_test/boom").headers

    # Take the policy away, and now it has none.
    del application.state.security_header_policy
    response = client.get("/_test/boom")

    assert response.status_code == 500
    present = [name for name in REQUIRED_HEADERS if name in response.headers]
    assert not present, f"the 500 still carries {present} with no policy on the application"


# ----------------------------------------------------------------------- 3. the CSP, and /docs


def test_the_strict_policy_is_the_default_for_every_path_that_is_not_a_docs_page() -> None:
    """Including `/openapi.json`, which is JSON like every other response and needs no relaxation.

    The schema document is fetched *by* the docs page, and that fetch is governed by the page's
    own `connect-src` - not by the policy on the JSON response. Granting the schema a wide policy
    would widen the one response that describes every route in the API for no benefit at all.
    """
    client = TestClient(create_app(make_settings(environment="development")))

    assert client.get("/openapi.json").headers["Content-Security-Policy"] == STRICT_CSP
    assert client.get(HEALTH_PATH).headers["Content-Security-Policy"] == STRICT_CSP


@pytest.mark.parametrize("path", sorted(DOCS_PATHS))
def test_the_documentation_pages_get_the_relaxed_policy_in_development(path: str) -> None:
    client = TestClient(create_app(make_settings(environment="development")))

    response = client.get(path)

    assert response.status_code == 200, f"{path} should be served in development"
    assert response.headers["Content-Security-Policy"] == DOCS_CSP


@pytest.mark.parametrize("path", sorted(DOCS_PATHS))
def test_the_relaxed_policy_does_not_exist_in_production(
    production_settings: Settings, path: str
) -> None:
    """**The control, stated as an absence.** In production there is no relaxed policy to reach.

    Two assertions, and the first is the stronger one. `relaxed_csp is None` means the wide value
    is not installed on the application at all, so there is no path - present, future, or
    constructed by someone appending `/docs` to a route - that could receive it. The second
    assertion is the consequence: the documentation page is a 404 there (API8/T8.1) and answers
    with the strict policy like every other response.

    The distinction matters because "unreachable" and "absent" fail differently. An unreachable
    branch becomes reachable the day somebody changes a path comparison; an absent value has
    nothing to become.
    """
    assert production_settings.security_header_policy.relaxed_csp is None

    client = TestClient(create_app(production_settings))
    response = client.get(path)

    assert response.status_code == 404
    assert response.headers["Content-Security-Policy"] == STRICT_CSP


def test_the_docs_policy_names_every_origin_the_docs_html_loads_from() -> None:
    """The coupling, made into a red test instead of a surprise.

    `DOCS_CSP` lists third-party origins because FastAPI's documentation HTML loads its
    JavaScript, CSS and favicon from them. That list is a fact about a **pinned dependency's
    generated markup**, so a pin bump that moves Swagger UI to a different CDN would leave
    `/docs` rendering a blank page in development with nothing failing anywhere.

    So the pages are fetched and every absolute URL in them is checked against the policy. The
    assertion is a subset check in one direction only, deliberately: an origin in the HTML and
    not in the policy is a broken docs page, while an origin in the policy and not in the HTML is
    merely a line to delete. Being strict in both directions would make this test fail on
    `fonts.gstatic.com`, which Google's stylesheet references and the HTML never mentions.
    """
    client = TestClient(create_app(make_settings(environment="development")))

    loaded: set[str] = set()
    for path in ("/docs", "/redoc"):
        body = client.get(path).text
        loaded.update(re.findall(r"https://[A-Za-z0-9.\-]+", body))

    assert loaded, "neither docs page referenced an absolute URL - the scan found nothing"
    missing = sorted(origin for origin in loaded if origin not in DOCS_CSP)
    assert not missing, (
        f"the docs HTML loads from {missing}, which the docs CSP does not permit - /docs will "
        "render blank. Update DOCS_CSP in app/core/headers.py."
    )


def test_the_relaxed_policy_still_refuses_framing_and_rebasing() -> None:
    """The relaxation is wide, and these three directives are the part it does not relax.

    Asserted because `DOCS_CSP` is a long string that somebody will one day widen to make a
    page work, and the three directives that do not fall back to `default-src` are the easiest
    to lose while doing it.
    """
    for directive in ("frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"):
        assert directive in DOCS_CSP
        assert directive in STRICT_CSP


# ----------------------------------------------------------------------- 4. HSTS


def test_no_hsts_header_is_sent_by_default() -> None:
    """Off by default, in development **and** in test. See `app/core/config.py` for why.

    The one-line version: over plain HTTP a user agent is required to ignore the header (RFC 6797
    §7.2), so sending it from a local server is a line that does nothing - to a reader who would
    conclude the control is on.
    """
    client = TestClient(create_app(make_settings(environment="development")))

    assert "Strict-Transport-Security" not in client.get(HEALTH_PATH).headers


def test_a_configured_max_age_is_the_value_that_goes_out(strong_secret: str) -> None:
    """The **configured** number, not a constant this test also wrote.

    A deliberately odd value, so a hardcoded `31536000` anywhere in the chain fails here.
    """
    client = TestClient(
        create_app(
            make_settings(
                environment="production",
                secret_key=strong_secret,
                hsts_max_age_seconds=1_234_567,
            )
        )
    )

    assert client.get(HEALTH_PATH).headers["Strict-Transport-Security"] == "max-age=1234567"


def test_include_subdomains_is_opt_in_and_separate_from_the_max_age(strong_secret: str) -> None:
    """Two decisions, not one: enabling HSTS must not silently widen it to every subdomain.

    `includeSubDomains` is the clause that turns one host's expired certificate into an outage for
    names nobody remembers creating, so a deployment that sets a max age gets exactly what it set.
    """
    enabled = create_app(
        make_settings(
            environment="production", secret_key=strong_secret, hsts_max_age_seconds=86_400
        )
    )
    widened = create_app(
        make_settings(
            environment="production",
            secret_key=strong_secret,
            hsts_max_age_seconds=86_400,
            hsts_include_subdomains=True,
        )
    )

    assert TestClient(enabled).get(HEALTH_PATH).headers["Strict-Transport-Security"] == (
        "max-age=86400"
    )
    assert TestClient(widened).get(HEALTH_PATH).headers["Strict-Transport-Security"] == (
        "max-age=86400; includeSubDomains"
    )


def test_zero_sends_no_header_rather_than_max_age_zero() -> None:
    """`max-age=0` is an instruction, not an absence, which is why 0 means "send nothing".

    `max-age=0` tells a browser to **forget** a policy it already holds. A deployment that sent it
    on every response would be actively disabling HSTS for its own host - so "we are making no
    statement" and "we are telling you to forget" must not be the same configuration value.
    """
    assert hsts_value(0, include_subdomains=False) is None
    assert hsts_value(0, include_subdomains=True) is None


@pytest.mark.parametrize("max_age", [1, 60, 300, MIN_HSTS_MAX_AGE_SECONDS - 1])
def test_a_max_age_below_the_floor_refuses_to_start(max_age: int) -> None:
    """Refused in **every** environment, on the same reasoning as the Argon2 floor (D3).

    A short max-age is protection the browser forgets between visits while carrying the whole
    lock-out risk during the window - and the operator who typed it believes HTTPS is enforced.
    """
    with pytest.raises(InsecureConfigurationError, match="HSTS_MAX_AGE_SECONDS"):
        make_settings(hsts_max_age_seconds=max_age)


@pytest.mark.parametrize("max_age", [0, MIN_HSTS_MAX_AGE_SECONDS, 31_536_000, 63_072_000])
def test_the_values_on_either_side_of_the_floor_are_accepted(max_age: int) -> None:
    """Non-vacuity for the validator: it refuses a band, not everything."""
    assert make_settings(hsts_max_age_seconds=max_age).hsts_max_age_seconds == max_age


@pytest.mark.parametrize("max_age", [63_072_001, -1])
def test_a_max_age_outside_the_field_bounds_is_refused(max_age: int) -> None:
    with pytest.raises(ValueError, match="hsts_max_age_seconds"):
        make_settings(hsts_max_age_seconds=max_age)


def test_the_preload_directive_is_never_generated() -> None:
    """A one-way door is not a configuration value, so there is no setting that opens it.

    Joining the HSTS preload list means browser vendors compile this host into the browser;
    removal takes months and is not in the deployment's control. Asserted as an absence across
    the whole range rather than argued, because the cheapest way for `preload` to appear is
    somebody adding it to the format string "while they are in there".
    """
    for max_age in (86_400, 31_536_000, 63_072_000):
        for include_subdomains in (False, True):
            value = hsts_value(max_age, include_subdomains)
            assert value is not None
            assert "preload" not in value


# ----------------------------------------------------------------------- 5. the policy itself


def test_the_policy_is_frozen() -> None:
    """Resolved once at start-up, so nothing can retune the headers at request time.

    A mutable policy would mean a request handler - or a dependency, or a test helper that forgot
    to restore - could weaken the headers for every later response in the process. The rate-limit
    policy and the token config are frozen for the same reason.
    """
    policy = SecurityHeaderPolicy()
    with pytest.raises((AttributeError, TypeError)):
        policy.hsts = "max-age=1"  # type: ignore[misc]


def test_headers_for_is_the_single_source_both_call_sites_use() -> None:
    """The middleware and the 500 handler must be reading the same object.

    Stated as a test because the alternative - two literal lists of header values - is what this
    phase deliberately avoided, and it is what somebody would reintroduce by "inlining" the
    policy into `errors.py` to remove an import.
    """
    policy = SecurityHeaderPolicy(hsts="max-age=86400", relaxed_csp=DOCS_CSP)

    assert policy.headers_for("/docs")["Content-Security-Policy"] == DOCS_CSP
    assert policy.headers_for(HEALTH_PATH)["Content-Security-Policy"] == STRICT_CSP
    for path in ("/docs", HEALTH_PATH):
        headers = policy.headers_for(path)
        assert headers["Strict-Transport-Security"] == "max-age=86400"
        for name, value in CONSTANT_HEADERS.items():
            assert headers[name] == value
