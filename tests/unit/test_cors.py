"""CORS, reviewed rather than assumed (Phase 4b, OWASP API8 / threat T8.3).

The 4b DoD asked for this to be *reviewed* and for one property in particular to be nailed
down: ``allow_credentials`` is not set today and must not become set without a decision, because
this API's tokens travel in a body and a header rather than in a cookie. So the tests below are
in two groups - what a browser gets, and what the configuration refuses - and the second group is
the one that keeps the review from decaying into a comment nobody reads.

What CORS is and is not, because it decides what these tests can claim
----------------------------------------------------------------------
The same-origin policy stops a page on another origin from **reading** a response from this API.
It does not stop the page from **sending** the request: a cross-origin `POST` is dispatched and
arrives here whatever the CORS configuration says. So an allow-list governs who may read answers,
and nothing here is a defence against a request being made. What stops a hostile page from
*acting* on this API is that it has no credential to attach - which is exactly the property
``allow_credentials=False`` preserves, and exactly the property that would be lost by setting it.
"""

from __future__ import annotations

import pytest
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from app.core.config import InsecureConfigurationError, Settings
from app.main import create_app
from tests.conftest import make_settings

ALLOWED_ORIGIN = "https://app.example.test"
DISALLOWED_ORIGIN = "https://evil.example.test"
LOGIN_PATH = "/api/v1/auth/login"
HEALTH_PATH = "/api/v1/health"

CORS_RESPONSE_HEADERS = (
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Headers",
    "Access-Control-Allow-Credentials",
)


def _client(**overrides: object) -> TestClient:
    return TestClient(create_app(make_settings(**overrides)))


def _preflight(client: TestClient, origin: str, method: str = "POST") -> object:
    return client.options(
        LOGIN_PATH,
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )


# ------------------------------------------------------------------ 1. what a browser gets


def test_a_preflight_from_an_allowed_origin_gets_the_headers() -> None:
    """The allow-list works, and the echoed origin is the configured one.

    `Access-Control-Allow-Origin` is asserted to equal the origin rather than merely to exist: a
    middleware answering `*` would also "have the header", and that is the configuration this
    project refuses in production.
    """
    client = _client(cors_origins=[ALLOWED_ORIGIN])

    response = _preflight(client, ALLOWED_ORIGIN)

    assert response.status_code == 200  # type: ignore[attr-defined]
    headers = response.headers  # type: ignore[attr-defined]
    assert headers["Access-Control-Allow-Origin"] == ALLOWED_ORIGIN
    assert headers["Access-Control-Allow-Methods"] == "GET, POST, PATCH, DELETE"
    assert "Authorization" in headers["Access-Control-Allow-Headers"]


def test_a_preflight_from_a_disallowed_origin_is_refused_and_gets_no_allow_origin() -> None:
    """**The assertion that matters**, written against what Starlette really sends.

    `Access-Control-Allow-Origin` is the header the browser decides on, and its **absence** is
    what makes the browser refuse to hand the response to the page. That is the property asserted
    here, plus the 400 and its reason.

    What this test deliberately does **not** assert, because it was measured and is not true:
    that a disallowed origin receives *no* `Access-Control-*` headers. Starlette's
    `CORSMiddleware` sends `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` on a
    refused preflight as well (probe, 2026-12-08):

        OPTIONS /api/v1/auth/login, Origin: https://evil.example.test
          400 'Disallowed CORS origin'
          access-control-allow-methods: GET, POST, PATCH, DELETE
          access-control-allow-headers: Accept, Accept-Language, Authorization, ...
          (no access-control-allow-origin)

    So a cross-origin page learns which methods and request headers this API accepts. That is
    **disclosure, not access**: the page still cannot read a single response body, and the same
    two facts are obtainable by sending the requests directly, or from `/openapi.json` in
    development. It is recorded here rather than asserted away, because a test written to the
    behaviour we assumed would have failed for the right reason and been "fixed" by loosening it.
    """
    client = _client(cors_origins=[ALLOWED_ORIGIN])

    response = _preflight(client, DISALLOWED_ORIGIN)

    assert response.status_code == 400  # type: ignore[attr-defined]
    assert response.text == "Disallowed CORS origin"  # type: ignore[attr-defined]
    headers = response.headers  # type: ignore[attr-defined]
    # The deciding header, and the one that would be the real finding if it appeared.
    assert "Access-Control-Allow-Origin" not in headers
    assert "Access-Control-Allow-Credentials" not in headers
    # Pinned as measured, so a future Starlette that stopped sending these is a visible change
    # rather than a silent one - and so nobody "fixes" this test by asserting the whole family is
    # absent and then loosening it again when it fails.
    # `name in headers` is case-insensitive on an httpx Headers, but iterating it yields the
    # lowercase wire names - so the comparison is made in one case rather than relying on which.
    present = {name.lower() for name in CORS_RESPONSE_HEADERS if name in headers}
    assert present == {"access-control-allow-methods", "access-control-allow-headers"}


def test_a_simple_request_from_a_disallowed_origin_gets_no_allow_origin() -> None:
    """The non-preflight half: a `GET` is dispatched and arrives, and the answer is unreadable.

    Worth testing separately from the preflight because they are two different code paths in
    `CORSMiddleware` and only the second one runs for a request a browser does not preflight.
    The 200 in the assertion is the point rather than a problem: the request really was served,
    and the *browser* is what refuses to hand the body to the page. A test that expected a 4xx
    here would be asserting a protection CORS does not provide.
    """
    client = _client(cors_origins=[ALLOWED_ORIGIN])

    response = client.get(HEALTH_PATH, headers={"Origin": DISALLOWED_ORIGIN})

    assert response.status_code == 200
    assert "Access-Control-Allow-Origin" not in response.headers


def test_no_cors_middleware_is_installed_when_no_origin_is_configured() -> None:
    """The default, and it is the strongest CORS policy there is: none.

    With no origin configured the middleware is not added at all, so an allow-listed origin
    cannot be produced by accident - not by an empty-list edge case in a dependency, not by a
    future default. Asserted on the middleware stack as well as on the response, because the
    response alone would pass for a middleware that was installed and simply matched nothing.
    """
    application = create_app(make_settings())

    assert not any(
        middleware.cls is CORSMiddleware for middleware in application.user_middleware
    )
    response = TestClient(application).get(HEALTH_PATH, headers={"Origin": ALLOWED_ORIGIN})
    assert "Access-Control-Allow-Origin" not in response.headers


def test_credentials_are_never_allowed() -> None:
    """**The 4b DoD item.** `allow_credentials` must not become true without a decision.

    Two assertions, because either alone is weak. The response one proves a browser is never
    told to attach ambient credentials; the stack one proves the *keyword* is false, which is
    what a future edit would change - and `Access-Control-Allow-Credentials` is simply absent
    when it is false, so "the header is missing" is also what a broken middleware looks like.

    Why it matters here specifically: with credentials allowed, a browser attaches cookies and
    HTTP authentication to a cross-origin request and lets the page read the response. Every
    state-changing endpoint in this API would then be reachable from any allow-listed origin with
    the user's ambient credential - which is CSRF, arriving through the one mechanism that is
    supposed to be preventing cross-origin reads. This API has no cookie to attach, so the
    setting buys nothing at all; it is pure cost.
    """
    application = create_app(make_settings(cors_origins=[ALLOWED_ORIGIN]))

    cors = next(m for m in application.user_middleware if m.cls is CORSMiddleware)
    assert cors.kwargs["allow_credentials"] is False

    response = _preflight(TestClient(application), ALLOWED_ORIGIN)
    assert "Access-Control-Allow-Credentials" not in response.headers  # type: ignore[attr-defined]


def test_neither_the_methods_nor_the_headers_are_a_wildcard() -> None:
    """No `["*"]` anywhere in the middleware's configuration.

    A wildcard method list pre-approves preflights for routes that do not exist yet, which means
    the next route to be added is cross-origin-reachable before anybody has thought about whether
    it should be. A wildcard header list does the same for whatever header a future route decides
    to read.
    """
    application = create_app(make_settings(cors_origins=[ALLOWED_ORIGIN]))

    cors = next(m for m in application.user_middleware if m.cls is CORSMiddleware)
    for key in ("allow_methods", "allow_headers", "allow_origins"):
        assert "*" not in cors.kwargs[key], f"{key} contains a wildcard"


def test_retry_after_and_the_request_id_are_readable_by_a_browser_client() -> None:
    """A response header a browser client cannot read may as well not be sent.

    `X-Request-ID` is the id a user quotes in a bug report, and `Retry-After` goes out with every
    429 and every 503. A client that cannot read the second one can only guess when to retry, and
    the usual guess is "immediately" - which turns a response that exists to shed load into one
    that generates it. Exposing it is the client-side half of a control this API already has.
    """
    client = _client(cors_origins=[ALLOWED_ORIGIN])

    response = client.get(HEALTH_PATH, headers={"Origin": ALLOWED_ORIGIN})

    exposed = {
        value.strip() for value in response.headers["Access-Control-Expose-Headers"].split(",")
    }
    assert {"X-Request-ID", "Retry-After"} <= exposed


# ------------------------------------------------------------------ 2. what is refused


def test_production_refuses_a_wildcard_origin(strong_secret: str) -> None:
    """T8.3, and the one refusal this phase was explicitly asked to keep.

    Permitted in development on purpose - a developer poking at the API from a local front-end
    needs it and nothing it exposes locally is real - and refused in production, because `"*"`
    plus a later change to `allow_credentials` is the worst CORS configuration there is, and
    whoever makes that change will not be re-reading the middleware's arguments.
    """
    with pytest.raises(InsecureConfigurationError, match='CORS_ORIGINS must not contain "\\*"'):
        make_settings(environment="production", secret_key=strong_secret, cors_origins=["*"])


def test_a_wildcard_origin_is_still_allowed_in_development() -> None:
    """Non-vacuity for the refusal above: it is a production rule, not a ban."""
    settings = make_settings(environment="development", cors_origins=["*"])

    assert settings.cors_origins == ["*"]


def test_production_refuses_a_cleartext_origin(strong_secret: str) -> None:
    """Beyond the brief, and the same class of mistake as the wildcard.

    An allow-listed `http://` origin in production says the page this API trusts is itself served
    over plain HTTP - so the access token that page holds travels in cleartext on every request,
    and an attacker on the path can rewrite the page that holds it. Allow-listing such an origin
    is declaring a cleartext client to be a trusted one.
    """
    with pytest.raises(InsecureConfigurationError, match="http://"):
        make_settings(
            environment="production",
            secret_key=strong_secret,
            cors_origins=["http://app.example.test"],
        )


def test_production_accepts_an_https_origin(production_settings: Settings) -> None:
    """Non-vacuity: production refuses two specific shapes, not every allow-list."""
    settings = make_settings(
        environment="production",
        secret_key=production_settings.secret_key.get_secret_value(),  # type: ignore[union-attr]
        cors_origins=[ALLOWED_ORIGIN, "https://admin.example.test:8443"],
    )

    assert settings.cors_origins == [ALLOWED_ORIGIN, "https://admin.example.test:8443"]


@pytest.mark.parametrize(
    "origin",
    [
        pytest.param("https://app.example.test/", id="trailing-slash"),
        pytest.param("https://app.example.test/api", id="with-a-path"),
        pytest.param("app.example.test", id="no-scheme"),
        pytest.param("https://app.example.test?x=1", id="with-a-query"),
        pytest.param("null", id="null"),
        pytest.param("*.example.test", id="wildcard-subdomain"),
        pytest.param("https://user:pw@app.example.test", id="with-userinfo"),
    ],
)
def test_an_entry_that_is_not_a_bare_origin_refuses_to_start(origin: str) -> None:
    """**Refused in every environment, because it fails safe - which is what makes it dangerous.**

    Starlette compares the browser's `Origin` header against these strings literally, and a
    browser never sends a trailing slash, a path or a query. So `https://app.example.test/`
    matches nothing, no CORS headers go out, the browser refuses the response - and the operator
    who added the entry believes the front-end is allow-listed and goes off to debug the
    front-end. Nothing would have told them the string was the problem. Exactly the argument
    `TRUSTED_PROXIES` makes one validator up.

    `null` is in this list for a sharper reason than well-formedness: a sandboxed iframe and a
    `file://` page both send `Origin: null`, so allow-listing it allow-lists all of them.
    """
    with pytest.raises(InsecureConfigurationError, match="CORS_ORIGINS"):
        make_settings(cors_origins=[origin])


@pytest.mark.parametrize(
    "origin",
    [
        "https://app.example.test",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "https://a.b.c.example.test:8443",
        "http://[::1]:8000",
    ],
)
def test_the_origins_a_real_client_sends_are_accepted(origin: str) -> None:
    """Non-vacuity for the shape check: it refuses malformed entries, not useful ones.

    The `http://localhost` and IPv6 cases are here deliberately - they are what a front-end dev
    server sends, and a validator that rejected them would be one a developer routes around by
    deleting it.
    """
    assert make_settings(cors_origins=[origin]).cors_origins == [origin]
