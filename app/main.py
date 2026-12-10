"""Application factory.

Run locally:
    .venv\\Scripts\\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1

A factory (instead of a module-level ``app = FastAPI()``) means importing this module
reads no config and opens no connections, and tests can build isolated apps with
their own ``Settings``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.body_limit import RequestBodySizeLimitMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.headers import SecurityHeadersMiddleware
from app.core.host_check import HostAllowListMiddleware
from app.core.logging import configure_logging
from app.core.middleware import REQUEST_ID_HEADER, RequestIdMiddleware
from app.core.rate_limit import InMemoryRateLimiter
from app.core.security import configure_hashing_concurrency, configure_password_hashing
from app.db.privileges import verify_connection_privileges
from app.db.session import build_engine, build_session_factory


def create_app(settings: Settings | None = None) -> FastAPI:
    # Settings() validates here: an unsafe production config raises before anything
    # starts listening.
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    # Settings has already refused to start if these are below the OWASP floor, so by the
    # time this runs the parameters are known-valid. Hashing cost is process-wide (see the
    # note in app/core/security.py), so it is installed once here rather than per request.
    configure_password_hashing(settings.argon2_params)
    # The capacity ceiling on that hashing (phase 4a / API4). Process-wide for the same reason
    # the parameters are: the thing being bounded is this machine's memory and its cores, which
    # belong to the process and not to a request or a tenant. The arithmetic behind the default
    # - 8 x 19 456 KiB = 152 MiB resident, worst case - is in `Settings`, next to the number.
    configure_hashing_concurrency(
        settings.max_concurrent_password_hashes,
        settings.password_hash_wait_timeout_ms / 1000,
    )

    engine = build_engine(settings)  # lazy: no connection is opened yet

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # The first thing that happens on start-up, and the first time this process opens a
        # connection. In production an over-privileged role raises here, which is BEFORE the
        # server begins accepting requests - the same fail-fast shape as the Settings
        # validation above, one layer further down, and the reason it is in the lifespan
        # rather than in create_app() is that create_app() must stay connection-free so a
        # test can build an application without a database.
        verify_connection_privileges(engine, production=settings.is_production)
        yield
        engine.dispose()

    # API docs are an attack-surface map. Useful in dev, unnecessary in production
    # (OWASP API8 / API9).
    docs_enabled = not settings.is_production
    app = FastAPI(
        title="API Guard",
        version="0.1.0",
        debug=settings.debug,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.settings = settings
    # Per-app rather than read from process-wide settings at request time, so a test can build
    # an app with a different signing key or issuer and prove those checks are real.
    app.state.token_config = settings.token_config
    app.state.engine = engine

    # One limiter per application instance, not a module global. That is what lets a test
    # build an app with its own fake clock and its own limits, and prove the CONFIGURED limit
    # is what fires. It is also why the state is per *process*: see accepted risk R4 - with
    # several uvicorn workers each has its own table, so the effective limit is multiplied by
    # the worker count, and the MVP therefore runs with one worker.
    app.state.rate_limit_policy = settings.rate_limit_policy
    app.state.trusted_proxies = settings.trusted_proxy_set
    app.state.rate_limiter = InMemoryRateLimiter(max_entries=settings.rate_limit_max_entries)

    app.state.session_factory = build_session_factory(engine)

    # Resolved once, at start-up, and kept on app.state for the ONE response the middleware below
    # cannot reach: a 500. Starlette installs a handler registered for `Exception` on
    # `ServerErrorMiddleware`, which is OUTSIDE every middleware added here, so a route that
    # raises produces a response this stack never sees. Measured on 2026-12-08 with a marker
    # header - present on 200 and 404, absent on 500 - and the reason
    # `app/core/errors.py::unhandled_exception_handler` reads this attribute and adds the headers
    # itself. One policy object, two call sites, one source of truth.
    app.state.security_header_policy = settings.security_header_policy

    # Middleware added LAST runs FIRST (outermost). Security headers must wrap everything.
    #
    # The resulting order, outermost first, and each position is a decision:
    #
    #   SecurityHeadersMiddleware -> every response this stack produces carries the headers,
    #                                including the 400 and the 413 below and a CORS preflight,
    #                                none of which comes from a route
    #   RequestIdMiddleware       -> every response, 400 and 413 included, carries X-Request-ID
    #   HostAllowListMiddleware   -> a foreign Host is refused before any body is read and before
    #                                any CORS work, in this API's own error envelope
    #   CORSMiddleware            -> a browser can read the 413 instead of seeing an opaque
    #                                network error with no status
    #   RequestBodySizeLimit      -> refuses before the router, so the body is never buffered and
    #                                the route function is never entered
    #
    # The body limit is added FIRST and is therefore INNERMOST, which is the only position that
    # gets all of the above. Outside the request-id middleware it would answer without the header
    # this API promises on every error; outside CORS it would be unreadable to the browser clients
    # `CORS_ORIGINS` exists for.
    app.add_middleware(
        RequestBodySizeLimitMiddleware, max_bytes=settings.max_request_body_bytes
    )
    # CORS, reviewed rather than assumed (Phase 4b, OWASP API8 / threat T8.3). Every argument
    # below is a keyword this call does or does not pass, and the reasoning for each is in
    # `app/core/config.py` next to `cors_origins` and `CORS_*`.
    #
    # Installed only when an origin is configured, which is the default: with no browser client,
    # the correct CORS policy is **no CORS headers at all**, and a middleware that answered
    # preflights for an API nobody calls from a browser would be a mechanism with no user.
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,  # explicit allow-list; "*" rejected in prod
            # FALSE, and stated explicitly rather than left to Starlette's default. This API
            # authenticates with a bearer token in the `Authorization` header, which a browser
            # sends because the page's JavaScript put it there - not because it is ambient
            # credential state. So `allow_credentials` buys nothing here and costs the single
            # most dangerous CORS combination: with it true, a browser attaches cookies and
            # HTTP-auth to a cross-origin request and acts on the response, which turns every
            # state-changing endpoint into a CSRF target for any allow-listed origin (and, if an
            # origin allow-list is ever widened by a wildcard subdomain, for whoever takes over a
            # forgotten name). Passing it as a literal `False` means the day somebody needs
            # cookies, the diff says so. See CLAUDE.md-style rule: a default that matters is not
            # a default, it is a decision.
            allow_credentials=False,
            # Enumerated, never `["*"]`. This is the full method set the API uses; PUT, HEAD,
            # TRACE and OPTIONS-as-a-route are absent because no route implements them, and a
            # preflight for one is refused rather than pre-approved for a route that may exist
            # later and may not have thought about it.
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            # Enumerated for the same reason. `Authorization` and `Content-Type` are what a
            # client must send; `X-Request-ID` is accepted because a client may supply its own
            # (validated in `RequestIdMiddleware`). A wildcard here would pre-approve any header
            # a future route decided to read.
            allow_headers=["Authorization", "Content-Type", REQUEST_ID_HEADER],
            # What a browser's JavaScript is allowed to READ back. Without this list a response
            # header exists on the wire and is invisible to the client.
            #   X-Request-ID  the id a user quotes in a bug report - useless if unreadable
            #   Retry-After   sent with every 429 and every 503. A client that cannot read it
            #                 can only guess when to retry, and the usual guess is "immediately",
            #                 which makes a load-shedding response generate load. Exposing it is
            #                 the client-side half of a control this API already implements.
            expose_headers=[REQUEST_ID_HEADER, "Retry-After"],
        )
    # Outside CORS and the body ceiling, inside the request id. A `Host` this deployment does not
    # serve is refused before a byte of body is read and before any CORS work - and the refusal
    # still carries the `X-Request-ID` every response in this API carries, which is the whole
    # reason this is our middleware and not Starlette's (see app/core/host_check.py).
    app.add_middleware(HostAllowListMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(RequestIdMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, policy=app.state.security_header_policy)

    register_exception_handlers(app)
    app.include_router(api_router)
    return app
