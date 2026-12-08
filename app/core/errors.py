"""Global exception handlers: one consistent, minimal error shape.

Every error response is ``{"detail": ..., "request_id": ...}``. The request id lets a
user report a problem and lets us find the full traceback in server logs, without the
response itself revealing anything about our code, SQL or file layout (OWASP API8).

Phase 4a added two handlers that both answer **503**, and they are here rather than at their
call sites for one reason: a resource ceiling is only a control if *every* path that can hit it
answers the same way. A `try/except` around the Argon2 call in the login route would leave the
registration route to grow its own, and the next route that hashes a password to grow a third -
three chances to answer differently, and the differences are exactly what a caller measures.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Scope

from app.core.middleware import REQUEST_ID_HEADER
from app.core.security import HashingCapacityExceeded

logger = logging.getLogger("app.errors")

#: The one body for every 503 this application sends, from either cause. "Busy" and "the
#: database took too long" are the same fact to a caller - *come back* - and the same fact to a
#: client library, which can only retry. Distinguishing them in the response would say which
#: internal resource is saturated, which is the one piece of information somebody trying to
#: saturate it would like confirmed.
SERVICE_UNAVAILABLE_DETAIL = "Service temporarily unavailable"

#: Sent with every 503. Without it a well-behaved client retries immediately and keeps retrying,
#: so a response that exists to shed load would *generate* load - the argument the rate
#: limiter's own `Retry-After` makes, one status code over. One second, not sixty: the
#: conditions behind these two 503s clear in milliseconds (a hash finishes, a lock is released),
#: so a long value would turn a 24 ms blip into a minute of refusing an honest client.
SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS = 1

#: PostgreSQL SQLSTATEs that mean "we gave up waiting", mapped to the setting that caused them.
#: Matched on the **SQLSTATE** rather than on the psycopg exception class, because the code is
#: part of the PostgreSQL protocol and the class is part of a driver we pin and will one day
#: bump. A renamed or re-parented driver class would silently stop matching and these would
#: become 500s with no test failing - the sqlstate cannot drift that way.
#:
#:   57014  query_canceled    - `statement_timeout` elapsed (or a cancel was requested)
#:   55P03  lock_not_available - `lock_timeout` elapsed waiting for a row or table lock
TIMEOUT_SQLSTATES = {
    "57014": "statement_timeout",
    "55P03": "lock_timeout",
}


def error_payload(detail: object, request_id: str) -> dict[str, object]:
    """The error body, in one place.

    Exported because the body-size middleware builds its 413 outside the exception-handler
    machinery (it answers before the application is entered, or after unwinding it), and a
    second literal `{"detail": ..., "request_id": ...}` somewhere else in the codebase is a
    second shape that is free to drift from this one.
    """
    return {"detail": detail, "request_id": request_id}


def request_id_of_scope(scope: Scope) -> str:
    """The request id from a raw ASGI scope, for code that has no ``Request``.

    ``RequestIdMiddleware`` writes it into ``scope["state"]``; this reads it back. A fresh id is
    generated if it is missing, so a response is never emitted without one - an error a user can
    quote is the whole point of the field.
    """
    state = scope.get("state") or {}
    return state.get("request_id") or uuid.uuid4().hex


def _request_id(request: Request) -> str:
    # Missing only if the middleware didn't run (shouldn't happen); still return something.
    return getattr(request.state, "request_id", None) or uuid.uuid4().hex


def _error(status_code: int, detail: object, request_id: str, headers=None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=error_payload(detail, request_id),
        headers={**(headers or {}), REQUEST_ID_HEADER: request_id},
    )


def _service_unavailable(request_id: str) -> JSONResponse:
    return _error(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        SERVICE_UNAVAILABLE_DETAIL,
        request_id,
        {"Retry-After": str(SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS)},
    )


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    return _error(exc.status_code, exc.detail, _request_id(request), exc.headers)


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # FastAPI's default 422 body echoes the submitted "input" back. Once we accept
    # passwords, that would reflect them into responses, caches and proxy logs.
    # Keep only where and why validation failed.
    errors = [
        {"loc": list(err.get("loc", ())), "msg": err.get("msg"), "type": err.get("type")}
        for err in exc.errors()
    ]
    return _error(status.HTTP_422_UNPROCESSABLE_CONTENT, errors, _request_id(request))


async def hashing_capacity_handler(
    request: Request, exc: HashingCapacityExceeded
) -> JSONResponse:
    """Every Argon2 slot is taken and this request waited its ceiling out. **503**, not 429.

    The status is a decision, and the roadmap asked for it to be made deliberately.

    **503 "Service Unavailable"** says the *server* has no capacity right now, which is exactly
    true: nothing about this caller is wrong, they have broken no limit, and the same request a
    moment later succeeds. **429 "Too Many Requests"** says the *caller* has sent too many,
    which is false here and is actively misleading in two directions - it tells an honest client
    to back its own traffic off when the pressure is somebody else's, and it tells an attacker
    that their own volume is what produced the refusal, which is the opposite of the truth.

    There is a second, sharper reason, and it is about what the two statuses let a caller
    measure. The rate limiter's 429 is **per key**: an attacker who receives one learns that
    *their* bucket is full. A 503 from here is **global**: receiving one means somebody's
    requests are saturating the hasher. Reusing 429 for both would blur the two signals into one
    status, so a saturated server would be indistinguishable from a throttled client - and
    telling them apart is the first thing an operator needs during an incident. The honest cost
    is the mirror image, stated plainly: 503 *is* distinguishable from 429, so a caller can tell
    "the server is busy" from "I am throttled". That is information about global load, which an
    attacker could have measured from response times anyway, and not information about any
    account - which is the distinction that matters here.

    **Nothing is audited and nothing is counted.** No credential was checked, so there is no
    login failure to record; and the per-email failure counter is deliberately untouched,
    because charging a capacity refusal to the account named would let an attacker spend a
    victim's allowance by saturating the server rather than by guessing their password.
    """
    request_id = _request_id(request)
    logger.warning(
        "password_hashing_capacity_exceeded",
        extra={
            "request_id": request_id,
            "path": request.url.path,
            "method": request.method,
            # No email, no user id, and not because they are unavailable - on the login path the
            # address is right there in the body. They are omitted because a saturation event is
            # a fact about the *process*, and attaching whichever account happened to be in the
            # refused request would make this log line a directory of attempted addresses, which
            # is the same reason the unknown-email login path logs no address either.
            "waited_ms": exc.waited_ms,
        },
    )
    return _service_unavailable(request_id)


async def database_error_handler(request: Request, exc: DBAPIError) -> JSONResponse:
    """A statement or lock timeout becomes a clean 503. Every other database error is a 500.

    Why this handler exists at all: without it a `statement_timeout` is an unhandled
    `OperationalError` and therefore a **500**, which is wrong twice. It is the wrong status -
    the server is not broken, it declined to wait, and the request may well succeed on retry -
    and a 500 is the status this project has promised means "a bug in our code", so burying a
    capacity event in it means the one signal that says *look at this* now also fires on load.

    Why only these two SQLSTATEs. Everything else a `DBAPIError` can carry - a constraint
    violation, a missing column, a refused connection - really is a bug, a migration that did
    not run, or an outage, and converting those to a polite 503 would hide all three behind a
    status that invites the client to try again forever.

    **The driver's message never reaches the client.** It is the whole reason a mapping exists
    rather than a `detail=str(exc)`: a psycopg error string carries the statement, which carries
    table and column names, and for a connection failure it carries the host and the username
    (OWASP API8). The generic body is the same one the capacity refusal sends; the SQLSTATE and
    the setting responsible go to the log, where they are the two things that distinguish "a
    query is too slow" from "a lock is held too long" - a distinction `lock_timeout` is
    configured *below* `statement_timeout` specifically to preserve.
    """
    sqlstate = getattr(exc.orig, "sqlstate", None)
    setting = TIMEOUT_SQLSTATES.get(sqlstate or "")
    if setting is None:
        # Not a timeout. Hand it to the 500 path, which logs the traceback - rather than
        # answering 503 and losing the only record of a real fault.
        return await unhandled_exception_handler(request, exc)

    request_id = _request_id(request)
    logger.warning(
        "database_timeout",
        extra={
            "request_id": request_id,
            "path": request.url.path,
            "method": request.method,
            "sqlstate": sqlstate,
            "timeout_setting": setting,
        },
    )
    return _service_unavailable(request_id)


def _security_headers(request: Request) -> dict[str, str]:
    """The Phase 4b security headers, for the one response that does not pass through them.

    **The 500 bypasses every middleware this application adds.** Starlette builds its stack as
    ``ServerErrorMiddleware -> user middleware -> ExceptionMiddleware -> router``, and a handler
    registered for ``Exception`` - which is what `register_exception_handlers` registers below -
    is installed on the *outermost* of those. So when a route raises, the exception propagates
    past `SecurityHeadersMiddleware` (its wrapped ``send`` is never called) and the 500 is written
    outside it. Probed on 2026-12-08 with a marker header: present on the 200 and on the 404,
    absent on the 500.

    So the headers are added here too, from the **same** `SecurityHeaderPolicy` the middleware
    holds, read off ``app.state``. One object, two call sites - rather than a second list of
    header values free to drift from the first.

    Returns ``{}`` when no policy is on the application. That is not expected from
    `create_app`, which always sets it; it is for an application assembled by hand in a test or a
    script, where a 500 handler that raised ``AttributeError`` while handling an exception would
    replace a diagnosable error with an undiagnosable one.
    """
    policy = getattr(request.app.state, "security_header_policy", None)
    if policy is None:
        return {}
    headers: dict[str, str] = policy.headers_for(request.url.path)
    return headers


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    # Full traceback goes to the server log (redacted), tagged with the request id.
    logger.error(
        "unhandled exception",
        exc_info=exc,
        extra={"request_id": request_id, "path": request.url.path, "method": request.method},
    )
    return _error(
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "Internal server error",
        request_id,
        _security_headers(request),
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    # Both of these are matched by Starlette walking the exception's MRO, so they take
    # precedence over the catch-all `Exception` handler below rather than racing it.
    app.add_exception_handler(HashingCapacityExceeded, hashing_capacity_handler)
    app.add_exception_handler(DBAPIError, database_error_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
