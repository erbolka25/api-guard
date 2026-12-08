"""A global ceiling on the request body, enforced before the application is entered (API4/T4.2).

The gap this closes
-------------------
Every field this API accepts is length-bounded - a note's `content` at 20 000 characters in the
schema, in the column type and in a `CHECK` constraint - and none of those bounds help here.
They are enforced by pydantic, which runs **after** Starlette has read the whole body and
handed it to a JSON parser. So a 50 MB body aimed at `POST /api/v1/notes` is received in full,
buffered in memory, parsed, and *then* rejected with a 422. The per-field limits bound what
gets **stored**; they bound nothing about what gets **spent**, and spending is the subject of
API4. Phase 3b recorded this in `docs/THREAT_MODEL.md` T4.2 as the honest limit of its answer;
this is it closed.

Why both checks exist, and why the second is the real one
--------------------------------------------------------
**`Content-Length` is a claim the client makes about itself.** Checking it is worth doing - it
is the only way to refuse a large body *without reading any of it*, the cheapest possible
refusal - but a limiter that checks only `Content-Length` is bypassed by **leaving the header
out**. HTTP/1.1 does not require it: a request may use `Transfer-Encoding: chunked` and send an
unbounded number of chunks, and an HTTP/2 request carries no `Content-Length` either. A
header-only check therefore refuses the honest client that declares 50 MB and accepts the
attacker who declares nothing, which is exactly backwards. It is also defeated by a header that
*lies low* - `Content-Length: 100` followed by 50 MB of body.

So there are two checks and they are not redundant:

1. **Declared size** - refuse before a single byte of body is read.
2. **Actual size** - count the bytes as they arrive and stop at the limit. This is the check
   that cannot be evaded, because it measures what was sent rather than what was claimed.

The first is an optimisation of the second. Removing it would cost bandwidth and no security;
removing the second would make the whole control decoration.

Why the body is read **here**, before the application runs
----------------------------------------------------------
This middleware reads the body itself, up to the limit, and replays it to the application. The
obvious alternative - wrap `receive`, count as the application pulls chunks, and abort when the
total is exceeded - is what Starlette's own middleware does (below), and it refuses *too late*
to bound much. By the time a route function calls `await request.body()`, FastAPI has already
resolved every dependency: for `POST /api/v1/notes` that is an access-token decode, a database
session, a user lookup and a membership check. An oversized body would pay for all of it and
then be refused. Refusing before the application is entered means **the route function is never
called and no dependency runs**, which is the difference between bounding consumption and
reporting on it.

The cost, stated rather than discovered: no endpoint can stream a request body through this
middleware, because the body is materialised before the application sees it. Nothing here
streams one - every route parses JSON, which buffers the whole body anyway - and the buffer is
bounded by the limit, which is the point of having one. An endpoint that ever needs to stream
(a file upload) must be exempted deliberately, and that exemption should be hard to write.

Why not Starlette's `RequestBodyLimitMiddleware` / FastAPI's `max_body_size=`
-----------------------------------------------------------------------------
Starlette 1.10 ships `starlette.middleware.body_limit.RequestBodyLimitMiddleware` and FastAPI
0.165 exposes it as `FastAPI(max_body_size=...)` with per-route overrides. It was tried first,
because reimplementing a pinned dependency's vetted mechanism is usually the wrong instinct.
**It was measured and rejected on one concrete behaviour**, not on taste:

    FastAPI(max_body_size=2048), an oversized Content-Length:
      413, Content-Type: text/plain, body `Content Too Large`, and NO X-Request-ID
    the same app, the same limit, an oversized chunked body (no Content-Length):
      413, body {"detail": "Content Too Large", "request_id": "..."}

The two differ because `RequestBodyLimitResponder.send_with_limit` **discards the application's
response** and substitutes a `PlainTextResponse` whenever the declared length exceeded the
limit. That is a defensible choice for a framework - the connection cannot be reused, so there
is little point finishing a polite response - and it is not one this API can take: it means the
most common oversized request gets a plain-text body with no `request_id` and no
`X-Request-ID`, so the one field a user can quote and the one field that ties a response to a
log line are both missing from an error. "Same shape for every error" either holds everywhere or
is not a property.

The second reason is the ordering above: the built-in raises from inside `receive`, so the route
and its dependencies have already run.

Setting both was considered and is worse than either: Starlette's responder would override this
middleware's JSON 413 with its plain-text one for exactly the declared-length case, so the
project would have two limits and the weaker response.
"""

from __future__ import annotations

import logging

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.status import HTTP_413_CONTENT_TOO_LARGE
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import error_payload, request_id_of_scope
from app.core.middleware import REQUEST_ID_HEADER

logger = logging.getLogger(__name__)

#: The one body every refusal carries. It does **not** name the configured limit, which is a
#: deliberate omission: the number is a capacity decision about this deployment, and telling an
#: anonymous caller exactly how large a body is accepted hands them the one input they need to
#: sit just underneath it. An honest developer reads it once in the README; an attacker would
#: otherwise read it from every refusal.
BODY_TOO_LARGE_DETAIL = "Request body too large"


class RequestBodySizeLimitMiddleware:
    """Refuse a request whose body exceeds ``max_bytes``, declared or actual."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        if max_bytes < 1:
            # A limit of 0 would refuse every request carrying a body, which is an outage
            # dressed as a control - the same mistake as a rate limit of 0. `Settings` already
            # refuses it; this is the second line, because the middleware can be constructed
            # directly and a test or a script is exactly who would do that.
            raise ValueError("max_bytes must be at least 1.")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # Websocket and lifespan scopes have no request body in this sense. Passed through
            # untouched rather than guessed at, the same shape as RequestIdMiddleware.
            await self.app(scope, receive, send)
            return

        # ---- check 1: the declared size, before any body is read ---------------------------
        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await self._refuse(scope, receive, send, reason="content_length")
            return

        # ---- check 2: the actual size, as it arrives ---------------------------------------
        body = bytearray()
        disconnected = False
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                # The client went away mid-body. Stop reading and let the application see the
                # disconnect, which is what it would have seen without this middleware.
                disconnected = True
                break
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                await self._refuse(scope, receive, send, reason="streamed")
                return
            if not message.get("more_body", False):
                break

        await self.app(scope, _replay(bytes(body), receive, disconnected), send)

    async def _refuse(self, scope: Scope, receive: Receive, send: Send, *, reason: str) -> None:
        """Send the one 413. Identical for both checks, and generic.

        The reason is logged so the two cases can be told apart **internally** - a run of
        `content_length` refusals is a misconfigured client, while a run of `streamed` ones is
        somebody probing for a header-only limiter - while the response stays byte-identical.
        The same split decision D6 makes about authentication failures: the response is for the
        caller, the log is for us.
        """
        request_id = request_id_of_scope(scope)
        logger.warning(
            "request_body_too_large",
            extra={
                "request_id": request_id,
                "reason": reason,
                "path": scope.get("path", ""),
                "method": scope.get("method", ""),
                # The LIMIT, not the number of bytes received. The size is attacker-chosen and
                # unbounded, so logging it would let a caller write an arbitrary number into our
                # logs; the limit is ours, and it is the number an operator reading this line
                # actually needs.
                "limit_bytes": self.max_bytes,
            },
        )
        response = JSONResponse(
            status_code=HTTP_413_CONTENT_TOO_LARGE,
            content=error_payload(BODY_TOO_LARGE_DETAIL, request_id),
            headers={REQUEST_ID_HEADER: request_id},
        )
        # `receive` is handed on so the response can notice a client disconnect while it is
        # being written. It is safe here *because this middleware does the reading*: the
        # application is never entered, so there is no second consumer of the stream to
        # confuse, and the remaining body is simply never read.
        await response(scope, receive, send)


def _replay(body: bytes, receive: Receive, disconnected: bool) -> Receive:
    """A ``receive`` that hands the application the body already read, then defers.

    The application must see exactly what it would have seen without this middleware: one
    complete `http.request`, and afterwards whatever the server has to say (in practice an
    `http.disconnect`). Deferring to the real `receive` after the replay rather than returning
    a canned disconnect matters for a long-running handler, which legitimately polls for a
    disconnect while it works.
    """
    replayed = False

    async def replay_receive() -> Message:
        nonlocal replayed
        if not replayed:
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}
        if disconnected:
            # Already seen; the real `receive` would raise or block rather than repeat it.
            return {"type": "http.disconnect"}
        return await receive()

    return replay_receive


def _declared_length(scope: Scope) -> int | None:
    """``Content-Length`` as an int, or None if absent or unparseable.

    A header that is not a number is treated as **absent** rather than as a refusal. Being
    strict here would be a second, weaker request-framing check in the wrong layer: the ASGI
    server has already parsed the request line and the framing, so a `Content-Length: banana`
    either never reaches us or was handled upstream. Treating it as absent costs nothing,
    because the streamed count then enforces the limit anyway - the fallback is the *strong*
    check, not the weak one.
    """
    raw = Headers(scope=scope).get("content-length")
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None
