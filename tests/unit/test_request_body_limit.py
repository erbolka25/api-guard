"""The global request-body ceiling (Phase 4a, OWASP API4 / T4.2).

Unit tests, with no database and no application: the middleware is pure ASGI and the subject of
every test here is the middleware itself, so each one wraps a *recording* endpoint rather than a
real route. That is what lets the central assertion be made at all - **the handler is never
called** - which is the difference between a limit that bounds consumption and a limit that
reports on it after the work is done.

The non-vacuity probe is in ``test_the_control_is_not_vacuous`` at the bottom: the same requests
against an app with no middleware, asserting they are *accepted*. Without it every test here
would pass against a middleware that refused nothing, as long as the bodies happened to be
rejected for some other reason.
"""

from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.core.body_limit import BODY_TOO_LARGE_DETAIL, RequestBodySizeLimitMiddleware
from app.core.errors import register_exception_handlers
from app.core.middleware import REQUEST_ID_HEADER, RequestIdMiddleware

#: Small enough that a test body is readable in a failure message, large enough that a minimal
#: JSON object fits well inside it. The production default is 128 KiB and is asserted separately
#: in `test_config.py`; using it here would mean every test allocated 128 KB to prove an
#: inequality.
LIMIT = 512

PATH = "/record"

#: Pinned by the one test that asserts a NUMBER is absent from an error body.
#:
#: The error envelope carries a request id, and the default is 32 random hex characters - so a
#: run whose id happened to contain "512" failed `str(LIMIT) not in response.text` against a
#: response that had disclosed nothing at all. That is exactly what happened on 2026-12-13, with
#: request id `9fe5004f731d44ba9b663377251249f8` (`...6633772512 49f8`); the same run passed in
#: CI on the identical commit, which is the signature of a flake rather than a regression.
#:
#: This value contains **no digits**, which is the property the test needs and asserts: with it
#: pinned, every digit in the response must have come from the middleware. Pinning the request id
#: is this project's existing idiom wherever an error body is compared - see
#: `test_admin_surface.py`, `test_deactivated_subject.py`, `test_notes.py` and three others.
PINNED_REQUEST_ID = "pinned-request-id-with-no-digits"


class Recorder:
    """Counts handler calls and remembers the body it was given.

    A plain object rather than a `list` closure so that an assertion failure prints something
    legible, and so `received_body` can distinguish "never called" (None) from "called with an
    empty body" (b"") - which is exactly the confusion a replayed `receive` could cause.
    """

    def __init__(self) -> None:
        self.calls = 0
        self.received_body: bytes | None = None


def build_app(*, limit: int | None = LIMIT) -> tuple[FastAPI, Recorder]:
    """An app whose one route records that it ran. ``limit=None`` installs no middleware.

    The middleware order mirrors `create_app` exactly - request id outermost, body limit inside
    it - because one of the assertions below is that the 413 carries `X-Request-ID`, and that is
    a property of the *order*, not of the middleware. A test that installed them the other way
    round would be testing an arrangement the application does not have.
    """
    app = FastAPI()
    recorder = Recorder()

    @app.post(PATH)
    async def record(request: Request) -> dict[str, int]:
        recorder.calls += 1
        recorder.received_body = await request.body()
        return {"length": len(recorder.received_body)}

    if limit is not None:
        app.add_middleware(RequestBodySizeLimitMiddleware, max_bytes=limit)
    app.add_middleware(RequestIdMiddleware)
    register_exception_handlers(app)
    return app, recorder


def chunks(total: int, *, size: int = 64):
    """A generator body, which is how httpx sends a request with **no** ``Content-Length``.

    This is the whole point of the second check. httpx sets `Transfer-Encoding: chunked` for an
    iterator body, so the request genuinely arrives without a declared length - the test is not
    simulating the condition by deleting a header, it is producing it the way a client does.
    """
    sent = 0
    while sent < total:
        piece = min(size, total - sent)
        yield b"c" * piece
        sent += piece


def test_an_oversized_content_length_is_refused_before_the_handler_runs() -> None:
    """The cheap check: refused on the declared size, and the route never executes."""
    app, recorder = build_app()
    with TestClient(app) as client:
        response = client.post(
            PATH, content=b"x" * (LIMIT + 1), headers={"content-type": "application/json"}
        )

    assert response.status_code == 413
    assert recorder.calls == 0, "the handler ran; the limit was enforced too late to bound work"
    assert recorder.received_body is None


def test_a_body_with_no_content_length_is_refused_on_what_was_actually_sent() -> None:
    """The check that cannot be evaded.

    A limiter that trusts `Content-Length` is bypassed by leaving it out, which HTTP/1.1 permits
    (`Transfer-Encoding: chunked`) and HTTP/2 does by construction. If this test ever fails while
    the one above passes, the control has become decoration: it would refuse the honest client
    who declares 50 MB and accept the attacker who declares nothing.
    """
    app, recorder = build_app()
    with TestClient(app) as client:
        response = client.post(
            PATH,
            content=chunks(LIMIT + 1),
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 413
    assert recorder.calls == 0


def test_a_content_length_that_lies_low_does_not_buy_a_larger_body() -> None:
    """A header claiming 10 bytes followed by a body far over the limit is still refused.

    The other half of "the header is a claim the client makes about itself". The declared-size
    check passes here - 10 is under the limit - so the only thing that can refuse this request is
    the count of what actually arrived.
    """
    app, recorder = build_app()
    with TestClient(app) as client:
        response = client.request(
            "POST",
            PATH,
            content=b"z" * (LIMIT * 4),
            headers={"content-type": "application/json", "content-length": "10"},
        )

    assert response.status_code == 413
    assert recorder.calls == 0


@pytest.mark.parametrize("size", [LIMIT - 1, LIMIT])
def test_a_body_up_to_and_including_the_limit_is_accepted(size: int) -> None:
    """The boundary is inclusive, and tested **at** it rather than near it.

    ``max_bytes`` is a maximum, so a body of exactly that many bytes must pass. An off-by-one
    here would be invisible in production and would show up as a 413 on the largest legitimate
    note - the body this ceiling was sized for, which is the one case nobody tests by hand.
    """
    app, recorder = build_app()
    body = b"a" * size
    with TestClient(app) as client:
        response = client.post(PATH, content=body, headers={"content-type": "application/json"})

    assert response.status_code == 200
    assert response.json() == {"length": size}
    assert recorder.calls == 1
    assert recorder.received_body == body, "the replayed body differs from what was sent"


def test_a_chunked_body_exactly_at_the_limit_is_accepted() -> None:
    """The inclusive boundary again, on the path with no declared length.

    Separate from the parametrised test above because the two checks are different code: this
    one exercises the accumulate-and-replay loop across several `http.request` messages, where an
    off-by-one in the running total would live.
    """
    app, recorder = build_app()
    with TestClient(app) as client:
        response = client.post(
            PATH, content=chunks(LIMIT), headers={"content-type": "application/json"}
        )

    assert response.status_code == 200
    assert response.json() == {"length": LIMIT}
    assert recorder.received_body == b"c" * LIMIT


def test_the_refusal_carries_the_same_error_shape_as_every_other_error() -> None:
    """413 with ``{"detail", "request_id"}``, JSON, and the request id in the header too.

    This is the property that cost us Starlette's own `RequestBodyLimitMiddleware` (see the
    module docstring in app/core/body_limit.py): its declared-length path answers `text/plain`
    with no request id. "Every error has the same shape" either holds everywhere or is not a
    property, so it is asserted field by field rather than by eyeballing a status code.
    """
    app, _ = build_app()
    with TestClient(app) as client:
        response = client.post(
            PATH, content=b"x" * (LIMIT + 1), headers={"content-type": "application/json"}
        )

    assert response.status_code == 413
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert set(body) == {"detail", "request_id"}
    assert body["detail"] == BODY_TOO_LARGE_DETAIL
    assert body["request_id"] == response.headers[REQUEST_ID_HEADER]


def test_the_refusal_names_no_number_and_echoes_no_body() -> None:
    """The 413 says nothing about the limit, and nothing about what was sent.

    Two leaks in one assertion. The *limit* is withheld because an anonymous caller who learns
    it knows exactly how large a body to send to sit underneath it. The *content* is withheld
    because every other error in this API withholds it - the 422 handler strips pydantic's
    `input` field for precisely this reason - and a body-size error that echoed the body would
    be the largest reflection in the codebase.

    The request id is pinned to a digit-free value. Before that it was random, and this test
    was the flakiest in the suite at roughly 1.5% a run: see `PINNED_REQUEST_ID`.
    """
    app, _ = build_app()
    marker = "SENSITIVE-MARKER-DO-NOT-REFLECT"
    payload = json.dumps({"secret": marker, "pad": "q" * LIMIT}).encode()
    with TestClient(app) as client:
        response = client.post(
            PATH,
            content=payload,
            headers={
                "content-type": "application/json",
                REQUEST_ID_HEADER: PINNED_REQUEST_ID,
            },
        )

    assert response.status_code == 413
    assert marker not in response.text

    # The two assertions below search the response for a short decimal number, so they are only
    # meaningful if no digit in the response came from somewhere else. Both halves of that are
    # checked rather than assumed: the pinned id has no digits, and it really was accepted (an
    # id the middleware rejected would be replaced by 32 random hex characters, putting the
    # flake straight back).
    assert not any(character.isdigit() for character in PINNED_REQUEST_ID)
    assert response.headers[REQUEST_ID_HEADER] == PINNED_REQUEST_ID

    assert str(LIMIT) not in response.text
    assert str(len(payload)) not in response.text


def test_a_request_with_no_body_at_all_is_untouched() -> None:
    """A GET passes through, which is not as obvious as it looks.

    The middleware reads the body itself, so every request - body or not - goes through the
    accumulate loop. A loop that waited for a chunk that never comes would hang every GET in the
    API, and the failure mode would be a timeout rather than a wrong answer.
    """
    app = FastAPI()

    @app.get("/ping")
    async def ping() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(RequestBodySizeLimitMiddleware, max_bytes=LIMIT)
    app.add_middleware(RequestIdMiddleware)
    register_exception_handlers(app)

    with TestClient(app) as client:
        response = client.get("/ping")

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_a_limit_of_zero_is_refused_at_construction() -> None:
    """A ceiling of 0 refuses every request with a body: an outage dressed as a control.

    `Settings` already refuses it with `ge=1_024`, so this is the second line - and it is worth
    having because the middleware can be constructed directly, which is what a test or a script
    would do. The same reasoning as `Rule.__post_init__` refusing a rate limit of 0.
    """
    with pytest.raises(ValueError, match="at least 1"):
        RequestBodySizeLimitMiddleware(FastAPI(), max_bytes=0)


def test_the_control_is_not_vacuous() -> None:
    """**Remove the middleware and the 413 tests fail.** The probe, run as a test.

    Every assertion above would hold against a middleware that refused nothing, provided the
    bodies were rejected for some other reason - a parse failure, a missing field, a 422. This
    sends the two oversized bodies to an app with no middleware installed and asserts they are
    **accepted**, which fixes the cause of the refusals above as the middleware and not the
    payload.

    It runs on every CI run rather than being a probe somebody performed once by hand on an
    afternoon, which is the mechanism complaint Phase 5 makes about the earlier non-vacuity
    checks in this project.
    """
    app, recorder = build_app(limit=None)
    with TestClient(app) as client:
        declared = client.post(
            PATH, content=b"x" * (LIMIT + 1), headers={"content-type": "application/json"}
        )
        streamed = client.post(
            PATH, content=chunks(LIMIT + 1), headers={"content-type": "application/json"}
        )

    assert declared.status_code == 200, "without the middleware an oversized body must be served"
    assert streamed.status_code == 200
    assert declared.json() == {"length": LIMIT + 1}
    assert streamed.json() == {"length": LIMIT + 1}
    assert recorder.calls == 2
