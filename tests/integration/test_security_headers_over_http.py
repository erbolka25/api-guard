"""The security headers against the **real** routes, including a really-tripped rate limiter.

`tests/unit/test_security_headers.py` proves the mechanism and covers all nine response types,
four of them from routes added in the test because their real producers need a database. This
module is the other half: the statuses the real application really produces, with a real
credential, a real duplicate registration and a real 429 from the real limiter.

Why both, rather than only this one
-----------------------------------
The unit module is where the inventory lives, because it can reach every status cheaply and
therefore covers the one that was actually broken (the 500, which bypasses the middleware). It
pays for that with synthetic routes for four statuses. The gap that leaves is narrow but real:
a synthetic route proves the *handler* carries the headers and says nothing about whether the
real route that should reach that handler does. So the three statuses with a real, database-bound
producer are exercised here against the routes a client actually calls.

What this module cannot reach, stated rather than left out
----------------------------------------------------------
- **500** - there is no way to make a real route raise without changing it, which is the point of
  not having one. Covered in the unit module, where the exception is raised deliberately.
- **503** - both producers are the saturation of a real resource. The hashing cap has its own
  concurrency module (`test_hashing_capacity.py`) and the database timeouts theirs
  (`test_database_timeouts.py`); neither is cheap to arrange and the response shape is identical
  for both because they share `_service_unavailable`.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from app.core.headers import CONSTANT_HEADERS, STRICT_CSP
from tests.integration.auth_helpers import ME_PATH, PASSWORD, REGISTER_PATH, auth
from tests.integration.conftest import LimitedApi
from tests.integration.rate_limit_helpers import REGISTER_IP_LIMIT, nth_email

pytestmark = pytest.mark.integration

#: Asserted on every response below. The CSP is checked by value separately, because its value
#: is the one that varies by path.
REQUIRED_HEADERS = (*CONSTANT_HEADERS, "Content-Security-Policy")

WORKSPACES_PATH = "/api/v1/workspaces"


def _assert_headers(response: object, label: str) -> None:
    """One helper, so every case below asserts the same set rather than its author's memory."""
    headers = response.headers  # type: ignore[attr-defined]
    missing = [name for name in REQUIRED_HEADERS if name not in headers]
    assert not missing, f"{label} is missing {missing}"
    assert headers["Content-Security-Policy"] == STRICT_CSP, label
    assert headers["Cache-Control"] == "no-store", label
    assert headers["X-Content-Type-Options"] == "nosniff", label
    assert headers["Referrer-Policy"] == "no-referrer", label


def test_a_real_409_from_a_duplicate_registration_carries_the_headers(
    client: TestClient,
) -> None:
    """The 409 the API really answers, from the unique index rather than a pre-check."""
    email = "headers-duplicate@example.com"
    first = client.post(REGISTER_PATH, json={"email": email, "password": PASSWORD})
    assert first.status_code == 201, first.text

    second = client.post(REGISTER_PATH, json={"email": email, "password": PASSWORD})

    assert second.status_code == 409, second.text
    _assert_headers(second, "the duplicate-registration 409")
    _assert_headers(first, "the registration 201")


def test_a_real_429_from_the_rate_limiter_carries_the_headers_and_keeps_retry_after(
    rate_limited: Callable[..., LimitedApi],
) -> None:
    """**The case the unit module can only simulate.** A really-tripped limiter.

    `Retry-After` is asserted alongside the security headers for the reason the unit module gives:
    a middleware that assigned a fresh header map instead of adding to the existing one would pass
    every "the header is present" assertion while stripping the one header that stops a
    well-behaved client retrying immediately - turning a response that exists to shed load into
    one that generates it.
    """
    api = rate_limited()

    for index in range(REGISTER_IP_LIMIT):
        permitted = api.client.post(
            REGISTER_PATH, json={"email": nth_email(index), "password": PASSWORD}
        )
        assert permitted.status_code == 201, permitted.text

    refused = api.client.post(
        REGISTER_PATH, json={"email": nth_email(REGISTER_IP_LIMIT), "password": PASSWORD}
    )

    assert refused.status_code == 429, refused.text
    _assert_headers(refused, "the rate limiter's 429")
    assert refused.headers["Retry-After"], "the 429 lost its Retry-After"


def test_a_real_401_and_a_real_404_from_the_tenant_routes_carry_the_headers(
    client: TestClient,
) -> None:
    """The two statuses a client meets most often, from the routes that really produce them.

    The 404 is the **authorization** 404 - a workspace the caller is not a member of is
    indistinguishable from one that does not exist (API1) - rather than a router 404, which the
    unit module covers. Worth having both: they are produced by the same handler from two very
    different places, and this one runs after a token decode and a database query.
    """
    unauthenticated = client.get(ME_PATH)
    assert unauthenticated.status_code == 401, unauthenticated.text
    _assert_headers(unauthenticated, "the unauthenticated 401")

    email = "headers-tenant@example.com"
    registered = client.post(REGISTER_PATH, json={"email": email, "password": PASSWORD})
    assert registered.status_code == 201, registered.text
    token = client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    ).json()["access_token"]

    stranger = client.get(f"{WORKSPACES_PATH}/{uuid.uuid4()}", headers=auth(token))

    assert stranger.status_code == 404, stranger.text
    _assert_headers(stranger, "the non-member 404")


def test_a_real_413_from_the_body_ceiling_carries_the_headers(client: TestClient) -> None:
    """The 413 is answered by middleware **before the application is entered** (Phase 4a).

    Which makes it the clearest demonstration of why the header middleware is outermost: the
    response that never reaches a route still carries every header, because the only middleware
    outside the one that produced it is the one that adds them.
    """
    body = json.dumps({"email": "x" * 200_000 + "@example.com", "password": PASSWORD}).encode()

    response = client.post(
        REGISTER_PATH, content=body, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413, response.text
    _assert_headers(response, "the body ceiling's 413")
