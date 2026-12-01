"""Rate limiting on the auth routes, end to end (Phase 2c-2).

What these tests are for
------------------------
The limiter's *behaviour* is pinned by ``tests/unit/test_rate_limit.py`` (window arithmetic,
memory bounds, thread safety) and its *configuration* by ``tests/unit/test_rate_limit_config.py``
(bounds, start-up refusals). This file tests the join: that a real HTTP request to a real route
is counted under the rule the settings chose, refused with the response the API promises, and
that the refusal costs no password hashing.

The clock is injected via the ``rate_limited`` fixture, so nothing here sleeps. The limits are
the tiny ones in ``rate_limit_helpers.TEST_LIMITS`` and they reach the limiter **through
Settings**, which is the property that makes these tests meaningful: a test that built its own
``Rule`` would pass even if the routes ignored the configuration entirely.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.user import User
from app.services import auth_service
from app.services.auth_service import verify_password
from tests.integration.auth_helpers import (
    EMAIL,
    OTHER_EMAIL,
    PASSWORD,
    REGISTER_PATH,
    UNKNOWN_EMAIL,
    WRONG_PASSWORD,
    events,
    login,
    login_pair,
    logout,
    refresh,
)
from tests.integration.conftest import LimitedApi
from tests.integration.rate_limit_helpers import (
    FORWARDED_CLIENT,
    LOGIN_EMAIL_LIMIT,
    LOGIN_EMAIL_WINDOW,
    LOGIN_IP_LIMIT,
    LOGIN_IP_WINDOW,
    PROXY_PEER,
    RATE_LIMITED_DETAIL,
    REFRESH_IP_LIMIT,
    REGISTER_IP_LIMIT,
    nth_email,
)

pytestmark = pytest.mark.integration


def fail_login(api: LimitedApi, email: str):
    """One wrong-password attempt. Wrong password, not a wrong address, unless asked."""
    return login(api.client, email=email, password=WRONG_PASSWORD)


# ------------------------------------------------------------------ the per-IP login rule


def test_login_allows_the_configured_number_of_attempts_and_refuses_the_next(
    rate_limited, user: User
) -> None:
    """N through, N+1th refused - with a **different address each time**.

    The distinct addresses are the whole reason this test measures the per-IP rule: the
    per-email limit is 2 and would fire on the third attempt against one address, so a test
    reusing one address would pass while exercising the other control entirely.
    """
    api: LimitedApi = rate_limited()

    for attempt in range(LOGIN_IP_LIMIT):
        response = fail_login(api, nth_email(attempt))
        assert response.status_code == 401, f"attempt {attempt + 1}: {response.text}"

    refused = fail_login(api, nth_email(LOGIN_IP_LIMIT))
    assert refused.status_code == 429
    assert refused.json()["detail"] == RATE_LIMITED_DETAIL


def test_the_refusal_carries_a_retry_after_a_client_can_act_on(
    rate_limited, user: User
) -> None:
    """``Retry-After`` is sent, is a positive integer, and never exceeds the window.

    Without the header a well-behaved client retries immediately and keeps retrying, so a limit
    meant to *reduce* load would generate it from honest clients. The upper bound matters too:
    a value larger than the window would be a lie that keeps a legitimate user out longer than
    the policy says.
    """
    api: LimitedApi = rate_limited()
    for attempt in range(LOGIN_IP_LIMIT):
        fail_login(api, nth_email(attempt))

    refused = fail_login(api, nth_email(99))
    assert refused.status_code == 429

    retry_after = int(refused.headers["Retry-After"])
    assert 1 <= retry_after <= LOGIN_IP_WINDOW


def test_the_allowance_returns_once_the_window_has_passed(rate_limited, user: User) -> None:
    """The throttle is temporary and self-healing: no admin action, no unlock flow."""
    api: LimitedApi = rate_limited()
    for attempt in range(LOGIN_IP_LIMIT):
        fail_login(api, nth_email(attempt))
    assert fail_login(api, nth_email(98)).status_code == 429

    api.clock.advance(LOGIN_IP_WINDOW + 1)

    # 401, not 429: the request reached the authenticator again.
    assert fail_login(api, nth_email(97)).status_code == 401


# ------------------------------------------------------------------ the per-email login rule


def test_the_per_email_rule_counts_failures_and_not_successes(
    rate_limited, user: User
) -> None:
    """A user logging in correctly must never spend their own allowance.

    If the per-email rule counted every attempt, the rule protecting an account would throttle
    the account's owner for using it - and it would do so under exactly the conditions that
    look like normal life (a phone and a laptop both signing in).

    The successful logins here are deliberately more numerous than the per-email limit.
    """
    # The per-IP limit is raised out of the way: the successful logins below are also counted
    # against it (it counts EVERY attempt, by design), and with the default test limit of 5 the
    # per-IP rule would fire first and this test would measure the wrong control.
    api: LimitedApi = rate_limited(login_rate_limit_per_ip=50)

    for _ in range(LOGIN_EMAIL_LIMIT + 2):
        assert login(api.client, email=EMAIL, password=PASSWORD).status_code == 200

    # The allowance is untouched: the failures below are the first two counted against it.
    for _ in range(LOGIN_EMAIL_LIMIT):
        assert fail_login(api, EMAIL).status_code == 401
    assert fail_login(api, EMAIL).status_code == 429


def test_a_successful_login_is_not_blocked_by_another_users_failures(
    rate_limited, user: User, other_user: User
) -> None:
    """The per-email buckets are per address, so one account's trouble is not another's."""
    api: LimitedApi = rate_limited()

    for _ in range(LOGIN_EMAIL_LIMIT):
        assert fail_login(api, EMAIL).status_code == 401
    assert fail_login(api, EMAIL).status_code == 429

    assert login(api.client, email=OTHER_EMAIL, password=PASSWORD).status_code == 200


def test_the_two_login_rules_fire_independently(rate_limited, user: User) -> None:
    """Both rules are reachable, and they are reached at different attempt counts.

    Asserting the *counts* differ is what proves there are genuinely two rules on two axes. If
    one rule were accidentally enforcing the other's numbers, both halves of this test would
    still refuse eventually - and the suite would pass with a single control wearing two names.

    The two axes exist because neither sees the other's attack: a per-email counter cannot see
    one origin trying a thousand accounts once each, and a per-IP counter cannot see a thousand
    origins trying one account.
    """
    per_email: LimitedApi = rate_limited()
    attempts_to_trip_email = 0
    while fail_login(per_email, EMAIL).status_code != 429:
        attempts_to_trip_email += 1
        assert attempts_to_trip_email < 50, "the per-email rule never fired"

    per_ip: LimitedApi = rate_limited()
    attempts_to_trip_ip = 0
    while fail_login(per_ip, nth_email(attempts_to_trip_ip)).status_code != 429:
        attempts_to_trip_ip += 1
        assert attempts_to_trip_ip < 50, "the per-IP rule never fired"

    assert attempts_to_trip_email == LOGIN_EMAIL_LIMIT
    assert attempts_to_trip_ip == LOGIN_IP_LIMIT
    assert attempts_to_trip_email != attempts_to_trip_ip


# ------------------------------------------------------------------ no enumeration


def test_the_429_is_byte_identical_for_a_real_and_an_unknown_address(
    rate_limited, user: User
) -> None:
    """The limiter must not become the enumeration oracle the 401 was carefully not.

    Phase 2b made every login *failure* identical in body and headers. A rate-limit refusal
    that differed between a registered and an unregistered address would hand the same bit back
    by a new route - and it would be worse, because an attacker can reach it on purpose.

    This one is identical **structurally**, not carefully: the per-email check runs before any
    database lookup, so when the 429 is raised the server does not yet know whether the address
    exists. There is no branch that could differ because there is no knowledge to branch on.

    The per-IP limit is raised for this test so the per-email rule is the one that fires for
    both addresses, and ``X-Request-ID`` is held constant so the one field designed to differ
    does not.
    """
    api: LimitedApi = rate_limited(login_rate_limit_per_ip=50)
    headers = {"X-Request-ID": "fixed-for-comparison"}

    def trip(email: str):
        for _ in range(LOGIN_EMAIL_LIMIT):
            login(api.client, email=email, password=WRONG_PASSWORD, headers=headers)
        return login(api.client, email=email, password=WRONG_PASSWORD, headers=headers)

    existing = trip(EMAIL)
    unknown = trip(UNKNOWN_EMAIL)

    assert existing.status_code == unknown.status_code == 429
    assert existing.content == unknown.content
    assert dict(existing.headers) == dict(unknown.headers)


def test_the_429_body_names_nothing_about_why(rate_limited, user: User) -> None:
    """No rule name, no dimension, no limit, no window. A client can act on none of it."""
    api: LimitedApi = rate_limited()
    for attempt in range(LOGIN_IP_LIMIT):
        fail_login(api, nth_email(attempt))

    body = fail_login(api, nth_email(96)).json()

    assert set(body) == {"detail", "request_id"}
    assert body["detail"] == RATE_LIMITED_DETAIL
    for leak in ("ip", "email", "limit", "window", "per-", "address"):
        assert leak not in body["detail"].lower()


# ------------------------------------------------------------------ throttling, not lockout


def test_the_throttle_never_disables_the_account(
    rate_limited, user: User, db_session: Session
) -> None:
    """Throttling, not lockout - and the difference is the whole reason for this test.

    Account lockout (disable after N failures) hands any attacker a one-request denial of
    service against any user whose address they can guess, and addresses are discoverable by
    design. It also creates an unlock flow, which becomes its own attack surface: a helpdesk to
    socially engineer, or an "unlock" link that is a password reset wearing a different name.

    So the control must leave the account **untouched** and recover on its own. Asserted on the
    row, not inferred from a 200: a future change that flipped ``is_active`` would still return
    401s during the window and look identical from outside.
    """
    api: LimitedApi = rate_limited()
    for _ in range(LOGIN_EMAIL_LIMIT):
        fail_login(api, EMAIL)
    assert fail_login(api, EMAIL).status_code == 429

    db_session.expire_all()
    row = db_session.scalar(select(User).where(User.email == EMAIL))
    assert row is not None
    assert row.is_active is True, "a throttle must not deactivate an account"

    api.clock.advance(LOGIN_EMAIL_WINDOW + 1)
    assert login(api.client, email=EMAIL, password=PASSWORD).status_code == 200


# ------------------------------------------------------------------ the ordering requirement


def test_argon2_is_not_called_for_a_rate_limited_request(
    rate_limited, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ordering requirement, asserted on the mechanism rather than on a stopwatch.

    By decision D3 every login pays a real Argon2id verify - ~24 ms of CPU and a genuine 19 MiB
    allocation - and the timing equaliser makes it pay that even for addresses that do not
    exist, so an attacker needs no valid addresses to spend it. If the limit were checked after
    authentication, a refused request would still have paid in full, and the limiter would be
    bounding *guessing* while doing nothing about *resource consumption* (T4.3).

    A timing assertion would be flaky on a laptop that decides to throttle mid-test, and a
    flaky security test gets deleted. So this spies on ``verify_password``: it must be called
    for the attempts that get through and **not once** for the one that is refused.
    """
    calls: list[str] = []
    real_verify = verify_password

    def spy(password_hash: str, password: str) -> bool:
        calls.append(password_hash)
        return real_verify(password_hash, password)

    # Patched where it is *used*: auth_service imported the name into its own namespace.
    monkeypatch.setattr(auth_service, "verify_password", spy)

    api: LimitedApi = rate_limited()
    for attempt in range(LOGIN_IP_LIMIT):
        fail_login(api, nth_email(attempt))

    assert len(calls) == LOGIN_IP_LIMIT, "the allowed attempts should each hash once"
    calls_before_refusal = len(calls)

    assert fail_login(api, nth_email(95)).status_code == 429
    assert len(calls) == calls_before_refusal, "a refused request must not reach Argon2"


# ------------------------------------------------------------------ X-Forwarded-For


def test_a_spoofed_x_forwarded_for_does_not_escape_the_per_ip_limit(
    rate_limited, user: User
) -> None:
    """The header is a request header: anyone can send it, with any value.

    A limiter that believes it unconditionally has **no per-IP limit at all** - the attacker
    increments the header per request, lands in a fresh bucket every time, and the control
    reports healthy while doing nothing. With ``TRUSTED_PROXIES`` empty (the default) the peer
    address is used and the header is not read.
    """
    api: LimitedApi = rate_limited()

    for attempt in range(LOGIN_IP_LIMIT):
        response = login(
            api.client,
            email=nth_email(attempt),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": f"203.0.113.{attempt}"},
        )
        assert response.status_code == 401

    refused = login(
        api.client,
        email=nth_email(LOGIN_IP_LIMIT),
        password=WRONG_PASSWORD,
        headers={"X-Forwarded-For": "203.0.113.200"},
    )
    assert refused.status_code == 429, "a fresh forged address must not buy a fresh allowance"


def test_the_header_is_believed_when_the_peer_is_a_trusted_proxy(
    rate_limited, user: User
) -> None:
    """The other half: with the proxy listed, the forwarded address really is the key.

    Without this test the previous one would also pass if the header were simply never read -
    which is not the behaviour we want. A deployment behind a reverse proxy where every request
    is attributed to the proxy means the entire internet shares one bucket, and the per-IP
    limits throttle all legitimate users together.
    """
    api: LimitedApi = rate_limited(peer=PROXY_PEER, trusted_proxies=[PROXY_PEER])

    for attempt in range(LOGIN_IP_LIMIT):
        response = login(
            api.client,
            email=nth_email(attempt),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": FORWARDED_CLIENT},
        )
        assert response.status_code == 401

    assert (
        login(
            api.client,
            email=nth_email(50),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": FORWARDED_CLIENT},
        ).status_code
        == 429
    )

    # A different forwarded client is a different bucket - which is the point of reading it.
    assert (
        login(
            api.client,
            email=nth_email(51),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": "203.0.113.77"},
        ).status_code
        == 401
    )


def test_only_the_rightmost_untrusted_hop_is_believed(rate_limited, user: User) -> None:
    """Taking the *first* entry - what most implementations do - is trusting the client.

    A caller can send ``X-Forwarded-For: 1.2.3.4`` and the proxy appends their real address
    after it, so the leftmost entry is attacker-supplied and the rightmost untrusted one is the
    real peer. Here the forged prefix changes on every request while the real address does not,
    and all of them must land in one bucket.
    """
    api: LimitedApi = rate_limited(peer=PROXY_PEER, trusted_proxies=[PROXY_PEER])

    for attempt in range(LOGIN_IP_LIMIT):
        response = login(
            api.client,
            email=nth_email(attempt),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": f"198.51.100.{attempt}, {FORWARDED_CLIENT}"},
        )
        assert response.status_code == 401

    refused = login(
        api.client,
        email=nth_email(60),
        password=WRONG_PASSWORD,
        headers={"X-Forwarded-For": f"198.51.100.250, {FORWARDED_CLIENT}"},
    )
    assert refused.status_code == 429


def test_an_unparseable_forwarded_value_falls_back_to_the_peer(
    rate_limited, user: User
) -> None:
    """Junk in a position we would otherwise believe must not become a limiter key.

    Values further left in the list came from the caller even behind a trusted proxy, so
    without the check an attacker would be writing arbitrary strings of arbitrary length
    straight into the table whose size is bounded on purpose. Two different junk values must
    therefore share one bucket - the peer's.
    """
    api: LimitedApi = rate_limited(peer=PROXY_PEER, trusted_proxies=[PROXY_PEER])

    for attempt in range(LOGIN_IP_LIMIT):
        response = login(
            api.client,
            email=nth_email(attempt),
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": f"not-an-ip-{attempt}"},
        )
        assert response.status_code == 401

    refused = login(
        api.client,
        email=nth_email(70),
        password=WRONG_PASSWORD,
        headers={"X-Forwarded-For": "also-not-an-ip"},
    )
    assert refused.status_code == 429


# ------------------------------------------------------------------ register and refresh


def test_register_is_limited_per_source_address(rate_limited) -> None:
    """Bounds accepted risk R1 rather than closing it.

    Registration still answers 409 for an address that exists, so it is still an enumeration
    oracle - but an oracle that can be asked twice per window is a different object from one
    that can be asked forever. Also bounds T6.1, automated mass signup.
    """
    api: LimitedApi = rate_limited()

    for attempt in range(REGISTER_IP_LIMIT):
        response = api.client.post(
            REGISTER_PATH, json={"email": nth_email(attempt), "password": PASSWORD}
        )
        assert response.status_code == 201, response.text

    refused = api.client.post(
        REGISTER_PATH, json={"email": nth_email(REGISTER_IP_LIMIT), "password": PASSWORD}
    )
    assert refused.status_code == 429
    assert refused.json()["detail"] == RATE_LIMITED_DETAIL


def test_a_rate_limited_registration_creates_no_row(
    rate_limited, db_session: Session
) -> None:
    """The refusal happens before any write, so the database is untouched."""
    api: LimitedApi = rate_limited()
    for attempt in range(REGISTER_IP_LIMIT):
        api.client.post(
            REGISTER_PATH, json={"email": nth_email(attempt), "password": PASSWORD}
        )

    blocked_email = nth_email(REGISTER_IP_LIMIT)
    assert (
        api.client.post(
            REGISTER_PATH, json={"email": blocked_email, "password": PASSWORD}
        ).status_code
        == 429
    )

    assert db_session.scalar(select(User).where(User.email == blocked_email)) is None


def test_refresh_is_limited_per_source_address(
    rate_limited, client: TestClient, user: User
) -> None:
    """The unauthenticated database write (T4.3), bounded.

    Guessing is not the threat - a refresh token is a 256-bit random value - so this limit is
    not trying to stop a credential being found. Each call writes to ``refresh_tokens``, and an
    unauthenticated write endpoint with no ceiling is a resource problem whether or not the
    guesses can ever succeed.

    The session is opened through the *default* client, whose limiter is a different object, so
    the login does not spend the limited app's refresh allowance. Each rotation returns a new
    token, which is the only one the next call can use.
    """
    api: LimitedApi = rate_limited()
    token = login_pair(client, EMAIL, PASSWORD)["refresh_token"]

    for attempt in range(REFRESH_IP_LIMIT):
        response = refresh(api.client, token)
        assert response.status_code == 200, f"rotation {attempt + 1}: {response.text}"
        token = response.json()["refresh_token"]

    refused = refresh(api.client, token)
    assert refused.status_code == 429
    assert "Retry-After" in refused.headers


def test_logout_is_deliberately_not_rate_limited(rate_limited, user: User) -> None:
    """Recorded as a test because it is a decision, not an omission.

    The other three auth routes are reachable with no credential at all, which is what makes an
    unbounded request rate an anonymous resource lever. Logout requires a valid, unrevoked
    access token. Limiting it would also mean a flood could stop a legitimate user from logging
    out, inverting the control - the security-relevant direction here is that logout always
    works.

    Each iteration logs in again, because a successful logout revokes the access token it was
    made with - and it logs in through the *same* app, since every app built by this fixture
    gets its own random ``SECRET_KEY`` and would refuse a token another app signed.

    The login limit is raised out of the way so the loop is bounded only by logout's own
    (absent) limit, which is what the test is about.
    """
    api: LimitedApi = rate_limited(login_rate_limit_per_ip=100)

    for _ in range(REFRESH_IP_LIMIT + 3):
        pair = login_pair(api.client, EMAIL, PASSWORD)
        response = logout(api.client, pair["access_token"], pair["refresh_token"])
        assert response.status_code == 200, response.text


# ------------------------------------------------------------------ logging


def test_the_refusal_is_logged_without_an_address_or_a_credential(
    rate_limited, user: User, captured_logs
) -> None:
    """The event has to be actionable without becoming the directory we refuse to keep.

    The source address *is* logged, deliberately - without it the event cannot be blocked,
    correlated or told apart from a misbehaving client, and unlike an email it names no
    account. The email address is **not**, in any form: only a truncated digest, which
    correlates repeated events to one unknown address and can be confirmed by an operator who
    already suspects a specific one.
    """
    api: LimitedApi = rate_limited(login_rate_limit_per_ip=50)
    for _ in range(LOGIN_EMAIL_LIMIT):
        fail_login(api, EMAIL)
    assert fail_login(api, EMAIL).status_code == 429

    refusals = [e for e in events(captured_logs) if e.get("msg") == "rate_limit_exceeded"]
    assert refusals, "a refusal must be logged"

    by_email = [e for e in refusals if e.get("dimension") == "email"]
    assert by_email, "the per-email refusal must say which dimension fired"

    text = captured_logs.getvalue()
    assert EMAIL not in text
    assert PASSWORD not in text
    assert WRONG_PASSWORD not in text


def test_the_per_ip_refusal_records_the_address_it_refused(
    rate_limited, user: User, captured_logs
) -> None:
    api: LimitedApi = rate_limited()
    for attempt in range(LOGIN_IP_LIMIT):
        fail_login(api, nth_email(attempt))
    assert fail_login(api, nth_email(94)).status_code == 429

    refusals = [
        e
        for e in events(captured_logs)
        if e.get("msg") == "rate_limit_exceeded" and e.get("dimension") == "ip"
    ]
    assert refusals
    assert refusals[-1]["client_ip"]
    assert refusals[-1]["scope"] == "login"
    assert refusals[-1]["retry_after_seconds"] >= 1


# ------------------------------------------------------------------ the disable switch


def test_disabling_the_limiter_removes_every_limit(rate_limited, user: User) -> None:
    """The counterpart to the production start-up refusal.

    The flag has to genuinely do nothing-at-all, or a developer poking at the API by hand would
    still hit limits and would reach for something worse. Paired with
    ``test_production_refuses_to_start_with_rate_limiting_disabled``: together they say the
    switch works *and* cannot be shipped.
    """
    api: LimitedApi = rate_limited(rate_limit_enabled=False)

    for _ in range(LOGIN_IP_LIMIT * 3):
        assert fail_login(api, EMAIL).status_code == 401

    assert login(api.client, email=EMAIL, password=PASSWORD).status_code == 200


def test_the_limits_are_read_from_settings_and_not_hardcoded(rate_limited, user: User) -> None:
    """Changing the setting must change the behaviour, or the earlier tests prove nothing.

    Every test above uses ``TEST_LIMITS``; if the route ignored configuration and used a
    constant, those tests would still pass whenever the constant happened to be larger. This
    one moves the number and watches the refusal move with it.
    """
    api: LimitedApi = rate_limited(login_rate_limit_per_ip=1)

    assert fail_login(api, nth_email(0)).status_code == 401
    assert fail_login(api, nth_email(1)).status_code == 429
