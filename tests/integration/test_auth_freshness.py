"""Step-up authentication freshness on `GET /users/me/security-events` (Phase 2c-4).

What is being tested, and why it needed its own file
----------------------------------------------------
Phase 2c-3 added the `fid` check, which kills a stolen session the moment reuse detection fires.
It left accepted risk **R7**: *before* detection, a thief holding an access token from a live
family is indistinguishable from the owner and can read the owner's security history - including
whether anything has been detected yet, which is the one fact the design exists to withhold.

Freshness narrows that window. Reading the page now requires a **password verification within
`SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES`**, read from `refresh_token_families.auth_time` in the
database and never from a token claim. The property the whole control rests on is that
**rotation cannot renew it**: `auth_time` is written only by `start_session`, which runs only
after a password verifies. If a refresh could stamp a new `auth_time`, the gate would be
permanently open for exactly the attacker it is meant to stop - and it would fail *silently*,
with every test in this file still passing except the ones that measure it after rotating.

So the tests are written from the attacker's side wherever possible: they hold a token that is
cryptographically perfect, unexpired, not on the deny-list, and whose family is alive, and they
ask whether it opens this door.

No test here sleeps. Time is a dependency (`app.api.deps.get_now`) that the `time_controlled`
fixture replaces with a clock the test assigns - because a window measured in minutes is either
faked or waited for, and a suite that waited would have to shrink the window to a value nobody
would deploy.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import create_access_token
from app.models.token import RefreshTokenFamily
from app.models.user import User
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    EMAIL,
    EVENTS_PATH,
    ME_PATH,
    PASSWORD,
    auth,
    login_pair,
    refresh,
    refresh_row,
    unverified_claims,
)

pytestmark = pytest.mark.integration

# The production default (10) is what the tests below assume unless they override it.
DEFAULT_MAX_AGE_MINUTES = 10

# The refresh endpoint allows 30 requests per minute per address (2c-2), and the rotation tests
# here deliberately make dozens of them in quick succession. Raised through Settings, like the
# login limits in test_security_events.py: a rate limit is policy configuration, not a security
# floor - the deliberate contrast is decision D3, where the Argon2 floor has no test escape
# hatch at all. Note the limiter keeps the REAL clock in these tests; only `get_now` is faked.
UNLIMITED_REFRESH = {"refresh_rate_limit_per_ip": 1_000}

# The RFC 9470 challenge a stale session must get, and the exact string a client parses.
STEP_UP_ERROR = 'error="insufficient_user_authentication"'


def events(client: TestClient, access_token: str):
    return client.get(EVENTS_PATH, headers=auth(access_token))


def me(client: TestClient, access_token: str):
    return client.get(ME_PATH, headers=auth(access_token))


def families(db: Session, user: User) -> list[RefreshTokenFamily]:
    """Every session row this user has, oldest verification first. Read from the database."""
    db.expire_all()
    return list(
        db.scalars(
            select(RefreshTokenFamily)
            .where(RefreshTokenFamily.user_id == user.id)
            .order_by(RefreshTokenFamily.auth_time)
        )
    )


def assert_step_up_challenge(response) -> None:
    """A stale session gets a 401, the generic body, and the RFC 9470 challenge.

    All three are asserted together because each one alone would pass a broken
    implementation: a 403 with the right header is the wrong status, a 401 with a narrating
    body breaks the identical-failures rule (D6), and a 401 with a bare `Bearer` challenge
    sends a correct client into a refresh loop it cannot escape.
    """
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL
    challenge = response.headers["WWW-Authenticate"]
    assert challenge.startswith("Bearer ")
    assert STEP_UP_ERROR in challenge


# ------------------------------------------------------------------ the gate opens and shuts


def test_a_fresh_login_can_read_its_own_security_events(
    time_controlled, user: User
) -> None:
    """The positive control, and it is not a formality.

    A gate that compared the wrong two values - or compared a naive datetime to an aware one,
    which raises - would refuse everybody, and "nobody can read their history" is a failure
    mode that every negative test in this file would happily call a pass.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)

    response = events(api.client, pair["access_token"])

    assert response.status_code == 200, response.text


def test_the_same_access_token_stops_working_here_once_the_login_is_too_old(
    time_controlled, user: User
) -> None:
    """The headline case: a *valid* token is refused because the password proof is stale.

    Nothing about the token changed between the two calls. Same string, same signature, same
    unexpired `exp`, same live family. What changed is how long ago somebody proved they knew
    the password, which is a fact about the session and is read from the database.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)
    assert events(api.client, pair["access_token"]).status_code == 200, "setup: fresh"

    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)

    assert_step_up_challenge(events(api.client, pair["access_token"]))


def test_a_stale_session_is_not_logged_out_it_is_only_refused_here(
    time_controlled, user: User
) -> None:
    """Freshness must be a gate on one endpoint, not a session-wide expiry.

    If staleness logged the caller out, `SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES` would silently
    become the maximum session length - a 10-minute re-login cycle for everybody - and the
    first operator to notice would raise it to 60 and take the control with it. This is the
    test that distinguishes "step-up required" from "credential dead", and it is also what
    proves the 401 above comes from the gate rather than from the fake clock having broken the
    token.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)

    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)

    assert_step_up_challenge(events(api.client, pair["access_token"]))
    # The same token, against a route that asks only for authentication.
    assert me(api.client, pair["access_token"]).status_code == 200
    # And the session can still be rotated: the gate does not revoke anything.
    assert refresh(api.client, pair["refresh_token"]).status_code == 200


def test_the_stale_body_is_identical_to_every_other_401(
    time_controlled, user: User
) -> None:
    """Only the challenge header may differ. The body must not say what went wrong.

    The header is a deliberate, documented exception to this project's refusal to send RFC 6750
    error codes (see `_stale_authentication`): a client cannot otherwise tell "re-enter your
    password" from "your token is broken", and on a bare 401 it would refresh forever. The
    *body* gets no such exception, because a body is what a human reads and an attacker greps.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)
    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)

    stale = events(api.client, pair["access_token"])
    garbage = events(api.client, "not.a.token")

    assert stale.status_code == garbage.status_code == 401
    # Compared field by field, with `request_id` dropped: every error body in this API carries
    # the request's own correlation id, so two responses are never byte-identical and comparing
    # raw bytes would be asserting that the ids collide. The *fields* must match - same keys,
    # same detail - which is the property D6 is about.
    assert stale.json().keys() == garbage.json().keys()
    assert {k: v for k, v in stale.json().items() if k != "request_id"} == {
        k: v for k, v in garbage.json().items() if k != "request_id"
    }
    # The challenge is where the difference lives, and it is machine-readable only.
    assert garbage.headers["WWW-Authenticate"] == "Bearer"
    assert STEP_UP_ERROR in stale.headers["WWW-Authenticate"]


# ------------------------------------------------------------------ rotation cannot renew it


def test_rotating_every_minute_for_thirty_minutes_does_not_keep_the_session_fresh(
    time_controlled, user: User
) -> None:
    """The property the whole control rests on, tested the way an attacker would break it.

    Thirty rotations, one per minute, each producing a brand-new access token with a brand-new
    `jti` and a brand-new `exp`. Every one of them is a *current* credential. None of them is a
    new *authentication*: the family's `auth_time` still names the login thirty minutes ago, so
    the gate is shut and stays shut.

    An implementation that stamped `auth_time` at rotation would pass every other test in this
    file and fail this one - which is why it exists, and why the non-vacuity probe in
    DEVELOPMENT_LOG.md deliberately introduced that bug to watch this fail.
    """
    api = time_controlled(**UNLIMITED_REFRESH)
    pair = login_pair(api.client, EMAIL, PASSWORD)
    refresh_token = pair["refresh_token"]
    access_token = pair["access_token"]

    for minute in range(30):
        api.clock.advance(minutes=1)
        rotated = refresh(api.client, refresh_token)
        assert rotated.status_code == 200, f"rotation {minute} failed: {rotated.text}"
        refresh_token = rotated.json()["refresh_token"]
        access_token = rotated.json()["access_token"]

    # The newest token is seconds old and perfectly valid everywhere else...
    assert me(api.client, access_token).status_code == 200
    # ...and still not a recent password verification.
    assert_step_up_challenge(events(api.client, access_token))


def test_ten_rotations_leave_auth_time_byte_identical(
    time_controlled, user: User, db_session: Session
) -> None:
    """Asserted on the stored value, not only on the endpoint's answer.

    The endpoint could be right for the wrong reason - a gate that ignored `auth_time` entirely
    and compared the token's `iat` would also refuse a thirty-minute-old session. This test
    reads the column the control is built on, before and after ten rotations, and requires the
    value to be unchanged down to its serialisation. It also requires that no *second* family
    appeared: a rotation that created a new session would reset freshness just as effectively
    as writing to the column.
    """
    api = time_controlled(**UNLIMITED_REFRESH)
    pair = login_pair(api.client, EMAIL, PASSWORD)

    [family] = families(db_session, user)
    family_id = family.id
    before = family.auth_time
    created_before = family.created_at

    refresh_token = pair["refresh_token"]
    for rotation in range(10):
        api.clock.advance(minutes=1)
        rotated = refresh(api.client, refresh_token)
        assert rotated.status_code == 200, f"rotation {rotation} failed: {rotated.text}"
        refresh_token = rotated.json()["refresh_token"]

    [after_family] = families(db_session, user)
    assert after_family.id == family_id, "rotation must not start a new session"
    assert after_family.auth_time == before
    # "Byte-identical" taken literally: same instant, same offset, same text.
    assert after_family.auth_time.isoformat() == before.isoformat()
    assert after_family.created_at == created_before
    # The chain really did advance - otherwise the assertions above are about nothing.
    assert unverified_claims(rotated.json()["access_token"])["fid"] == str(family_id)
    assert refresh_row(db_session, refresh_token) is not None


def test_rotation_does_not_renew_freshness_on_the_real_clock_either(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The same property, by a second mechanism: no injected clock anywhere in this test.

    Two independent ways of aging a session, for the same reason this project keeps two
    independent revocation mechanisms. Above, the *gate's* clock is moved forward. Here the
    *session* is moved backwards - ``auth_time`` is written into the past directly - and the
    application runs on the real clock throughout, which is the clock production uses.

    Written because the first version of these tests was vacuous and the probe found it: with a
    fake clock starting at the wall clock, a rotation that stamped ``datetime.now()`` into
    ``auth_time`` would have gone undetected, because the bug's instant and the login's instant
    are the same one. This test cannot be fooled that way - a rotation that writes *any*
    present-tense clock into ``auth_time`` erases the backdating and the gate opens.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    [family] = families(db_session, user)
    # Backdating the column rather than moving the clock. This is the one place a test writes
    # auth_time, and it is doing on purpose what the application must never do.
    family.auth_time = family.auth_time - timedelta(minutes=DEFAULT_MAX_AGE_MINUTES + 5)
    db_session.flush()
    assert_step_up_challenge(events(client, pair["access_token"]))

    rotated = refresh(client, pair["refresh_token"])
    assert rotated.status_code == 200, rotated.text
    access_token = rotated.json()["access_token"]

    assert me(client, access_token).status_code == 200
    assert_step_up_challenge(events(client, access_token))
    # And the stored value really was left alone, read back from the database.
    [after] = families(db_session, user)
    assert after.auth_time == family.auth_time


def test_a_stolen_refresh_token_never_becomes_fresh(
    time_controlled, user: User
) -> None:
    """R7's attacker, with the one thing they can do: refresh, repeatedly, forever.

    The thief here holds the victim's refresh token and uses it before the victim does, so no
    reuse is detected and the family stays alive - they are inside R7's window and the `fid`
    check cannot see them. They rotate again and again, always holding a current access token,
    and the security-events page stays shut because the only thing that opens it is a password
    they do not have.

    What this test does NOT claim, stated here because the endpoint's docstring makes the same
    admission: the thief still has access to everything else. Freshness is a step-up gate on one
    endpoint, not a fix for a stolen token.
    """
    api = time_controlled(**UNLIMITED_REFRESH)
    victim = login_pair(api.client, EMAIL, PASSWORD)

    # The theft happens after the owner's freshness window has passed - the realistic case, and
    # the one freshness is for. A token stolen *inside* that window is fresh by construction,
    # which is the honest limitation recorded in THREAT_MODEL R7.
    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)

    stolen = victim["refresh_token"]
    for attempt in range(12):
        rotated = refresh(api.client, stolen)
        assert rotated.status_code == 200, f"attempt {attempt}: {rotated.text}"
        stolen = rotated.json()["refresh_token"]
        thief_access = rotated.json()["access_token"]

        assert me(api.client, thief_access).status_code == 200, "the thief does have access"
        assert_step_up_challenge(events(api.client, thief_access))

        api.clock.advance(minutes=5)


# ------------------------------------------------------------------ a real login is the way in


def test_a_new_password_login_creates_a_new_family_and_opens_the_gate_again(
    time_controlled, user: User, db_session: Session
) -> None:
    """The gate has exactly one key, and this test is what proves the key works.

    A control that could not be satisfied would be worse than no control: the endpoint would be
    permanently unreachable and the next person to touch it would delete the gate rather than
    debug it. So: stale, then log in again, then readable - and the new session is a *new*
    family with a *later* `auth_time`, not the old one touched.
    """
    api = time_controlled()
    first = login_pair(api.client, EMAIL, PASSWORD)
    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)
    assert_step_up_challenge(events(api.client, first["access_token"]))

    second = login_pair(api.client, EMAIL, PASSWORD)

    assert events(api.client, second["access_token"]).status_code == 200

    old_family, new_family = families(db_session, user)
    assert new_family.auth_time > old_family.auth_time
    assert unverified_claims(second["access_token"])["fid"] == str(new_family.id)
    assert unverified_claims(first["access_token"])["fid"] == str(old_family.id)


def test_two_sessions_of_one_user_have_independent_auth_times(
    time_controlled, user: User, db_session: Session
) -> None:
    """Freshness is per session, because `auth_time` is per family.

    This is the test that would catch freshness being stored on the *user* instead - the
    convenient shortcut, and a bad one: logging in on a phone would make a month-old desktop
    session "fresh", which is exactly the inheritance mistake this design is built to avoid, one
    table over. It also pins that a second login does not disturb the first: the old session is
    still usable, just not fresh.
    """
    api = time_controlled()
    desktop = login_pair(api.client, EMAIL, PASSWORD)
    api.clock.advance(minutes=20)
    phone = login_pair(api.client, EMAIL, PASSWORD)

    older, newer = families(db_session, user)
    assert (newer.auth_time - older.auth_time).total_seconds() == pytest.approx(20 * 60)
    assert older.revoked_at is None and newer.revoked_at is None

    # The new login did not make the old session fresh.
    assert_step_up_challenge(events(api.client, desktop["access_token"]))
    assert events(api.client, phone["access_token"]).status_code == 200
    # And the old session is still a working session.
    assert me(api.client, desktop["access_token"]).status_code == 200


# ------------------------------------------------------------------ the configured window


@pytest.mark.parametrize(
    ("window_minutes", "elapsed_minutes", "expected"),
    [
        (1, 2, 401),
        (60, 30, 200),
    ],
)
def test_the_configured_window_is_the_one_enforced(
    time_controlled, user: User, window_minutes: int, elapsed_minutes: int, expected: int
) -> None:
    """The *setting* decides, not a constant in the code - and the 200 case is a control.

    The second row matters more than the first: a thirty-minute-old session reading 200 under a
    sixty-minute window proves that the 401s elsewhere in this file are caused by the window
    being exceeded, and not by the fake clock, the injected dependency, or anything else that
    advancing time might have broken. Without it, every negative test here could be passing for
    a reason that has nothing to do with freshness.
    """
    api = time_controlled(security_events_max_auth_age_minutes=window_minutes)
    pair = login_pair(api.client, EMAIL, PASSWORD)

    api.clock.advance(minutes=elapsed_minutes)

    assert events(api.client, pair["access_token"]).status_code == expected


# ------------------------------------------------------------------ the family row's own rules


def test_a_family_whose_row_is_gone_is_refused_rather_than_treated_as_fresh(
    time_controlled, user: User, db_session: Session
) -> None:
    """The fail-closed half of the 2c-4 schema change, exercised rather than reasoned about.

    Before 2c-4 a family was "revoked" when no live token row remained, which answered *revoked*
    for a purged family by accident. The parent row's `revoked_at` is fail-OPEN in that case, so
    an unknown family id has to read as revoked. Here the family row is deleted under a live
    access token - the state cleanup produces - and the token must stop working everywhere, not
    quietly pass as a session with no recorded verification time.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)
    [family] = families(db_session, user)

    db_session.delete(family)  # cascades to the family's refresh tokens
    db_session.flush()

    # Refused by the family check in get_current_caller, before freshness is even consulted:
    # a plain 401, no step-up challenge, because there is no session to step up.
    response = events(api.client, pair["access_token"])
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert me(api.client, pair["access_token"]).status_code == 401


def test_a_forged_family_id_is_not_fresh(time_controlled, user: User) -> None:
    """A UUID an attacker invents names no row, and no row means revoked, not unknown.

    Covered for the `fid` check in test_token_family.py; repeated here against this endpoint
    because the freshness read has its own "no such family" branch, and the wrong answer there
    (None treated as fresh) would be a gate that opens for exactly the input an attacker
    controls completely.
    """
    api = time_controlled()
    pair = login_pair(api.client, EMAIL, PASSWORD)
    forged = uuid.uuid4()
    assert str(forged) != unverified_claims(pair["access_token"])["fid"]

    # Re-sign with a family that does not exist, using the app's own key: a perfect token.
    token, _ = create_access_token(api.app.state.token_config, user.id, forged)

    response = events(api.client, token)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
