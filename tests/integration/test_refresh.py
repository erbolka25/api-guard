"""Refresh rotation, reuse detection, logout and the access-token deny-list.

Covers OWASP API2 (session termination that actually terminates, stolen-credential
containment), API3 (responses stay allow-listed) and TX.3 (no credential of any kind in logs).

The theme of this file is that a control is only real if the *side effect* is checked. Several
tests therefore assert twice: once that the HTTP response is what it should be, and once that
the database afterwards says what it should - because "returns 401" and "actually revoked the
family" are different claims, and only the second one contains the theft.

Constants, helpers and fixtures are shared with test_login.py (see
tests/integration/auth_helpers.py and conftest.py), so the two files cannot drift apart about
what the login contract is.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import hash_refresh_token
from app.models.token import RefreshToken, RevokedAccessToken
from app.models.user import User
from app.services.token_service import purge_expired_tokens
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    EMAIL,
    INVALID_REFRESH_DETAIL,
    LOGOUT_PATH,
    ME_PATH,
    OTHER_EMAIL,
    PASSWORD,
    REGISTER_PATH,
    auth,
    events,
    family_rows,
    login_pair,
    logout,
    refresh,
    refresh_row,
)

pytestmark = pytest.mark.integration


# =========================================================================== storage


def test_login_stores_only_a_digest_of_the_refresh_token(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The plaintext must not be anywhere in the table.

    Asserted by scanning every text column of every row rather than by checking the one column
    we expect it in. A test that only checked ``token_hash != plaintext`` would pass if the
    plaintext were being helpfully copied into some other column later.
    """
    tokens = login_pair(client)
    plaintext = tokens["refresh_token"]

    rows = list(db_session.scalars(select(RefreshToken)))
    assert len(rows) == 1
    row = rows[0]

    assert row.token_hash == hash_refresh_token(plaintext)
    assert row.token_hash != plaintext
    assert len(row.token_hash) == 64  # SHA-256 hex
    serialised = json.dumps(
        {c.name: str(getattr(row, c.name)) for c in RefreshToken.__table__.columns}
    )
    assert plaintext not in serialised

    # And the row carries what rotation needs, with nothing else invented.
    assert row.user_id == user.id
    assert row.revoked_at is None
    assert row.replaced_by_id is None
    assert row.expires_at > datetime.now(tz=UTC) + timedelta(days=6)


def test_no_ip_or_user_agent_is_recorded(client: TestClient, user: User) -> None:
    """Data minimisation as an asserted property, not just a comment in the model.

    A column added later "just in case" would be exactly the kind of quiet scope creep this
    project is supposed to notice, so the absence is a test rather than an intention.
    """
    columns = {c.name for c in RefreshToken.__table__.columns}
    for forbidden in ("ip", "ip_address", "user_agent", "device", "location"):
        assert forbidden not in columns


def test_each_login_starts_its_own_family(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Two logins are two sessions, so revoking one must not disturb the other.

    If logins shared a family, logging out on a phone would log the user out of their laptop -
    and worse, a reuse detection on one device would kill every device the user has.
    """
    first = login_pair(client)
    second = login_pair(client)

    row_one = refresh_row(db_session, first["refresh_token"])
    row_two = refresh_row(db_session, second["refresh_token"])
    assert row_one is not None and row_two is not None
    assert row_one.family_id != row_two.family_id


# =========================================================================== happy path


def test_refresh_returns_a_new_pair_and_keeps_the_family(
    client: TestClient, user: User, db_session: Session
) -> None:
    original = login_pair(client)
    old_row = refresh_row(db_session, original["refresh_token"])
    assert old_row is not None
    family_id = old_row.family_id

    response = refresh(client, original["refresh_token"])

    assert response.status_code == 200
    rotated = response.json()
    assert set(rotated) == {"access_token", "refresh_token", "token_type", "expires_in"}
    # Both halves are genuinely new. A refresh that returned the same refresh token would be
    # no rotation at all, and the reuse detection below would then fire on every legitimate
    # second refresh.
    assert rotated["refresh_token"] != original["refresh_token"]
    assert rotated["access_token"] != original["access_token"]

    db_session.expire_all()
    new_row = refresh_row(db_session, rotated["refresh_token"])
    old_row = refresh_row(db_session, original["refresh_token"])
    assert new_row is not None and old_row is not None

    assert new_row.family_id == family_id  # same session, next link in the chain
    assert old_row.revoked_at is not None  # the presented token was consumed
    assert old_row.replaced_by_id == new_row.id  # and the chain is walkable
    assert new_row.revoked_at is None


def test_the_new_access_token_works_and_the_new_refresh_token_rotates_again(
    client: TestClient, user: User
) -> None:
    """A rotation that produced unusable tokens would still pass every assertion above."""
    first = login_pair(client)
    second = refresh(client, first["refresh_token"]).json()

    assert client.get(ME_PATH, headers=auth(second["access_token"])).status_code == 200
    third = refresh(client, second["refresh_token"])
    assert third.status_code == 200
    assert third.json()["refresh_token"] != second["refresh_token"]


def test_rotation_does_not_extend_the_family_expiry(
    client: TestClient, user: User, db_session: Session
) -> None:
    """REFRESH_TOKEN_EXPIRE_DAYS is an ABSOLUTE session lifetime, not a sliding window.

    A sliding window is more convenient and is what most implementations do, but it means an
    attacker who keeps a stolen family alive by refreshing it never faces an expiry at all -
    and the only other thing that would stop them, reuse detection, needs the victim to also
    present a token. A session that renews itself forever has no outer bound.
    """
    original = login_pair(client)
    old_row = refresh_row(db_session, original["refresh_token"])
    assert old_row is not None
    original_expiry = old_row.expires_at

    rotated = refresh(client, original["refresh_token"]).json()

    db_session.expire_all()
    new_row = refresh_row(db_session, rotated["refresh_token"])
    assert new_row is not None
    assert new_row.expires_at == original_expiry


# =========================================================================== reuse detection


def test_a_rotated_token_no_longer_works(client: TestClient, user: User) -> None:
    original = login_pair(client)
    refresh(client, original["refresh_token"])

    response = refresh(client, original["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


def test_reusing_a_rotated_token_revokes_the_entire_family(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The containment property, and the reason rotation is worth the complexity.

    Scenario: an attacker stole R1. Whichever party uses it first, the other's presentation of
    R1 is a replay - and at that moment we cannot tell which party we are talking to. So the
    whole chain dies, including the token the attacker is currently holding. Revoking only the
    replayed link would leave the thief with the one that still works, which is the opposite of
    the intended effect.

    Three assertions, and the second and third are the ones that matter: a 401 alone would be
    satisfied by an implementation that simply refused the replay and left the family live.
    """
    original = login_pair(client)
    rotated = refresh(client, original["refresh_token"]).json()
    family_id = refresh_row(db_session, rotated["refresh_token"]).family_id

    # The replay.
    replay = refresh(client, original["refresh_token"])
    assert replay.status_code == 401

    # 1. Every row in the family is now revoked - in the database, not just in a log line.
    db_session.expire_all()
    rows = family_rows(db_session, family_id)
    assert len(rows) == 2
    assert all(row.revoked_at is not None for row in rows), [
        (str(r.id), r.revoked_at) for r in rows
    ]

    # 2. The NEWEST token in the family - the one a thief would be holding - is dead too.
    assert refresh(client, rotated["refresh_token"]).status_code == 401

    # 3. And the user can still start a fresh session: containment must not be a lockout.
    assert login_pair(client)["refresh_token"] is not None


def test_reuse_detection_logs_the_user_and_the_family(
    app: FastAPI, user: User, db_session: Session, captured_logs: io.StringIO
) -> None:
    """The response says nothing; the log must say everything we would need in an incident.

    A reuse detection is the single most interesting event this system can emit - it means a
    refresh token exists in two places - so it has to be attributable to a user and a session
    without anyone having to correlate it by hand.
    """
    with TestClient(app) as client:
        original = login_pair(client)
        rotated = refresh(client, original["refresh_token"]).json()
        family_id = refresh_row(db_session, rotated["refresh_token"]).family_id
        assert refresh(client, original["refresh_token"]).status_code == 401

    log_events = [
        e for e in events(captured_logs) if e.get("msg") == "refresh_token_reuse_detected"
    ]
    assert len(log_events) == 1
    assert log_events[0]["user_id"] == str(user.id)
    assert log_events[0]["family_id"] == str(family_id)
    # How much was revoked, so the log says what the detection actually did.
    #
    # ONE, not two: `revoke_family` only touches rows that are still live, and R1 was already
    # consumed by the rotation. So the count means "live tokens killed by this detection",
    # which is the number an operator actually wants - "how many working credentials did this
    # take away". That the WHOLE family is dead afterwards is a different claim, asserted
    # against the database in test_reusing_a_rotated_token_revokes_the_entire_family.
    #
    # The field is `revoked_count` and not `tokens_revoked` for a reason worth knowing: the
    # redaction filter matches any extra= field whose NAME contains "token", so the latter had
    # its value replaced with [REDACTED] - a count, not a credential. The filter over-matching
    # is correct (one that under-matches leaks), so the metadata was renamed rather than the
    # filter narrowed. This assertion is what found it.
    assert log_events[0]["revoked_count"] == 1


def test_reusing_a_token_from_a_family_that_was_already_revoked_is_idempotent(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Revoking an already-dead family must not error, and must not rewrite history.

    The original ``revoked_at`` timestamps are what an investigation uses to establish when a
    session really died. An implementation that re-stamped them on every replay would quietly
    destroy that, and would do it precisely while under attack.
    """
    original = login_pair(client)
    rotated = refresh(client, original["refresh_token"]).json()
    family_id = refresh_row(db_session, rotated["refresh_token"]).family_id

    assert refresh(client, original["refresh_token"]).status_code == 401
    db_session.expire_all()
    first_timestamps = {r.id: r.revoked_at for r in family_rows(db_session, family_id)}

    assert refresh(client, original["refresh_token"]).status_code == 401
    db_session.expire_all()
    second_timestamps = {r.id: r.revoked_at for r in family_rows(db_session, family_id)}

    assert first_timestamps == second_timestamps


# =========================================================================== rejections


def test_an_unknown_refresh_token_is_401(client: TestClient, user: User) -> None:
    response = refresh(client, "this-token-was-never-issued")

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


@pytest.mark.parametrize(
    "garbage",
    [
        "x",
        "....",
        "a" * 512,  # at the schema maximum
        "Bearer something",
        "null",
        "' OR 1=1 --",
    ],
)
def test_garbage_refresh_tokens_are_401_not_500(
    client: TestClient, user: User, garbage: str
) -> None:
    """Every malformed input must be a rejection, never an unhandled exception.

    A 500 here would be both an availability bug and an oracle: it is distinguishable from the
    401 a merely-wrong token gets, so it would tell an attacker that their input reached
    further into the system than the others did.
    """
    response = refresh(client, garbage)

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


def test_an_overlong_refresh_token_is_rejected_before_any_work(
    client: TestClient, user: User
) -> None:
    """422, not 401: the bound is about the request, not the credential.

    Without it, the digest call and the index lookup would accept a multi-megabyte body on an
    unauthenticated endpoint (T4.2). The 422 reveals nothing about any token.
    """
    response = refresh(client, "a" * 513)

    assert response.status_code == 422


def test_an_access_token_is_not_accepted_as_a_refresh_token(
    client: TestClient, user: User
) -> None:
    """The two credential types are not interchangeable, in either direction.

    An access token is a signed JWT and a refresh token is an opaque string: confusing them is
    not a plausible accident in *this* implementation, but it is exactly the confusion that a
    future refactor (or a client written from the docs) could introduce, and the consequence
    would be that a token readable from any log line could be exchanged for a fresh session.
    """
    tokens = login_pair(client)

    response = refresh(client, tokens["access_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


def test_a_refresh_token_is_not_accepted_as_an_access_token(
    client: TestClient, user: User
) -> None:
    """And the reverse: the opaque token must not authenticate a protected route."""
    tokens = login_pair(client)

    response = client.get(ME_PATH, headers=auth(tokens["refresh_token"]))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_an_expired_refresh_token_is_401_and_is_revoked_on_the_way_out(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Expiry is set in the past directly, rather than by waiting or by patching the clock.

    This is the token an attacker replays from an old backup long after the session ended.
    """
    tokens = login_pair(client)
    row = refresh_row(db_session, tokens["refresh_token"])
    assert row is not None
    row.expires_at = datetime.now(tz=UTC) - timedelta(seconds=1)
    db_session.commit()

    response = refresh(client, tokens["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL
    # Claimed and then rejected, so a later replay of it reads as reuse rather than as
    # "expired" a second time.
    db_session.expire_all()
    assert refresh_row(db_session, tokens["refresh_token"]).revoked_at is not None


def test_a_deactivated_user_cannot_refresh_and_the_family_dies(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Deactivation has to reach the refresh chain, not just the access token.

    Leaving the rest of the family live would mean a deactivated user's session could be
    resumed with any other token in it - the same mistake as trusting an access token's claims.
    """
    tokens = login_pair(client)
    family_id = refresh_row(db_session, tokens["refresh_token"]).family_id
    user.is_active = False
    db_session.commit()

    response = refresh(client, tokens["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL
    db_session.expire_all()
    assert all(row.revoked_at is not None for row in family_rows(db_session, family_id))


# db_owner: deleting a user needs `DELETE on users`, which the runtime role deliberately does
# not have - no code path in the application deletes one. The deletion here is ARRANGEMENT, not
# the behaviour under test; the honest cost is that this test no longer exercises the route
# under the runtime role's grants (many others do). See the note in conftest.py.
@pytest.mark.db_owner
def test_a_deleted_user_cannot_refresh(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Harder case: the CASCADE means there may be no row left to find.

    Whatever the storage does, the answer must be a 401 and not a 500 - and a 500 is the
    plausible outcome of code that assumes the user row is still there.
    """
    tokens = login_pair(client)
    db_session.delete(user)
    db_session.commit()

    response = refresh(client, tokens["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


def test_every_refresh_failure_returns_a_byte_identical_body(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Why this matters more here than on login.

    "This token was already used" versus "this token never existed" tells an attacker holding a
    stolen token whether the victim has refreshed since the theft - which is exactly what tells
    them whether to act now or wait. So the four outcomes are compared byte-for-byte, with a
    shared X-Request-ID holding constant the one field designed to differ.
    """
    shared = {"X-Request-ID": "identical-request-id"}

    unknown = refresh(client, "never-issued-at-all", headers=shared)

    rotated_away = login_pair(client)
    refresh(client, rotated_away["refresh_token"])
    reused = refresh(client, rotated_away["refresh_token"], headers=shared)

    expiring = login_pair(client)
    row = refresh_row(db_session, expiring["refresh_token"])
    row.expires_at = datetime.now(tz=UTC) - timedelta(seconds=1)
    db_session.commit()
    expired = refresh(client, expiring["refresh_token"], headers=shared)

    inactive_session = login_pair(client)
    user.is_active = False
    db_session.commit()
    inactive = refresh(client, inactive_session["refresh_token"], headers=shared)

    responses = {
        "unknown": unknown,
        "reused": reused,
        "expired": expired,
        "inactive": inactive,
    }
    for label, response in responses.items():
        assert response.status_code == 401, label

    bodies = {label: r.content for label, r in responses.items()}
    assert len(set(bodies.values())) == 1, f"bodies differ: {bodies}"
    headers = {label: json.dumps(dict(r.headers), sort_keys=True) for label, r in responses.items()}
    assert len(set(headers.values())) == 1, headers


# =========================================================================== logout


def test_logout_revokes_both_the_access_token_and_the_refresh_family(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Both halves, because leaving either one makes "logged out" a lie."""
    tokens = login_pair(client)
    family_id = refresh_row(db_session, tokens["refresh_token"]).family_id
    # Prove the session worked first, so a failure below cannot be an unrelated rejection.
    assert client.get(ME_PATH, headers=auth(tokens["access_token"])).status_code == 200

    response = logout(client, tokens["access_token"], tokens["refresh_token"])
    assert response.status_code == 200

    # 1. The access token is refused immediately - not in up to 15 minutes. It is still
    #    cryptographically perfect and unexpired; the deny-list is why it fails.
    denied = client.get(ME_PATH, headers=auth(tokens["access_token"]))
    assert denied.status_code == 401
    assert denied.json()["detail"] == AUTH_FAILURE_DETAIL

    # 2. The refresh family cannot mint a replacement.
    assert refresh(client, tokens["refresh_token"]).status_code == 401

    db_session.expire_all()
    assert all(row.revoked_at is not None for row in family_rows(db_session, family_id))
    assert db_session.scalar(select(func.count()).select_from(RevokedAccessToken)) == 1


def test_logout_leaves_other_sessions_of_the_same_user_alone(
    client: TestClient, user: User
) -> None:
    """"Log out" means this session, not every device the user owns.

    Ending every session on every logout would be a surprising and occasionally destructive
    default - and it would make the family mechanism pointless, since one family would be the
    whole account.
    """
    phone = login_pair(client)
    laptop = login_pair(client)

    assert logout(client, phone["access_token"], phone["refresh_token"]).status_code == 200

    assert client.get(ME_PATH, headers=auth(laptop["access_token"])).status_code == 200
    assert refresh(client, laptop["refresh_token"]).status_code == 200


def test_logout_with_another_users_refresh_token_changes_nothing(
    client: TestClient, user: User, other_user: User, db_session: Session
) -> None:
    """The cross-user test, and the side effect is the whole point.

    A generic 200 is easy to get right and proves nothing on its own: an implementation that
    revoked the victim's family and *then* returned 200 would pass a response-only assertion.
    So this asserts that the victim's session still works afterwards - from the victim's own
    client, which is the only way to be sure.
    """
    attacker = login_pair(client)
    victim = login_pair(client, OTHER_EMAIL)
    victim_family = refresh_row(db_session, victim["refresh_token"]).family_id

    # The attacker authenticates as themselves and submits the victim's refresh token.
    response = logout(client, attacker["access_token"], victim["refresh_token"])

    # Indistinguishable from a successful logout: a 404 would make this endpoint an oracle for
    # whether a token found in a log is still live.
    assert response.status_code == 200
    assert response.json() == {"detail": "Logged out"}

    # Nothing happened to the victim.
    db_session.expire_all()
    assert all(row.revoked_at is None for row in family_rows(db_session, victim_family))
    assert client.get(ME_PATH, headers=auth(victim["access_token"])).status_code == 200
    assert refresh(client, victim["refresh_token"]).status_code == 200


def test_logout_still_revokes_the_callers_own_access_token_when_the_refresh_token_is_not_theirs(
    client: TestClient, user: User, other_user: User
) -> None:
    """Honour the half of the request that is unambiguously the caller's.

    They did authenticate with this access token and they did ask to be logged out, so
    refusing both halves because one was wrong would be worse than doing the part that is
    clearly theirs to ask for.
    """
    attacker = login_pair(client)
    victim = login_pair(client, OTHER_EMAIL)

    assert logout(client, attacker["access_token"], victim["refresh_token"]).status_code == 200

    assert client.get(ME_PATH, headers=auth(attacker["access_token"])).status_code == 401


def test_logout_requires_a_valid_access_token(client: TestClient, user: User) -> None:
    """Without this, anyone could log anyone out given only a refresh token - and a refresh
    token is the thing most likely to be sitting in a log file."""
    tokens = login_pair(client)

    no_header = client.post(LOGOUT_PATH, json={"refresh_token": tokens["refresh_token"]})
    assert no_header.status_code == 401
    assert no_header.headers["WWW-Authenticate"] == "Bearer"

    garbage = client.post(
        LOGOUT_PATH,
        json={"refresh_token": tokens["refresh_token"]},
        headers={"Authorization": "Bearer garbage"},
    )
    assert garbage.status_code == 401

    # And the session is untouched by the failed attempts.
    assert refresh(client, tokens["refresh_token"]).status_code == 200


def test_logging_out_twice_is_not_an_error(client: TestClient, user: User) -> None:
    """The deny-list insert is ON CONFLICT DO NOTHING for this reason.

    An endpoint that can be made to 500 by repeating a legitimate request is both an
    availability bug and an oracle.
    """
    tokens = login_pair(client)
    assert logout(client, tokens["access_token"], tokens["refresh_token"]).status_code == 200

    # The access token is now denied, so the second logout cannot authenticate - which is
    # itself correct. Use a second session's access token with the first session's (already
    # revoked) refresh token to exercise the repeat path.
    second = login_pair(client)
    repeat = logout(client, second["access_token"], tokens["refresh_token"])
    assert repeat.status_code == 200


def test_logout_rejects_unknown_fields(client: TestClient, user: User) -> None:
    tokens = login_pair(client)

    response = client.post(
        LOGOUT_PATH,
        json={"refresh_token": tokens["refresh_token"], "revoke_everything": True},
        headers=auth(tokens["access_token"]),
    )

    assert response.status_code == 422


# =========================================================================== deny-list details


def test_the_deny_list_only_affects_the_revoked_token(
    client: TestClient, user: User
) -> None:
    """A deny-list entry must deny one jti, not a user and not a family.

    Each access token carries its own jti, so revoking one must leave the other working -
    otherwise "log out this session" would silently become "log out everywhere", and the
    deny-list would be doing the family's job badly.
    """
    phone = login_pair(client)
    laptop = login_pair(client)

    logout(client, phone["access_token"], phone["refresh_token"])

    assert client.get(ME_PATH, headers=auth(phone["access_token"])).status_code == 401
    assert client.get(ME_PATH, headers=auth(laptop["access_token"])).status_code == 200


def test_a_revoked_access_token_is_stored_with_its_own_expiry(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The stored expiry is what makes the deny-list self-limiting rather than unbounded.

    It must come from the token's own verified ``exp``: a row that outlived the token would be
    permanent dead weight on a table read on every authenticated request, and a row that died
    early would un-revoke a token that is still valid.
    """
    tokens = login_pair(client)
    logout(client, tokens["access_token"], tokens["refresh_token"])

    row = db_session.scalar(select(RevokedAccessToken))
    assert row is not None
    assert len(row.jti) == 32
    now = datetime.now(tz=UTC)
    # 15-minute access tokens, so the stored expiry is ~15 minutes out, never days.
    assert now < row.expires_at <= now + timedelta(minutes=15)


# =========================================================================== cleanup


def test_cleanup_removes_only_expired_rows(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Deleting a live row would be a silent logout; keeping a dead one is only waste.

    So this asserts both directions, with rows on each side of the cutoff.
    """
    live = login_pair(client)
    stale = login_pair(client)
    stale_row = refresh_row(db_session, stale["refresh_token"])
    stale_row.expires_at = datetime.now(tz=UTC) - timedelta(days=1)

    db_session.add(
        RevokedAccessToken(jti="a" * 32, expires_at=datetime.now(tz=UTC) - timedelta(hours=1))
    )
    db_session.add(
        RevokedAccessToken(jti="b" * 32, expires_at=datetime.now(tz=UTC) + timedelta(hours=1))
    )
    db_session.commit()

    counts = purge_expired_tokens(db_session)

    assert counts.refresh_tokens == 1
    assert counts.revoked_access_tokens == 1

    db_session.expire_all()
    assert refresh_row(db_session, stale["refresh_token"]) is None
    assert refresh_row(db_session, live["refresh_token"]) is not None
    remaining = set(db_session.scalars(select(RevokedAccessToken.jti)))
    assert remaining == {"b" * 32}

    # The surviving session still works end to end: cleanup must not be a logout.
    assert refresh(client, live["refresh_token"]).status_code == 200


def test_cleanup_on_an_empty_database_is_a_no_op(db_session: Session) -> None:
    """Runs before anything exists, which is the state a scheduled job will usually find."""
    counts = purge_expired_tokens(db_session)

    assert counts.refresh_tokens == 0
    assert counts.revoked_access_tokens == 0


def test_cleanup_does_not_remove_a_revoked_but_unexpired_refresh_token(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Revoked is not the same as expired, and the distinction is load-bearing.

    A revoked-but-unexpired row is what makes a replay report as *reuse* rather than as
    *unknown*. Deleting it early would turn the most interesting log event this system can
    emit into the least interesting one.
    """
    tokens = login_pair(client)
    refresh(client, tokens["refresh_token"])  # revokes the original, does not expire it

    counts = purge_expired_tokens(db_session)

    assert counts.refresh_tokens == 0
    db_session.expire_all()
    assert refresh_row(db_session, tokens["refresh_token"]) is not None


# =========================================================================== logging (TX.3)


def test_logs_from_refresh_and_logout_contain_no_token_and_no_digest(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    """Every credential in this flow is checked, including the SHA-256 digests.

    The digest is not replayable, but it IS the lookup key for a live session: anybody holding
    it plus read access to the database can find and act on that session, and there is no
    reason for it to travel into a log aggregator.
    """
    with TestClient(app) as client:
        first = login_pair(client)
        second = refresh(client, first["refresh_token"]).json()
        assert refresh(client, first["refresh_token"]).status_code == 401  # reuse
        third = login_pair(client)
        assert logout(client, third["access_token"], third["refresh_token"]).status_code == 200

    output = captured_logs.getvalue()
    assert output, "no logs were captured - the test would pass vacuously"

    secrets_in_play = [
        first["access_token"],
        first["refresh_token"],
        second["access_token"],
        second["refresh_token"],
        third["access_token"],
        third["refresh_token"],
    ]
    for secret in secrets_in_play:
        assert secret not in output
        # Each JWT segment separately: a line that split a token, or recorded only its
        # signature, would still be a leak.
        for segment in secret.split("."):
            if len(segment) > 8:
                assert segment not in output
        assert hash_refresh_token(secret) not in output

    assert PASSWORD not in output
    assert EMAIL not in output

    # The events are still there and still attributable.
    messages = {e.get("msg") for e in events(captured_logs)}
    assert {"refresh_token_rotated", "refresh_token_reuse_detected", "logout"} <= messages


def test_the_logout_event_records_what_it_revoked(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    with TestClient(app) as client:
        tokens = login_pair(client)
        refresh(client, tokens["refresh_token"])
        rotated = login_pair(client)
        assert logout(client, rotated["access_token"], rotated["refresh_token"]).status_code == 200

    log_events = [e for e in events(captured_logs) if e.get("msg") == "logout"]
    assert len(log_events) == 1
    assert log_events[0]["user_id"] == str(user.id)
    # One live token in that family at the time of logout.
    assert log_events[0]["revoked_session_count"] == 1


def test_a_failed_cross_user_logout_is_logged_without_naming_the_token(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    """Enough to investigate a confused client; not enough to probe with.

    The log says "this caller has no such token" and deliberately does not say whether the
    token exists at all - that distinction is the oracle the generic 200 exists to withhold,
    and a log that recorded it would reintroduce it for anyone who can read logs.
    """
    with TestClient(app) as client:
        client.post(REGISTER_PATH, json={"email": OTHER_EMAIL, "password": PASSWORD})
        attacker = login_pair(client)
        victim = login_pair(client, OTHER_EMAIL)
        assert logout(client, attacker["access_token"], victim["refresh_token"]).status_code == 200

    output = captured_logs.getvalue()
    assert victim["refresh_token"] not in output
    assert hash_refresh_token(victim["refresh_token"]) not in output

    log_events = [
        e
        for e in events(captured_logs)
        if e.get("msg") == "logout_refresh_token_not_found_for_caller"
    ]
    assert len(log_events) == 1
    assert log_events[0]["user_id"] == str(user.id)
    assert "exists" not in json.dumps(log_events[0])


def test_an_unknown_refresh_token_is_logged_without_a_user(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    """There is no user to attribute it to, so none is invented - and the token is not logged
    in place of one, which is the tempting substitution."""
    with TestClient(app) as client:
        assert refresh(client, "never-issued-at-all").status_code == 401

    log_events = [e for e in events(captured_logs) if e.get("msg") == "refresh_token_unknown"]
    assert len(log_events) == 1
    assert log_events[0].get("user_id") is None
    assert "never-issued-at-all" not in captured_logs.getvalue()


# =========================================================================== settings wiring


def test_the_configured_refresh_lifetime_is_what_gets_stored(
    app_factory: Callable[..., FastAPI], user: User, db_session: Session
) -> None:
    """The policy setting has to reach the row, not just exist in Settings."""
    application = app_factory(refresh_token_expire_days=3)
    with TestClient(application) as client:
        tokens = login_pair(client)

    row = refresh_row(db_session, tokens["refresh_token"])
    assert row is not None
    now = datetime.now(tz=UTC)
    assert now + timedelta(days=2, hours=23) < row.expires_at <= now + timedelta(days=3)
