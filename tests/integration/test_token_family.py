"""Family-bound access tokens: revocation that reaches the access token (Phase 2c-3).

Why this file exists is a correction, not a feature. Until 2c-3 an access token carried nothing
tying it to the refresh family it was minted from, so revoking a family stopped the holder
**minting new** access tokens and left the one they already held working for the rest of its
15 minutes. Reuse detection ended a thief's ability to *renew* access, not their access — and
every existing test missed it because every existing test asked whether a *refresh* still
worked. The write-up is in `docs/THREAT_MODEL.md` under the CORRECTION heading.

So the tests here are deliberately written from the attacker's side: they hold a token that is
cryptographically perfect, unexpired, and absent from the `jti` deny-list, and they ask whether
it still opens a door.
"""

from __future__ import annotations

import uuid

import jwt as pyjwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.security import JWT_ALGORITHM, create_access_token
from app.models.user import User
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    EMAIL,
    ME_PATH,
    PASSWORD,
    auth,
    login_pair,
    logout,
    refresh,
    refresh_row,
    unverified_claims,
)

pytestmark = pytest.mark.integration


def me(client: TestClient, access_token: str):
    return client.get(ME_PATH, headers=auth(access_token))


# ------------------------------------------------------------------ the claim itself


def test_an_access_token_names_the_family_it_was_minted_from(
    client: TestClient, user: User, db_session: Session
) -> None:
    """`fid` must be the family the token really came from, not a fresh value.

    A token minted with an unrelated family id would pass every signature and claim check and
    then be checked against a family nothing ever revokes — a revocation mechanism that is
    always "alive". That is the failure mode this assertion exists for, and it is a one-line
    mistake to make at the call site.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    row = refresh_row(db_session, pair["refresh_token"])
    assert row is not None

    assert unverified_claims(pair["access_token"])["fid"] == str(row.family_id)


def test_rotation_keeps_the_family_alive_so_the_new_token_works(
    client: TestClient, user: User
) -> None:
    """The positive control, and it is not a formality.

    A family check that is too aggressive — one that treated the *revoked predecessor* as
    "family is dead" — would reject every token issued by a rotation, which is to say it would
    log every user out the first time their access token expired. That bug passes every test in
    this file except this one.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    rotated = refresh(client, pair["refresh_token"])
    assert rotated.status_code == 200, rotated.text

    assert me(client, rotated.json()["access_token"]).status_code == 200


# ------------------------------------------------------------------ reuse detection


def test_an_access_token_from_a_reused_family_is_refused_immediately(
    client: TestClient, user: User
) -> None:
    """The headline case: detection must end the thief's access, not just their renewals.

    The thief's token here is the one handed out by the rotation that *triggered* detection —
    perfect signature, unexpired, not on the deny-list. Before `fid` it kept working for up to
    15 minutes after we had already decided a theft was in progress.
    """
    victim = login_pair(client, EMAIL, PASSWORD)

    # The thief replays the victim's refresh token first and gets a working pair.
    stolen = refresh(client, victim["refresh_token"])
    assert stolen.status_code == 200
    thief_access = stolen.json()["access_token"]
    assert me(client, thief_access).status_code == 200, "setup: the thief's token should work"

    # The victim then presents the token they still hold. That is reuse: the family dies.
    assert refresh(client, victim["refresh_token"]).status_code == 401

    response = me(client, thief_access)
    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_the_victims_own_access_token_dies_with_the_family(
    client: TestClient, user: User
) -> None:
    """Named rather than glossed over: detection is indiscriminate within the family.

    R2's accepted cost applied to refresh tokens. It now applies to access tokens too — the
    legitimate client's live access token is revoked as well, because we cannot tell which half
    of a reuse pair is the owner. The alternative is a rule that keeps *somebody's* token alive
    on a guess, and guessing in favour of the attacker is the worse error.
    """
    victim = login_pair(client, EMAIL, PASSWORD)
    assert me(client, victim["access_token"]).status_code == 200

    refresh(client, victim["refresh_token"])  # the thief rotates
    refresh(client, victim["refresh_token"])  # the victim replays -> reuse

    assert me(client, victim["access_token"]).status_code == 401


# ------------------------------------------------------------------ logout


def test_logout_kills_an_earlier_access_token_the_denylist_never_saw(
    client: TestClient, user: User
) -> None:
    """A hole the `jti` deny-list did not close, closed by the family check.

    Logout denies the `jti` of *the access token used to make the logout request*. A client that
    had refreshed first holds an **earlier** access token which is unexpired and whose `jti`
    nobody ever wrote down. Before 2c-3 that token kept working after "log out", which makes
    "logged out" a lie by a second route — 2c-1 closed the obvious one and left this.

    Two independent mechanisms now refuse a logged-out token: its `jti`, and its family. Both
    are kept, because the deny-list still works if cleanup has purged the family's rows, and
    the family check still works if the deny-list row is missing.
    """
    first = login_pair(client, EMAIL, PASSWORD)
    early_access = first["access_token"]

    rotated = refresh(client, first["refresh_token"]).json()
    assert me(client, early_access).status_code == 200, "setup: the earlier token still works"

    assert logout(client, rotated["access_token"], rotated["refresh_token"]).status_code == 200

    assert me(client, early_access).status_code == 401, (
        "an unexpired access token from a logged-out family must be refused"
    )


# ------------------------------------------------------------------ forged / legacy tokens


def test_a_token_minted_before_this_change_is_refused(
    app: FastAPI, client: TestClient, user: User
) -> None:
    """`fid` is in REQUIRED_CLAIMS, so a token without it is refused like any missing claim.

    This is the deploy-time consequence, recorded as a test rather than as a hope: every access
    token issued before 2c-3 stops working. They live at most `ACCESS_TOKEN_EXPIRE_MINUTES`
    (15), so the effect is a short burst of 401s whose clients refresh and recover — not a
    migration. A refresh token is unaffected, because it is opaque and carries no claims at all.

    Simulated by minting with the app's real key and deleting the claim, which is exactly the
    shape of a token from the previous release.
    """
    legacy = create_access_token(app.state.token_config, user.id, uuid.uuid4())[0]
    # Re-sign without `fid` using the same key: a perfect signature, an old claim set.
    payload = pyjwt.decode(
        legacy,
        app.state.token_config.secret_key.get_secret_value(),
        algorithms=[JWT_ALGORITHM],
        audience=app.state.token_config.audience,
        issuer=app.state.token_config.issuer,
    )
    del payload["fid"]
    without_fid = pyjwt.encode(
        payload,
        app.state.token_config.secret_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )

    assert me(client, without_fid).status_code == 401


def test_a_token_naming_a_family_that_never_existed_is_refused(
    app: FastAPI, client: TestClient, user: User
) -> None:
    """A forged `fid` buys nothing: an unknown family has no live row, so it reads as revoked.

    Worth pinning because the opposite default is the plausible bug. "No rows found" could just
    as easily have been written as "nothing revoked it, so allow" — which would mean an
    attacker holding the signing key, or any path that minted a token with a stray family id,
    gets a credential that revocation can never reach.
    """
    forged = create_access_token(app.state.token_config, user.id, uuid.uuid4())[0]

    assert me(client, forged).status_code == 401


def test_the_family_check_does_not_leak_which_check_failed(
    client: TestClient, user: User
) -> None:
    """Every 401 on a protected route stays byte-identical, including this new reason.

    A distinguishable body would tell a thief that their family was revoked rather than that
    their token expired — which is the "you have been detected" signal the whole design of the
    security-events endpoint exists to withhold.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    refresh(client, pair["refresh_token"])
    refresh(client, pair["refresh_token"])  # reuse -> family revoked

    revoked_family = me(client, pair["access_token"])
    garbage = me(client, "not-a-token")

    assert revoked_family.status_code == garbage.status_code == 401
    assert revoked_family.json()["detail"] == garbage.json()["detail"]
    assert revoked_family.headers["WWW-Authenticate"] == garbage.headers["WWW-Authenticate"]
