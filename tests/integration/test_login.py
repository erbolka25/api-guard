"""POST /api/v1/auth/login and GET /api/v1/users/me against the real database.

Covers OWASP API2 (broken authentication: identical failures, token validation, immediate
deactivation), API3 (the response is still a three-field allow-list) and TX.3 (no credential
of any kind in the logs).

The adversarial *token* cases live in tests/unit/test_tokens.py, where they need no database.
What is tested here is the part that only exists end to end: that a forged token is refused by
the real dependency on a real route, that the database is consulted on every request, and that
three different login failures are indistinguishable on the wire.
"""

from __future__ import annotations

import base64
import io
import json
import logging
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import build_handler
from app.core.security import (
    ACCESS_TOKEN_TYPE,
    JWT_ALGORITHM,
    Argon2Params,
    build_password_hasher,
    verify_password,
)
from app.models.user import User

pytestmark = pytest.mark.integration

REGISTER_PATH = "/api/v1/auth/register"
LOGIN_PATH = "/api/v1/auth/login"
ME_PATH = "/api/v1/users/me"

EMAIL = "login@example.com"
UNKNOWN_EMAIL = "nobody@example.com"
PASSWORD = "correct horse battery staple"
WRONG_PASSWORD = "incorrect horse battery staple"

# The one 401 body every login failure must produce.
LOGIN_FAILURE_DETAIL = "Invalid email or password"
# The one 401 body every authentication failure on a protected route must produce.
AUTH_FAILURE_DETAIL = "Could not validate credentials"


# --------------------------------------------------------------------------- helpers


@pytest.fixture
def user(client: TestClient, db_session: Session) -> User:
    """A real, active, registered user - created through the API, not injected.

    Going through POST /auth/register means the stored hash is whatever registration really
    produces. A fixture that inserted a hand-made hash could pass while the two halves of the
    system disagreed about the format.
    """
    response = client.post(REGISTER_PATH, json={"email": EMAIL, "password": PASSWORD})
    assert response.status_code == 201, response.text
    row = db_session.scalar(select(User).where(User.email == EMAIL))
    assert row is not None
    return row


def _login(client: TestClient, email: str = EMAIL, password: str = PASSWORD, **kwargs: object):
    return client.post(LOGIN_PATH, json={"email": email, "password": password}, **kwargs)


def _token_of(client: TestClient, email: str = EMAIL, password: str = PASSWORD) -> str:
    response = _login(client, email, password)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unverified_claims(token: str) -> dict:
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


@pytest.fixture
def captured_logs() -> Iterator[io.StringIO]:
    """Route every log record through our real handler into a buffer.

    The production handler, not a stub: its redaction filter is part of what is being tested,
    so replacing it with something simpler would make the assertions meaningless.
    """
    stream = io.StringIO()
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    root.handlers = [build_handler(stream)]
    root.setLevel(logging.DEBUG)
    try:
        yield stream
    finally:
        root.handlers, root.level = previous_handlers, previous_level


def _events(stream: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


# =========================================================================== login success


def test_login_returns_a_token_pair_with_the_expected_shape(
    client: TestClient, user: User
) -> None:
    response = _login(client)

    assert response.status_code == 200
    body = response.json()
    # Exact field set: a login response that grew a "user" object or an "is_admin" flag would
    # be a second, unversioned view of the user resource that nobody keeps in sync. From 2c
    # the set includes refresh_token - and `expires_in` still describes the ACCESS token only,
    # which is why it is still 15 minutes and not 7 days.
    assert set(body) == {"access_token", "refresh_token", "token_type", "expires_in"}
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    # The refresh token's own lifetime is deliberately not reported: a client can do nothing
    # with it, and it would tell a thief how long a found token is worth keeping.
    assert "refresh_expires_in" not in body


def test_the_minted_token_carries_the_right_claims_for_this_user(
    client: TestClient, user: User, app: FastAPI
) -> None:
    """Decoded with full verification, using the app's own configuration.

    Every claim is asserted, because this is the one place the end-to-end wiring is visible:
    the route has to mint a token for *this* user, with *this* app's issuer, audience and
    lifetime - and a token that merely decodes is not evidence that any of that happened.
    """
    token = _token_of(client)
    config = app.state.token_config

    claims = jwt.decode(
        token,
        config.secret_key.get_secret_value(),
        algorithms=[JWT_ALGORITHM],
        issuer=config.issuer,
        audience=config.audience,
    )

    assert claims["sub"] == str(user.id)
    assert claims["iss"] == config.issuer
    assert claims["aud"] == config.audience
    assert claims["type"] == ACCESS_TOKEN_TYPE
    assert claims["exp"] - claims["iat"] == config.access_token_expire_minutes * 60
    uuid.UUID(claims["jti"])  # present and a real uuid4 hex, not a placeholder
    # Issued now, not at some default epoch. 120 s of slack absorbs a slow Argon2 verify and
    # any clock granularity without being loose enough to pass for a stale token.
    assert abs(claims["iat"] - datetime.now(tz=UTC).timestamp()) < 120


def test_login_is_case_insensitive_in_the_email(client: TestClient, user: User) -> None:
    """Registration normalises the address, so login must look it up the same way.

    If it did not, "LOGIN@Example.com" would be an account that exists but cannot log in -
    and the user would be told their password was wrong, which is the worst possible version
    of that bug to debug.
    """
    assert _login(client, email="LOGIN@Example.COM").status_code == 200


# =========================================================================== login failures


@pytest.mark.parametrize(
    ("label", "email", "password"),
    [
        ("unknown email", UNKNOWN_EMAIL, PASSWORD),
        ("wrong password", EMAIL, WRONG_PASSWORD),
    ],
)
def test_each_failure_mode_returns_401(
    client: TestClient, user: User, label: str, email: str, password: str
) -> None:
    response = _login(client, email, password)

    assert response.status_code == 401, label
    assert response.json()["detail"] == LOGIN_FAILURE_DETAIL


def test_an_inactive_user_cannot_log_in(
    client: TestClient, user: User, db_session: Session
) -> None:
    user.is_active = False
    db_session.commit()

    response = _login(client)

    assert response.status_code == 401
    assert response.json()["detail"] == LOGIN_FAILURE_DETAIL


def test_the_three_failure_responses_are_byte_identical(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The headline API2 assertion: unknown email, wrong password and deactivated account must
    be indistinguishable on the wire.

    Note the ``X-Request-ID`` header. Our error envelope includes a request id, which differs
    per request by design - so the three bodies could never be byte-identical unless the three
    requests shared one. Supplying the same (validated, boring) id is the honest way to compare
    them: it holds the one field that is *supposed* to differ constant, so any remaining
    difference is a real leak. Without this the test would have to normalise the bodies, and a
    normalising test can be made to pass by normalising away the very thing it should catch.
    """
    shared = {"X-Request-ID": "identical-request-id"}

    unknown = _login(client, email=UNKNOWN_EMAIL, headers=shared)
    wrong_password = _login(client, password=WRONG_PASSWORD, headers=shared)

    user.is_active = False
    db_session.commit()
    inactive = _login(client, headers=shared)

    responses = {"unknown": unknown, "wrong_password": wrong_password, "inactive": inactive}
    for label, response in responses.items():
        assert response.status_code == 401, label

    bodies = {label: response.content for label, response in responses.items()}
    assert len(set(bodies.values())) == 1, f"bodies differ: {bodies}"
    # Headers too: a differing Content-Length, or a WWW-Authenticate present on only one path,
    # would leak exactly as much as a differing body.
    header_sets = {
        label: dict(response.headers) for label, response in responses.items()
    }
    assert len({json.dumps(h, sort_keys=True) for h in header_sets.values()}) == 1, header_sets


def test_the_unknown_email_path_still_performs_a_password_verification(
    client: TestClient, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spies on verify_password rather than measuring time.

    A timing-based assertion would be flaky on a shared CI runner and on a laptop that decides
    to throttle mid-test, and a flaky security test gets deleted. So the test asserts the
    *mechanism*: on the unknown-email path, verify_password is called, and called with the
    dummy hash - which is built with the current parameters and therefore costs what a real
    verify costs.

    What this does NOT prove: that the two paths take equal wall-clock time. It proves the
    dominant cost is paid on both. The remaining difference (one database lookup) is stated as
    a known residual in app/core/security.py, with rate limiting as its complement in 2c.
    """
    calls: list[str] = []
    real_verify = verify_password

    def spy(password_hash: str, password: str) -> bool:
        calls.append(password_hash)
        return real_verify(password_hash, password)

    # Patched where it is *used*, not where it is defined: auth_service imported the name, so
    # patching app.core.security.verify_password would leave the service's reference untouched.
    monkeypatch.setattr("app.services.auth_service.verify_password", spy)

    assert _login(client, email=UNKNOWN_EMAIL).status_code == 401

    assert len(calls) == 1, "no verification happened on the unknown-email path"
    verified_hash = calls[0]
    assert verified_hash.startswith("$argon2id$")
    # The real cost parameters, so the work is equivalent and not a token gesture.
    assert "m=19456" in verified_hash
    assert "t=2" in verified_hash
    # And it is NOT any stored user's hash, which would be a far worse bug than the one being
    # fixed: it would make a real credential verifiable from an unknown-email request.
    assert verified_hash != user.password_hash


def test_a_password_above_the_maximum_length_is_rejected_before_hashing(
    client: TestClient, user: User
) -> None:
    """422, not 401: this is a malformed request, not a failed authentication.

    The bound exists because Argon2's cost scales with its input and the verify happens before
    the caller is authenticated - so an unbounded password is unbounded work an anonymous
    client can demand (T4.2). The 422 says nothing about the account, so it is not an
    enumeration oracle.
    """
    response = _login(client, password="p" * 129)

    assert response.status_code == 422
    assert "p" * 129 not in response.text  # and the body still does not echo the password


def test_a_short_password_is_a_401_and_not_a_422(client: TestClient, user: User) -> None:
    """Login deliberately has no minimum length, unlike registration.

    Two reasons, both load-bearing: a minimum would lock out every user whose password predates
    the current policy (the policy governs what we let people *choose*, not what we let them
    *prove*), and a 422 for a short guess versus a 401 for a long one would hand an attacker a
    free bit about the policy while breaking the identical-response rule.
    """
    response = _login(client, password="short")

    assert response.status_code == 401
    assert response.json()["detail"] == LOGIN_FAILURE_DETAIL


def test_login_rejects_unknown_fields(client: TestClient, user: User) -> None:
    """extra="forbid" (OWASP API3 / T3.4): a privilege field smuggled into a login body must
    be a 422, not a silently ignored key."""
    response = client.post(
        LOGIN_PATH,
        json={"email": EMAIL, "password": PASSWORD, "is_platform_admin": True},
    )

    assert response.status_code == 422


# =========================================================================== rehash on login


def test_login_upgrades_a_hash_made_with_weaker_parameters(
    app_factory: Callable[..., FastAPI], db_session: Session
) -> None:
    """The migration path that makes raising the Argon2 cost a deployment decision.

    Construction: store a hash built with the CURRENT default parameters, then run an app
    configured with HIGHER ones. Both parameter sets are above the OWASP floor, so this is the
    real upgrade scenario rather than a contrived one - the app refuses to start below the
    floor, so a test that "lowered" the configured parameters would be testing a state that
    cannot exist in production.

    Asserted: the user can still log in (nobody is locked out by the change), the stored hash
    really changed in the database, it now carries the new parameters, and the *original*
    password still verifies against it - the upgrade must re-hash the same credential, not
    quietly replace it with something else.
    """
    old_hasher = build_password_hasher(Argon2Params(time_cost=2, memory_cost_kib=19456))
    old_hash = old_hasher.hash(PASSWORD)
    db_session.add(User(email=EMAIL, password_hash=old_hash))
    db_session.commit()

    raised = app_factory(argon2_time_cost=3, argon2_memory_kib=20480)
    with TestClient(raised) as client:
        assert _login(client).status_code == 200

    db_session.expire_all()
    stored = db_session.scalar(select(User).where(User.email == EMAIL))
    assert stored is not None
    assert stored.password_hash != old_hash
    assert "t=3" in stored.password_hash
    assert "m=20480" in stored.password_hash
    assert build_password_hasher(Argon2Params(3, 20480, 1)).verify(stored.password_hash, PASSWORD)


def test_login_does_not_rewrite_a_hash_that_is_already_current(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The other half: no needless write, and no gratuitous row churn on every single login."""
    before = user.password_hash

    assert _login(client).status_code == 200

    db_session.expire_all()
    stored = db_session.scalar(select(User).where(User.email == EMAIL))
    assert stored is not None
    assert stored.password_hash == before


# =========================================================================== GET /users/me


def test_me_returns_exactly_the_allowed_fields(client: TestClient, user: User) -> None:
    response = client.get(ME_PATH, headers=_auth(_token_of(client)))

    assert response.status_code == 200
    body = response.json()
    # Exact set, not a subset: asserting "password_hash not in body" would miss the next field
    # somebody forgets (OWASP API3 / T3.3).
    assert set(body) == {"id", "email", "created_at"}
    assert body["id"] == str(user.id)
    assert body["email"] == EMAIL


def test_me_never_exposes_the_hash_or_the_platform_admin_flag(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Checked against a user who is actually a platform admin.

    A test on a non-admin user would pass even if the field were being serialised, because
    "false" is not obviously wrong. The flag has to be true for its absence to mean anything -
    and its absence matters because it tells an attacker which accounts are worth attacking.
    """
    user.is_platform_admin = True
    db_session.commit()

    response = client.get(ME_PATH, headers=_auth(_token_of(client)))

    assert response.status_code == 200
    raw = response.text
    assert "password_hash" not in raw
    assert "is_platform_admin" not in raw
    assert "is_active" not in raw
    assert user.password_hash not in raw
    assert "$argon2id$" not in raw


def test_no_authorization_header_is_401_with_a_bearer_challenge(client: TestClient) -> None:
    """RFC 9110: a 401 must carry WWW-Authenticate so the client is told *how* to authenticate.

    Also note what the header does NOT say. RFC 6750 allows error codes like
    error="invalid_token", and we omit them deliberately: they narrate which check failed,
    which is a tutorial for the next attempt.
    """
    response = client.get(ME_PATH)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


@pytest.mark.parametrize(
    "header",
    [
        "Bearer garbage",
        "Bearer ",
        "Bearer",
        "garbage",
        "Basic dXNlcjpwYXNz",  # a valid Basic credential: right syntax, wrong scheme
        "bearer ",
        "Token abc.def.ghi",
        "Bearer a.b.c",
    ],
)
def test_a_malformed_authorization_header_is_401(client: TestClient, header: str) -> None:
    response = client.get(ME_PATH, headers={"Authorization": header})

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_valid_token_is_accepted_on_a_protected_route(client: TestClient, user: User) -> None:
    assert client.get(ME_PATH, headers=_auth(_token_of(client))).status_code == 200


def test_an_expired_token_is_refused_by_the_real_route(
    client: TestClient, user: User, app: FastAPI
) -> None:
    """Built with a real signature and an exp two hours in the past.

    Not by waiting, and not by patching the clock: this signs a token whose claims are already
    stale, which is exactly the token an attacker replays from a log or a browser's storage
    after it should have died.
    """
    config = app.state.token_config
    past = datetime.now(tz=UTC) - timedelta(hours=2)
    expired = jwt.encode(
        {
            "sub": str(user.id),
            "iat": past,
            "exp": past + timedelta(minutes=15),
            "jti": uuid.uuid4().hex,
            "iss": config.issuer,
            "aud": config.audience,
            "type": ACCESS_TOKEN_TYPE,
        },
        config.secret_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )

    response = client.get(ME_PATH, headers=_auth(expired))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_token_signed_with_a_different_secret_is_refused(
    app_factory: Callable[..., FastAPI], user: User
) -> None:
    """Two apps, two keys. The token is otherwise perfect: same issuer, same audience, same
    type, unexpired, and a `sub` that names a real, active user in this very database."""
    minting_app = app_factory(secret_key="a-different-but-perfectly-valid-signing-key-32+")
    with TestClient(minting_app) as minting_client:
        foreign_token = _token_of(minting_client)

    verifying_app = app_factory()
    with TestClient(verifying_app) as verifying_client:
        response = verifying_client.get(ME_PATH, headers=_auth(foreign_token))

    assert _unverified_claims(foreign_token)["sub"] == str(user.id)
    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_token_with_alg_none_is_refused_by_the_real_route(
    client: TestClient, user: User, app: FastAPI
) -> None:
    """Hand-crafted: header {"alg":"none"}, correct claims for a real user, empty signature.

    This is the end-to-end version of the headline attack. If the route accepted it, anyone
    could authenticate as anyone by typing a base64 string - no key, no password, nothing.
    """
    config = app.state.token_config
    now = int(datetime.now(tz=UTC).timestamp())
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64url(
        json.dumps(
            {
                "sub": str(user.id),
                "iat": now,
                "exp": now + 900,
                "jti": uuid.uuid4().hex,
                "iss": config.issuer,
                "aud": config.audience,
                "type": ACCESS_TOKEN_TYPE,
            }
        ).encode()
    )
    unsigned = f"{header}.{payload}."

    response = client.get(ME_PATH, headers=_auth(unsigned))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_tampered_subject_with_the_original_signature_is_refused(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Horizontal privilege escalation: log in as one user, edit `sub` to another.

    The victim is a second *real* user, so the only thing standing between the attacker and
    that account is the signature - not a missing row.
    """
    victim = User(email="victim@example.com", password_hash=user.password_hash)
    db_session.add(victim)
    db_session.commit()

    token = _token_of(client)
    header, payload, signature = token.split(".")
    claims = _unverified_claims(token)
    claims["sub"] = str(victim.id)
    tampered = f"{header}.{_b64url(json.dumps(claims).encode())}.{signature}"

    response = client.get(ME_PATH, headers=_auth(tampered))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


@pytest.mark.parametrize(
    ("label", "overrides"),
    [
        ("wrong issuer", {"iss": "some-other-service"}),
        ("wrong audience", {"aud": "some-other-api"}),
        ("refresh token", {"type": "refresh"}),
        ("missing jti", {"jti": None}),
        ("missing exp", {"exp": None}),
        ("missing type", {"type": None}),
    ],
)
def test_a_perfectly_signed_token_with_bad_claims_is_refused(
    client: TestClient, user: User, app: FastAPI, label: str, overrides: dict
) -> None:
    """Signed with the app's real key, so only the claims are wrong.

    This is the set of forgeries available to an attacker who has somehow obtained the signing
    key, or - far more realistically - to a *sibling service* that legitimately holds it. Each
    one must still be refused, which is what makes iss/aud/type/jti real checks rather than
    decoration.
    """
    config = app.state.token_config
    now = datetime.now(tz=UTC)
    claims: dict[str, object] = {
        "sub": str(user.id),
        "iat": now,
        "exp": now + timedelta(minutes=15),
        "jti": uuid.uuid4().hex,
        "iss": config.issuer,
        "aud": config.audience,
        "type": ACCESS_TOKEN_TYPE,
    }
    claims.update(overrides)
    for key, value in list(claims.items()):
        if value is None:
            del claims[key]
    token = jwt.encode(
        claims, config.secret_key.get_secret_value(), algorithm=JWT_ALGORITHM
    )

    response = client.get(ME_PATH, headers=_auth(token))

    assert response.status_code == 401, label
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


# ================================================= the database is consulted on every request


def test_a_token_stops_working_the_moment_the_user_is_deactivated(
    client: TestClient, user: User, db_session: Session
) -> None:
    """The whole reason get_active_user() reads the database on every request.

    The token is still perfectly valid - correct signature, unexpired, right issuer, right
    audience. If the token alone were trusted, deactivating an account would take effect up to
    15 minutes later, because a self-contained token cannot be un-issued. For an account being
    locked *because* of abuse, those are the minutes that matter.

    The first assertion is not decoration: without it, a bug that rejected the token for some
    unrelated reason would make the second assertion pass for the wrong reason.
    """
    token = _token_of(client)
    assert client.get(ME_PATH, headers=_auth(token)).status_code == 200

    user.is_active = False
    db_session.commit()

    response = client.get(ME_PATH, headers=_auth(token))
    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_token_for_a_deleted_user_is_refused(
    client: TestClient, user: User, db_session: Session
) -> None:
    """Same control, harder case: there is no row left to check a flag on.

    A dependency that looked the user up and then used `if user and not user.is_active` the
    wrong way round - or that trusted the token's `sub` without a lookup at all - would hand
    the caller a 500 here, or worse, authenticate a ghost.
    """
    token = _token_of(client)
    db_session.delete(user)
    db_session.commit()

    response = client.get(ME_PATH, headers=_auth(token))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_a_token_for_a_user_who_never_existed_is_refused(
    client: TestClient, user: User, app: FastAPI
) -> None:
    """A valid signature over a random UUID. Proves the subject is resolved against the
    database rather than merely parsed."""
    config = app.state.token_config
    now = datetime.now(tz=UTC)
    token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "iat": now,
            "exp": now + timedelta(minutes=15),
            "jti": uuid.uuid4().hex,
            "iss": config.issuer,
            "aud": config.audience,
            "type": ACCESS_TOKEN_TYPE,
        },
        config.secret_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )

    assert client.get(ME_PATH, headers=_auth(token)).status_code == 401


# =========================================================================== logging (TX.3)


def test_logs_from_a_successful_login_contain_no_credential(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    """A token is a live credential for its whole lifetime, so a log line containing one is a
    log line that grants access - and logs are copied to files, aggregators and support
    tickets, all with far weaker access control than the database.

    Each token *segment* is checked separately, not just the whole string: a log line that
    split the token, or that recorded only the signature, would still be a leak.
    """
    with TestClient(app) as client:
        token = _token_of(client)
        assert client.get(ME_PATH, headers=_auth(token)).status_code == 200

    output = captured_logs.getvalue()
    assert output, "no logs were captured - the test would pass vacuously"

    assert PASSWORD not in output
    assert token not in output
    for segment in token.split("."):
        assert segment not in output
    assert EMAIL not in output
    assert "login@" not in output  # not even the local part
    assert user.password_hash not in output
    assert "$argon2id$" not in output

    # The event is still there and still useful: the user id is what correlates it with the
    # rest of the request's log lines.
    events = _events(captured_logs)
    succeeded = [e for e in events if e.get("msg") == "login_succeeded"]
    assert len(succeeded) == 1
    assert succeeded[0]["user_id"] == str(user.id)


@pytest.mark.parametrize(
    ("label", "email", "password", "expected_reason"),
    [
        ("unknown email", UNKNOWN_EMAIL, PASSWORD, "unknown_email"),
        ("wrong password", EMAIL, WRONG_PASSWORD, "bad_password"),
    ],
)
def test_a_failed_login_logs_the_real_reason_without_the_credential(
    app: FastAPI,
    user: User,
    captured_logs: io.StringIO,
    label: str,
    email: str,
    password: str,
    expected_reason: str,
) -> None:
    """The response is deliberately uninformative; the log must not be.

    Operations needs to tell "one user mistyped their password" from "someone is walking a
    list of addresses", and that distinction is exactly what the response withholds. So the
    reason goes to the log - with the user id where one is known, and never the address, which
    would turn a log of failed logins into a directory of attempted (and often real) addresses.
    """
    with TestClient(app) as client:
        assert _login(client, email, password).status_code == 401

    output = captured_logs.getvalue()
    assert password not in output
    assert email not in output

    events = [e for e in _events(captured_logs) if e.get("msg") == "login_failed"]
    assert len(events) == 1, label
    assert events[0]["reason"] == expected_reason
    if expected_reason == "unknown_email":
        # No id exists, so none is invented - and the address is not substituted for it.
        assert "user_id" not in events[0]
    else:
        assert events[0]["user_id"] == str(user.id)


def test_an_inactive_login_logs_its_own_distinct_reason(
    app: FastAPI, user: User, db_session: Session, captured_logs: io.StringIO
) -> None:
    user.is_active = False
    db_session.commit()

    with TestClient(app) as client:
        assert _login(client).status_code == 401

    events = [e for e in _events(captured_logs) if e.get("msg") == "login_failed"]
    assert len(events) == 1
    assert events[0]["reason"] == "inactive_user"
    assert events[0]["user_id"] == str(user.id)


def test_a_rejected_token_logs_only_its_error_type(
    app: FastAPI, user: User, captured_logs: io.StringIO
) -> None:
    """A rejected token must not appear in the log either.

    An invalid token is still worth not logging: it may be a *valid* token for a different
    service that shares the key, or a valid token whose only flaw is being one second expired -
    and in either case the log would be holding someone's credential.
    """
    with TestClient(app) as client:
        token = _token_of(client)
        header, payload, signature = token.split(".")
        forged = f"{header}.{payload}.{'A' * len(signature)}"
        assert client.get(ME_PATH, headers=_auth(forged)).status_code == 401

    output = captured_logs.getvalue()
    for segment in (header, payload, signature):
        assert segment not in output
    assert forged not in output

    events = [e for e in _events(captured_logs) if e.get("msg") == "token_rejected"]
    assert len(events) == 1
    # The type is the operationally useful part: it distinguishes a routine expiry from
    # somebody forging signatures.
    assert events[0]["error_type"] == "InvalidSignatureError"


def test_deleted_and_deactivated_subjects_are_logged_differently_but_answered_identically(
    app: FastAPI, db_session: Session, captured_logs: io.StringIO
) -> None:
    """Decision D6: the response is for the caller, the log is for us.

    Both cases are a token naming a subject we will not serve, and the caller must not be able
    to tell which - so the two responses are compared byte-for-byte, with a shared
    X-Request-ID holding constant the one field designed to differ. The internal log, by
    contrast, must distinguish them: a deleted subject can mean a deletion raced a request in
    flight or that somebody is replaying a token from a long-dead account, while a deactivated
    subject is routine for a minute after an admin switches someone off and interesting only
    if it keeps happening. One log line for both throws that away.
    """
    shared = {"X-Request-ID": "identical-request-id"}

    with TestClient(app) as client:
        deactivated = client.post(
            REGISTER_PATH, json={"email": "deactivated@example.com", "password": PASSWORD}
        )
        assert deactivated.status_code == 201
        deactivated_token = _token_of(client, "deactivated@example.com")
        row = db_session.scalar(select(User).where(User.email == "deactivated@example.com"))
        assert row is not None
        row.is_active = False
        db_session.commit()
        deactivated_response = client.get(
            ME_PATH, headers={**_auth(deactivated_token), **shared}
        )

        deleted = client.post(
            REGISTER_PATH, json={"email": "deleted@example.com", "password": PASSWORD}
        )
        assert deleted.status_code == 201
        deleted_token = _token_of(client, "deleted@example.com")
        gone = db_session.scalar(select(User).where(User.email == "deleted@example.com"))
        assert gone is not None
        deleted_id = str(gone.id)
        db_session.delete(gone)
        db_session.commit()
        deleted_response = client.get(ME_PATH, headers={**_auth(deleted_token), **shared})

    assert deactivated_response.status_code == deleted_response.status_code == 401
    # Indistinguishable to the client: body AND headers.
    assert deactivated_response.content == deleted_response.content
    assert dict(deactivated_response.headers) == dict(deleted_response.headers)

    # Distinguishable to us.
    events = [
        e for e in _events(captured_logs) if e.get("msg") == "token_subject_not_servable"
    ]
    reasons = {e["reason"]: e["user_id"] for e in events}
    assert reasons.keys() == {"subject_deactivated", "subject_deleted"}
    assert reasons["subject_deleted"] == deleted_id
    assert str(row.id) == reasons["subject_deactivated"]
