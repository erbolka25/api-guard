"""Access token minting and verification (OWASP API2 / T2.2–T2.3, ASVS 5.0 V9).

A JWT is supplied entirely by the client, *including the header that says how to check it*.
So these tests are mostly adversarial: each one hands `decode_access_token` a token that a
plausible-but-wrong implementation would accept, and asserts it is refused.

They are unit tests on purpose. Token verification needs no database and no HTTP, and keeping
these fast and dependency-free means they run on every `pytest -m "not integration"` - which
is the suite someone runs while editing the decode call.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from jwt import InvalidTokenError
from pydantic import SecretStr

from app.core.security import (
    ACCESS_TOKEN_TYPE,
    JWT_ALGORITHM,
    REQUIRED_CLAIMS,
    AccessTokenClaims,
    TokenConfig,
    create_access_token,
    decode_access_token,
)

ISSUER = "api-guard"
AUDIENCE = "api-guard-api"
EXPIRE_MINUTES = 15
# A stand-in refresh-family id. Fixed rather than random so a failure message names the
# same value every run; the `fid` claim is server-generated and is not a secret.
FAMILY_ID = uuid.UUID("11111111-2222-3333-4444-555555555555")


@pytest.fixture
def secret() -> SecretStr:
    # A fresh key per test: no signing key, however fake, is written into this repo, and no
    # two tests can pass by accidentally sharing one.
    return SecretStr(base64.urlsafe_b64encode(uuid.uuid4().bytes * 3).decode())


@pytest.fixture
def config(secret: SecretStr) -> TokenConfig:
    return TokenConfig(
        secret_key=secret,
        issuer=ISSUER,
        audience=AUDIENCE,
        access_token_expire_minutes=EXPIRE_MINUTES,
    )


@pytest.fixture
def user_id() -> uuid.UUID:
    return uuid.uuid4()


def _segments(token: str) -> list[str]:
    return token.split(".")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _claims_of(token: str) -> dict:
    """Read the payload WITHOUT verifying anything - the attacker's view of the token."""
    return json.loads(_b64url_decode(_segments(token)[1]))


def _header_of(token: str) -> dict:
    return json.loads(_b64url_decode(_segments(token)[0]))


def _mint(config: TokenConfig, **claim_overrides: object) -> str:
    """Sign an arbitrary claim set with the real key: a forgery by someone holding the key.

    These tokens have perfect signatures. That is the point - they isolate the *claim* checks
    from the signature check, so a test for a wrong audience cannot pass merely because the
    signature happened to fail too.
    """
    now = datetime.now(tz=UTC)
    claims: dict[str, object] = {
        "sub": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(minutes=EXPIRE_MINUTES),
        "jti": uuid.uuid4().hex,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "type": ACCESS_TOKEN_TYPE,
        "fid": str(FAMILY_ID),
    }
    claims.update(claim_overrides)
    for key, value in list(claims.items()):
        if value is None:  # an explicit None means "omit this claim entirely"
            del claims[key]
    return jwt.encode(claims, config.secret_key.get_secret_value(), algorithm=JWT_ALGORITHM)


# =========================================================================== minting


def test_a_minted_token_carries_every_claim_we_promised(
    config: TokenConfig, user_id: uuid.UUID
) -> None:
    token, expires_in = create_access_token(config, user_id, FAMILY_ID)

    claims = _claims_of(token)
    # Exact set, not a subset: an extra claim is a leak (anything in a JWT payload is readable
    # by anyone holding the token - it is signed, not encrypted), and a missing one is a
    # control that quietly stopped existing.
    assert set(claims) == set(REQUIRED_CLAIMS)
    assert claims["sub"] == str(user_id)
    assert claims["iss"] == ISSUER
    assert claims["aud"] == AUDIENCE
    assert claims["type"] == ACCESS_TOKEN_TYPE
    assert claims["fid"] == str(FAMILY_ID)
    assert claims["exp"] - claims["iat"] == EXPIRE_MINUTES * 60
    assert expires_in == EXPIRE_MINUTES * 60
    # The header must pin the algorithm we signed with, and nothing else interesting.
    assert _header_of(token)["alg"] == JWT_ALGORITHM


def test_the_payload_contains_nothing_but_those_claims(
    config: TokenConfig, user_id: uuid.UUID
) -> None:
    """A JWT payload is base64, not encryption: whatever is in it is public to the bearer.

    So the absence of email, role and is_platform_admin is a confidentiality control, and this
    test is what stops a future "just put the email in the token, it saves a lookup" change
    from passing silently.
    """
    claims = _claims_of(create_access_token(config, user_id, FAMILY_ID)[0])
    for leaky in ("email", "password", "password_hash", "is_platform_admin", "is_active"):
        assert leaky not in claims


def test_jti_is_unique_per_token(config: TokenConfig, user_id: uuid.UUID) -> None:
    """Revocation in 2c denies individual tokens by jti, so a shared jti would revoke a user's
    other sessions as collateral - or fail to revoke the one that matters."""
    first = _claims_of(create_access_token(config, user_id, FAMILY_ID)[0])["jti"]
    second = _claims_of(create_access_token(config, user_id, FAMILY_ID)[0])["jti"]
    assert first != second


def test_a_minted_token_round_trips(config: TokenConfig, user_id: uuid.UUID) -> None:
    token, _ = create_access_token(config, user_id, FAMILY_ID)
    claims = decode_access_token(config, token)

    assert isinstance(claims, AccessTokenClaims)
    assert claims.subject == user_id
    assert claims.expires_at - claims.issued_at == timedelta(minutes=EXPIRE_MINUTES)


def test_expiry_honours_the_configured_lifetime(secret: SecretStr, user_id: uuid.UUID) -> None:
    config = TokenConfig(secret, ISSUER, AUDIENCE, access_token_expire_minutes=1)
    token, expires_in = create_access_token(config, user_id, FAMILY_ID)

    assert expires_in == 60
    claims = _claims_of(token)
    assert claims["exp"] - claims["iat"] == 60


# ================================================================= the two headline attacks


def test_a_token_with_alg_none_is_rejected(config: TokenConfig, user_id: uuid.UUID) -> None:
    """Hand-crafted, not built by PyJWT: this is what an attacker actually sends.

    The JWT spec defines an algorithm literally called "none", meaning unsigned. A decoder
    that reads `alg` out of the token's own header - which is attacker-controlled data -
    accepts a token with an empty signature and whatever `sub` the attacker chose. That is a
    complete authentication bypass with no key knowledge at all.

    `algorithms=["HS256"]` in decode_access_token is the line that refuses it.
    """
    header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    now = int(datetime.now(tz=UTC).timestamp())
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": str(user_id),
                "iat": now,
                "exp": now + 900,
                "jti": uuid.uuid4().hex,
                "iss": ISSUER,
                "aud": AUDIENCE,
                "type": ACCESS_TOKEN_TYPE,
            }
        ).encode()
    )
    unsigned = f"{header}.{payload}."  # third segment empty: no signature at all

    # Sanity: the forgery is well-formed enough that a careless decoder WOULD read it.
    assert _claims_of(unsigned)["sub"] == str(user_id)

    with pytest.raises(InvalidTokenError):
        decode_access_token(config, unsigned)


def test_a_token_signed_with_a_different_secret_is_rejected(
    config: TokenConfig, user_id: uuid.UUID
) -> None:
    """The signature check itself. Everything else in this file is only meaningful if this
    holds: all the claim checks in the world are decoration if an unsigned-by-us token gets
    that far."""
    other_key = SecretStr("a-completely-different-signing-key-of-sufficient-length")
    foreign = TokenConfig(other_key, ISSUER, AUDIENCE, EXPIRE_MINUTES)
    token, _ = create_access_token(foreign, user_id, FAMILY_ID)

    # Same issuer, same audience, same type, unexpired: only the key differs.
    assert _claims_of(token)["iss"] == ISSUER

    with pytest.raises(InvalidTokenError):
        decode_access_token(config, token)


def test_a_tampered_payload_with_the_original_signature_is_rejected(
    config: TokenConfig, user_id: uuid.UUID
) -> None:
    """Privilege escalation by editing `sub`: the most obvious attack on a bearer token.

    The signature covers header + payload, so re-encoding an edited payload and keeping the
    old signature must fail. This is also the test that proves the signature is checked over
    the *payload* and not merely present and well-formed.
    """
    token, _ = create_access_token(config, user_id, FAMILY_ID)
    header, payload, signature = _segments(token)

    claims = json.loads(_b64url_decode(payload))
    victim = uuid.uuid4()
    claims["sub"] = str(victim)
    tampered = f"{header}.{_b64url_encode(json.dumps(claims).encode())}.{signature}"

    assert _claims_of(tampered)["sub"] == str(victim)  # the edit is really there
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, tampered)


# =========================================================================== claim checks


def test_an_expired_token_is_rejected(config: TokenConfig, user_id: uuid.UUID) -> None:
    """Built with a real signature and an exp in the past.

    Expiry is the only bound on a leaked token's usefulness, since a self-contained token
    cannot be un-issued. A decoder that forgot `verify_exp` would accept this forever.
    """
    past = datetime.now(tz=UTC) - timedelta(hours=2)
    token = _mint(
        config, sub=str(user_id), iat=past, exp=past + timedelta(minutes=EXPIRE_MINUTES)
    )

    with pytest.raises(InvalidTokenError):
        decode_access_token(config, token)


def test_a_token_from_a_different_issuer_is_rejected(config: TokenConfig) -> None:
    """Scenario: a staging deployment, or a sibling service, that shares the signing key.

    Its tokens have valid signatures. Without an `iss` check, "the signature verifies" would
    mean only "somebody with the key made this" - and keys get copied between environments far
    more often than anyone admits.
    """
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, _mint(config, iss="some-other-service"))


def test_a_token_for_a_different_audience_is_rejected(config: TokenConfig) -> None:
    """Scenario: the same identity provider issues tokens for several APIs.

    A token meant for the billing API must not open this one, even though both trust the same
    issuer and the same key. That is precisely what `aud` is for.
    """
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, _mint(config, aud="some-other-api"))


def test_a_refresh_token_is_not_accepted_as_an_access_token(config: TokenConfig) -> None:
    """The reason the `type` claim exists before refresh tokens do (2c).

    A refresh token will be long-lived by design and will carry the same signature and the
    same claim shape. Without this check, presenting one as an access token would work - which
    silently cancels the short access-token lifetime that is the entire point of the pair.
    """
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, _mint(config, type="refresh"))


@pytest.mark.parametrize("missing", REQUIRED_CLAIMS)
def test_a_token_missing_any_required_claim_is_rejected(
    config: TokenConfig, missing: str
) -> None:
    """Parametrised over the claim list itself, so adding a claim to REQUIRED_CLAIMS without
    enforcing it cannot pass unnoticed.

    `jti` is the interesting member: nothing in 2b reads it, so nothing else in this suite
    would notice if it stopped being issued - and 2c's revocation would then have a population
    of unrevocable tokens in circulation.

    `exp` is the dangerous one: PyJWT validates `exp` when present and ignores its absence, so
    without options["require"] a token with no `exp` would be a token that never expires.
    """
    token = _mint(config, **{missing: None})
    assert missing not in _claims_of(token)

    with pytest.raises(InvalidTokenError):
        decode_access_token(config, token)


@pytest.mark.parametrize(
    "bad_subject",
    [
        "not-a-uuid",
        "",
        "12345",
        "../../etc/passwd",
        "' OR 1=1 --",
    ],
)
def test_a_subject_that_is_not_a_uuid_is_rejected(config: TokenConfig, bad_subject: str) -> None:
    """The `sub` claim becomes a primary-key lookup, so its shape is validated before use.

    With a signed token the attacker would need the key to get here, which is why this is
    defence in depth rather than the main control - but "they already have the key" is not a
    reason to pass unvalidated strings into the data layer.
    """
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, _mint(config, sub=bad_subject))


@pytest.mark.parametrize(
    "garbage",
    [
        "",
        "garbage",
        "Bearer garbage",
        "a.b.c",
        "....",
        "eyJhbGciOiJIUzI1NiJ9",  # header only
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0",  # header + payload, no signature segment
        "a" * 5000,  # oversized
    ],
)
def test_malformed_input_is_rejected_and_never_raises_something_else(
    config: TokenConfig, garbage: str
) -> None:
    """Every rejection must be an InvalidTokenError, not a ValueError or a KeyError.

    This is why TokenError subclasses PyJWT's InvalidTokenError: the dependency catches one
    family, and anything escaping it becomes a 500. A 500 is both an availability bug and an
    oracle, because it is distinguishable from the 401 that a merely-wrong token produces.
    """
    with pytest.raises(InvalidTokenError):
        decode_access_token(config, garbage)
