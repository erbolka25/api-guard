"""Fail-fast configuration checks (ASVS 5.0 V13, OWASP API8)."""

import pytest
from pydantic import ValidationError

from app.core.config import InsecureConfigurationError, get_settings
from app.main import create_app
from tests.conftest import UNUSED_DB_URL, make_settings


@pytest.mark.parametrize(
    ("secret", "expected_reason"),
    [
        (None, "SECRET_KEY is missing"),
        ("", "SECRET_KEY is missing"),
        ("CHANGE_ME", "placeholder"),
        ("change_me-but-padded-to-be-long-enough-1234567890", "placeholder"),
        ("too-short-but-not-a-placeholder", "shorter than 32"),
    ],
)
def test_production_rejects_weak_secret_key(secret: str | None, expected_reason: str) -> None:
    with pytest.raises(InsecureConfigurationError) as exc_info:
        make_settings(environment="production", secret_key=secret)

    message = str(exc_info.value)
    assert expected_reason in message
    # The error must describe the problem without echoing the secret itself.
    if secret:
        assert secret not in message


def test_production_rejects_debug(strong_secret: str) -> None:
    with pytest.raises(InsecureConfigurationError, match="DEBUG must be false") as exc_info:
        make_settings(environment="production", secret_key=strong_secret, debug=True)
    assert strong_secret not in str(exc_info.value)


@pytest.mark.parametrize("origins", [["*"], ["https://ok.example", " * "]])
def test_production_rejects_wildcard_cors(strong_secret: str, origins: list[str]) -> None:
    with pytest.raises(InsecureConfigurationError, match='must not contain "\\*"'):
        make_settings(environment="production", secret_key=strong_secret, cors_origins=origins)


def test_production_reports_all_problems_at_once() -> None:
    with pytest.raises(InsecureConfigurationError) as exc_info:
        make_settings(environment="production", secret_key="short", debug=True, cors_origins=["*"])
    message = str(exc_info.value)
    assert "SECRET_KEY" in message and "DEBUG" in message and "CORS" in message


def test_development_allows_relaxed_settings() -> None:
    settings = make_settings(environment="development", debug=True, cors_origins=["*"])
    assert settings.debug is True


def test_app_refuses_to_start_from_environment(monkeypatch, tmp_path) -> None:
    """The real startup path: create_app() -> get_settings() -> env vars."""
    monkeypatch.chdir(tmp_path)  # make sure no developer .env is picked up
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", "CHANGE_ME")
    monkeypatch.setenv("DATABASE_URL", UNUSED_DB_URL)
    get_settings.cache_clear()
    try:
        with pytest.raises(InsecureConfigurationError, match="placeholder"):
            create_app()
    finally:
        get_settings.cache_clear()


def test_secrets_are_masked_in_repr(strong_secret: str) -> None:
    settings = make_settings(secret_key=strong_secret)
    assert strong_secret not in repr(settings)
    assert "unit:unit@" not in repr(settings)  # DATABASE_URL password


# --------------------------------------------------------------- token policy (phase 2c)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("access_token_expire_minutes", 0),
        ("access_token_expire_minutes", 61),
        ("refresh_token_expire_days", 0),
        ("refresh_token_expire_days", 31),
        ("security_events_max_auth_age_minutes", 0),
        ("security_events_max_auth_age_minutes", 61),
    ]
)
def test_token_lifetimes_outside_their_bounds_are_rejected(field: str, value: int) -> None:
    """Both lifetimes are bounded at BOTH ends, and each bound is a refusal with a reason.

    The access ceiling (60 min) exists because above it the refresh mechanism is pointless -
    the access token outlives the window in which revoking anything would matter. The refresh
    floor (1 day) exists because below it the pair is worse than useless: users re-login
    constantly *and* there is a second credential to steal. The refresh ceiling (30 days)
    exists because a stolen refresh token that is never used cannot be caught by reuse
    detection, so expiry is the only thing that eventually closes that door.

    The step-up freshness window (2c-4) is bounded here too, although it is not a lifetime: a
    window of 0 would make the security-events endpoint permanently unreachable, and a window
    past an hour stops meaning "recently" at all. The reasoning is next to the field, and the
    accepted ends of the range are pinned in the test below.
    """
    with pytest.raises(ValidationError):
        make_settings(**{field: value})


def test_token_policy_defaults() -> None:
    settings = make_settings()
    assert settings.access_token_expire_minutes == 15
    assert settings.refresh_token_expire_days == 7
    assert settings.security_events_max_auth_age_minutes == 10


def test_the_freshness_window_is_bounded_at_both_ends() -> None:
    """The step-up window (2c-4), and why each end is a refusal rather than a reflex.

    A floor of 1 minute because 0 would make ``GET /users/me/security-events`` permanently
    unreachable - an outage dressed as a control, the same mistake as a rate limit of 0 - and
    because a window shorter than a minute would expire while the page is being read, which is
    how a step-up gate gets deleted by whoever is on call.

    A ceiling of 60 minutes because the point of the gate is that the caller must have proved
    the password *recently*: stretch the window far enough and "fresh" converges on
    "authenticated at all", which is the state the gate exists to be different from. It also
    matches the access token's own ceiling, so the gate can never be looser than the credential
    it gates.
    """
    assert make_settings(security_events_max_auth_age_minutes=1)
    assert make_settings(security_events_max_auth_age_minutes=60)


def test_the_refresh_lifetime_reaches_the_token_config() -> None:
    """A setting nothing reads is not a setting. This is what would catch the policy block
    being extended without being wired through."""
    assert make_settings(refresh_token_expire_days=14).token_config.refresh_token_expire_days == 14
