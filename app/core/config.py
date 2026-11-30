"""Application settings, loaded from environment variables / .env.

Security design (ASVS 5.0 V13, OWASP API8):
- Secrets are typed as ``SecretStr`` so ``repr()``/logging prints ``**********``.
- In production the app refuses to start on an unsafe configuration (fail fast).
- Error messages name the problem, never the value.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    Argon2Params,
    TokenConfig,
    argon2_parameter_problems,
)

MIN_SECRET_KEY_LENGTH = 32
# Any value containing this marker is treated as an unfilled placeholder (see .env.example).
PLACEHOLDER_MARKER = "CHANGE_ME"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class InsecureConfigurationError(RuntimeError):
    """Raised when settings are unsafe for the selected environment.

    Deliberately NOT a ValueError: pydantic wraps ValueErrors from validators into a
    ValidationError whose text includes ``input_value=...``, which would print the very
    secret we are complaining about. A RuntimeError propagates as-is.
    """


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",  # .env also holds POSTGRES_* values meant for docker compose
        hide_input_in_errors=True,  # never echo raw values in validation errors
    )

    environment: Environment = Environment.DEVELOPMENT
    debug: bool = False
    log_level: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")

    database_url: SecretStr  # contains the DB password, so it's a secret too
    test_database_url: SecretStr | None = None

    secret_key: SecretStr | None = None

    # ------------------------------------------------------------------ token policy
    # One block, because these five values are a single policy and are only meaningful
    # against each other. Scattering them through the settings is how a deployment ends up
    # with a 60-minute access token and a 30-day refresh token and nobody noticing that the
    # pair gives away most of what the short access lifetime was for.
    #
    # The trade-off the pair exists to resolve: a self-contained access token cannot be
    # un-issued, so its lifetime IS the blast radius of a leak (from a browser's storage, a
    # proxy log, a shared curl command). Short is safer. But short alone means re-entering a
    # password every few minutes, and "just make it 24h, the users complain" is the single
    # most common way this control is removed in practice. A refresh token moves the long
    # lifetime onto a credential that CAN be revoked, is used once and rotated, and is
    # checked against the database on every use - so the long-lived half is the half we can
    # actually take back.
    #
    # Each bound is a deliberate refusal, not a pydantic reflex:
    #   - access ceiling 60 min: above that the refresh mechanism is pointless, because the
    #     access token outlives the window in which revoking anything would matter.
    #   - refresh floor 1 day: below that the pair is worse than useless - users re-login
    #     constantly AND there is a second credential to steal.
    #   - refresh ceiling 30 days: a stolen refresh token that is never used is undetectable
    #     by reuse detection (nothing is reused), so the expiry is the ONLY thing that
    #     eventually closes that door. 30 days is the longest we are willing to leave it open.
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    # Who signs the access token and who may accept it. These are not secrets - they travel in
    # every token in plaintext - but they must be CHECKED, which is what makes a token minted
    # by a staging deployment or a sibling service sharing the key unusable here. Defaults are
    # deliberately distinct strings: if issuer and audience were equal by default, a test that
    # mixed them up would still pass.
    #
    # Note they apply to the ACCESS token only. Refresh tokens are opaque random strings with
    # no claims at all (decision D5), so there is nothing in one to sign, and nothing to leak.
    jwt_issuer: str = Field(default="api-guard", min_length=1, max_length=255)
    jwt_audience: str = Field(default="api-guard-api", min_length=1, max_length=255)

    cors_origins: list[str] = Field(default_factory=list)

    # --- Argon2id cost parameters -------------------------------------------------------
    # Tunable per deployment, because the right value is a property of the *machine* and not
    # of the code: the ceiling is (RAM available to the app) / (concurrent logins being
    # hashed), since each in-flight hash really does allocate ARGON2_MEMORY_KIB. A 19 MiB
    # cost with 50 simultaneous logins is ~1 GiB of resident memory, so the parameter that is
    # "stronger" on paper is also a denial-of-service lever against yourself (T4.2/T4.3) -
    # which is why this is a deployment decision and not a constant someone raises on a hunch.
    # Tune by measuring verify time on the target hardware: OWASP's guidance is to pick the
    # highest cost that keeps login latency acceptable (a few hundred ms at most), then
    # re-measure when the hardware changes.
    #
    # Raising them later is safe and needs no password reset: every stored PHC string carries
    # the parameters it was created with, so old hashes keep verifying and each user's hash is
    # re-made with the current parameters on their next successful login (needs_rehash()).
    # LOWERING them weakens every credential re-hashed afterwards and silently leaves the old,
    # stronger hashes alone - so the floor below refuses a start rather than letting that
    # happen quietly. The upper bounds are sanity limits: a typo of 1946 would be 2 MiB, which
    # the floor catches, but a typo of 194560000 would try to allocate 185 GiB per login.
    argon2_time_cost: int = Field(default=ARGON2_TIME_COST, ge=1, le=20)
    argon2_memory_kib: int = Field(default=ARGON2_MEMORY_COST_KIB, ge=8, le=4_194_304)
    argon2_parallelism: int = Field(default=ARGON2_PARALLELISM, ge=1, le=16)

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION

    @property
    def token_config(self) -> TokenConfig:
        """Signing material and claim policy for access tokens.

        Raises if ``SECRET_KEY`` is unset, but that is unreachable in practice: the validator
        below refuses to build Settings at all without one. The check stays because a property
        that silently signed tokens with ``""`` would be the worst possible failure - every
        token forgeable by anyone who guessed the key is empty - and "unreachable" is a claim
        about today's code, not about next month's.
        """
        if self.secret_key is None:
            raise InsecureConfigurationError("SECRET_KEY is required to sign access tokens.")
        return TokenConfig(
            secret_key=self.secret_key,
            issuer=self.jwt_issuer,
            audience=self.jwt_audience,
            access_token_expire_minutes=self.access_token_expire_minutes,
            refresh_token_expire_days=self.refresh_token_expire_days,
        )

    @property
    def argon2_params(self) -> Argon2Params:
        return Argon2Params(
            time_cost=self.argon2_time_cost,
            memory_cost_kib=self.argon2_memory_kib,
            parallelism=self.argon2_parallelism,
        )

    @model_validator(mode="after")
    def _require_a_secret_key(self) -> Self:
        """``SECRET_KEY`` must exist in **every** environment, as of Phase 2b.

        It was optional through Phase 1 because nothing used it yet. Now it signs access
        tokens, so a process without one cannot authenticate anybody - and the alternative to
        failing here is failing at the first login, as a 500, in whatever environment nobody
        tested. The *quality* checks (placeholder, minimum length) stay production-only on
        purpose: ``.env.example`` ships ``CHANGE_ME``, and a developer who copies it must still
        be able to boot. The trade-off is explicit - locally a weak key is allowed because the
        only thing it protects is a local database with fake users; in production it is not.
        """
        if self.secret_key is None or not self.secret_key.get_secret_value():
            raise InsecureConfigurationError(
                "Refusing to start: SECRET_KEY is missing (it signs access tokens)."
            )
        return self

    @model_validator(mode="after")
    def _refuse_weak_password_hashing(self) -> Self:
        """Refuse to start below the OWASP/ASVS Argon2id floor, in EVERY environment.

        Not production-only, unlike the checks below. The reason is that the other unsafe
        settings (a placeholder SECRET_KEY, DEBUG, CORS "*") are things a developer genuinely
        needs locally, so gating them on the environment is a convenience with no cost. A weak
        hashing parameter is different: it buys a developer nothing except faster tests, and
        letting it pass locally is how it reaches a deployment - the value is read from the
        environment, and the environment is exactly what differs between a laptop and a server.
        The honest consequence is that tests which want cheap hashing must say so explicitly
        through the code, not by quietly setting a weak value in .env.
        """
        problems = argon2_parameter_problems(self.argon2_params)
        if problems:
            raise InsecureConfigurationError(
                "Refusing to start with weak password hashing: " + "; ".join(problems) + "."
            )
        return self

    @model_validator(mode="after")
    def _refuse_unsafe_production_config(self) -> Self:
        if not self.is_production:
            return self

        problems: list[str] = []
        secret = self.secret_key.get_secret_value() if self.secret_key else ""
        if not secret:
            problems.append("SECRET_KEY is missing")
        elif PLACEHOLDER_MARKER in secret.upper():
            problems.append("SECRET_KEY is still the .env.example placeholder")
        elif len(secret) < MIN_SECRET_KEY_LENGTH:
            problems.append(f"SECRET_KEY is shorter than {MIN_SECRET_KEY_LENGTH} characters")

        if self.debug:
            problems.append("DEBUG must be false")
        if any(origin.strip() == "*" for origin in self.cors_origins):
            problems.append('CORS_ORIGINS must not contain "*"')

        if problems:
            raise InsecureConfigurationError(
                "Refusing to start in production: " + "; ".join(problems) + "."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Process-wide settings, read once. Tests build their own ``Settings`` instead."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
