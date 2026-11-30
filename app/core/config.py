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
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)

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
    def argon2_params(self) -> Argon2Params:
        return Argon2Params(
            time_cost=self.argon2_time_cost,
            memory_cost_kib=self.argon2_memory_kib,
            parallelism=self.argon2_parallelism,
        )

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
