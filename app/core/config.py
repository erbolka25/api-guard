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

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION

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
