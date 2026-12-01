"""Shared constants and helpers for the auth integration tests.

A plain module, not a conftest: these are functions and constants, and pytest only collects
*fixtures* from conftest files. Importing a fixture by name from another test module looks like
it works and then fails lint as a redefinition, so the split is: fixtures in
``tests/integration/conftest.py``, helpers here.

The reason this exists at all is that ``test_login.py`` and ``test_refresh.py`` test two halves
of one flow and must agree about it. If each file kept its own ``EMAIL`` and its own
``_login()``, the day the login contract changes only one of them would be updated, and the
other would keep asserting the old contract against a passing test.
"""

from __future__ import annotations

import base64
import io
import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_refresh_token
from app.models.token import RefreshToken

REGISTER_PATH = "/api/v1/auth/register"
LOGIN_PATH = "/api/v1/auth/login"
REFRESH_PATH = "/api/v1/auth/refresh"
LOGOUT_PATH = "/api/v1/auth/logout"
ME_PATH = "/api/v1/users/me"
# Shared rather than defined in each test module that calls it: two files now assert on this
# endpoint's contract (its rows, and its freshness gate), and a path defined twice is a path
# only one of them updates.
EVENTS_PATH = "/api/v1/users/me/security-events"

# example.com, not example.test: email-validator rejects the RFC 6761 special-use TLDs
# (.test, .invalid, .localhost) outright, so they cannot be used as EmailStr fixtures.
EMAIL = "login@example.com"
OTHER_EMAIL = "other@example.com"
UNKNOWN_EMAIL = "nobody@example.com"
PASSWORD = "correct horse battery staple"
WRONG_PASSWORD = "incorrect horse battery staple"

# The one 401 body every login failure must produce.
LOGIN_FAILURE_DETAIL = "Invalid email or password"
# The one 401 body every authentication failure on a protected route must produce.
AUTH_FAILURE_DETAIL = "Could not validate credentials"
# The one 401 body every refresh failure must produce.
INVALID_REFRESH_DETAIL = "Invalid refresh token"


def login(client: TestClient, email: str = EMAIL, password: str = PASSWORD, **kwargs: object):
    return client.post(LOGIN_PATH, json={"email": email, "password": password}, **kwargs)


def login_pair(client: TestClient, email: str = EMAIL, password: str = PASSWORD) -> dict:
    """Log in, asserting the 200 so a setup failure is obvious rather than a later mystery."""
    response = login(client, email, password)
    assert response.status_code == 200, response.text
    return response.json()


def access_token_of(client: TestClient, email: str = EMAIL, password: str = PASSWORD) -> str:
    return login_pair(client, email, password)["access_token"]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def refresh(client: TestClient, refresh_token: str, **kwargs: object):
    return client.post(REFRESH_PATH, json={"refresh_token": refresh_token}, **kwargs)


def logout(client: TestClient, access_token: str, refresh_token: str):
    return client.post(
        LOGOUT_PATH, json={"refresh_token": refresh_token}, headers=auth(access_token)
    )


def refresh_row(db: Session, plaintext: str) -> RefreshToken | None:
    """The stored row for a refresh token, found the way the application finds it: by digest."""
    return db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(plaintext))
    )


def family_rows(db: Session, family_id: uuid.UUID) -> list[RefreshToken]:
    return list(
        db.scalars(
            select(RefreshToken)
            .where(RefreshToken.family_id == family_id)
            .order_by(RefreshToken.created_at)
        )
    )


def events(stream: io.StringIO) -> list[dict]:
    """Parse the captured JSON log lines into dicts."""
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unverified_claims(token: str) -> dict:
    """Read a JWT payload WITHOUT verifying anything - the attacker's view of the token."""
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
