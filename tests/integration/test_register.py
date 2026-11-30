"""POST /api/v1/auth/register against the real database.

Covers OWASP API3 (mass assignment, excessive data exposure), API2 (password storage),
API4 (input length bounds) and TX.3 (no credentials or PII in logs).
"""

from __future__ import annotations

import io
import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging import build_handler
from app.models.user import User

pytestmark = pytest.mark.integration

REGISTER_PATH = "/api/v1/auth/register"
# example.com, not example.test: email-validator rejects the RFC 6761 special-use TLDs
# (.test, .invalid, .localhost) outright, so they cannot be used as EmailStr fixtures.
EMAIL = "erbol@example.com"
OTHER_EMAIL = "second@example.com"
PASSWORD = "correct horse battery staple"


def _register_ok(client: TestClient, email: str = EMAIL, password: str = PASSWORD) -> dict:
    """Register successfully, asserting the 201 so a setup failure is obvious."""
    response = client.post(REGISTER_PATH, json={"email": email, "password": password})
    assert response.status_code == 201, response.text
    return response.json()


def _user_count(db: Session, email: str | None = None) -> int:
    stmt = select(func.count()).select_from(User)
    if email is not None:
        stmt = stmt.where(User.email == email)
    return db.scalar(stmt) or 0


# --------------------------------------------------------------------------- happy path


def test_register_returns_201_with_exactly_the_allowed_fields(client: TestClient) -> None:
    response = client.post(REGISTER_PATH, json={"email": EMAIL, "password": PASSWORD})

    assert response.status_code == 201
    body = response.json()
    # Exact set, not a subset: a new column added to the model later must not appear here
    # silently. Asserting "password_hash not in body" would miss the next field we forget.
    assert set(body) == {"id", "email", "created_at"}
    assert body["email"] == EMAIL


def test_email_is_stored_normalized_and_response_echoes_the_canonical_form(
    client: TestClient, db_session: Session
) -> None:
    response = client.post(
        REGISTER_PATH, json={"email": "  ERBOL@Example.COM  ", "password": PASSWORD}
    )

    assert response.status_code == 201
    assert response.json()["email"] == EMAIL
    assert _user_count(db_session, EMAIL) == 1


# --------------------------------------------------------------------------- password storage


def test_database_stores_an_argon2id_hash_and_never_the_plaintext(
    client: TestClient, db_session: Session
) -> None:
    _register_ok(client)

    user = db_session.scalar(select(User).where(User.email == EMAIL))
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")
    assert PASSWORD not in user.password_hash
    # The configured cost parameters really reached the stored credential.
    assert "m=19456,t=2,p=1" in user.password_hash


def test_defaults_make_a_new_user_active_and_not_a_platform_admin(
    client: TestClient, db_session: Session
) -> None:
    _register_ok(client)

    user = db_session.scalar(select(User).where(User.email == EMAIL))
    assert user is not None
    assert user.is_active is True
    assert user.is_platform_admin is False


# --------------------------------------------------------------------------- duplicate email


def test_duplicate_email_in_a_different_case_is_rejected_with_409_and_creates_one_row(
    client: TestClient, db_session: Session
) -> None:
    first = client.post(REGISTER_PATH, json={"email": EMAIL, "password": PASSWORD})
    assert first.status_code == 201

    second = client.post(
        REGISTER_PATH, json={"email": "ERBOL@EXAMPLE.COM", "password": "a different passphrase"}
    )

    assert second.status_code == 409
    assert _user_count(db_session, EMAIL) == 1
    # The conflict response must not confirm anything beyond the status code itself.
    assert PASSWORD not in second.text
    assert second.json()["detail"] == "Registration failed"


# --------------------------------------------------- mass assignment (API3 / T3.4)


@pytest.mark.parametrize(
    "forbidden",
    [
        {"is_platform_admin": True},
        {"is_active": False},
        {"id": "00000000-0000-0000-0000-000000000001"},
        {"password_hash": "$argon2id$v=19$m=19456,t=2,p=1$aaaa$bbbb"},
        {"created_at": "2000-01-01T00:00:00Z"},
        {"is_platform_admin": True, "is_active": True},
    ],
)
def test_forbidden_fields_are_rejected_with_422_and_create_no_user(
    client: TestClient, db_session: Session, forbidden: dict[str, object]
) -> None:
    """The side effect is the real assertion.

    A 422 alone would also be produced by a schema that rejects the request *after* writing
    something, or by one that silently drops the field and fails for an unrelated reason. What
    matters is that no row exists afterwards and no privilege was granted.
    """
    response = client.post(
        REGISTER_PATH, json={"email": EMAIL, "password": PASSWORD, **forbidden}
    )

    assert response.status_code == 422
    assert _user_count(db_session) == 0


def test_platform_admin_flag_cannot_be_set_even_when_the_email_is_already_registered(
    client: TestClient, db_session: Session
) -> None:
    """extra="forbid" must be evaluated before any business logic, so the privileged field is
    rejected rather than reaching a code path that updates an existing row."""
    _register_ok(client)

    response = client.post(
        REGISTER_PATH,
        json={"email": EMAIL, "password": PASSWORD, "is_platform_admin": True},
    )

    assert response.status_code == 422
    user = db_session.scalar(select(User).where(User.email == EMAIL))
    assert user is not None
    assert user.is_platform_admin is False


# --------------------------------------------------------------------------- input validation


@pytest.mark.parametrize(
    ("password", "label"),
    [
        ("p" * 11, "one below the 12-character minimum"),
        ("p" * 129, "one above the 128-character maximum"),
        ("", "empty"),
    ],
)
def test_password_length_bounds_are_enforced(
    client: TestClient, db_session: Session, password: str, label: str
) -> None:
    response = client.post(REGISTER_PATH, json={"email": EMAIL, "password": password})

    assert response.status_code == 422, label
    assert _user_count(db_session) == 0


def test_boundary_passwords_are_accepted(client: TestClient) -> None:
    """The bounds must be inclusive: off-by-one in the other direction locks out valid input."""
    _register_ok(client, password="p" * 12)
    _register_ok(client, email=OTHER_EMAIL, password="p" * 128)


@pytest.mark.parametrize(
    "email",
    ["not-an-email", "@example.com", "erbol@", "erbol@@example.com", "", "erbol example.com"],
)
def test_invalid_emails_are_rejected(
    client: TestClient, db_session: Session, email: str
) -> None:
    response = client.post(REGISTER_PATH, json={"email": email, "password": PASSWORD})

    assert response.status_code == 422
    assert _user_count(db_session) == 0


def test_missing_fields_are_rejected(client: TestClient) -> None:
    assert client.post(REGISTER_PATH, json={"email": EMAIL}).status_code == 422
    assert client.post(REGISTER_PATH, json={"password": PASSWORD}).status_code == 422


# ------------------------------------------------- no secrets in responses or logs (TX.3)


@pytest.mark.parametrize(
    "password",
    [
        # Distinctive sentinels. Note the trap: a plausible value like "short" would make this
        # test pass-by-accident/fail-by-accident, because pydantic's own error *type* is
        # "string_too_short" and contains that substring. The sentinel must be a value that
        # cannot occur in validation metadata.
        "zxqtinypw12",  # 11 chars: below the minimum
        "zxq" + "y" * 200,  # above the maximum
        "correct horse battery staple",  # a perfectly valid password
    ],
)
def test_422_response_body_never_echoes_the_submitted_password(
    client: TestClient, password: str
) -> None:
    """FastAPI's default 422 body includes the offending `input` value.

    For a password field that reflects the credential straight back into the response - and
    from there into proxy logs, browser caches and error-tracking tools. Our validation handler
    strips it; this test fails if that handler is ever removed or bypassed.
    """
    response = client.post(
        REGISTER_PATH,
        # Unknown field forces a 422 even when the password itself is valid.
        json={"email": EMAIL, "password": password, "unexpected": "x"},
    )

    assert response.status_code == 422
    assert password not in response.text


def test_logs_during_registration_contain_neither_the_password_nor_the_email(
    app: FastAPI, db_session: Session
) -> None:
    """The registration log event must identify the user by id only.

    The email is PII (A6): a log line per signup containing it turns the log into a user
    directory, and logs are copied to places with far weaker access control than the database.
    """
    stream = io.StringIO()
    root = logging.getLogger()
    previous_handlers, previous_level = root.handlers, root.level
    root.handlers = [build_handler(stream)]
    root.setLevel(logging.DEBUG)
    try:
        with TestClient(app) as client:
            response = client.post(REGISTER_PATH, json={"email": EMAIL, "password": PASSWORD})
    finally:
        root.handlers, root.level = previous_handlers, previous_level

    assert response.status_code == 201
    output = stream.getvalue()

    assert PASSWORD not in output
    assert EMAIL not in output
    assert "example.com" not in output  # not even the domain
    assert "erbol" not in output  # nor the local part on its own

    # The event is still there and still useful: it carries the new user's id.
    events = [json.loads(line) for line in output.splitlines() if line.strip()]
    registered = [e for e in events if e.get("msg") == "user_registered"]
    assert len(registered) == 1
    assert registered[0]["user_id"] == response.json()["id"]
