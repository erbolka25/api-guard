"""Readiness probe against a real PostgreSQL (docker compose up -d)."""

from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from app.core.config import Settings
from app.main import create_app
from tests.conftest import make_settings

pytestmark = pytest.mark.integration

READY_PATH = "/api/v1/health/ready"


@pytest.fixture(scope="module")
def test_database_url() -> SecretStr:
    """TEST_DATABASE_URL from .env, with guards so tests can never hit the dev DB.

    Returned as SecretStr: pytest prints fixture values in failure reports, and a plain
    string would put the DB password into terminal/CI logs.
    """
    settings = Settings()  # type: ignore[call-arg]  # reads .env
    if settings.test_database_url is None:
        pytest.fail("TEST_DATABASE_URL is not set in .env (see .env.example)")
    test_url = make_url(settings.test_database_url.get_secret_value())
    dev_url = make_url(settings.database_url.get_secret_value())
    assert test_url.database and test_url.database.endswith("_test"), (
        "TEST_DATABASE_URL must point to a database whose name ends in _test"
    )
    assert test_url.database != dev_url.database, "test and dev databases must differ"
    return SecretStr(test_url.render_as_string(hide_password=False))


def _closed_port() -> int:
    # Bind to an OS-chosen free port, then release it: nothing is listening there.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_readiness_ok_against_test_database(test_database_url: SecretStr) -> None:
    app = create_app(make_settings(database_url=test_database_url.get_secret_value()))
    with TestClient(app) as client:
        response = client.get(READY_PATH)
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_readiness_503_when_database_unreachable() -> None:
    port = _closed_port()
    leaky_password = "pw-that-must-not-leak"
    url = f"postgresql+psycopg://apiguard:{leaky_password}@127.0.0.1:{port}/nowhere"
    app = create_app(make_settings(database_url=url))

    with TestClient(app) as client:
        response = client.get(READY_PATH)

    assert response.status_code == 503
    assert response.json() == {
        "status": "unavailable",
        "detail": "Service dependency unavailable",
    }
    for leak in (leaky_password, str(port), "127.0.0.1", "postgresql", "nowhere", "psycopg"):
        assert leak not in response.text
