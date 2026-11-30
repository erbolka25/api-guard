"""Readiness probe against a real PostgreSQL (docker compose up -d)."""

from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.main import create_app
from tests.conftest import make_settings

pytestmark = pytest.mark.integration

READY_PATH = "/api/v1/health/ready"

# The guarded `test_database_url` fixture lives in tests/integration/conftest.py, shared with
# the registration tests.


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
