from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import make_settings


def test_liveness_returns_ok_without_database() -> None:
    # The DB URL points at port 1 (nothing listens there): liveness must not care.
    client = TestClient(create_app(make_settings()))

    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Request-ID"]
