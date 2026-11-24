"""Generic error responses and request-id handling (OWASP API8, ASVS 5.0 V16)."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

LEAKY_MESSAGE = r'SELECT password_hash FROM users -- C:\srv\app\secret_module.py line 42'


def _app_with_boom_route(settings: Settings):
    app = create_app(settings)

    # Test-only route, added here rather than shipped in the app (no debug endpoints in prod).
    @app.get("/__test__/boom")
    def boom() -> None:
        raise RuntimeError(LEAKY_MESSAGE)

    return app


def test_unhandled_exception_returns_generic_error(production_settings: Settings) -> None:
    # raise_server_exceptions=False: see the response a real client would get, instead of
    # TestClient re-raising the exception into the test.
    client = TestClient(_app_with_boom_route(production_settings), raise_server_exceptions=False)

    response = client.get("/__test__/boom")

    assert response.status_code == 500
    body = response.json()
    assert set(body) == {"detail", "request_id"}
    assert body["detail"] == "Internal server error"
    assert body["request_id"] == response.headers["X-Request-ID"]
    for leak in ("Traceback", "RuntimeError", "SELECT", "password_hash", "secret_module", ".py"):
        assert leak not in response.text


def test_client_request_id_is_echoed_when_safe(production_settings: Settings) -> None:
    client = TestClient(create_app(production_settings))
    response = client.get("/api/v1/health", headers={"X-Request-ID": "abc-123.def_4"})
    assert response.headers["X-Request-ID"] == "abc-123.def_4"


def test_unsafe_client_request_id_is_replaced(production_settings: Settings) -> None:
    client = TestClient(create_app(production_settings))
    hostile = "x" * 65  # too long: log-flooding attempt
    response = client.get("/api/v1/health", headers={"X-Request-ID": hostile})
    assert response.headers["X-Request-ID"] != hostile
    assert len(response.headers["X-Request-ID"]) == 32  # fresh uuid4 hex


def test_404_uses_same_error_shape(production_settings: Settings) -> None:
    client = TestClient(create_app(production_settings))
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert set(response.json()) == {"detail", "request_id"}
