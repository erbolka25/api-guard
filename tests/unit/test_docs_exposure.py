"""API docs are disabled in production (OWASP API8/API9)."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.conftest import make_settings

DOC_PATHS = ["/docs", "/redoc", "/openapi.json"]


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_return_404_in_production(production_settings: Settings, path: str) -> None:
    client = TestClient(create_app(production_settings))
    assert client.get(path).status_code == 404


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_available_in_development(path: str) -> None:
    client = TestClient(create_app(make_settings(environment="development")))
    assert client.get(path).status_code == 200
