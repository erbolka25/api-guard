"""Application factory.

Run locally:
    .venv\\Scripts\\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1

A factory (instead of a module-level ``app = FastAPI()``) means importing this module
reads no config and opens no connections, and tests can build isolated apps with
their own ``Settings``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import REQUEST_ID_HEADER, RequestIdMiddleware
from app.core.security import configure_password_hashing
from app.db.session import build_engine, build_session_factory


def create_app(settings: Settings | None = None) -> FastAPI:
    # Settings() validates here: an unsafe production config raises before anything
    # starts listening.
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    # Settings has already refused to start if these are below the OWASP floor, so by the
    # time this runs the parameters are known-valid. Hashing cost is process-wide (see the
    # note in app/core/security.py), so it is installed once here rather than per request.
    configure_password_hashing(settings.argon2_params)

    engine = build_engine(settings)  # lazy: no connection is opened yet

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    # API docs are an attack-surface map. Useful in dev, unnecessary in production
    # (OWASP API8 / API9).
    docs_enabled = not settings.is_production
    app = FastAPI(
        title="API Guard",
        version="0.1.0",
        debug=settings.debug,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.settings = settings
    # Per-app rather than read from process-wide settings at request time, so a test can build
    # an app with a different signing key or issuer and prove those checks are real.
    app.state.token_config = settings.token_config
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)

    # Middleware added LAST runs FIRST (outermost). Request id must wrap everything.
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,  # explicit allow-list; "*" rejected in prod
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type", REQUEST_ID_HEADER],
            expose_headers=[REQUEST_ID_HEADER],
        )
    app.add_middleware(RequestIdMiddleware)

    register_exception_handlers(app)
    app.include_router(api_router)
    return app
