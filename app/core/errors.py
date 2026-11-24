"""Global exception handlers: one consistent, minimal error shape.

Every error response is ``{"detail": ..., "request_id": ...}``. The request id lets a
user report a problem and lets us find the full traceback in server logs, without the
response itself revealing anything about our code, SQL or file layout (OWASP API8).
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.middleware import REQUEST_ID_HEADER

logger = logging.getLogger("app.errors")


def _request_id(request: Request) -> str:
    # Missing only if the middleware didn't run (shouldn't happen); still return something.
    return getattr(request.state, "request_id", None) or uuid.uuid4().hex


def _error(status_code: int, detail: object, request_id: str, headers=None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail, "request_id": request_id},
        headers={**(headers or {}), REQUEST_ID_HEADER: request_id},
    )


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    return _error(exc.status_code, exc.detail, _request_id(request), exc.headers)


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # FastAPI's default 422 body echoes the submitted "input" back. Once we accept
    # passwords, that would reflect them into responses, caches and proxy logs.
    # Keep only where and why validation failed.
    errors = [
        {"loc": list(err.get("loc", ())), "msg": err.get("msg"), "type": err.get("type")}
        for err in exc.errors()
    ]
    return _error(status.HTTP_422_UNPROCESSABLE_CONTENT, errors, _request_id(request))


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id(request)
    # Full traceback goes to the server log (redacted), tagged with the request id.
    logger.error(
        "unhandled exception",
        exc_info=exc,
        extra={"request_id": request_id, "path": request.url.path, "method": request.method},
    )
    return _error(status.HTTP_500_INTERNAL_SERVER_ERROR, "Internal server error", request_id)


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
