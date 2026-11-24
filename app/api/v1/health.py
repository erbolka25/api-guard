"""Health endpoints.

- /health        liveness:  "is the process up?"  No dependencies, never touches the DB.
- /health/ready  readiness: "can it serve traffic?" Checks the DB.

Orchestrators restart a container whose LIVENESS fails, and stop routing traffic to one
whose READINESS fails. If liveness checked the DB, a database outage would make every
app container restart in a loop, which turns one outage into two.
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import get_db

router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger(__name__)


@router.get("")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", response_model=None)
def readiness(db: Annotated[Session, Depends(get_db)]) -> dict[str, str] | JSONResponse:
    try:
        db.execute(text("SELECT 1"))  # static SQL, no user input
    except SQLAlchemyError as exc:
        # Log only the exception TYPE: driver messages can contain host names, ports and
        # usernames. The response says even less.
        logger.warning("readiness check failed", extra={"error_type": type(exc).__name__})
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "unavailable", "detail": "Service dependency unavailable"},
        )
    return {"status": "ready"}
