"""Authentication routes. Phase 2a: registration only."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.user import UserCreate, UserRead
from app.services.auth_service import EmailAlreadyRegisteredError, register_user

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    # response_model is not decoration: FastAPI serialises the returned ORM object THROUGH
    # UserRead, so a field that is not on UserRead cannot reach the client even if the handler
    # returns the whole User row. The allow-list is enforced by the framework, not by us
    # remembering to strip fields (OWASP API3 / T3.3).
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
def register(
    payload: UserCreate,
    db: Annotated[Session, Depends(get_db)],
) -> UserRead:
    try:
        user = register_user(db, payload)
    except EmailAlreadyRegisteredError:
        # Generic wording, and deliberately not "that email is already registered by <x>".
        #
        # ACCEPTED RISK (MVP): a 409 here still tells an unauthenticated caller that an address
        # exists, which is account enumeration (T2.4 / A6). Removing it properly requires
        # responding 202 to every registration and completing the account out of band by email,
        # which needs an email channel we do not have. Documented in THREAT_MODEL.md section 8
        # with rate limiting (Phase 2c) as the planned mitigation.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Registration failed",
        ) from None
    return UserRead.model_validate(user)
