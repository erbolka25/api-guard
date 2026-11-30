"""Authentication routes: registration (2a) and login (2b)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_token_config
from app.core.security import TokenConfig, create_access_token
from app.db.session import get_db
from app.schemas.auth import LoginRequest, TokenResponse
from app.schemas.user import UserCreate, UserRead
from app.services.auth_service import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    authenticate_user,
    register_user,
)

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


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Exchange credentials for an access token",
    responses={401: {"description": "Invalid email or password"}},
)
def login(
    payload: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
    token_config: Annotated[TokenConfig, Depends(get_token_config)],
) -> TokenResponse:
    """Authenticate and mint a short-lived access token.

    One response for three different failures
    -----------------------------------------
    An unknown address, a wrong password and a deactivated account all produce **exactly** this
    401 with **exactly** this body. Any difference - a different status, a different wording,
    an extra header, even a different body length - is an account enumeration oracle: it lets
    an unauthenticated caller test whether an address has an account here, which is both a
    privacy leak (A6) and the first step of a targeted attack, because a confirmed address is
    worth phishing and an unconfirmed one is not (T2.4).

    The response-time half of that oracle is handled in the service layer (a dummy Argon2
    verify on the unknown-address path, and ``is_active`` checked only after the password), so
    the two halves of the same leak are closed in the two places they arise.

    Note the honest gap: ``POST /auth/register`` still answers 409 for an address that exists,
    which is the same leak by a different route. It is accepted risk R1 in THREAT_MODEL §8 -
    closing it properly needs an out-of-band email confirmation flow we do not have. Being
    careful here and careless there would be theatre, so it is recorded as an open gap rather
    than quietly ignored.

    No ``WWW-Authenticate`` header on this 401, unlike the protected routes
    ----------------------------------------------------------------------
    That header invites the client to retry *this same request* with HTTP authentication, and
    in a browser it pops the native basic-auth dialog. Credentials here arrive in a JSON body,
    not in an ``Authorization`` header, so advertising a challenge scheme would be both wrong
    and user-hostile. 401 is still the right status: the request failed for lack of valid
    credentials.
    """
    try:
        user = authenticate_user(db, payload)
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            # Deliberately names both fields. "Unknown email" or "wrong password" would be the
            # whole leak in the error string, and "invalid credentials" alone is less helpful
            # to the honest user who mistyped either one.
            detail="Invalid email or password",
        ) from None

    access_token, expires_in = create_access_token(token_config, user.id)
    # The token is returned in the body and never logged, never put in a URL (where it would
    # land in proxy logs, browser history and Referer headers) and never set as a cookie (which
    # would make the API vulnerable to CSRF in exchange for convenience we do not need).
    return TokenResponse(access_token=access_token, expires_in=expires_in)
