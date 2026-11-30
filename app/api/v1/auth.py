"""Authentication routes: registration (2a), login (2b), refresh and logout (2c)."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import CurrentCaller, get_token_config
from app.core.security import TokenConfig
from app.db.session import get_db
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    TokenPairResponse,
)
from app.schemas.user import UserCreate, UserRead
from app.services.auth_service import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    authenticate_user,
    register_user,
)
from app.services.token_service import (
    InvalidRefreshTokenError,
    issue_token_pair,
    revoke_access_token,
    revoke_session,
    rotate_refresh_token,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

# One body for every refresh failure, for the same reason login has one: the difference between
# "already used" and "never existed" tells an attacker holding a stolen token whether the
# victim has refreshed since the theft.
# noqa justified: S105 fires on any literal assigned to a name containing "TOKEN".
# This is an error message sent to clients, not a credential.
INVALID_REFRESH_TOKEN_DETAIL = "Invalid refresh token"  # noqa: S105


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
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Exchange credentials for an access token",
    responses={401: {"description": "Invalid email or password"}},
)
def login(
    payload: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
    token_config: Annotated[TokenConfig, Depends(get_token_config)],
) -> TokenPairResponse:
    """Authenticate and mint a short-lived access token plus a refresh token.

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

    # A fresh family: this login is a new session, unrelated to any other the user may have
    # open, so revoking one later must not disturb the rest.
    issued = issue_token_pair(db, user, token_config)
    db.commit()

    # Both tokens travel in the response body and are never logged, never put in a URL (where
    # they would land in proxy logs, browser history and Referer headers) and never set as a
    # cookie. The cookie choice is the one worth revisiting if a browser frontend is ever
    # added - see docs/THREAT_MODEL.md, which records what that would change (HttpOnly +
    # Secure + SameSite would protect the refresh token from JavaScript, at the cost of
    # bringing CSRF into scope).
    return TokenPairResponse(
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
        expires_in=issued.expires_in,
    )


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Exchange a refresh token for a new token pair",
    responses={401: {"description": "Invalid refresh token"}},
)
def refresh(
    payload: RefreshRequest,
    db: Annotated[Session, Depends(get_db)],
    token_config: Annotated[TokenConfig, Depends(get_token_config)],
) -> TokenPairResponse:
    """Rotate a refresh token: the presented one is consumed, a new pair is returned.

    Deliberately **unauthenticated** in the ``Authorization`` sense. The whole point of this
    endpoint is to be callable once the access token has expired - requiring a valid access
    token to get a new one would make the refresh mechanism useless. The refresh token in the
    body *is* the credential.

    Every failure - unknown token, expired token, a token already rotated, a token whose owner
    has been deleted or deactivated - returns this same 401 with this same body. The reasons
    are distinguished only in the internal log (decision D6). That matters more here than on
    login: "this token was already used" versus "this token never existed" would tell an
    attacker holding a stolen token whether the victim has refreshed since the theft, which is
    precisely the information that tells them whether to act now.

    No ``WWW-Authenticate`` header, for the same reason as login: the credential is in a JSON
    body, so advertising an HTTP auth challenge would be wrong and would pop a browser dialog.

    **Not rate limited yet (2c-2).** An attacker guessing refresh tokens is guessing at 2^256,
    so this is not the endpoint's weak point; the reason it still needs a limit is that each
    call is a database write, and an unauthenticated write endpoint with no ceiling is a
    resource-consumption problem (T4.3) regardless of whether the guesses can ever succeed.
    """
    try:
        issued = rotate_refresh_token(db, payload.refresh_token, token_config)
    except InvalidRefreshTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_REFRESH_TOKEN_DETAIL,
        ) from None

    return TokenPairResponse(
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
        expires_in=issued.expires_in,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    summary="End the session this refresh token belongs to",
)
def logout(
    payload: LogoutRequest,
    caller: CurrentCaller,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    """Revoke the refresh token's family **and** the access token used to make this request.

    Both halves are necessary, and leaving either out makes "logged out" a lie:

    - revoking only the refresh family leaves the current access token valid for up to 15 more
      minutes, so the user is told they are logged out while their token still opens every
      endpoint;
    - revoking only the access token leaves the refresh token able to mint a new one
      immediately, so the logout lasts exactly as long as the client chooses to honour it.

    **Always 200, whatever happened.** If the refresh token does not exist, or exists but
    belongs to somebody else, the response is identical to a successful logout and *nothing is
    changed*. The ownership check lives in the service's ``WHERE`` clause, so another user's
    token is not merely rejected - it is never found, and there is no code path on which it
    could be acted upon.

    Two reasons for the uniform 200. First, a 404 for "no such token" would make this endpoint
    an oracle for testing whether a token is live, which is useful to someone who has found one
    in a log. Second, there is no action the client could take differently: a caller asking to
    end a session it does not have has already got what it wanted.

    The access token is revoked *even when* the refresh token was not ours, because the caller
    did authenticate with it and did ask to be logged out - honouring the half of the request
    that is unambiguously theirs is better than refusing both.
    """
    revoked_refresh_tokens = revoke_session(db, caller.user, payload.refresh_token)
    revoke_access_token(db, caller.claims)
    # One commit for both, so a logout is all-or-nothing. A partial logout - access token
    # denied but the refresh family still live - is the worse of the two failure modes: the
    # user believes the session is over and the attacker can mint a new access token.
    db.commit()

    logger.info(
        "logout",
        extra={
            "user_id": str(caller.user.id),
            # Not "..._tokens_revoked": the log redaction filter matches any field name
            # containing "token" and would redact this count. See revoke_family().
            "revoked_session_count": revoked_refresh_tokens,
        },
    )
    return {"detail": "Logged out"}
