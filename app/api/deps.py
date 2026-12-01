"""Shared request dependencies: authentication of the caller.

This module is the single place where a bearer token becomes a ``User``. Having exactly one
such place is the control, not a tidiness preference: an endpoint that authenticates "its own
way" is how a route ends up trusting an unverified claim, and a route that forgets to depend
on this is visibly missing a parameter rather than quietly public. The route inventory test
planned for Phase 5 checks that property mechanically.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.core.security import AccessTokenClaims, TokenConfig, decode_access_token
from app.db.session import get_db
from app.models.user import User
from app.services.auth_service import SubjectNotServable, get_active_user
from app.services.token_service import is_access_token_revoked, is_token_family_revoked

logger = logging.getLogger(__name__)

# One message for every way authentication can fail. RFC 6750 defines richer
# `WWW-Authenticate` error codes (`invalid_token`, `invalid_request`, …) and we deliberately do
# not send them: they narrate to an attacker which of expiry, signature, audience or token
# type they got wrong, which turns a single 401 into a tutorial for crafting the next attempt.
# A legitimate client does not need to know either - its only correct response to any of them
# is "get a new token".
_UNAUTHENTICATED_DETAIL = "Could not validate credentials"

# auto_error=False, so this class never raises on its own. FastAPI's HTTPBearer answers a
# missing header with **403 Forbidden**, which is the wrong status: 403 means "I know who you
# are and you still may not", while the truth here is "I do not know who you are" - 401, and
# RFC 9110 requires a `WWW-Authenticate` header with it so the client is told *how* to
# authenticate. We produce that ourselves below. Keeping the class is still worth it: it is
# what puts the "Authorize" button in /docs and the padlock on protected routes in the OpenAPI
# schema, so manual exploration in development works.
bearer_scheme = HTTPBearer(
    scheme_name="Bearer",
    description="Paste the access_token returned by POST /api/v1/auth/login.",
    auto_error=False,
)


def _unauthenticated() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=_UNAUTHENTICATED_DETAIL,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_token_config(request: Request) -> TokenConfig:
    """The signing material, taken from the app rather than from module-level settings.

    Each app instance carries its own, so a test can build an app with a different key (or a
    different issuer) without touching process-wide state - which is exactly what the
    wrong-secret and wrong-issuer tests need.
    """
    config: TokenConfig = request.app.state.token_config
    return config


@dataclass(frozen=True)
class AuthenticatedCaller:
    """A verified caller: who they are, **and** the token they presented.

    Most routes want only ``user``, and get it through :func:`get_current_user`. Logout is the
    exception: it has to revoke *the access token used to make this very request*, which means
    it needs that token's ``jti`` and ``exp``. Carrying the claims in a dedicated type keeps
    that from being done by re-parsing the ``Authorization`` header inside the route - a second
    decode path is a second place to get verification wrong.
    """

    user: User
    claims: AccessTokenClaims


def get_current_caller(
    db: Annotated[Session, Depends(get_db)],
    token_config: Annotated[TokenConfig, Depends(get_token_config)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)] = None,
) -> AuthenticatedCaller:
    """Authenticate the caller, or raise 401. The only source of caller identity in the API.

    Every rejection returns the same status, the same body and the same headers. What is logged
    differs - because the server needs to know - and what is logged is only the *type* of the
    failure, never the token: a token is a live credential for its remaining lifetime, so a log
    line containing one is a log line that grants access, and logs are copied to places with
    far weaker access control than the database (TX.3).
    """
    if credentials is None or not credentials.credentials:
        # Covers both a missing Authorization header and a non-Bearer scheme (Basic, Digest, a
        # bare token with no scheme): HTTPBearer with auto_error=False returns None for all of
        # them. No log entry - an anonymous request to a protected route is normal traffic,
        # and logging every one of them is how a log becomes unreadable at the moment it
        # matters.
        raise _unauthenticated()

    try:
        claims = decode_access_token(token_config, credentials.credentials)
    except InvalidTokenError as exc:
        # The type alone distinguishes an expired token (routine) from a bad signature
        # (someone is forging), which is the operationally useful difference.
        logger.warning("token_rejected", extra={"error_type": type(exc).__name__})
        raise _unauthenticated() from None

    if is_access_token_revoked(db, claims.jti):
        # Explicitly revoked by a logout (phase 2c). This is the check that makes "log out
        # now" true rather than "log out in up to 15 minutes": the token is cryptographically
        # perfect and unexpired, and we refuse it anyway. It runs BEFORE the user lookup only
        # because a revoked token needs no further questions asked - not for timing reasons,
        # since every outcome here is the same 401.
        logger.warning(
            "access_token_revoked", extra={"user_id": str(claims.subject), "jti": claims.jti}
        )
        raise _unauthenticated() from None

    user = get_active_user(db, claims.subject)
    if isinstance(user, SubjectNotServable):
        # Deleted or deactivated after the token was signed, and the log says WHICH (decision
        # D6). The response below is byte-identical either way - the caller learns nothing -
        # but the two mean different things to us: a deleted subject can be a deletion racing
        # a request in flight or a replay of a long-dead account, while a deactivated one is
        # routine for a minute after an admin switches somebody off and interesting only if it
        # keeps happening. See get_active_user() for why the database is consulted on every
        # request rather than trusting the token's claims.
        logger.warning(
            "token_subject_not_servable",
            extra={"user_id": str(claims.subject), "reason": user.value},
        )
        raise _unauthenticated() from None

    # Deliberately AFTER get_active_user, and the ordering is about the LOG, not about speed.
    #
    # Placed before it, a deleted user's token is refused here - because deleting a user
    # cascades away their refresh rows, so the family has no live row - and the log says
    # "token_family_revoked" instead of "token_subject_not_servable / deleted". That collapses
    # two of the six reasons decision D6 requires the log to distinguish, and it was caught by
    # the D6 test rather than by review. Both checks are index probes and every outcome is the
    # same 401, so nothing but log fidelity depends on which runs first - and log fidelity is
    # the whole point of D6.
    if is_token_family_revoked(db, claims.family_id):
        # The session this token belongs to is over: reuse detection killed the family, or the
        # user logged out, or the subject stopped being servable while the family was alive.
        #
        # This check is what makes those events take effect NOW rather than within the access
        # token's remaining lifetime. Before the `fid` claim existed, revoking a family stopped
        # the holder minting new access tokens and left the one they already held working for
        # up to 15 minutes - so reuse detection ended a thief's ability to RENEW access, not
        # their access. The full write-up of that error is in docs/THREAT_MODEL.md.
        #
        # Note it also covers logout without the deny-list: a logged-out access token now fails
        # twice, once on its jti and once on its family. Two independent mechanisms, kept
        # because the deny-list is the one that still works if a family is purged by cleanup,
        # and this one is the one that still works if the deny-list row is missing.
        logger.warning(
            "token_family_revoked",
            extra={
                "user_id": str(claims.subject),
                # Not a secret - it travels in plaintext in the token itself - and it is the
                # handle an investigation needs to join this refusal to the rotation chain and
                # to the audit event that killed the family.
                "family_id": str(claims.family_id),
            },
        )
        raise _unauthenticated() from None

    return AuthenticatedCaller(user=user, claims=claims)


def get_current_user(
    caller: Annotated[AuthenticatedCaller, Depends(get_current_caller)],
) -> User:
    """The caller's ``User``, for the routes that need nothing else.

    A thin wrapper rather than two independent dependencies: FastAPI caches a dependency's
    result per request, so a route depending on both this and ``get_current_caller`` still
    authenticates exactly once. Two separate implementations would eventually disagree.
    """
    return caller.user


CurrentUser = Annotated[User, Depends(get_current_user)]
CurrentCaller = Annotated[AuthenticatedCaller, Depends(get_current_caller)]
