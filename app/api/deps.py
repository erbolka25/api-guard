"""Shared request dependencies: authentication of the caller.

This module is the single place where a bearer token becomes a ``User``. Having exactly one
such place is the control, not a tidiness preference: an endpoint that authenticates "its own
way" is how a route ends up trusting an unverified claim, and a route that forgets to depend
on this is visibly missing a parameter rather than quietly public. The route inventory test
planned for Phase 5 checks that property mechanically.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.core.security import AccessTokenClaims, TokenConfig, decode_access_token
from app.db.session import get_db
from app.models.user import User
from app.services.auth_service import SubjectNotServable, get_active_user
from app.services.token_service import (
    family_authentication_time,
    is_access_token_revoked,
    is_token_family_revoked,
)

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


def _stale_authentication(max_age: timedelta) -> HTTPException:
    """The RFC 9470 step-up challenge: "you are authenticated, but not recently enough".

    **Why 401 and not 403.** The deficiency is in the *authentication*, not in the caller's
    permissions. 403 means "I know who you are and you still may not" - a statement about
    authorisation, and one that tells a correct client there is nothing to retry. Here there is
    something to retry, and exactly one thing: verify the password again. 401 is the status
    whose job is to say that, and RFC 9110 pairs it with a ``WWW-Authenticate`` challenge
    describing *how* - which is precisely what the ``error`` parameter below does. RFC 9470
    ("OAuth 2.0 Step Up Authentication Challenge", 2023) standardises this exact case as a 401
    with ``error="insufficient_user_authentication"``; 403 is reserved by RFC 6750 for
    ``insufficient_scope``, where re-authenticating would not help because the problem is what
    the caller is allowed to do rather than how long ago they proved who they are.

    There is also a practical half. A client that cannot distinguish "stale" from "invalid"
    does the wrong thing with either status: on 403 it reports a permissions error to a user
    whose password would have fixed it, and on a *bare* 401 it tries to refresh - which cannot
    restore freshness by construction - and then retries, which is an infinite loop. The error
    code is what breaks that loop.

    **The cost, stated because this project refuses RFC 6750 error codes everywhere else.**
    ``get_current_caller`` deliberately sends a bare ``Bearer`` challenge for every
    authentication failure, so that expiry, a bad signature, a wrong audience and a revoked
    family are indistinguishable. This response is distinguishable: it tells the caller their
    token is otherwise *good* and the session is merely old. For a thief holding a stolen
    access token that is a real disclosure - but not a new one: they learn the same thing from
    any other endpoint, since ``GET /users/me`` answers 200 for a valid token and 401 for a
    dead one. The oracle exists with or without this header, so the header costs nothing an
    attacker did not already have, and it buys a correct client the one fact it cannot guess.

    The body stays byte-identical to every other 401 in this file. Only the challenge differs,
    which is where RFC 9470 puts it and where a machine - not a person - reads it.

    ``max_age`` is echoed in seconds, as RFC 9470 allows, so a client knows how fresh is fresh
    enough instead of discovering it by retrying. It discloses a configured policy value, which
    is not a secret: the window is the same for every account and knowing its size does not
    widen it.
    """
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        # The SAME body as every other 401 here. The gate must not narrate to the caller; the
        # machine-readable reason belongs in the challenge header.
        detail=_UNAUTHENTICATED_DETAIL,
        headers={
            "WWW-Authenticate": (
                'Bearer error="insufficient_user_authentication", '
                f'max_age="{int(max_age.total_seconds())}"'
            )
        },
    )


def get_now() -> datetime:
    """The request's single instant, as one overridable dependency.

    Why a dependency rather than ``datetime.now(tz=UTC)`` at each point of use:

    - **One request, one instant.** FastAPI caches a dependency's result per request, so the
      time written to a new family's ``auth_time`` and the time a gate compares against are the
      same reading. Two calls to ``datetime.now()`` in one request are two different instants,
      and a control measured in minutes that is implemented in microseconds-apart readings is
      only *accidentally* consistent.
    - **The freshness tests need a clock they own.** Freshness is a property measured in
      minutes, and a suite that slept for them would either take real minutes or force the
      window down to a value nobody would deploy - in which case the thing under test stops
      being the thing that ships. The same argument the rate limiter's clock already makes.

    It is overridden with ``app.dependency_overrides``, which is the seam this project already
    uses for the database session, rather than a ``clock=`` parameter on ``create_app`` that
    would exist solely to be overridden. Production has exactly one correct clock and no
    configuration that can change it.
    """
    return datetime.now(tz=UTC)


def get_max_auth_age(request: Request) -> timedelta:
    """How recently the password must have been verified, from the app's own settings.

    Read per request from ``app.state`` rather than from process-wide settings, for the same
    reason as ``get_token_config``: a test can build an app with a different window and prove
    that the *configured* value is the one enforced, which a test that reached into the
    dependency could not.
    """
    minutes: int = request.app.state.settings.security_events_max_auth_age_minutes
    return timedelta(minutes=minutes)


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


def require_fresh_authentication(
    caller: CurrentCaller,
    db: Annotated[Session, Depends(get_db)],
    now: Annotated[datetime, Depends(get_now)],
    max_age: Annotated[timedelta, Depends(get_max_auth_age)],
) -> AuthenticatedCaller:
    """Authenticate the caller **and** require a recent password verification (RFC 9470).

    This is a second gate, not a replacement for the first. It depends on
    :func:`get_current_caller`, so everything that applies to every authenticated request has
    already happened: the signature, the claim set, the ``jti`` deny-list, the subject lookup,
    and the ``fid`` family check. Only then does it ask one more question - *how long ago did
    somebody prove they knew the password for this session?*

    The two gates catch different attackers, and the order matters for understanding them, not
    for safety:

    - The **family check** (every request) is what kills a stolen session the moment reuse
      detection fires, logout happens, or the subject stops being servable. It acts on server
      state the attacker cannot influence.
    - **Freshness** (this route only) bounds the window *before* detection fires. A thief
      holding a token from a live family is indistinguishable from the owner - that is accepted
      risk R7 - so the only thing left to require is something a token holder cannot renew: the
      age of the password verification that started the session. Rotation cannot refresh it
      (``start_session`` is the one writer of ``auth_time``), so a thief who refreshes a stolen
      family every minute for a week is never fresh.

    **Read from the database, never from the token.** The first version of this design carried
    an ``auth_time`` claim and was rejected for it: a claim is a value the attacker is holding,
    and a gate that reads one is the same mistake as trusting ``sub`` without checking the
    signature. See the CORRECTION section of ``docs/THREAT_MODEL.md``.

    What this does **not** do, so it is not overclaimed: it does nothing in the first
    ``max_age`` minutes after a genuine login - a token stolen in that window is fresh by
    construction, and what covers that case is the ``fid`` check plus reuse detection, not this.
    And it does nothing at all against an attacker who has the password, who can simply log in.
    """
    auth_time = family_authentication_time(db, caller.claims.family_id)
    if auth_time is None:
        # Unreachable: get_current_caller has already refused a family with no live row, on
        # this same transaction. Treated as a refusal rather than as "fresh", because the
        # alternative is a gate that opens when its input is missing - and the generic 401 is
        # right here rather than the step-up challenge, since there is no session to step up.
        logger.error(
            "authentication_freshness_unknown_family",
            extra={
                "user_id": str(caller.user.id),
                "family_id": str(caller.claims.family_id),
            },
        )
        raise _unauthenticated()

    age = now - auth_time
    if age > max_age:
        # Not a security event on its own - this is what an honest user sees when they come
        # back to the page an hour later - so the log line carries the age and nothing more
        # alarming. A burst of these from one user is the interesting pattern, which is why the
        # age is recorded rather than just the fact.
        logger.info(
            "authentication_too_old",
            extra={
                "user_id": str(caller.user.id),
                "family_id": str(caller.claims.family_id),
                "auth_age_seconds": int(age.total_seconds()),
                "max_auth_age_seconds": int(max_age.total_seconds()),
            },
        )
        raise _stale_authentication(max_age)

    # A negative age (``auth_time`` in the future) reads as fresh and is deliberately not
    # refused. The only way to produce one is this deployment's own clock moving backwards, and
    # refusing would turn an NTP correction into a logout for everybody who logged in during
    # the skew - while admitting it costs at most one window's worth of freshness on sessions
    # we created ourselves.
    return caller


FreshCaller = Annotated[AuthenticatedCaller, Depends(require_fresh_authentication)]


def get_freshness_gate(
    caller: CurrentCaller,
    db: Annotated[Session, Depends(get_db)],
    now: Annotated[datetime, Depends(get_now)],
    max_age: Annotated[timedelta, Depends(get_max_auth_age)],
) -> Callable[[], None]:
    """The same freshness check as :data:`FreshCaller`, **deferred** until the service asks for it.

    Phase 3c-1. Needed because the destructive membership actions have a freshness requirement
    that depends on data the route does not have and must not fetch: whether a role change
    touches ``owner`` depends on the target's **current** role, which lives on a membership row,
    and no route in this project is allowed to query the membership tables
    (``test_routes_do_not_query_workspace_tables_directly``). A declared
    ``Depends(require_fresh_authentication)`` can only be unconditional, so it cannot express
    "fresh only when this request would hand over a workspace".

    **One mechanism, two call shapes.** The closure below calls
    :func:`require_fresh_authentication` itself, with the same session, the same clock and the
    same configured window - so there is exactly one definition of "recently authenticated", one
    reader of ``auth_time``, and one RFC 9470 challenge. The thing that varies is *when* it is
    consulted, not *what* it decides. That is the whole reason this is a deferred call rather
    than a second gate: 2c-4's warning was that two freshness mechanisms would be free to drift,
    and the one nobody is thinking about is the one that would start treating token rotation as a
    re-authentication.

    The route hands this callable to the service, which invokes it exactly when
    :func:`~app.core.permissions.requires_fresh_authentication` says the policy demands it. So
    the route still contains no decision, and the service - which must not know about HTTP -
    calls an opaque callable rather than raising a status code.

    **The cost, stated because it is real:** the freshness requirement is no longer visible in
    the route's signature. A reviewer reading `app/api/v1/workspaces.py` sees that a gate is
    *available* to the service, not which calls will trip it. What replaces the lost visibility
    is the policy table in `app/core/permissions.py` and
    ``test_the_freshness_policy_covers_every_action``, which enumerates the whole product of
    actions and roles - a stronger artifact than a decorator, but one you have to go and read.

    The dependency is resolved on **every** such request, which means ``get_current_caller`` has
    already run and the caller is authenticated before the service sees them. Only the
    ``auth_time`` comparison is deferred; nothing about authentication is.
    """

    def gate() -> None:
        require_fresh_authentication(caller, db, now, max_age)

    return gate


FreshnessGate = Annotated[Callable[[], None], Depends(get_freshness_gate)]


# --------------------------------------------------------------------- platform administration


#: The body served to a caller who is not a platform administrator. **Byte-identical to the one
#: Starlette serves for a path that does not exist**, which is the whole of the decision: with
#: `app/core/errors.py` wrapping both into ``{"detail": ..., "request_id": ...}``, a non-admin
#: cannot tell `GET /api/v1/admin/audit-events` from `GET /api/v1/there-is-no-such-thing`.
#:
#: Starlette raises ``HTTPException(404)`` for an unmatched route and the detail defaults to the
#: reason phrase, so the string below is not a choice of wording - it is a match, and
#: ``test_a_non_admin_cannot_tell_the_admin_surface_from_a_typo`` compares the two responses with
#: ``X-Request-ID`` pinned so the one field designed to differ is held constant.
NOT_FOUND_DETAIL = "Not Found"


def _admin_surface_not_found() -> HTTPException:
    """404 for a caller who is not a platform administrator. **403 was considered and rejected.**

    This is the one status decision in the phase, so the argument is written out here rather than
    in a commit message.

    **The case for 403**, which is this project's usual answer for "you are authenticated and
    still may not": it is honest, it tells a correct client not to retry, and the admin surface
    is hardly a secret - this repository is public, the endpoint is in the README and in
    `docs/SECURITY_ARCHITECTURE.md`, so a 404 conceals nothing from anybody who reads either. By
    that argument a 404 here is security by obscurity, which this project refuses elsewhere.

    **The case for 404, which wins.** The project's existing rule is not "403 for authorisation
    failures"; it is narrower and the distinction is exactly what applies here. A workspace
    member who lacks a role gets **403**, because they already know the workspace exists - they
    are in it. A non-member gets **404**, because telling them "403" would confirm the existence
    of a workspace they were never shown. Platform administration is the second case, not the
    first: a non-admin has no relationship with the admin surface at all, so a 403 would be the
    first thing to tell them that a platform-admin tier exists in **this** deployment and that
    some account somewhere holds it.

    What that buys, stated at its real size rather than inflated:

    - It is **not** secrecy about the design. The design is published, and that is deliberate.
    - It is that the surface is not *advertised to a caller who probed it*. An authenticated
      attacker walking paths with a stolen member token learns nothing from the attempt, and an
      automated scan cannot distinguish the route from the thousands of paths that do not exist.
      In production ``/docs``, ``/redoc`` and ``/openapi.json`` are all off (see
      ``create_app``), so the schema does not hand them the path either - which is what makes the
      404 worth anything at all. In development the schema does publish it, and that is correct:
      development is where you want the map.
    - It costs a correct client nothing, because there is no correct client. A non-admin's UI has
      no reason to call this, and the one caller who should - a platform administrator - gets a
      200 or an RFC 9470 challenge, never this.

    **The disclosure this ordering leaves, named because it is real.** The admin check runs
    *before* the freshness check (3c-1's rule: never ask somebody for their password and then
    refuse them anyway - that trains them to type it on request). So a stale caller who is an
    admin gets 401 while a stale caller who is not gets 404, which means a thief holding a live
    access token can learn whether the account they stole is a platform administrator. It is
    accepted: they already hold the account, any caller who *can* re-authenticate learns the same
    thing from the next response, and the alternative ordering trades this for teaching
    administrators to re-enter their password on demand.
    """
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND_DETAIL)


def require_platform_admin(caller: CurrentCaller) -> AuthenticatedCaller:
    """Authenticate the caller and require ``is_platform_admin``. **Read from the database.**

    Decision **D2**, and the guard every route under ``/api/v1/admin`` depends on. There is
    exactly one of these, for the reason there is exactly one ``get_current_caller``: a second
    admin check written "its own way" is how one route ends up with a weaker one, and a route
    that forgets this dependency is visibly missing a parameter rather than quietly serving
    everybody. ``test_every_admin_route_depends_on_the_platform_admin_guard`` checks that
    mechanically, with a deliberately unguarded route proving the test is not vacuous.

    **The flag comes from the live ``users`` row, never from the token**, and that is not an
    implementation detail. ``get_current_caller`` resolves the subject through
    ``get_active_user`` on *every* request, so ``caller.user.is_platform_admin`` is a value read
    from the database microseconds ago - the same property ``is_active`` relies on. Had it been a
    claim in the access token instead, revoking somebody's platform-admin privilege would take
    effect "within fifteen minutes", which is the bug the ``fid`` claim was added to fix for
    sessions and would be far worse here: the whole point of a revocation is that it is
    immediate. ``test_a_revoked_platform_admin_is_refused_on_their_next_request`` proves it by
    revoking through the script and reusing the same still-valid token.

    **No workspace privilege comes with this.** The flag guards ``/api/v1/admin/*`` and nothing
    else; it appears nowhere in ``app/core/permissions.py``, and there is no "platform admins may
    do anything" short-circuit in :func:`~app.core.permissions.authorize` (threat **T5.5**). A
    platform administrator reading the audit trail still cannot read a note, a workspace or a
    membership they are not a member of - the way to not have that escalation is to not write it.

    Deliberately **not** combined with freshness in one dependency, even though every admin route
    today needs both. They are two questions - *are you allowed here?* and *did you prove you
    know the password recently?* - with two different statuses and two different remedies, and
    folding them together would make the ordering between them invisible at the call site. The
    route declares both, in that order, and the order is the 3c-1 rule.
    """
    if not caller.user.is_platform_admin:
        # Logged at WARNING, and this is the one place in the project where a *refused read* is
        # worth a loud line: an authenticated caller probing the admin surface is either a
        # confused client or somebody walking the API with a stolen token, and the second is
        # exactly the pattern that should be findable. The response tells them nothing (see
        # `_admin_surface_not_found`); the log tells us everything, which is decision D6's shape
        # applied to authorization rather than to authentication.
        logger.warning(
            "admin_surface_refused",
            extra={"user_id": str(caller.user.id), "reason": "not_platform_admin"},
        )
        raise _admin_surface_not_found()
    return caller


PlatformAdmin = Annotated[AuthenticatedCaller, Depends(require_platform_admin)]
