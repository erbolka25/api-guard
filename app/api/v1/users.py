"""User routes: the caller's own profile (2b) and their own security events (2c-3).

Every route here is scoped to the authenticated caller and **none of them takes a user
identifier**. That is the phase's authorization story in one sentence: there is no
``/users/{id}`` anything, so there is no id for a caller to change and no object-level check to
forget. Phase 3 introduces resources that genuinely belong to other people, and with them the
permission machinery and the cross-tenant tests that prove it.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser, FreshCaller
from app.db.session import get_db
from app.schemas.audit import SecurityEventPage, SecurityEventRead
from app.schemas.user import UserRead
from app.services.audit_service import summarize
from app.services.security_events_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    InvalidCursorError,
    decode_cursor,
    list_security_events,
)

router = APIRouter(prefix="/users", tags=["users"])


@router.get(
    "/me",
    # The same three-field allow-list the registration response uses. Reusing UserRead rather
    # than writing a second "profile" model is deliberate: two output models for one resource
    # drift, and the one nobody is thinking about is where password_hash or
    # is_platform_admin eventually surfaces (OWASP API3 / T3.3). FastAPI serialises THROUGH
    # this model, so a column added to User later cannot appear here by default.
    response_model=UserRead,
    summary="The authenticated caller's own profile",
)
def read_current_user(current_user: CurrentUser) -> UserRead:
    """Return the caller's own record.

    Note there is no ``/users/{id}`` route in this phase, and that is the point: "me" is
    resolved from the verified token, never from a path parameter, so there is no identifier
    for a caller to change. An endpoint that took an id would need an object-level
    authorization check to be safe (OWASP API1 / T1.1), and that machinery lands in Phase 3
    along with the cross-tenant tests that prove it. Until then the API offers no way to ask
    about another user at all, which is the strongest version of that control.
    """
    return UserRead.model_validate(current_user)


@router.get(
    "/me/security-events",
    response_model=SecurityEventPage,
    summary="The authenticated caller's own security events",
    responses={
        401: {
            "description": (
                "Not authenticated, or the password was verified too long ago "
                '(WWW-Authenticate: Bearer error="insufficient_user_authentication")'
            )
        },
        422: {"description": "Invalid limit or cursor"},
    },
)
def read_my_security_events(
    caller: FreshCaller,
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=MAX_LIMIT,
            description="How many events to return (1-50).",
        ),
    ] = DEFAULT_LIMIT,
    cursor: Annotated[
        str | None,
        Query(
            max_length=256,
            description="Opaque continuation token from a previous page's next_cursor.",
        ),
    ] = None,
) -> SecurityEventPage:
    """The caller's own security history: sign-ins, failed sign-ins, sign-outs, token reuse.

    This is the channel that makes reuse detection visible to the person it concerns. Until it
    existed, a stolen refresh token was detected, the session was killed, a log line was
    written - and the user experienced an unexplained logout, which is also exactly what R2's
    false positive looks like. A genuine theft and a benign double-refresh were
    indistinguishable to the only person who could act on the difference.

    Why nothing here names a user
    -----------------------------
    There is **no user identifier in this route** - no path parameter, no query parameter, no
    field in a body. The identity comes from ``CurrentUser``, which is resolved from a verified
    token in exactly one place in this codebase. That is deliberately stronger than adding an
    authorization check to a ``/users/{id}/security-events`` route: a check can be forgotten, or
    be subtly wrong about which id it compares, and the classic OWASP API1 bug is precisely a
    handler that loads by a path id and then forgets to ask whose it is. Here there is no input
    to get the check wrong about. The scoping predicate additionally lives in the query's
    ``WHERE`` clause (``list_security_events``), so no intermediate value ever holds another
    user's row - two independent reasons the answer cannot contain somebody else's events.

    Why a thief cannot read this, and the window in which they still can
    -------------------------------------------------------------------
    An earlier design gated this endpoint on a *fresh password login*, reasoning that a thief
    holds refresh tokens and not the password. **That reasoning was wrong** and the correction
    is recorded in ``docs/THREAT_MODEL.md``: an access token minted from a stolen family stayed
    valid for up to 15 minutes after reuse detection, so the thief could read this page and
    learn they had been detected - which is the one fact the whole design exists to withhold.

    What closes it is the ``fid`` claim: every access token names its refresh family, and
    ``get_current_user`` refuses a token whose family has no live row. The moment reuse
    detection kills the family, every access token minted from it stops working - here and
    everywhere else.

    What narrows the window before detection: step-up freshness
    -----------------------------------------------------------
    ``FreshCaller`` adds a second requirement on top of the family check (2c-4): the **password**
    must have been verified within ``SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES`` (default 10), read
    from the session's row in the database and never from a token claim. A caller who is merely
    *authenticated* is not enough, because every access token in the system traces back to some
    login; what is required is a *recent* one.

    The property the whole gate rests on is that **rotation cannot renew it**. ``auth_time`` is
    written only by ``start_session``, which runs only after a password verifies, so a thief who
    refreshes a stolen family every minute for a week never becomes fresh. Getting that
    inheritance rule backwards - stamping ``auth_time`` at rotation - would produce a gate that
    is permanently open for exactly the attacker it is meant to stop, and it would fail
    silently, which is why there is a test asserting the value is byte-identical after ten
    rotations and another asserting it has exactly one assignment site in the application.

    A stale session gets **401** with ``WWW-Authenticate: Bearer
    error="insufficient_user_authentication"`` (RFC 9470) and the same generic body as every
    other 401 - 401 rather than 403 because the deficiency is in the authentication and the
    caller can fix it by re-entering their password, which is what a challenge means. The
    reasoning, and the cost of making this one 401 distinguishable, is in
    ``app/api/deps.py:_stale_authentication``.

    The honest remainder: within those minutes, a thief holding a valid access token from a
    live family is indistinguishable from the owner and can read this page. Freshness narrows
    R7's window from "until the owner's next refresh" to "the first few minutes after a real
    login", and does not close it - a token stolen inside that window is fresh by construction,
    and what covers it is the ``fid`` check plus reuse detection. A thief who stole the
    *password* reads everything regardless, now and under any future design.

    What the response deliberately does not contain
    -----------------------------------------------
    Three fields: the event type, the time, and a sentence. No raw metadata, no row ids, no IP
    addresses (none are stored), no addresses or tokens (none are stored). The summary is
    rendered server-side, so the day somebody adds a field to an event's metadata schema it
    does **not** silently appear in an API response.
    """
    parsed_cursor = None
    if cursor is not None:
        try:
            parsed_cursor = decode_cursor(cursor)
        except InvalidCursorError:
            # 422, not 400: it is a malformed parameter, which is what every other invalid
            # input to this API answers. No detail about *how* it was malformed - the client
            # did not construct it and has no business repairing it; the correct client
            # behaviour is to start from the first page.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid cursor",
            ) from None

    events, next_cursor = list_security_events(
        db, caller.user, limit=limit, cursor=parsed_cursor
    )
    return SecurityEventPage(
        events=[
            SecurityEventRead(
                event_type=event.event_type,
                event_time=event.event_time,
                summary=summarize(event.event_type, event.event_metadata),
            )
            for event in events
        ],
        next_cursor=next_cursor,
    )
