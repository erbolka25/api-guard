"""Platform-administration routes. Phase 3c-2, decision D2.

Everything under ``/api/v1/admin`` is gated by :func:`~app.api.deps.require_platform_admin`, and
that is asserted mechanically rather than by review:
``test_every_admin_route_depends_on_the_platform_admin_guard`` enumerates the operations under
this prefix from the application's own OpenAPI schema and requires each to refuse an ordinary
authenticated caller. Its non-vacuity case adds a deliberately unguarded admin route and shows
the test failing, because an inventory nobody has seen fail is an inventory that might be
counting nothing (the lesson `test_workspaces.py` learned the hard way when a framework change
made its route enumeration silently empty).

Why a separate prefix and a separate module at all
--------------------------------------------------
Not tidiness. A prefix is what makes the inventory test expressible: "every route under
``/api/v1/admin``" is a statement a test can enumerate, while "every route that ought to need
platform admin" is a judgement somebody has to make correctly every time. The same reason
`app/core/permissions.py` is a table instead of scattered ``if`` statements - the control is that
there is an artifact listing the decisions.

What a platform administrator is, and emphatically is not
---------------------------------------------------------
``User.is_platform_admin`` guards **this prefix and nothing else**. It confers no role in any
workspace, it appears nowhere in `app/core/permissions.py`, and there is no "platform admins may
do anything" short-circuit in ``authorize`` - that would be threat **T5.5**, and the way not to
have it is not to write it. A platform administrator reading every audit row in the system still
gets a 404 from `GET /api/v1/workspaces/{id}` for a workspace they are not a member of, which is
asserted rather than asserted-about: ``test_a_platform_admin_has_no_workspace_privileges``.

The flag is set by `app/scripts/platform_admin.py`, a local command running with the schema
owner's credential, and **by nothing else**. As of migration 0012 that is enforced by the
database and not only by the schemas: the application's credential holds column-level ``UPDATE``
on ``users`` that does not include ``is_platform_admin``, so no code path reachable from a
request can write it even if a future one tried.

The order of the two gates in the handler, which is a decision
--------------------------------------------------------------
Authorization (**are you an administrator?**) runs before freshness (**did you prove you know
the password recently?**). That is 3c-1's rule - asking somebody to re-enter their password and
then refusing them anyway trains them to type it on request - and the cost of the ordering is
named in ``_admin_surface_not_found``: a stale caller learns from 401-vs-404 whether their
account is an administrator.

The admin check is a **declared dependency** so it cannot be forgotten, and the freshness check
is an **explicit call in the handler body** using 3c-1's ``FreshnessGate``. One mechanism, one
``auth_time``, and the ordering is the first thing a reviewer reads rather than a property of
FastAPI's dependency-resolution order - which is the same argument
`app/api/rate_limit.py` makes about why the limiter is called rather than declared.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import FreshnessGate, PlatformAdmin
from app.api.rate_limit import ADMIN_AUDIT_READ_SCOPE, enforce_user_limit
from app.db.session import get_db
from app.schemas.admin import (
    AdminAuditEventPage,
    AdminAuditEventRead,
    AuditEventTypeFilter,
)
from app.services.admin_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    AuditTrailFilters,
    InvalidCursorError,
    decode_cursor,
    read_audit_trail,
)

router = APIRouter(prefix="/admin", tags=["admin"])

#: The 422 for a cursor that does not decode. Generic, and it does not echo the cursor: the client
#: did not construct the value and has no business repairing it, and the correct client behaviour
#: is to start from the first page. The same body the other three paginated endpoints use.
INVALID_CURSOR_DETAIL = "Invalid cursor"

#: The 422 for ``since`` later than ``until`` - a window that cannot contain anything.
#:
#: Refused rather than served as an empty page, for the reason the ``event_type`` validator gives:
#: during an incident, a transposed pair of dates answering `{"events": []}` with a 200 is a wrong
#: answer delivered as a right one, and the reader has no way to tell it from "nothing happened".
#: It also keeps a meaningless query out of the append-only ``admin_audit_read`` row.
IMPOSSIBLE_WINDOW_DETAIL = "since must not be later than until"


@router.get(
    "/audit-events",
    response_model=AdminAuditEventPage,
    summary="The whole audit trail, across every tenant (platform administrators only)",
    responses={
        401: {
            "description": (
                "Not authenticated, or the password was verified too long ago "
                '(WWW-Authenticate: Bearer error="insufficient_user_authentication")'
            )
        },
        404: {
            "description": (
                "The caller is not a platform administrator. **Byte-identical to the 404 for a "
                "path that does not exist** - see `require_platform_admin` for why this is a "
                "404 and not a 403."
            )
        },
        429: {"description": "Per-administrator rate limit exceeded"},
        422: {"description": "Invalid limit, cursor, event_type or time window"},
    },
)
def read_audit_events(
    request: Request,
    caller: PlatformAdmin,
    require_fresh: FreshnessGate,
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_LIMIT, description=f"How many events to return (1-{MAX_LIMIT})."),
    ] = DEFAULT_LIMIT,
    cursor: Annotated[
        str | None,
        Query(
            max_length=256,
            description="Opaque continuation token from a previous page's next_cursor.",
        ),
    ] = None,
    event_type: Annotated[
        AuditEventTypeFilter | None,
        Query(description="Only events of this type. Validated against the allow-list."),
    ] = None,
    workspace_id: Annotated[
        uuid.UUID | None,
        Query(description="Only events recorded against this workspace."),
    ] = None,
    since: Annotated[
        datetime | None,
        Query(description="Only events at or after this instant (ISO-8601)."),
    ] = None,
    until: Annotated[
        datetime | None,
        Query(description="Only events at or before this instant (ISO-8601)."),
    ] = None,
) -> AdminAuditEventPage:
    """The audit trail of the whole deployment, newest first. Keyset-paginated.

    This is the only endpoint in the API that returns rows belonging to somebody other than the
    caller or their tenant. Every other read is scoped by a ``WHERE`` clause - to the caller's own
    id, or to a workspace their membership was resolved against - and that predicate *is* the
    authorization control (OWASP API1). Here there is no such predicate, by design, so the control
    moves entirely to the gates below and to the fact that the read is recorded.

    What refuses a caller, in the order the refusals happen
    -------------------------------------------------------
    1. **Not authenticated** - 401, from ``get_current_caller`` through ``PlatformAdmin``.
    2. **Not a platform administrator** - **404**, byte-identical to a path that does not exist.
       The reasoning, including why not 403 and what the choice does and does not buy, is on
       ``require_platform_admin._admin_surface_not_found``.
    3. **Authenticated too long ago** - 401 with the RFC 9470 challenge
       ``error="insufficient_user_authentication"``, from 3c-1's freshness gate, reused rather
       than reimplemented. A thief holding a live access token for an administrator's account
       therefore cannot read the trail: rotation cannot renew ``auth_time`` (``start_session`` is
       its only writer), so refreshing a stolen family every minute for a week never makes it
       fresh. This is the second use of the gate outside security-events and the first on a read
       that is not the caller's own.
    4. **Over the per-administrator limit** - 429 with ``Retry-After``.

    Why freshness on a *read*, when 3c-1 spent it only on destructive writes. The gate's policy
    note says it is spent where the damage is "irreversible or total". A full read of the audit
    trail is neither irreversible nor destructive - and it is **total**: it is every security
    event of every account and every tenant in one place, which makes it the highest-value
    disclosure the API can make. It is also, for an attacker who has reached an administrator's
    session, the single most useful request available - it tells them which of their own steps
    were recorded. So the window is spent here, and the cost is honest: an administrator who
    comes back to the page an hour later re-enters their password.

    Why this read is audited when ordinary reads are not
    ----------------------------------------------------
    Every successful call writes one ``admin_audit_read`` event, in the same transaction as the
    read. The full argument is on ``AdminAuditReadMetadata``; the three-line version is that this
    is the one endpoint where somebody reads data that is not theirs, that the audit trail is the
    mechanism by which every *other* privileged action is reviewable - so a reader of the whole
    trail who left no trace would be the one actor the system cannot describe - and that the
    volume objection which exempts ordinary reads does not apply, because the rate limit bounds
    how many such rows one administrator can write per hour by configuration rather than by their
    enthusiasm.

    The row records the **query** (how many rows were served, and the filters), never the result.
    Recording the result would copy a page of the audit log into the audit log.

    What the response does not contain
    ----------------------------------
    The row's own ``id``: the cursor is the only handle needed to continue, and an event id would
    be an identifier for a resource with no endpoint. Nothing is rendered or summarised -
    ``metadata`` is returned as stored, which is a statement about what the **write** side is
    allowed to store (every schema has ``extra="forbid"``) rather than a hole here. See
    `app/schemas/admin.py` for why this differs from the user-facing endpoint.
    """
    # Freshness, called rather than declared, so its position relative to the admin check above
    # is visible in the code instead of being a property of the framework's resolution order. The
    # admin check has already run - it is a dependency, so a 404 for a non-administrator happens
    # before this line, which is 3c-1's "403 before the 401 challenge" rule applied to a 404.
    require_fresh()

    # After both gates and before any input parsing. After, because a refused request does no
    # work worth bounding and an administrator whose session went stale must not spend their
    # allowance on retries they cannot yet satisfy. Before the parsing, because a malformed
    # cursor is still attacker-supplied input that costs us something to reject.
    enforce_user_limit(request, ADMIN_AUDIT_READ_SCOPE, caller.user.id)

    if since is not None and until is not None and since > until:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=IMPOSSIBLE_WINDOW_DETAIL,
        )

    parsed_cursor = None
    if cursor is not None:
        try:
            parsed_cursor = decode_cursor(cursor)
        except InvalidCursorError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=INVALID_CURSOR_DETAIL,
            ) from None

    events, next_cursor = read_audit_trail(
        db,
        caller.user,
        limit=limit,
        cursor=parsed_cursor,
        filters=AuditTrailFilters(
            event_type=event_type,
            workspace_id=workspace_id,
            since=since,
            until=until,
        ),
    )
    return AdminAuditEventPage(
        events=[
            AdminAuditEventRead(
                event_type=event.event_type,
                event_time=event.event_time,
                actor_user_id=event.actor_user_id,
                workspace_id=event.workspace_id,
                resource_type=event.resource_type,
                resource_id=event.resource_id,
                metadata=event.metadata,
            )
            for event in events
        ],
        next_cursor=next_cursor,
    )
