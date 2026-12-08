"""Reading the whole audit trail, for a platform administrator. Phase 3c-2.

Separate from ``security_events_service`` (one user's own events) and from ``audit_service``
(writing them), and the split is the same one the other two make for the same reason: the three
have different jobs and therefore different risks. The write side's job is to refuse data that
should not be stored. ``security_events_service``'s job is to refuse *rows belonging to somebody
else*. This module's job is the opposite of that last one - it deliberately returns rows
belonging to everybody - which makes it the one query in the project with **no tenant predicate
at all**, and that is why it lives in its own file with its own name on it rather than as a
parameter to the function next door.

Why not a flag on ``list_security_events``
------------------------------------------
The obvious implementation is ``list_security_events(db, user, all_tenants=True)``. It was
rejected, and the reason is the whole design of 3a and 3b restated: the scoping predicate
``actor_user_id == user.id`` is the authorization control on that function, and a parameter that
switches a control off is a control that is one wrong default, one keyword typo or one
``**kwargs`` away from being off everywhere. A function whose ``WHERE`` clause *cannot* contain
the caller's id, and a function whose ``WHERE`` clause always does, cannot be confused for one
another by a later reader or by a refactor.

So there are two functions, and the dangerous one is reachable only through a route that depends
on :func:`~app.api.deps.require_platform_admin`. The inventory test
``test_every_admin_route_depends_on_the_platform_admin_guard`` is what keeps that true as routes
are added.

What bounds a query with no tenant predicate
--------------------------------------------
Four things, none of which is "the caller is trusted":

1. **The guard.** ``is_platform_admin``, read from the live ``users`` row on every request, plus
   an RFC 9470 freshness requirement - so a thief holding a live access token for an
   administrator's account still cannot read the trail without the password.
2. **The page cap.** ``MAX_LIMIT`` is 50 and it is enforced by the route's ``Query(le=...)``, so
   "give me everything" is not a request this endpoint can express.
3. **The rate limit**, per administrator, which turns a full export into something that takes
   visible hours rather than seconds.
4. **The read is itself audited.** ``admin_audit_read``, written in the same transaction as the
   read and committed with it, which is why :func:`read_audit_trail` commits and
   ``list_security_events`` does not.

The response carries no personal data that is not already in the row
--------------------------------------------------------------------
``metadata`` is returned **raw** here, and that is a deliberate difference from
``GET /users/me/security-events``, which renders a sentence instead. The reasoning is in
`app/schemas/admin.py`; in short, the metadata was allow-listed at write time by a Pydantic model
with ``extra="forbid"``, so "return it as stored" is a statement about what
``audit_service`` is permitted to store rather than a hole in this response.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Select, select, tuple_
from sqlalchemy.orm import Session

from app.core.pagination import (
    Cursor,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
)
from app.models.audit import AuditEvent, AuditEventType
from app.models.user import User
from app.services.audit_service import AdminAuditReadMetadata, record_event

logger = logging.getLogger(__name__)

#: The page sizes. Per-endpoint policy, deliberately not hoisted into
#: :mod:`app.core.pagination` - see that module on why a page size is a decision per endpoint and
#: a cursor codec is a mechanism. 50 happens to match the other three endpoints and is a separate
#: decision from theirs: it is the number of audit rows one request may disclose.
DEFAULT_LIMIT = 20
MAX_LIMIT = 50

#: What the ``admin_audit_read`` event points at. Not a row id - the read is of a *collection*,
#: and inventing a resource id for it would be a value no reader could resolve. ``resource_id``
#: stays NULL and the filters in the metadata are what describe the window.
AUDIT_TRAIL_RESOURCE = "audit_trail"

__all__ = [
    "AUDIT_TRAIL_RESOURCE",
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "AuditEventRecord",
    "AuditTrailFilters",
    "Cursor",
    "InvalidCursorError",
    "decode_cursor",
    "encode_cursor",
    "read_audit_trail",
]


@dataclass(frozen=True)
class AuditTrailFilters:
    """The optional narrowings a caller may apply, as one value.

    One object rather than five parameters, because they travel together from the route into the
    query **and** into the audit row that records the read: the event's metadata has to describe
    exactly the window that was served, and two call sites each assembling five arguments is how
    those two descriptions drift apart. Here there is one object, the query reads it and the audit
    row reads the same one.

    ``event_type`` has already been validated against the allow-list by the route's query type
    (`app/schemas/admin.py`), so by the time it arrives here it is a value this system recognises
    rather than a caller's string. That matters twice over: it goes into a ``WHERE`` clause as a
    bound parameter, and it goes into an append-only table as metadata.

    Frozen, for the reason :class:`~app.core.pagination.Cursor` is: a decoded request should not
    be adjustable between the point it was validated and the point it is used.
    """

    event_type: str | None = None
    workspace_id: uuid.UUID | None = None
    since: datetime | None = None
    until: datetime | None = None


@dataclass(frozen=True)
class AuditEventRecord:
    """One audit row, as plain values rather than as a live ORM object.

    The service returns these instead of ``AuditEvent`` instances, and the reason is the commit.
    :func:`read_audit_trail` writes the ``admin_audit_read`` event and commits in the same
    transaction as the read - and a SQLAlchemy ``Session`` expires its objects on commit, so a
    route that then touched ``row.event_type`` would silently issue one ``SELECT`` **per row** to
    reload it. With a 50-row page that is 50 extra round trips on the endpoint whose whole point
    is to stay cheap however deep the page is.

    Reading the values out before the commit removes that, and it removes something else worth
    more: the route never holds a live database row, so it cannot lazily load anything, which is
    the same property the note and workspace routes get from not being allowed to name an ORM
    model at all.
    """

    event_type: str
    event_time: datetime
    actor_user_id: uuid.UUID | None
    workspace_id: uuid.UUID | None
    resource_type: str | None
    resource_id: uuid.UUID | None
    metadata: dict[str, Any]


def _filtered(statement: Select[tuple[AuditEvent]], filters: AuditTrailFilters) -> Select[
    tuple[AuditEvent]
]:
    """Apply the optional narrowings. Every one is a bound parameter in a ``WHERE`` clause.

    ``since`` is inclusive and ``until`` is inclusive, which is the boundary choice an operator
    reading "events on the 3rd" expects, and it is stated here because a half-open range that
    nobody wrote down is how two people reading the same incident disagree about which side of
    midnight an event fell on.

    Note what is **not** here: no free-text search over ``metadata``, and no filter on
    ``actor_user_id``. The first because a ``LIKE`` over JSONB on an unbounded caller string is a
    scan an authenticated caller gets to choose the cost of; the second because "show me
    everything one named person did" is a surveillance feature, and if this project ever wants it
    the argument should be made on its own rather than arriving as a convenient query parameter.
    Both are recorded as not built in `docs/ROADMAP.md`.
    """
    if filters.event_type is not None:
        statement = statement.where(AuditEvent.event_type == filters.event_type)
    if filters.workspace_id is not None:
        statement = statement.where(AuditEvent.workspace_id == filters.workspace_id)
    if filters.since is not None:
        statement = statement.where(AuditEvent.event_time >= filters.since)
    if filters.until is not None:
        statement = statement.where(AuditEvent.event_time <= filters.until)
    return statement


def read_audit_trail(
    db: Session,
    admin: User,
    *,
    limit: int,
    cursor: Cursor | None = None,
    filters: AuditTrailFilters | None = None,
) -> tuple[list[AuditEventRecord], str | None]:
    """One page of the whole audit trail, newest first, **and the record that it was read.**

    The read and its own audit row are one transaction
    -------------------------------------------------
    ``record_event`` joins the caller's transaction and this function commits it, so the page and
    the evidence that it was served share a fate. The consequence is deliberate and is the same
    trade ``record_event``'s docstring sets out for writes: **if the audit insert fails, the
    request fails** and the administrator gets a 500 instead of a page. An endpoint that served
    the entire audit trail of every tenant and did not record that it had done so is precisely
    the hole this event exists to close, so "serve it anyway" is not the lesser evil here. It is
    also the one case in this project where auditing a *read* is worth an availability cost,
    which is why the argument is made per endpoint rather than as a principle.

    Why it commits at all, when ``list_security_events`` does not: that function writes nothing,
    so there is nothing to commit, and a read-only service that committed would be lying about
    its own effects. This one has an effect.

    Keyset pagination, and the index that is not the other one
    ----------------------------------------------------------
    ``(event_time, id) < (:ts, :id)`` with ``ORDER BY event_time DESC, id DESC``, which matches
    ``ix_audit_events_time`` (migration 0012) exactly. The project's other audit index leads with
    ``actor_user_id`` and is useless to this query by construction - there is no actor predicate
    here - so a page would otherwise be a full scan plus a sort, growing with the table on the one
    endpoint that must stay readable as the table grows.

    ``id`` is in the ordering as a tiebreak and is not optional: rows written in one transaction
    can share ``event_time`` to the microsecond, and without a second key the order of tied rows
    is undefined between queries, which reintroduces the duplicate-or-skip bug keyset pagination
    exists to remove. **That matters more here than anywhere else in the project**, because this
    page is read while rows arrive - including the ``admin_audit_read`` rows this very endpoint
    writes - and the reader is somebody reconstructing a sequence of events during an incident. A
    list that silently repeats or drops an entry is worse than no list for that reader.

    ``exact-once across pages`` is asserted by
    ``test_pagination_returns_every_event_exactly_once_across_pages``, which walks the whole trail
    in pages of three and compares the concatenation against a single unpaginated read.
    """
    filters = filters or AuditTrailFilters()

    statement = (
        # No tenant predicate, no actor predicate. The thing that makes this safe is the guard on
        # the route, not the query - which is the opposite of every other list in this project and
        # the reason this module exists separately. Stated here so that a reader who arrives at
        # this line without the module docstring does not mistake the absence for an oversight.
        select(AuditEvent)
        .order_by(AuditEvent.event_time.desc(), AuditEvent.id.desc())
        # One row more than asked for, which is how a next page is detected without a second
        # COUNT over the same rows. The extra row is dropped before returning.
        .limit(limit + 1)
    )
    statement = _filtered(statement, filters)
    if cursor is not None:
        statement = statement.where(
            tuple_(AuditEvent.event_time, AuditEvent.id)
            < tuple_(cursor.timestamp, cursor.row_id)
        )

    rows = list(db.scalars(statement))
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1].event_time, page[-1].id) if has_more and page else None
    )

    # Read the values out BEFORE the audit write and the commit. See `AuditEventRecord`: the
    # commit expires every ORM object, so doing this afterwards would be one SELECT per row.
    records = [
        AuditEventRecord(
            event_type=row.event_type,
            event_time=row.event_time,
            actor_user_id=row.actor_user_id,
            workspace_id=row.workspace_id,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            metadata=row.event_metadata,
        )
        for row in page
    ]

    record_event(
        db,
        AuditEventType.ADMIN_AUDIT_READ,
        actor_user_id=admin.id,
        metadata=AdminAuditReadMetadata(
            # The size of the page actually served, not the limit asked for: the fact worth
            # recording is how much was disclosed.
            returned_count=len(records),
            event_type=filters.event_type,
            workspace_id=str(filters.workspace_id) if filters.workspace_id else None,
            since=filters.since.isoformat() if filters.since else None,
            until=filters.until.isoformat() if filters.until else None,
        ),
        resource_type=AUDIT_TRAIL_RESOURCE,
        # No workspace_id, even when the caller filtered by one. This event is about an
        # administrator reading the trail, not about something happening inside a tenant, and
        # putting the filter here would make the row appear in that workspace's timeline as
        # though it were a tenant event. The filter is in the metadata, where it describes a
        # query rather than claiming a location.
    )
    db.commit()

    logger.info(
        "admin_audit_read",
        extra={
            "user_id": str(admin.id),
            "returned_count": len(records),
            # The filters, so the log can answer the same question as the audit row when the
            # database is the thing being investigated. No metadata and no row ids: this line
            # goes to places with weaker access control than the table it describes (TX.3).
            "filtered_event_type": filters.event_type,
            "filtered_workspace_id": (
                str(filters.workspace_id) if filters.workspace_id else None
            ),
        },
    )
    return records, next_cursor
