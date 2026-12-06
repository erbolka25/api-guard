"""Reading a user's own security events: the keyset query, and the scoping predicate.

Separate from ``audit_service`` (which writes) because the two have opposite risk profiles. The
write side's job is to refuse data that should not be stored; the read side's job is to refuse
*rows that belong to somebody else*. Keeping them apart means the scoping predicate lives in
exactly one function, which is the only reason to believe it is always applied.

The cursor codec is **not here**. It lives in :mod:`app.core.pagination`, shared with the
workspace and note list endpoints; this module's share of pagination is the ordering, the index
it matches, and the ``WHERE`` clause that makes the window the caller's own.
"""

from __future__ import annotations

import logging

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from app.core.pagination import (
    Cursor,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
)
from app.models.audit import AuditEvent
from app.models.user import User

logger = logging.getLogger(__name__)

#: Event types a user is shown. Deliberately a subset: ``user_registered`` is recorded but not
#: displayed, because "this account was created" is not a security event a user needs to review
#: and it would be the oldest row on every page forever. Adding a type here is a deliberate act.
VISIBLE_EVENT_TYPES: tuple[str, ...] = (
    "login_succeeded",
    "login_failed",
    "logout",
    "refresh_reuse_detected",
)

DEFAULT_LIMIT = 20
MAX_LIMIT = 50

#: The keyset codec is :mod:`app.core.pagination`, not a copy in this module.
#:
#: Re-exported here so that the route keeps importing its cursor vocabulary from the service it
#: calls - one import, one module, rather than a route that has to know which half of its
#: pagination comes from where. See that module for why the codec is shared and the page-size
#: limits above are not.
__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "VISIBLE_EVENT_TYPES",
    "Cursor",
    "InvalidCursorError",
    "decode_cursor",
    "encode_cursor",
    "list_security_events",
]


def list_security_events(
    db: Session, user: User, *, limit: int, cursor: Cursor | None = None
) -> tuple[list[AuditEvent], str | None]:
    """This user's own events, newest first, plus the cursor for the next page.

    The authorization control is the ``WHERE`` clause
    -------------------------------------------------
    ``actor_user_id == user.id`` is part of the query, not a filter applied to a wider result
    and not a check performed after loading. The distinction is the whole of OWASP API1: a
    post-hoc check is one forgotten ``if`` away from returning everything, and a function that
    can *construct* a result containing another user's rows is a function one refactor away
    from returning it. Here there is no intermediate value that ever holds somebody else's
    event.

    The route takes **no user identifier at all** - no path parameter, no query parameter - so
    the only id this function can be called with is the one that came from a verified token.
    That is a stronger property than an authorization check, because there is no input to get
    the check wrong about.

    Keyset pagination, and why not ``OFFSET``
    -----------------------------------------
    ``OFFSET n`` asks the database to produce and discard *n* rows before returning any, so the
    cost of page *k* grows with *k*. For a list an attacker can request, that is a lever: a
    deep offset is one cheap request for them and an expensive scan for us, on an endpoint that
    is authenticated but not otherwise limited.

    The decisive reason is correctness, though. These rows arrive **while the user is reading
    them** - a login, a failed attempt, a logout. With ``OFFSET``, a row inserted between page
    1 and page 2 shifts everything down by one, so the last row of page 1 is served again as
    the first row of page 2; a row *deleted* would skip one. A user auditing their own account
    for signs of intrusion is precisely the person who must not be shown a list that silently
    duplicates or drops entries.

    Keyset asks instead for "the rows after this exact position", so new rows at the top of the
    ordering cannot disturb a window further down. It is also an index seek rather than a scan:
    ``ix_audit_events_actor_time`` is ``(actor_user_id, event_time DESC, id DESC)``, exactly
    this predicate and ordering, so every page costs the same no matter how deep it is.

    ``id`` is in the ordering as a tiebreak, and it is not optional: ``event_time`` has
    microsecond resolution but two rows written in one transaction can share it, and without a
    second key the order of tied rows is undefined between queries - which reintroduces the
    duplicate-or-skip bug that keyset pagination exists to avoid. The composite comparison
    ``(event_time, id) < (:ts, :id)`` is one row-wise comparison rather than a hand-written
    ``OR`` chain, so it cannot be written subtly wrong and still matches the index.
    """
    statement = (
        select(AuditEvent)
        .where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.event_type.in_(VISIBLE_EVENT_TYPES),
        )
        .order_by(AuditEvent.event_time.desc(), AuditEvent.id.desc())
        # One row more than asked for, which is how we know whether a next page exists without
        # a second COUNT query over the same rows. The extra row is dropped before returning.
        .limit(limit + 1)
    )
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
    return page, next_cursor
