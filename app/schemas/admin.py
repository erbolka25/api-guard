"""Schemas for `GET /api/v1/admin/audit-events`. Phase 3c-2.

Two decisions here differ from every other response schema in this project, and both are
deliberate rather than inherited.

**1. ``metadata`` is returned raw.** ``GET /users/me/security-events`` deliberately does *not*
return it - it renders a sentence server-side (``audit_service.summarize``) so that "the day
somebody adds a field to an event's metadata model it appears in a public API response without
anyone deciding it should" cannot happen. That argument is about a response served to **the
subject of the events**, who needs to understand what happened and has no business reading the
internal shape.

This endpoint serves the opposite reader, and the trade comes out the other way:

- The reader is a platform administrator reconstructing an incident, and the fields *are* the
  evidence. ``from_role``/``to_role`` is what tells a promotion from a demotion; ``by_self`` is
  what tells leaving from eviction; ``visibility`` is what makes a moderator's note deletion
  checkable against the policy. A sentence would be a lossy rendering of exactly the data the
  reader came for, and writing a sentence per event type for a machine-readable endpoint would
  mean the API's answer changed whenever somebody edited prose.
- The risk the summary existed to prevent is already closed upstream, by a different control.
  Every metadata object is a Pydantic model with ``extra="forbid"`` (declared in
  `app/services/audit_service.py`), so nothing can be in a stored metadata dict that was not
  declared in a reviewed schema - and
  those schemas are *where* the "no email, no token, no IP, no note content" rules are enforced.
  "Return it as stored" is therefore a statement about what the write side is permitted to store,
  not an open door.

The honest residue: a field added to a metadata schema **does** appear here without a second
decision. What keeps that safe is that adding one is a visible change to a declared type in a
diff, and `test_metadata_refuses_fields_that_must_never_be_stored` is the test that stands on the
other side of it.

**2. The ids are returned.** ``SecurityEventRead`` carries no ``actor_user_id``, no
``resource_id`` and no ``workspace_id``, because a user reading their own history has no use for
them and exposing raw ids invites ``?id=`` lookups the endpoint does not offer. Here they are the
pivot columns an investigation joins on - "which tenant was this in", "whose note was deleted" -
and the caller already has the privilege that a lookup would need. Returning the row's own ``id``
is still declined: the cursor is the only handle a client needs to continue, and an event id
would be an identifier for a resource that has no endpoint.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict

from app.models.audit import AUDIT_EVENT_TYPES


def _known_event_type(value: str) -> str:
    """Refuse an ``event_type`` filter that is not in the allow-list.

    Validated rather than passed through, and the reason is not SQL injection - the value reaches
    the query as a bound parameter either way. Two other reasons:

    - **An unknown type would silently return an empty page**, which reads as "nothing happened"
      rather than "you asked for something that does not exist". For somebody using this endpoint
      during an incident, a typo that answers `{"events": []}` is worse than an error: it is a
      wrong answer delivered with a 200.
    - **The value is stored.** It goes into the ``admin_audit_read`` row's metadata, and this
      project does not put caller-chosen free text into the append-only table. Checking it
      against ``AUDIT_EVENT_TYPES`` is what makes that metadata field a value the system
      recognises rather than a string somebody sent.

    The error names the allowed values. They are not a secret - the vocabulary is in
    `app/models/audit.py`, in a migration, and in `docs/SECURITY_ARCHITECTURE.md` - and the caller
    is an authenticated platform administrator, so the only thing withholding them would achieve
    is making a legitimate typo harder to fix.
    """
    if value not in AUDIT_EVENT_TYPES:
        raise ValueError(f"must be one of: {', '.join(sorted(AUDIT_EVENT_TYPES))}")
    return value


#: An ``event_type`` query parameter, validated against the allow-list by the framework, so an
#: unknown value is a **422 before any handler code runs** rather than an empty page.
AuditEventTypeFilter = Annotated[str, AfterValidator(_known_event_type)]


class AdminAuditEventRead(BaseModel):
    """One audit row, as a platform administrator sees it.

    ``extra="forbid"`` like every other schema in this project: on an output model it is the
    guard against a field arriving by accident from a future refactor that validated an ORM
    object into this type.
    """

    model_config = ConfigDict(extra="forbid")

    event_type: str
    event_time: datetime

    #: **Nullable, and the two reasons it can be null mean different things.** Either the actor's
    #: ``users`` row was deleted and migration 0005's anonymisation set this to NULL (the event
    #: survives, the attribution does not), or the event never had an API actor at all -
    #: ``platform_admin_granted`` and ``platform_admin_revoked`` are written by a local operator
    #: command with no authenticated caller. A reader cannot tell the two apart from this field
    #: alone, and the ``event_type`` is what distinguishes them.
    actor_user_id: uuid.UUID | None = None

    #: Which tenant, for the events that have one. NULL for account-level events (a login is not
    #: scoped to a workspace) and for the platform-admin events. Deliberately not a foreign key
    #: in the database - these rows outlive their workspace, which is the point of them.
    workspace_id: uuid.UUID | None = None

    resource_type: str | None = None
    resource_id: uuid.UUID | None = None

    #: Returned as stored. Allow-listed at **write** time by a Pydantic model with
    #: ``extra="forbid"``, which is where the "no address, no token, no content" rules live - see
    #: the module docstring for why this endpoint returns it and the user-facing one does not.
    metadata: dict[str, Any]


class AdminAuditEventPage(BaseModel):
    """One page of the audit trail, newest first.

    ``next_cursor`` is ``None`` on the last page, and it is opaque by contract. Unlike the three
    other paginated endpoints in this project, a tampered cursor here **can** move the window
    anywhere in the table - because the query has no scoping predicate to fall back on, by design.
    That is not a weakening: the caller is a platform administrator who may read every row
    anyway, so the worst a forged cursor achieves is a different page of rows they were already
    entitled to, or a 422. It is called out because the reasoning written on
    ``SecurityEventPage`` ("the query is scoped to the caller regardless of what the cursor
    says") is the one sentence in this project that is **not** true of this endpoint, and a
    reader who carried it over would believe a guarantee that is not there.
    """

    model_config = ConfigDict(extra="forbid")

    events: list[AdminAuditEventRead]
    next_cursor: str | None = None
