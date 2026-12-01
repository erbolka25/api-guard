"""Response schemas for `GET /users/me/security-events`.

The response is an **allow-list of three fields**, and in particular it does **not** include the
stored ``metadata``. That is the point rather than an oversight: metadata is internal, it is
governed by a schema that will grow, and returning it would mean the day somebody adds a field
to an event's metadata model it appears in a public API response without anyone deciding it
should. The human-readable ``summary`` is rendered server-side from the allow-listed metadata
(``app/services/audit_service.summarize``), so adding a metadata field changes nothing a client
sees until a sentence is written for it.

Nor does the response carry the row's ``id``, ``actor_user_id``, ``resource_id`` or
``workspace_id``. The id and cursor are related but distinct: the **cursor** is opaque and
exists only to continue the list, while exposing raw ids would invite a client to build
``?id=`` lookups that this endpoint deliberately does not offer.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class SecurityEventRead(BaseModel):
    """One event, as the account's owner sees it."""

    model_config = ConfigDict(extra="forbid")

    event_type: str
    event_time: datetime
    #: Written for somebody who does not know what a refresh-token family is.
    summary: str


class SecurityEventPage(BaseModel):
    """One page of events, newest first.

    ``next_cursor`` is ``None`` on the last page. It is an opaque string by contract - the
    client must pass it back unchanged and must not parse it - which is what lets the keyset
    encoding change later without breaking anybody. It is **not** a security boundary: it
    encodes a timestamp and a row id, both of which belong to the caller's own events, and the
    query is scoped to the caller regardless of what the cursor says. A cursor that has been
    tampered with can therefore only move the caller's own window, or be rejected as malformed
    - it cannot reach another user's rows.
    """

    model_config = ConfigDict(extra="forbid")

    events: list[SecurityEventRead]
    next_cursor: str | None = None
