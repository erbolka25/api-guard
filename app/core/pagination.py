"""The keyset cursor codec, in one place.

Three endpoints paginate by keyset - the caller's security events, the caller's workspaces, and
a workspace's notes - and until this module existed each of their services carried its own copy
of the encoder, the decoder, the ``Cursor`` dataclass and the exception. The copies were
identical apart from the names of the dataclass's two fields.

Why the duplication was worth removing, specifically
----------------------------------------------------
Not "three copies are untidy". The decoder is the piece of this project where a *new* exception
type is one edit away from becoming a 500: it catches four exception classes and funnels them
into one, so that a malformed cursor is a 422 with a generic body rather than a stack trace, and
so that no caller can distinguish "that is not base64" from "that is not a UUID". A 500 is
distinguishable from a 422, which makes it an oracle as well as an availability bug.

A control like that should exist **once** and be tested once. With three copies, a fix to one is
a fix to one; the behaviour of the other two is whatever they were when they were written, and
nothing fails when they drift. The same argument the permission matrix makes about scattered
``if`` statements, applied to an error-handling funnel.

What this module deliberately does not own
------------------------------------------
``DEFAULT_LIMIT`` and ``MAX_LIMIT`` stay with each service. They look like duplication too - all
three happen to be 20 and 50 today - but a page size is a **policy decision per endpoint** (how
much of this collection is reasonable to serve at once?), not a mechanism. Hoisting them here
would make three independent decisions into one constant that nobody could change for one
endpoint without changing it for all three, and the first time that mattered the change would be
made by whoever noticed least.

Nor does it own the *query*. ``tuple_(created_at, id) < tuple_(...)`` stays in each service next
to the ``select()`` and the index it matches, because the predicate has to agree with that
table's ordering and its index - and a generic "apply a cursor to a statement" helper would
have to be told the columns anyway, which is the whole of the work.
"""

from __future__ import annotations

import base64
import binascii
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

#: The separator between the two keyset components inside the encoded payload.
#:
#: ``|`` and not ``:`` or ``-``: it appears in neither an ISO-8601 timestamp nor a UUID, so
#: ``partition`` cannot split in the wrong place. A separator that can occur inside a component
#: is how a decoder starts silently reading a truncated timestamp.
_SEPARATOR = "|"


@dataclass(frozen=True)
class Cursor:
    """A decoded keyset position: a timestamp and a row id, together.

    **Both halves, always.** The id is not optional and is not a nicety: rows written in one
    transaction share a ``now()``, so a cursor carrying only a timestamp cannot distinguish them
    and the window either repeats a row or skips one - the exact bug keyset pagination exists to
    remove. Making it a required field of the type means no call site can forget it.

    The field names are **deliberately generic**. Each of the three services previously had its
    own dataclass with its own names (``note_id``, ``membership_id``, ``event_id``), and that
    was the only difference between the three copies - a naming preference standing in the way
    of one implementation. ``timestamp``/``row_id`` says what the codec knows and nothing more;
    *which* timestamp and *which* row are the service's business, next to its query.

    Frozen, because a cursor is a position that was decoded from an input. A mutable one invites
    a caller to adjust it between decoding and querying, which would be a window moved by code
    rather than by the client that asked.
    """

    timestamp: datetime
    row_id: uuid.UUID


class InvalidCursorError(Exception):
    """The cursor could not be decoded. **Carries no detail, deliberately.**

    The route answers every decode failure with the same 422 and a generic body that does not
    echo the cursor, so an attribute saying *which* failure it was would be a field somebody
    eventually puts in a response - and the whole point of the single exception type is that the
    four failure modes are indistinguishable from outside.
    """


def encode_cursor(timestamp: datetime, row_id: uuid.UUID) -> str:
    """Opaque continuation token: base64url of ``<iso8601>|<uuid>``.

    Opaque **by contract, not by obscurity**. Anybody can base64-decode it and nothing is
    protected by their not doing so. The encoding exists so that clients treat the value as a
    token instead of constructing their own, which is what lets the keyset change later without
    a breaking API change.

    Deliberately **not signed**. A signature would imply the value is trusted, and it is not:
    every query that accepts a cursor is scoped to the authenticated caller in its ``WHERE``
    clause regardless of what the cursor says, so the worst a forged cursor can do is move the
    caller's own window within rows they may already see. Signing it would add key management to
    protect nothing - and would invite a later reader to believe the contents had been verified.
    """
    raw = f"{timestamp.isoformat()}{_SEPARATOR}{row_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str) -> Cursor:
    """Parse a cursor, or raise :class:`InvalidCursorError`. **The reason this module exists.**

    Every failure mode becomes one exception type, because the caller answers the same way for
    all of them and a decoder that raised three types would eventually let one escape as a 500 -
    which is both an availability bug and, since a 500 is distinguishable from a 422, an oracle.
    The same discipline as ``decode_access_token``.

    The four caught classes are each reachable from a hand-made input, which is why the tuple is
    not defensive padding:

    - ``binascii.Error`` - not valid base64 (``"!!!"``);
    - ``UnicodeDecodeError`` - valid base64 of bytes that are not UTF-8;
    - ``ValueError`` - valid UTF-8 that is not ``<iso8601>|<uuid>`` (and ``uuid.UUID`` and
      ``datetime.fromisoformat`` both raise this subclass-free);
    - ``TypeError`` - a non-``str`` argument, which is a programming error rather than a request,
      and is funnelled here anyway so that a route cannot turn one into a 500 either.

    The padding line is load-bearing: ``urlsafe_b64encode`` emits ``=`` padding, and a client,
    proxy or URL-safety filter that strips it would otherwise make a *valid* cursor undecodable.
    Re-adding it accepts both forms.
    """
    try:
        padding = "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(cursor + padding).decode("utf-8")
        timestamp, _, row_id = raw.partition(_SEPARATOR)
        parsed_time = datetime.fromisoformat(timestamp)
        parsed_id = uuid.UUID(row_id)
    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise InvalidCursorError from exc

    if parsed_time.tzinfo is None:
        # A naive timestamp would be compared against a timezone-aware column and raise inside
        # the query. Treated as UTC rather than rejected: the encoder always emits an offset, so
        # a naive value means somebody rebuilt the cursor by hand, and being lenient here costs
        # nothing - the predicate is still scoped to the caller.
        parsed_time = parsed_time.replace(tzinfo=UTC)
    return Cursor(timestamp=parsed_time, row_id=parsed_id)
