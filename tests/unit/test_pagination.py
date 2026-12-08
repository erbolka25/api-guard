"""The keyset cursor codec, tested once — which is the point of it existing once.

Before Phase 3c-1 this codec was three copies in three services and had **no direct unit
tests at all**. It was covered only through HTTP: the pagination tests in
`test_security_events.py`, `test_workspaces.py` and `test_notes.py` encode a cursor, pass it
back, and assert the window moves. That is a real test of the *endpoint* and a weak test of the
*decoder*, because the only cursors it ever decodes are ones the encoder just produced.

The interesting inputs are the ones no encoder produces. Those are below, one case per failure
mode, because the decoder's single job is to turn every one of them into the same exception -
and a decoder that let one escape would answer a malformed cursor with a 500 instead of a 422.
A 500 is both an availability bug and, being distinguishable from a 422, an oracle.

These are unit tests: no database, no application, no HTTP. The codec takes two values and
returns a string, which is exactly the shape that should be exhaustively testable without any
of that - the same property `test_permissions.py` relies on.
"""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.core.pagination import (
    Cursor,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
)

TIMESTAMP = datetime(2026, 12, 5, 13, 45, 30, 123456, tzinfo=UTC)
ROW_ID = uuid.UUID("3f2504e0-4f89-41d3-9a0c-0305e82c3301")


# ----------------------------------------------------------------- the round trip


def test_a_cursor_round_trips_to_the_same_position() -> None:
    """Encode then decode returns the same timestamp and id. The property everything rests on.

    Asserted on the `Cursor` as a whole rather than field by field, because the dataclass is
    frozen and compares by value - so this also catches a third field appearing with a default
    that nobody set.
    """
    assert decode_cursor(encode_cursor(TIMESTAMP, ROW_ID)) == Cursor(
        timestamp=TIMESTAMP, row_id=ROW_ID
    )


def test_microseconds_survive_the_round_trip() -> None:
    """The keyset compares `(created_at, id)`, so a lost microsecond is a lost row.

    `datetime.isoformat()` emits microseconds only when they are non-zero, which is the kind of
    conditional formatting that makes a truncation bug show up on one row in a million - the
    row written in the first microsecond of a second. Asserted explicitly rather than trusted.
    """
    decoded = decode_cursor(encode_cursor(TIMESTAMP, ROW_ID))
    assert decoded.timestamp.microsecond == 123456


def test_a_non_utc_offset_survives_as_the_same_instant() -> None:
    """A cursor is a position in time, not a rendering of one.

    Nothing in this project encodes a non-UTC timestamp today - every column is
    `timezone=True` and PostgreSQL returns UTC - so this is a test of the codec's contract
    rather than of a live path. It matters because the comparison in the query is against an
    instant: a decoder that dropped the offset would silently move the window by the offset's
    size, which is a duplicate-or-skip bug that only appears in a deployment configured in
    another timezone.
    """
    kabul = timezone(timedelta(hours=4, minutes=30))
    local = TIMESTAMP.astimezone(kabul)
    assert local.utcoffset() != timedelta(0)
    assert decode_cursor(encode_cursor(local, ROW_ID)).timestamp == TIMESTAMP


def test_the_encoded_form_is_url_safe_and_contains_no_slash_or_plus() -> None:
    """It travels in a query string, so it must survive one unescaped.

    `urlsafe_b64encode` rather than `b64encode`, and this asserts the difference: `+` becomes a
    space when a query string is form-decoded, and `/` ends a path segment. A cursor that
    sometimes contains either is a cursor that sometimes fails for reasons the client cannot
    see - intermittently, depending on the bytes of a UUID.
    """
    for _ in range(50):
        token = encode_cursor(TIMESTAMP, uuid.uuid4())
        assert "+" not in token
        assert "/" not in token


def test_the_payload_is_readable_and_that_is_deliberate() -> None:
    """Opaque **by contract, not by obscurity** — asserted, so the claim stays honest.

    If somebody later wrapped this in a signature or a cipher, this test is where that shows up,
    and the right response would be to argue about the decision rather than to adjust the test.
    The reasoning for leaving it readable is in `app/core/pagination.py`: the query is scoped to
    the authenticated caller whatever the cursor says, so nothing is protected by hiding it, and
    a signature would imply the contents had been verified.
    """
    raw = base64.urlsafe_b64decode(encode_cursor(TIMESTAMP, ROW_ID)).decode("utf-8")
    assert raw == f"{TIMESTAMP.isoformat()}|{ROW_ID}"


# ----------------------------------------------------------------- the failure modes

#: Every way a cursor can be unacceptable, with the exception class it would raise if the
#: decoder did **not** funnel them. Named, because the point of the parametrisation is that the
#: four underlying types are reachable rather than defensive padding in an `except` tuple.
MALFORMED: dict[str, str] = {
    "empty": "",
    "not base64 at all": "!!!!",
    "base64 of non-utf8 bytes": base64.urlsafe_b64encode(b"\xff\xfe\xfd\xfc").decode(),
    "no separator": base64.urlsafe_b64encode(b"nonsense").decode(),
    "timestamp is not a date": base64.urlsafe_b64encode(
        f"not-a-date|{ROW_ID}".encode()
    ).decode(),
    "id is not a uuid": base64.urlsafe_b64encode(
        f"{TIMESTAMP.isoformat()}|not-a-uuid".encode()
    ).decode(),
    "id is missing": base64.urlsafe_b64encode(f"{TIMESTAMP.isoformat()}|".encode()).decode(),
    "timestamp is missing": base64.urlsafe_b64encode(f"|{ROW_ID}".encode()).decode(),
    "fields are swapped": base64.urlsafe_b64encode(
        f"{ROW_ID}|{TIMESTAMP.isoformat()}".encode()
    ).decode(),
    "three fields": base64.urlsafe_b64encode(
        f"{TIMESTAMP.isoformat()}|{ROW_ID}|extra".encode()
    ).decode(),
    # A real cursor with a byte changed. The most likely malformed input in production: a
    # truncated URL in a support ticket, or a client that re-encoded it.
    "a valid cursor with one character dropped": encode_cursor(TIMESTAMP, ROW_ID)[:-5],
}


@pytest.mark.parametrize("cursor", MALFORMED.values(), ids=list(MALFORMED))
def test_every_malformed_cursor_raises_the_one_exception(cursor: str) -> None:
    """**The headline test.** One exception type for every bad input, no exceptions.

    `pytest.raises(InvalidCursorError)` fails loudly on anything else, including a `TypeError`
    or an `AttributeError` from inside the decoder - which is the failure this guards: a new
    parsing step added without extending the `except` tuple, escaping as a 500.

    One case per input so a failure names the input in the summary line, rather than reporting
    that a loop stopped somewhere.
    """
    with pytest.raises(InvalidCursorError):
        decode_cursor(cursor)


@pytest.mark.parametrize("cursor", MALFORMED.values(), ids=list(MALFORMED))
def test_the_exception_carries_no_detail_about_the_cursor(cursor: str) -> None:
    """The exception must not become a channel for echoing the input back.

    The route answers every decode failure with a generic 422 that does not quote the cursor. An
    exception carrying the offending value is how that gets undone later by somebody writing
    `detail=str(exc)` in a handler, in good faith, because the information was there.

    The `__cause__` is deliberately preserved (`raise ... from exc`) and is deliberately *not*
    checked here: it is for a log and a debugger, not for a response, and the control on the
    response side is the route's constant string.
    """
    with pytest.raises(InvalidCursorError) as caught:
        decode_cursor(cursor)
    assert str(caught.value) == ""
    assert caught.value.args == ()


def test_a_non_string_is_refused_as_an_invalid_cursor_and_not_as_a_type_error() -> None:
    """A programming error funnelled the same way, on purpose.

    Passing `None` is a bug in a call site, not a request - FastAPI's `str | None` annotation
    means a route cannot reach here with one. It is funnelled anyway, because the alternative is
    that the *one* mistake this module cannot afford (an exception type escaping as a 500) is
    reachable from the easiest mistake to make.
    """
    with pytest.raises(InvalidCursorError):
        decode_cursor(None)  # type: ignore[arg-type]


# ----------------------------------------------------------------- the naive-timestamp rule


def test_a_naive_timestamp_is_read_as_utc_rather_than_refused() -> None:
    """A hand-built cursor with no offset is accepted and interpreted as UTC.

    The decision, not an accident. A naive value compared against a `timestamptz` column raises
    inside the query - so the two honest options are "refuse it" and "assume UTC", and refusing
    buys nothing: the predicate is still scoped to the caller, so the worst a hand-built cursor
    can do is move that caller's own window within rows they may already see.

    Asserted rather than assumed because the comparison is what would break: a cursor whose
    `tzinfo` is `None` reaching SQLAlchemy is a 500, which is the failure mode this whole module
    is arranged to avoid.
    """
    naive = TIMESTAMP.replace(tzinfo=None)
    raw = f"{naive.isoformat()}|{ROW_ID}"
    decoded = decode_cursor(base64.urlsafe_b64encode(raw.encode()).decode())
    assert decoded.timestamp.tzinfo is not None
    assert decoded.timestamp == TIMESTAMP


def test_a_cursor_stripped_of_its_base64_padding_still_decodes() -> None:
    """`=` padding is re-added, so a proxy or client that strips it does not break paging.

    Not hypothetical tidiness: `=` is legal in a query string but is stripped by some URL
    sanitisers and by anything that treats the value as a bare token. Without the padding line
    in `decode_cursor`, a *valid* cursor would fail to decode and the client would see a 422 it
    could not explain, on some ids and not others - depending on the length of the payload.
    """
    token = encode_cursor(TIMESTAMP, ROW_ID)
    assert decode_cursor(token.rstrip("=")) == Cursor(timestamp=TIMESTAMP, row_id=ROW_ID)


# ----------------------------------------------------------------- the type itself


def test_a_cursor_is_frozen() -> None:
    """A decoded position must not be adjustable between decoding and querying.

    A mutable cursor would let code move the window rather than the client that asked for it,
    which is the kind of edit that looks like a fix ("clamp it to now") and silently changes
    what a page contains.
    """
    cursor = Cursor(timestamp=TIMESTAMP, row_id=ROW_ID)
    with pytest.raises(AttributeError):
        cursor.timestamp = TIMESTAMP  # type: ignore[misc]


def test_both_halves_of_the_position_are_required() -> None:
    """Neither field has a default, so a call site cannot build half a position.

    The id is the tiebreak that makes keyset pagination correct for rows written in the same
    transaction (they share `now()`). A `row_id` with a default would make "forgot the id" a
    silently-accepted cursor that repeats or skips a row.
    """
    with pytest.raises(TypeError):
        Cursor(timestamp=TIMESTAMP)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        Cursor(row_id=ROW_ID)  # type: ignore[call-arg]
