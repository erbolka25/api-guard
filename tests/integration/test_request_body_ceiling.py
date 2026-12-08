"""The body ceiling on the **real** API: the largest legitimate note fits, and 50 MB does not.

The unit tests in `tests/unit/test_request_body_limit.py` prove the middleware's mechanism
against a recording endpoint. These prove the two things only the assembled application can
answer, and they are the two that matter to the threat:

- **T4.2's own example is refused.** `docs/THREAT_MODEL.md` names "a note body of 50 MB" as the
  threat and, until this phase, recorded that it was read and parsed before any field bound
  applied. This sends one at the real `POST /api/v1/notes` with a real credential.
- **The ceiling was sized correctly.** A note with `NOTE_CONTENT_MAX_LENGTH` characters of
  content - the largest body the schema accepts - must still be *created*. A ceiling that
  refused it would be a 413 on the one request the number was derived from, and the arithmetic
  in `Settings` would be wrong in the direction nobody notices until a user writes a long note.

A 50 MB body is built once and sent; there is no loop and no flood. The project rule stands -
nothing here is load testing, and two requests is not contention.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core.body_limit import BODY_TOO_LARGE_DETAIL
from app.core.middleware import REQUEST_ID_HEADER
from app.core.permissions import Visibility
from app.models.note import NOTE_CONTENT_MAX_LENGTH, NOTE_TITLE_MAX_LENGTH
from tests.integration.note_helpers import NOTES_PATH, NoteScenario, create_note, headers_of

pytestmark = pytest.mark.integration

#: The threat model's own number. Not larger: the point is to refuse the documented example, and
#: allocating more in a test buys nothing but a slower suite.
FIFTY_MEGABYTES = 50 * 1024 * 1024


def test_a_fifty_megabyte_note_body_is_refused(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """T4.2's example, now a 413 instead of a parsed-then-rejected 422.

    The status is the smaller half of what changed. Before this phase the same request was
    *accepted onto the wire, buffered in full and handed to a JSON parser* before the schema's
    `max_length` rejected it, so the cost of refusing it was the cost of receiving it. Now the
    refusal happens in middleware, before the route function or any of its dependencies run -
    which for this endpoint means before a token decode, a database session and a membership
    check.
    """
    scenario = note_scenario
    client = workspace_client
    body = json.dumps(
        {
            "workspace_id": str(scenario.tenants.a.workspace_id),
            "title": "A very large note",
            "content": "x" * FIFTY_MEGABYTES,
            "visibility": Visibility.PRIVATE.value,
        }
    ).encode()

    response = client.post(
        NOTES_PATH,
        content=body,
        headers={
            **headers_of(scenario.author),
            "content-type": "application/json",
        },
    )

    assert response.status_code == 413, response.text
    payload = response.json()
    assert set(payload) == {"detail", "request_id"}
    assert payload["detail"] == BODY_TOO_LARGE_DETAIL
    assert payload["request_id"] == response.headers[REQUEST_ID_HEADER]


def test_the_largest_note_the_schema_accepts_still_fits_under_the_ceiling(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """A maximal note is **created**, not refused. The ceiling's reason for being 128 KiB.

    This is the test that keeps the arithmetic in `Settings` honest from the other direction. The
    unit test asserts the number is large enough *in arithmetic*; this asserts it is large enough
    *in fact*, through the real serialiser, the real route and the real `CHECK` constraint - and
    it would fail if the ceiling were lowered to a value that looked generous but was not.

    The content is multi-byte on purpose. 20 000 ASCII characters is 20 000 bytes and would pass
    under almost any ceiling; 20 000 *Cyrillic* characters is 40 000 bytes, so this exercises the
    gap between "characters" (what the schema and the `char_length` CHECK count) and "bytes"
    (what the ceiling counts) that the arithmetic exists to bridge.
    """
    scenario = note_scenario
    client = workspace_client
    content = "я" * NOTE_CONTENT_MAX_LENGTH
    title = "т" * NOTE_TITLE_MAX_LENGTH

    response = create_note(
        client,
        scenario.author,
        scenario.tenants.a.workspace_id,
        title=title,
        content=content,
        visibility=Visibility.PRIVATE.value,
    )

    assert response.status_code == 201, response.text
    assert len(content.encode("utf-8")) == NOTE_CONTENT_MAX_LENGTH * 2, (
        "the content was meant to be two bytes per character"
    )


def test_one_character_over_the_schema_bound_is_still_a_422_and_not_a_413(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """The two controls do not overlap, and the order they fire in is the right one.

    A note with 20 001 characters is over the *schema* bound and comfortably under the *byte*
    ceiling, so it must be answered by pydantic with a 422 - a precise, field-level error the
    client can act on - and not by the middleware with a blunt 413.

    If this ever returned 413, the ceiling would have crept down below the schema bound and every
    oversized-field error in the API would have turned into "request body too large", which tells
    an honest client nothing about which field was wrong. The ceiling is a backstop for bodies the
    schema never gets to see; it is not a replacement for the schema.
    """
    scenario = note_scenario
    client = workspace_client

    response = create_note(
        client,
        scenario.author,
        scenario.tenants.a.workspace_id,
        content="a" * (NOTE_CONTENT_MAX_LENGTH + 1),
    )

    assert response.status_code == 422, response.text
    assert [error["loc"] for error in response.json()["detail"]] == [["body", "content"]]


def test_an_oversized_body_is_refused_before_authentication(
    workspace_client: TestClient
) -> None:
    """No credential at all, and still a 413 rather than a 401.

    This looks like the wrong answer and is the right one. The middleware runs before the router,
    so it cannot know whether the caller is authenticated - and that is the property being
    bought: a resource ceiling that waited for authentication would let an **anonymous** caller
    spend a token decode and a database lookup per oversized request, which is the consumption
    the ceiling exists to prevent.

    It leaks nothing. 413 is the answer for *every* caller sending an oversized body, credential
    or not, so comparing the two tells an attacker only that the limit exists - which the README
    states anyway. Contrast the 404-not-403 rule in `docs/SECURITY_ARCHITECTURE.md`: that one is
    about hiding *whether a resource exists*, and a body-size ceiling is a property of the
    deployment rather than of any resource.
    """
    client = workspace_client

    response = client.post(
        NOTES_PATH,
        content=json.dumps({"content": "x" * FIFTY_MEGABYTES}).encode(),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413, response.text
    assert response.json()["detail"] == BODY_TOO_LARGE_DETAIL
