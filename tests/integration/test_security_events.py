"""`GET /users/me/security-events` (Phase 2c-3).

This file contains the project's **first object-level authorization test** (OWASP API1 / BOLA).
Everything before this phase was scoped to "the caller's own single record" and had nothing to
confuse it with; this endpoint returns a *list of rows that belong to somebody*, which is the
first time the API can get the question "whose?" wrong.

The shape of that test is worth copying into Phase 3: two real users, **both with data**, and
the assertion is not merely that B's response excludes A's rows but that B's response is
exactly B's rows. A filter that returned nothing at all would pass a test that only checked for
absence.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.audit import AuditEvent, AuditEventType
from app.models.user import User
from app.services.security_events_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    VISIBLE_EVENT_TYPES,
    encode_cursor,
)
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    EMAIL,
    OTHER_EMAIL,
    PASSWORD,
    WRONG_PASSWORD,
    auth,
    login,
    login_pair,
    logout,
    refresh,
)

pytestmark = pytest.mark.integration

EVENTS_PATH = "/api/v1/users/me/security-events"

# The production default is 5 failed logins per address per 15 minutes (2c-2), which is a good
# limit and makes "generate a dozen events" impossible through the default client. The tests
# below that need a long history therefore raise the limits explicitly through Settings. That is
# legitimate where overriding the Argon2 floor would not be: the limiter's numbers are policy
# configuration, not a security floor - see decision D3's reasoning and its deliberate contrast
# with RATE_LIMIT_ENABLED, which production refuses to disable.
UNLIMITED = {
    "login_rate_limit_per_ip": 1_000,
    "login_rate_limit_per_email": 1_000,
}


def fetch(client: TestClient, token: str, **params: object):
    return client.get(EVENTS_PATH, headers=auth(token), params=params)


def types_in(payload: dict) -> list[str]:
    return [event["event_type"] for event in payload["events"]]


# ------------------------------------------------------------------ authentication


def test_the_endpoint_requires_authentication(client: TestClient, user: User) -> None:
    response = client.get(EVENTS_PATH)

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


def test_the_route_takes_no_user_identifier(app) -> None:
    """The authorization story, asserted against the OpenAPI schema rather than by reading.

    There is no ``/users/{id}/security-events`` and no ``user_id`` parameter anywhere. That is
    deliberately stronger than an authorization check on such a route: a check can be
    forgotten, or be subtly wrong about which id it compares, and the classic BOLA bug is a
    handler that loads by a path id and then forgets to ask whose it is. Here there is no input
    to get the check wrong about.

    Mechanical rather than a comment, because the day somebody adds ``?user_id=`` "for admin
    convenience" this fails.
    """
    schema = app.openapi()
    assert "/api/v1/users/{id}/security-events" not in schema["paths"]
    assert "/api/v1/users/{user_id}/security-events" not in schema["paths"]

    parameters = schema["paths"]["/api/v1/users/me/security-events"]["get"].get(
        "parameters", []
    )
    names = {parameter["name"] for parameter in parameters}
    assert names <= {"limit", "cursor"}, f"unexpected parameters: {names}"


# ------------------------------------------------------------------ BOLA


def test_one_user_never_sees_another_users_events(
    client: TestClient, db_session: Session, user: User, other_user: User
) -> None:
    """The first BOLA test in this project.

    **Both** users have events, which is the part that makes it meaningful: a filter returning
    nothing at all would pass a test that only asserted A's rows are absent from B's response.
    So this asserts B sees exactly B's events — the right rows, not merely not the wrong ones.
    """
    # User A: a success, a failure, and a logout.
    a_pair = login_pair(client, EMAIL, PASSWORD)
    login(client, email=EMAIL, password=WRONG_PASSWORD)
    logout(client, a_pair["access_token"], a_pair["refresh_token"])

    # User B: one success only.
    b_pair = login_pair(client, OTHER_EMAIL, PASSWORD)

    b_payload = fetch(client, b_pair["access_token"]).json()
    assert types_in(b_payload) == [AuditEventType.LOGIN_SUCCEEDED]

    a_fresh = login_pair(client, EMAIL, PASSWORD)
    a_payload = fetch(client, a_fresh["access_token"]).json()
    # Newest first: this login, the logout, the failed attempt, the first login.
    assert types_in(a_payload) == [
        AuditEventType.LOGIN_SUCCEEDED,
        AuditEventType.LOGOUT,
        AuditEventType.LOGIN_FAILED,
        AuditEventType.LOGIN_SUCCEEDED,
    ]
    assert len(a_payload["events"]) == 4, "A's own history, and nothing of B's"


def test_a_forged_cursor_cannot_reach_another_users_events(
    client: TestClient, db_session: Session, user: User, other_user: User
) -> None:
    """The cursor is not a security boundary, and this proves it does not become one.

    The cursor is unsigned on purpose: the query is scoped to the authenticated caller whatever
    it contains, so the worst a forged one can do is move the caller's own window. Here user B
    hands in a cursor built from a far-future timestamp and a random id - the most permissive
    cursor there is - and still sees only their own rows.
    """
    login_pair(client, EMAIL, PASSWORD)
    login(client, email=EMAIL, password=WRONG_PASSWORD)
    b_pair = login_pair(client, OTHER_EMAIL, PASSWORD)

    permissive = encode_cursor(datetime(2999, 1, 1, tzinfo=UTC), uuid.uuid4())
    payload = fetch(client, b_pair["access_token"], cursor=permissive).json()

    assert types_in(payload) == [AuditEventType.LOGIN_SUCCEEDED]
    assert len(payload["events"]) == 1


# ------------------------------------------------------------------ what is shown


def test_only_the_visible_event_types_are_returned(
    client: TestClient, db_session: Session
) -> None:
    """``user_registered`` is recorded and deliberately not displayed.

    "This account was created" is not a security event a user needs to review, and it would be
    the oldest row on every page forever.
    """
    from tests.integration.auth_helpers import REGISTER_PATH

    client.post(REGISTER_PATH, json={"email": "shown@example.com", "password": PASSWORD})
    pair = login_pair(client, "shown@example.com", PASSWORD)

    payload = fetch(client, pair["access_token"]).json()

    assert types_in(payload) == [AuditEventType.LOGIN_SUCCEEDED]
    assert AuditEventType.USER_REGISTERED not in VISIBLE_EVENT_TYPES


def test_the_response_carries_only_three_fields_and_no_raw_metadata(
    client: TestClient, user: User
) -> None:
    """An allow-list, so a field added to a metadata schema cannot surface in an API response.

    The summary is rendered server-side from the allow-listed metadata, so adding a metadata
    field changes nothing a client sees until a sentence is written for it.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    logout(client, pair["access_token"], pair["refresh_token"])
    fresh = login_pair(client, EMAIL, PASSWORD)

    payload = fetch(client, fresh["access_token"]).json()

    assert set(payload) == {"events", "next_cursor"}
    for event in payload["events"]:
        assert set(event) == {"event_type", "event_time", "summary"}
    # The logout's metadata field name must not have travelled.
    assert "revoked_session_count" not in fetch(client, fresh["access_token"]).text


def test_the_summary_is_human_readable_and_names_no_internals(
    client: TestClient, user: User
) -> None:
    pair = login_pair(client, EMAIL, PASSWORD)
    rotated = refresh(client, pair["refresh_token"]).json()
    refresh(client, pair["refresh_token"])  # reuse -> family revoked, event written

    fresh = login_pair(client, EMAIL, PASSWORD)
    payload = fetch(client, fresh["access_token"]).json()

    detections = [
        event
        for event in payload["events"]
        if event["event_type"] == AuditEventType.REFRESH_REUSE_DETECTED
    ]
    assert len(detections) == 1
    summary = detections[0]["summary"]
    assert "stolen" in summary
    assert "change your password" in summary.lower()
    # No family id, no jargon, nothing a user cannot act on.
    assert "family" not in summary.lower()
    assert rotated["refresh_token"] not in summary


# ------------------------------------------------------------------ pagination


def test_the_limit_is_validated(client: TestClient, user: User) -> None:
    pair = login_pair(client, EMAIL, PASSWORD)

    assert fetch(client, pair["access_token"], limit=MAX_LIMIT).status_code == 200
    assert fetch(client, pair["access_token"], limit=MAX_LIMIT + 1).status_code == 422
    assert fetch(client, pair["access_token"], limit=0).status_code == 422
    assert fetch(client, pair["access_token"], limit=-1).status_code == 422
    assert fetch(client, pair["access_token"], limit="lots").status_code == 422


def test_the_default_limit_applies_when_none_is_given(rate_limited, user: User) -> None:
    api = rate_limited(**UNLIMITED)
    pair = login_pair(api.client, EMAIL, PASSWORD)
    for _ in range(DEFAULT_LIMIT + 3):
        login(api.client, email=EMAIL, password=WRONG_PASSWORD)

    payload = fetch(api.client, pair["access_token"]).json()

    assert len(payload["events"]) == DEFAULT_LIMIT
    assert payload["next_cursor"] is not None


def test_cursor_pagination_returns_every_event_exactly_once(rate_limited, user: User) -> None:
    """The property keyset pagination exists to provide, asserted end to end.

    With ``OFFSET`` this is the test that fails as soon as a row arrives mid-walk: the last row
    of page 1 is served again as the first row of page 2. A user auditing their own account for
    signs of intrusion is exactly the person who must not be shown a list that silently
    duplicates or drops entries.

    Walked with ``limit=3`` so there are several pages over a small, fast fixture.
    """
    api = rate_limited(**UNLIMITED)
    pair = login_pair(api.client, EMAIL, PASSWORD)
    for _ in range(9):
        login(api.client, email=EMAIL, password=WRONG_PASSWORD)
    # 1 login_succeeded + 9 login_failed = 10 visible events.

    collected: list[tuple[str, str]] = []
    cursor: str | None = None
    for _page in range(10):  # a bound, so a broken cursor fails instead of looping forever
        params: dict[str, object] = {"limit": 3}
        if cursor is not None:
            params["cursor"] = cursor
        response = fetch(api.client, pair["access_token"], **params)
        assert response.status_code == 200, response.text
        payload = response.json()
        collected.extend(
            (event["event_type"], event["event_time"]) for event in payload["events"]
        )
        cursor = payload["next_cursor"]
        if cursor is None:
            break
    else:
        pytest.fail("pagination did not terminate")

    assert len(collected) == 10, f"expected 10 events across pages, got {len(collected)}"
    assert len(set(collected)) == len(collected), "an event was served on two pages"
    # Newest first across the whole walk, not just within a page.
    times = [time for _, time in collected]
    assert times == sorted(times, reverse=True)


def test_the_last_page_has_no_cursor(client: TestClient, user: User) -> None:
    """``next_cursor`` is None when the list is exhausted, so a client knows to stop.

    Asserted because the off-by-one here is the one that matters: fetching `limit + 1` rows to
    detect a next page is easy to get wrong in the direction of a cursor that returns an empty
    page forever.
    """
    pair = login_pair(client, EMAIL, PASSWORD)

    payload = fetch(client, pair["access_token"], limit=MAX_LIMIT).json()

    assert len(payload["events"]) == 1
    assert payload["next_cursor"] is None


def test_an_exact_page_boundary_does_not_advertise_an_empty_next_page(
    client: TestClient, user: User
) -> None:
    """When the total is exactly the limit there is no next page.

    The naive implementation - "always return a cursor if the page was full" - hands the client
    a cursor that fetches nothing, which looks like a bug to them and costs a round trip.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    login(client, email=EMAIL, password=WRONG_PASSWORD)
    # Exactly 2 visible events.

    payload = fetch(client, pair["access_token"], limit=2).json()

    assert len(payload["events"]) == 2
    assert payload["next_cursor"] is None


def test_events_sharing_a_timestamp_are_each_served_exactly_once(
    client: TestClient, db_session: Session, user: User
) -> None:
    """The reason ``id`` is in the ordering and in the cursor comparison.

    ``event_time`` has microsecond resolution, but rows written close enough together - or
    inserted with an explicit time, as here - can tie. With only ``event_time`` in the cursor
    comparison, a page boundary that lands inside a tie either serves a row twice or skips one,
    which is the exact bug keyset pagination exists to avoid.

    Three tied rows walked one page at a time, so every boundary falls inside the tie.

    Honest note on what this does **not** demonstrate: removing ``id`` from the ``ORDER BY``
    alone does not break it, because ``ix_audit_events_actor_time`` is
    ``(actor_user_id, event_time DESC, id DESC)`` and an index scan supplies that order anyway.
    The tiebreak in the query is therefore redundant *with today's index* and protects against
    the index changing. What this test does pin is the **cursor comparison**, which is not
    redundant with anything.
    """
    tied = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    for _ in range(3):
        event = AuditEvent(
            actor_user_id=user.id,
            event_type=AuditEventType.LOGIN_SUCCEEDED,
            event_time=tied,
            event_metadata={},
        )
        db_session.add(event)
    db_session.flush()

    pair = login_pair(client, EMAIL, PASSWORD)

    seen: list[str] = []
    cursor: str | None = None
    for _page in range(8):
        params: dict[str, object] = {"limit": 1}
        if cursor is not None:
            params["cursor"] = cursor
        payload = fetch(client, pair["access_token"], **params).json()
        seen.extend(event["event_time"] for event in payload["events"])
        cursor = payload["next_cursor"]
        if cursor is None:
            break
    else:
        pytest.fail("pagination did not terminate")

    # 3 tied rows + the login this test performed.
    assert len(seen) == 4, f"expected every event exactly once, got {len(seen)}"
    assert sum(1 for time in seen if time.startswith("2026-06-01T12:00:00")) == 3


@pytest.mark.parametrize(
    "bad",
    ["not-base64!!", "", "Zm9v", "MTIzfG5vdC1hLXV1aWQ=", "x" * 200],
)
def test_a_malformed_cursor_is_a_422_and_not_a_500(
    client: TestClient, user: User, bad: str
) -> None:
    """Every decode failure is one exception and one status.

    A decoder that raised three different exception types would eventually have one escape as a
    500 - which is an availability bug and, since a 500 is distinguishable from a 422, an
    oracle. The same discipline as ``decode_access_token``.
    """
    pair = login_pair(client, EMAIL, PASSWORD)

    response = fetch(client, pair["access_token"], cursor=bad)

    assert response.status_code == 422, response.text
    assert "Invalid cursor" in response.text or "cursor" in response.text


def test_an_overlong_cursor_is_rejected_before_decoding(
    client: TestClient, user: User
) -> None:
    """A length bound on the parameter, so an arbitrarily large value is never base64-decoded.

    The cheapest denial of service is the one you allow by omission (the same reasoning that
    bounds the refresh-token field).
    """
    pair = login_pair(client, EMAIL, PASSWORD)

    response = fetch(client, pair["access_token"], cursor="A" * 5000)

    assert response.status_code == 422


# ------------------------------------------------------------------ the reuse-detection flow


def test_after_detection_the_thief_cannot_read_the_page_and_the_owner_can(
    client: TestClient, user: User
) -> None:
    """The whole point of the phase, in one test.

    A thief replays a stolen refresh token and gets a working pair - at that moment they are
    indistinguishable from the owner and **can** read this page, which is the honest residual
    recorded in THREAT_MODEL. The owner then presents the token they still hold; that is reuse,
    the family dies, and the `fid` check kills the thief's access token immediately rather than
    in 15 minutes.

    The owner logs in again with their password - something the thief does not have - and sees
    the detection event with a sentence telling them what happened and what to do.
    """
    owner = login_pair(client, EMAIL, PASSWORD)

    stolen = refresh(client, owner["refresh_token"]).json()
    thief_token = stolen["access_token"]
    assert fetch(client, thief_token).status_code == 200, (
        "before detection the thief is indistinguishable from the owner - the honest residual"
    )

    # The owner's next refresh is reuse.
    assert refresh(client, owner["refresh_token"]).status_code == 401

    assert fetch(client, thief_token).status_code == 401, (
        "after detection the thief's access token must be refused immediately"
    )

    fresh = login_pair(client, EMAIL, PASSWORD)
    payload = fetch(client, fresh["access_token"]).json()
    summaries = [
        event["summary"]
        for event in payload["events"]
        if event["event_type"] == AuditEventType.REFRESH_REUSE_DETECTED
    ]
    assert len(summaries) == 1
    assert "ended for security reasons" in summaries[0]


def test_a_logged_out_token_cannot_read_the_page(client: TestClient, user: User) -> None:
    pair = login_pair(client, EMAIL, PASSWORD)
    assert fetch(client, pair["access_token"]).status_code == 200

    assert logout(client, pair["access_token"], pair["refresh_token"]).status_code == 200

    assert fetch(client, pair["access_token"]).status_code == 401
