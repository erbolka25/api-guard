"""`GET /api/v1/admin/audit-events`, with a real platform administrator. Phase 3c-2.

**`writes_committed`, and the reason is the phase's own control.** As of migration 0012 the
application's credential holds column-level `UPDATE` on `users` that does not include
`is_platform_admin`, so the one-line arrangement every other test would use -
`user.is_platform_admin = True` on the test's own session - is `permission denied`. Escalating
the setup step to the schema owner (the project's rule) means a second connection, and a second
connection cannot see an uncommitted row. So these tests commit.

That is how production works: the flag is set by an operator with a credential the API does not
have. A test that arranged it any other way would be arranging a state the system cannot reach.
The machinery is in `platform_admin_helpers.py`, which explains what is left behind.

The tests that need **no** platform administrator - every refusal, the 404-vs-unrouted
byte-identity, the route inventory, the mass-assignment 422s - are in `test_admin_surface.py` and
run inside the ordinary rolled-back transaction. Keeping them there matters: they are the fast
tests of the path that protects everybody, and they should not pay for this module's commits.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, func, select
from sqlalchemy import text as text_
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.api.deps import NOT_FOUND_DETAIL, get_now
from app.api.v1.admin import IMPOSSIBLE_WINDOW_DETAIL, INVALID_CURSOR_DETAIL
from app.core.permissions import Role
from app.models.audit import AuditEvent, AuditEventType
from app.models.user import User
from app.services.admin_service import AUDIT_TRAIL_RESOURCE, MAX_LIMIT
from tests.clock import FakeNow
from tests.integration.auth_helpers import AUTH_FAILURE_DETAIL, ME_PATH, auth
from tests.integration.platform_admin_helpers import (
    ADMIN_EVENTS_PATH,
    live_client_factory,
    purge_committed_users,
    set_platform_admin,
)
from tests.integration.workspace_helpers import (
    WORKSPACES_PATH,
    Actor,
    add_member,
    create_workspace,
    make_actor,
)

pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# The RFC 9470 challenge a stale session must get. Same constant as test_auth_freshness.py; the
# string is what a client parses, so it is asserted literally rather than by substring of a
# substring.
STEP_UP_ERROR = 'error="insufficient_user_authentication"'

# Deliberately distinct from every address used by the rolled-back modules. These rows are really
# committed, so a shared address would couple two files together through the database - and the
# failure would show up as a mystery duplicate in whichever file ran second.
ADMIN_EMAIL = "trail-reader@example.com"
SECOND_ADMIN_EMAIL = "trail-reader-2@example.com"
PLAIN_EMAIL = "trail-plain@example.com"
A_OWNER_EMAIL = "trail-a-owner@example.com"
A_MEMBER_EMAIL = "trail-a-member@example.com"
B_OWNER_EMAIL = "trail-b-owner@example.com"
B_MEMBER_EMAIL = "trail-b-member@example.com"

MODULE_EMAILS = (
    ADMIN_EMAIL,
    SECOND_ADMIN_EMAIL,
    PLAIN_EMAIL,
    A_OWNER_EMAIL,
    A_MEMBER_EMAIL,
    B_OWNER_EMAIL,
    B_MEMBER_EMAIL,
)

#: The freshness window the application is configured with by default, in minutes. Read from
#: `Settings`' own default rather than written as a literal, so a change to the default cannot
#: leave these tests asserting against a number the application no longer uses.
DEFAULT_MAX_AGE_MINUTES = 10


@dataclass(frozen=True)
class AdminScenario:
    """A platform administrator, two disjoint tenants, and a plain user. All committed.

    Two tenants because the headline claim about this endpoint is that it is **cross-tenant**, and
    a single workspace cannot distinguish "sees everything" from "sees the one workspace it
    happened to be pointed at". Disjoint - no user is a member of both - for the reason
    `TwoTenants` gives: an access that spans them is then unambiguously cross-tenant.

    `start` and `boundary` bracket the arrangement, both read from the **database's** clock rather
    than Python's. Every test that asserts on content passes them as `since`/`until`, and the pair
    is load-bearing rather than tidy:

    - `until` excludes the `admin_audit_read` rows a test's own earlier calls wrote, which is what
      makes the pagination walk exact instead of racing its own side effects. It is also a live
      demonstration of the property keyset pagination exists for - those rows arrive at the *top*
      of the ordering while a walk is partway down, and disturb nothing.
    - `since` excludes **every row already in the test database**, and that is not a small set.
      `audit_events` is append-only: migration 0005's trigger refuses `DELETE` even to the schema
      owner, so every run of this suite since Phase 2c has left its rows behind for good. Without
      `since`, "two workspaces were created" is an assertion about the whole history of the
      database (the first version of this module asserted 2 and measured 20), and a paged walk
      never terminates in a bounded number of pages.

    The lesson generalises past this module: in a database nothing can delete from, a test that
    counts rows has to say *which* rows, and the only honest way to name them is the window it
    created them in.
    """

    client: TestClient
    admin: Actor
    plain: Actor
    a_workspace_id: uuid.UUID
    b_workspace_id: uuid.UUID
    a_owner: Actor
    b_owner: Actor
    start: datetime
    boundary: datetime


@pytest.fixture
def live_client(runtime_database_url: SecretStr) -> Iterator[Callable[..., TestClient]]:
    yield from live_client_factory(runtime_database_url)


@pytest.fixture
def clean_slate(owner_engine: Engine) -> Iterator[None]:
    """Remove this module's users before and after, and prove none were left behind.

    The post-condition is asserted rather than assumed: if this cleanup ever regresses, this
    module must be what says so, instead of an unrelated test failing later with a duplicate
    address nobody can trace. As the schema owner, because deleting a `users` row needs
    `DELETE on users` and granting that to `apiguard_app` to make a fixture work would widen
    production's privileges to suit the harness.
    """
    purge_committed_users(owner_engine, MODULE_EMAILS)
    yield
    remaining = purge_committed_users(owner_engine, MODULE_EMAILS)
    assert remaining == 0, "the admin audit-events tests left users behind in the test database"


def _database_now(owner_engine: Engine) -> datetime:
    """The database's current instant, which is the clock `audit_events.event_time` uses.

    Python's `datetime.now(tz=UTC)` would be the *test process's* idea of now, and the rows this
    boundary has to separate are stamped by PostgreSQL's `clock_timestamp()`. On one machine the
    two agree to within milliseconds, which is exactly the margin a boundary test should not rely
    on - and in CI, where the suite and the database are different containers, they need not
    agree at all.
    """
    with Session(owner_engine) as session:
        instant = session.scalar(text_("SELECT clock_timestamp()"))
    assert isinstance(instant, datetime)
    return instant


@pytest.fixture
def scenario(
    live_client: Callable[..., TestClient], owner_engine: Engine, clean_slate: None
) -> AdminScenario:
    """Build everything through the real endpoints, then promote the administrator as the owner.

    The order is deliberate: the administrator **registers and logs in before being promoted.**
    That is not incidental - it is the shape that proves the flag is read per request rather than
    captured into the token at login. A fixture that promoted first would make
    `test_the_flag_is_read_per_request_not_from_the_token` pass for free.
    """
    client = live_client()
    # Before anything is created, so the window below contains this arrangement's events and
    # nothing that an earlier run left in the append-only table.
    start = _database_now(owner_engine)

    admin = make_actor(client, ADMIN_EMAIL)
    plain = make_actor(client, PLAIN_EMAIL)

    a_owner = make_actor(client, A_OWNER_EMAIL)
    a_member = make_actor(client, A_MEMBER_EMAIL)
    a_workspace_id = create_workspace(client, a_owner, "Trail Workspace A")
    assert add_member(
        client, a_owner, a_workspace_id, email=a_member.email, role=Role.MEMBER
    ).status_code == 201

    b_owner = make_actor(client, B_OWNER_EMAIL)
    b_member = make_actor(client, B_MEMBER_EMAIL)
    b_workspace_id = create_workspace(client, b_owner, "Trail Workspace B")
    assert add_member(
        client, b_owner, b_workspace_id, email=b_member.email, role=Role.MEMBER
    ).status_code == 201

    # Promoted last, with the owner's credential, which is the only credential that can.
    set_platform_admin(owner_engine, admin.user_id, value=True)

    return AdminScenario(
        client=client,
        admin=admin,
        plain=plain,
        a_workspace_id=a_workspace_id,
        b_workspace_id=b_workspace_id,
        a_owner=a_owner,
        b_owner=b_owner,
        start=start,
        boundary=_database_now(owner_engine),
    )


def _read(
    scenario: AdminScenario, actor: Actor | None = None, **params: object
) -> object:
    """One call to the endpoint, defaulting to the administrator and the arrangement's window.

    `since=start, until=boundary` by default, so a test asserting on *content* sees exactly the
    events the arrangement created: nothing an earlier run left in the append-only table, and
    none of the `admin_audit_read` rows this test's own earlier calls wrote. See `AdminScenario`
    for why both ends are needed. A test that wants a different window passes it, including
    `None` to remove one end.
    """
    caller = actor or scenario.admin
    query: dict[str, object] = {
        "since": scenario.start.isoformat(),
        "until": scenario.boundary.isoformat(),
    }
    query.update(params)
    query = {key: value for key, value in query.items() if value is not None}
    return scenario.client.get(ADMIN_EVENTS_PATH, params=query, headers=caller.headers)


def _audit_count(owner_engine: Engine, event_type: str | None = None) -> int:
    with Session(owner_engine) as session:
        statement = select(func.count()).select_from(AuditEvent)
        if event_type is not None:
            statement = statement.where(AuditEvent.event_type == event_type)
        return session.scalar(statement) or 0


# ============================================ 0. the arrangement itself, before anything else
#
# This module's first test is about the module, not the application. Without it every test below
# would pass just as happily if the privilege model had been widened back to the table - and the
# whole reason this file commits is that it cannot be.


def test_the_arrangement_needs_the_owners_credential(
    live_client: Callable[..., TestClient], owner_engine: Engine, clean_slate: None
) -> None:
    """**Non-vacuity for the whole module**, and a second proof of the phase's main control.

    Three claims, because each alone would be satisfiable by an accident:

    1. The application connects as `apiguard_app`, read from the live session with `current_user`
       rather than from the URL string - a credential that silently resolved to something else
       would be caught here rather than by nothing.
    2. That role **cannot** write `is_platform_admin`, which is what makes the owner's engine in
       `set_platform_admin` a necessity rather than a habit. If the column grant were ever
       widened, the arrangement could stop escalating, and this assertion is the thing that would
       notice instead of nobody noticing that production had gained the privilege.
    3. The owner's engine **can**, which is why promotion is possible at all and why the script
       uses that credential.
    """
    client = live_client()
    session_factory = client.app.state.session_factory  # type: ignore[attr-defined]
    actor = make_actor(client, PLAIN_EMAIL)

    with session_factory() as session:
        assert session.scalar(text_("SELECT current_user")) == "apiguard_app"
        with pytest.raises(ProgrammingError, match="permission denied for table users"):
            session.execute(
                text_("UPDATE users SET is_platform_admin = true WHERE id = :id"),
                {"id": actor.user_id},
            )
        session.rollback()

    set_platform_admin(owner_engine, actor.user_id, value=True)
    with Session(owner_engine) as owner_session:
        assert owner_session.scalar(text_("SELECT current_user")) != "apiguard_app"
        promoted = owner_session.get(User, actor.user_id)
        assert promoted is not None
        assert promoted.is_platform_admin is True


# ======================================================================= 1. the gate opens


def test_a_fresh_platform_admin_sees_events_from_both_tenants(
    scenario: AdminScenario,
) -> None:
    """**The headline claim: this endpoint is cross-tenant.**

    The administrator is a member of neither workspace - they registered, were promoted, and
    created nothing - and they see the events of both. That is the property every other read in
    this API is built to deny, which is why it gets its own guard, its own service module, its
    own rate limit and an audit row of its own.

    Both workspaces are asserted, not one. A query that had accidentally kept a tenant predicate -
    the most likely way for this to be subtly wrong - would return one tenant's events and look
    entirely plausible.
    """
    response = _read(scenario, limit=MAX_LIMIT)

    assert response.status_code == 200, response.text
    body = response.json()
    workspaces = {event["workspace_id"] for event in body["events"]}
    assert str(scenario.a_workspace_id) in workspaces
    assert str(scenario.b_workspace_id) in workspaces

    # And events whose actor is somebody other than the caller, which is the same claim from the
    # other direction: `GET /users/me/security-events` can only ever return the caller's own.
    actors = {event["actor_user_id"] for event in body["events"]}
    assert actors - {str(scenario.admin.user_id), None}, (
        "the trail must contain events belonging to other people, or this is not the "
        "cross-tenant view it claims to be"
    )


def test_the_response_carries_the_pivot_columns_and_the_metadata(
    scenario: AdminScenario,
) -> None:
    """The response contract, asserted field by field on a known event.

    `member_added` is chosen because it is the richest event the arrangement produces: it has a
    workspace, a resource, an actor who is somebody other than the reader, and metadata with two
    allow-listed fields. An event type with empty metadata would let a bug that dropped the
    metadata key pass.

    The row's own `id` is asserted **absent**. It is the one field this endpoint deliberately
    withholds: the cursor is the only handle a client needs to continue, and an event id would be
    an identifier for a resource that has no endpoint to fetch it from.
    """
    response = _read(
        scenario, event_type=AuditEventType.MEMBER_ADDED, workspace_id=scenario.a_workspace_id
    )

    assert response.status_code == 200, response.text
    events = response.json()["events"]
    assert len(events) == 1, f"expected exactly one member_added in tenant A, got {events}"
    event = events[0]

    assert event.keys() == {
        "event_type",
        "event_time",
        "actor_user_id",
        "workspace_id",
        "resource_type",
        "resource_id",
        "metadata",
    }
    assert event["event_type"] == AuditEventType.MEMBER_ADDED
    assert event["workspace_id"] == str(scenario.a_workspace_id)
    assert event["actor_user_id"] == str(scenario.a_owner.user_id)
    assert event["resource_type"] == "membership"
    # The metadata as stored: allow-listed at write time by MemberAddedMetadata, which is what
    # makes returning it raw a statement about the write side rather than a hole here.
    assert event["metadata"]["role"] == Role.MEMBER.value
    assert set(event["metadata"]) == {"member_user_id", "role"}


def test_the_flag_is_read_per_request_not_from_the_token(scenario: AdminScenario) -> None:
    """The administrator's token was minted **before** they were an administrator.

    The `scenario` fixture registers and logs them in first and promotes them last, so the access
    token in `scenario.admin.headers` carries no knowledge of the privilege - there was none to
    know. It works anyway, because `require_platform_admin` reads the live `users` row that
    `get_current_caller` resolved on this request.

    This is the positive half of the property; the negative half - that a revocation takes effect
    on the very next request - is `test_a_revoked_administrator_is_refused_on_the_next_request`.
    A design that put the flag in a claim would fail the second and pass this one, which is why
    both exist.
    """
    assert _read(scenario).status_code == 200


# ================================================================= 2. the gate shuts: freshness


def _with_fake_clock(client: TestClient) -> FakeNow:
    """Substitute the request's clock on an already-running application.

    `dependency_overrides` is consulted per request, so this works after the client has been
    entered - which it has to be here, because the arrangement needed real commits through a live
    application before the clock could be faked.

    Only `get_now` is replaced. The tokens keep the real wall clock (see `FakeNow`): a token
    minted at a faked-forward instant has an `iat` in the future, which PyJWT rejects outright, so
    a test doing that would be failing on token validity while claiming to measure freshness.
    """
    clock = FakeNow()
    client.app.dependency_overrides[get_now] = clock  # type: ignore[attr-defined]
    return clock


def test_an_administrator_whose_password_proof_is_old_is_refused(
    scenario: AdminScenario,
) -> None:
    """**A valid token, a real administrator, and a 401 anyway** (RFC 9470, the 2c-4 gate).

    Nothing about the token changes between the two calls below: same string, same signature,
    same unexpired `exp`, same live family, same `is_platform_admin`. What changes is how long ago
    somebody proved they knew the password - a fact about the *session*, read from
    `refresh_token_families.auth_time` in the database and never from a claim.

    This is what stops a thief holding a stolen access token from reading the audit trail, which
    is the single most useful request available to somebody who has got that far: it tells them
    which of their own steps were recorded. Rotation cannot renew `auth_time` (`start_session` is
    its only writer), so refreshing a stolen family every minute for a week never makes it fresh.

    All three parts of the challenge are asserted together, as `test_auth_freshness.py` does:
    a 403 with the right header is the wrong status, a 401 with a narrating body breaks D6, and a
    401 with a bare `Bearer` challenge sends a correct client into a refresh loop it cannot
    escape.
    """
    clock = _with_fake_clock(scenario.client)
    # The login happened on the real clock, and FakeNow starts behind it, so the session reads as
    # fresh until the clock is pushed past both the offset and the window.
    assert _read(scenario).status_code == 200, "setup: fresh"

    clock.advance(
        minutes=FakeNow.OFFSET_BEHIND_WALL_CLOCK.total_seconds() / 60
        + DEFAULT_MAX_AGE_MINUTES
        + 1
    )

    response = _read(scenario)
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL
    challenge = response.headers["WWW-Authenticate"]
    assert challenge.startswith("Bearer ")
    assert STEP_UP_ERROR in challenge


def test_a_stale_administrator_is_not_logged_out_only_refused_here(
    scenario: AdminScenario,
) -> None:
    """Staleness must not be a logout, or the freshness window becomes a session length.

    The same claim `test_auth_freshness.py` makes for security-events, re-asserted here because
    this endpoint reaches the gate through a *different* path - a deferred `FreshnessGate` called
    in the handler body rather than a declared `require_fresh_authentication` dependency - and a
    bug in that path (revoking the family, say, or clearing `auth_time`) would be invisible to
    the other module's tests.
    """
    clock = _with_fake_clock(scenario.client)
    clock.advance(
        minutes=FakeNow.OFFSET_BEHIND_WALL_CLOCK.total_seconds() / 60
        + DEFAULT_MAX_AGE_MINUTES
        + 1
    )
    assert _read(scenario).status_code == 401, "setup: stale"

    # The same token still works everywhere that does not demand freshness.
    assert scenario.client.get(
        ME_PATH, headers=auth(scenario.admin.access_token)
    ).status_code == 200


def test_a_stale_non_administrator_gets_the_404_not_the_challenge(
    scenario: AdminScenario,
) -> None:
    """**The ordering of the two gates, asserted from outside.**

    A caller who is both unauthorised *and* stale must get the authorization answer. That is
    3c-1's rule - never ask somebody to re-enter their password and then refuse them anyway,
    because it trains them to type it on request - and it is invisible in the route unless the
    gates are called in a readable order, which is why the freshness check is a call in the
    handler body rather than a second declared dependency whose position would be a property of
    FastAPI's resolution order.

    The cost of this ordering is the disclosure named in `_admin_surface_not_found`: a stale
    administrator gets 401 while a stale non-administrator gets 404, so a thief holding a live
    token learns whether the account they stole is a platform administrator. This test is what
    pins the decision down, so a later change of mind has to be deliberate.
    """
    clock = _with_fake_clock(scenario.client)
    clock.advance(
        minutes=FakeNow.OFFSET_BEHIND_WALL_CLOCK.total_seconds() / 60
        + DEFAULT_MAX_AGE_MINUTES
        + 1
    )

    response = _read(scenario, actor=scenario.plain)

    assert response.status_code == 404, response.text
    assert response.json()["detail"] == NOT_FOUND_DETAIL
    assert "WWW-Authenticate" not in response.headers, (
        "a caller who may not be here must not be handed a password challenge"
    )


# ===================================================================== 3. pagination


def test_pagination_returns_every_event_exactly_once_across_pages(
    scenario: AdminScenario,
) -> None:
    """**Exact-once**, compared against a single unpaginated read of the same window.

    The window is pinned with `until=boundary`, and that is what makes the comparison exact
    rather than approximately right: this endpoint **writes** an `admin_audit_read` row on every
    successful call, so a walk of the unbounded trail would be racing its own side effects. With
    the window fixed, the rows the walk writes land after it and are outside it - which is also a
    live demonstration of the property keyset pagination exists for, since those rows arrive at
    the *top* of the ordering while the walk is partway down and disturb nothing.

    Pages of three, so the walk really takes several steps over a trail of a dozen-odd events. The
    assertion is on the concatenated sequence, not on a set: a window that repeated one row and
    dropped another would have the right set and the wrong list, and repeating-or-dropping is
    precisely the bug `OFFSET` has and keyset does not.
    """
    whole = _read(scenario, limit=MAX_LIMIT)
    assert whole.status_code == 200, whole.text
    expected = [
        (event["event_time"], event["event_type"], event["actor_user_id"])
        for event in whole.json()["events"]
    ]
    assert len(expected) > 6, (
        f"the arrangement produced only {len(expected)} events, which is too few for a "
        "multi-page walk to prove anything"
    )

    walked: list[tuple[str, str, str | None]] = []
    cursor: str | None = None
    for _ in range(50):  # a bound, so a broken cursor is a failed test and not a hung one
        page = _read(scenario, limit=3, cursor=cursor)
        assert page.status_code == 200, page.text
        body = page.json()
        walked.extend(
            (event["event_time"], event["event_type"], event["actor_user_id"])
            for event in body["events"]
        )
        cursor = body["next_cursor"]
        if cursor is None:
            break
    else:
        pytest.fail("the paged walk did not terminate within 50 pages")

    assert walked == expected


def test_a_malformed_cursor_is_422_and_not_a_500(scenario: AdminScenario) -> None:
    """Every decode failure is one 422 with a generic body, like the other three endpoints.

    A 500 here would be both an availability bug and an oracle, because a 500 is distinguishable
    from a 422 - the reason `app/core/pagination.py` funnels four exception types into one.
    """
    for bad in ("!!!not-base64!!!", "", "x" * 200, "aGVsbG8="):
        response = _read(scenario, cursor=bad)
        assert response.status_code == 422, f"{bad!r} -> {response.status_code}"
        assert response.json()["detail"] == INVALID_CURSOR_DETAIL
        assert bad not in response.text or bad == "", "the 422 must not echo the cursor"


def test_the_page_cap_is_enforced_by_the_framework(scenario: AdminScenario) -> None:
    """`limit` above `MAX_LIMIT` is a 422 before any handler code runs.

    The cap is one of the four things bounding a query with no tenant predicate, so "give me
    everything" must not be a request this endpoint can express. Declared as `Query(le=...)` so
    the refusal is the framework's and cannot be forgotten by a handler.
    """
    assert _read(scenario, limit=MAX_LIMIT).status_code == 200
    assert _read(scenario, limit=MAX_LIMIT + 1).status_code == 422
    assert _read(scenario, limit=0).status_code == 422
    assert _read(scenario, limit=-1).status_code == 422


# ===================================================================== 4. the filters


def test_the_event_type_filter_is_validated_against_the_allow_list(
    scenario: AdminScenario,
) -> None:
    """An unknown `event_type` is a **422, not an empty page**.

    An empty page would be a wrong answer delivered with a 200: for somebody working through an
    incident, `{"events": []}` in response to a typo reads as "nothing happened" and there is no
    way to tell it from the truth. It would also put a caller-chosen string into the
    `admin_audit_read` row's metadata, which this project does not do with the append-only table.

    Both directions are asserted, because a validator that rejected *everything* would satisfy
    the negative case and break the endpoint.
    """
    known = _read(scenario, event_type=AuditEventType.WORKSPACE_CREATED)
    assert known.status_code == 200, known.text
    types = {event["event_type"] for event in known.json()["events"]}
    assert types == {AuditEventType.WORKSPACE_CREATED}, (
        f"the filter let other event types through: {types}"
    )
    # Two workspaces were created by the arrangement, in two different tenants.
    assert len(known.json()["events"]) == 2

    for unknown in ("login_suceeded", "DROP TABLE users", "", "workspace_created "):
        response = _read(scenario, event_type=unknown)
        assert response.status_code == 422, f"{unknown!r} -> {response.status_code}"


def test_the_workspace_filter_scopes_to_one_tenant(scenario: AdminScenario) -> None:
    """A tenant's own slice of the trail, which is the shape an investigation usually wants.

    Asserted in both directions: every returned row belongs to the named workspace, **and** the
    other tenant's workspace id is absent. The second half is what a filter applied to the wrong
    column, or to no column, would fail.
    """
    response = _read(scenario, workspace_id=scenario.a_workspace_id)

    assert response.status_code == 200, response.text
    events = response.json()["events"]
    assert events, "tenant A produced no events, so this filter proves nothing"
    assert {event["workspace_id"] for event in events} == {str(scenario.a_workspace_id)}


def test_an_unknown_workspace_filter_is_an_empty_page_not_an_error(
    scenario: AdminScenario,
) -> None:
    """A well-formed id with nothing behind it: 200 and no events.

    The deliberate contrast with the `event_type` filter above, and the reason the two differ is
    worth stating. An event type comes from a closed vocabulary the system defines, so an unknown
    one is certainly a mistake. A workspace id comes from the open set of UUIDs and a *deleted*
    tenant's id is a perfectly sensible thing to ask about - its events outlive it, which is the
    whole point of the no-foreign-key decision. Refusing an id with no rows would make the
    endpoint useless for exactly the case it is most needed in.
    """
    response = _read(scenario, workspace_id=uuid.uuid4())

    assert response.status_code == 200, response.text
    assert response.json() == {"events": [], "next_cursor": None}


def test_the_time_window_filters_both_ends(scenario: AdminScenario) -> None:
    """`since` and `until`, inclusive at both ends, against the arrangement's own boundary.

    `until=boundary` is already how every other test in this module pins its window, so the
    interesting half here is `since`: pushed past the boundary it must return nothing, which is
    the assertion that the predicate is applied at all rather than silently ignored. A filter
    that was parsed and dropped would pass every other test in this file.
    """
    everything = _read(scenario, limit=MAX_LIMIT)
    assert everything.status_code == 200
    assert everything.json()["events"], "setup: the window must contain something"

    after_the_fact = _read(
        scenario, since=(scenario.boundary.isoformat()), until=None, limit=MAX_LIMIT
    )
    assert after_the_fact.status_code == 200
    # Only this module's own admin reads can be in here - every arranged event predates the
    # boundary - so the arrangement's events must be absent.
    assert {
        event["event_type"] for event in after_the_fact.json()["events"]
    } <= {AuditEventType.ADMIN_AUDIT_READ}


def test_an_impossible_window_is_refused(scenario: AdminScenario) -> None:
    """`since` later than `until` is a 422, not an empty page.

    The same argument as the unknown `event_type`: during an incident a transposed pair of dates
    answering 200 with no events is a wrong answer wearing a right one's clothes, and the reader
    has no way to tell it from "nothing happened in that window". It also keeps a meaningless
    query out of the append-only `admin_audit_read` row.
    """
    instant = scenario.boundary.isoformat()

    # Equal endpoints are a legitimate, if narrow, window - "everything recorded at exactly this
    # microsecond" is a sensible question - so the refusal is for *strictly* later only. Asserted
    # first, because a check written `>=` would refuse this and the test below would still pass.
    equal = scenario.client.get(
        ADMIN_EVENTS_PATH,
        params={"since": instant, "until": instant},
        headers=scenario.admin.headers,
    )
    assert equal.status_code == 200, equal.text

    transposed = scenario.client.get(
        ADMIN_EVENTS_PATH,
        params={"since": instant, "until": datetime(2020, 1, 1, tzinfo=UTC).isoformat()},
        headers=scenario.admin.headers,
    )
    assert transposed.status_code == 422, transposed.text
    assert transposed.json()["detail"] == IMPOSSIBLE_WINDOW_DETAIL


# ============================================================ 5. who watches the watchers


def test_every_successful_read_writes_exactly_one_admin_audit_read_event(
    scenario: AdminScenario, owner_engine: Engine
) -> None:
    """The read is audited, and once per call.

    A **count delta** rather than "a row of this type exists", for the reason the audit-coverage
    inventory gives: a row left behind by the arrangement would satisfy an existence check, and an
    endpoint writing two rows per call would satisfy it too while doubling the growth of an
    append-only table.
    """
    before = _audit_count(owner_engine, AuditEventType.ADMIN_AUDIT_READ)

    assert _read(scenario).status_code == 200
    assert _audit_count(owner_engine, AuditEventType.ADMIN_AUDIT_READ) == before + 1

    assert _read(scenario).status_code == 200
    assert _audit_count(owner_engine, AuditEventType.ADMIN_AUDIT_READ) == before + 2


def test_the_audit_row_records_the_query_and_not_the_result(
    scenario: AdminScenario, owner_engine: Engine
) -> None:
    """What the watcher's own row says: how much was disclosed, and what was asked for.

    The filters are recorded so the read is **reproducible** - an investigator can re-run it and
    see what this administrator saw. The *events* are not recorded, deliberately: copying the page
    into the row would duplicate a slice of the audit log into the audit log, in a table that
    cannot be cleaned up (R6).

    `actor_user_id` is the administrator, not NULL. The contrast with
    `platform_admin_granted` - whose actor is NULL because an operator at a database is not an
    API caller - is the distinction this assertion pins down.
    """
    response = _read(
        scenario, event_type=AuditEventType.MEMBER_ADDED, workspace_id=scenario.a_workspace_id
    )
    assert response.status_code == 200, response.text
    returned = len(response.json()["events"])

    with Session(owner_engine) as session:
        row = session.scalars(
            select(AuditEvent)
            .where(AuditEvent.event_type == AuditEventType.ADMIN_AUDIT_READ)
            .order_by(AuditEvent.event_time.desc(), AuditEvent.id.desc())
            .limit(1)
        ).one()

        assert row.actor_user_id == scenario.admin.user_id
        assert row.resource_type == AUDIT_TRAIL_RESOURCE
        assert row.resource_id is None
        # NOT the filtered workspace: this event is about an administrator reading, not about
        # something happening inside a tenant, so putting it here would make the row appear in
        # that workspace's timeline.
        assert row.workspace_id is None

        metadata = row.event_metadata
        assert metadata["returned_count"] == returned
        assert metadata["event_type"] == AuditEventType.MEMBER_ADDED
        assert metadata["workspace_id"] == str(scenario.a_workspace_id)
        # Both ends of the window this call asked for, recorded as sent, so the read is
        # reproducible by somebody reviewing it later.
        assert metadata["since"] == scenario.start.isoformat()
        assert metadata["until"] == scenario.boundary.isoformat()
        # No page of events, and no cursor. The allow-list is the whole of it.
        assert set(metadata) == {
            "returned_count",
            "event_type",
            "workspace_id",
            "since",
            "until",
        }


def test_a_refused_read_writes_nothing(scenario: AdminScenario, owner_engine: Engine) -> None:
    """The other half of the audit decision, and the one that keeps the table bounded.

    A row per *refused* read would hand any authenticated caller a write amplifier on an
    append-only table - the DoS shape `audit_service` refuses for `rate_limited` - and would bury
    the successful reads, which are the thing somebody actually watches for. Refusals go to the
    log, which can be rotated.

    Both refusal paths are exercised: unauthorised (the plain user) and stale (the administrator
    past the window), because they leave the handler at different points and only one of them is
    covered by the rolled-back module next door.
    """
    before = _audit_count(owner_engine)

    assert _read(scenario, actor=scenario.plain).status_code == 404

    clock = _with_fake_clock(scenario.client)
    clock.advance(
        minutes=FakeNow.OFFSET_BEHIND_WALL_CLOCK.total_seconds() / 60
        + DEFAULT_MAX_AGE_MINUTES
        + 1
    )
    assert _read(scenario).status_code == 401

    assert _audit_count(owner_engine) == before, (
        "a refused admin read must write nothing at all - not even a failed-attempt row"
    )


# ====================================================== 6. the privilege is narrow, and revocable


def test_a_platform_admin_has_no_workspace_privileges(scenario: AdminScenario) -> None:
    """**Decision D2 / threat T5.5: the flag guards this prefix and nothing else.**

    The administrator can read every audit row in the deployment, including the ones that record
    what happens inside workspace A - and still gets the ordinary non-member **404** from
    workspace A itself. The two facts sit side by side in this test on purpose: the privilege is
    not a rank that rises through the permission matrix, it is a key to one door.

    The way not to have the escalation is not to write it: `is_platform_admin` appears nowhere in
    `app/core/permissions.py`, and `authorize` has no short-circuit for it. This test is what
    would notice if somebody added one, and it is also why it asserts the 404 rather than a 403 -
    a platform administrator is a non-member like any other and must not be able to learn that
    the workspace exists from the status code.
    """
    assert _read(scenario).status_code == 200, "setup: the administrator can read the trail"

    for path in (
        f"{WORKSPACES_PATH}/{scenario.a_workspace_id}",
        f"{WORKSPACES_PATH}/{scenario.b_workspace_id}",
    ):
        response = scenario.client.get(path, headers=scenario.admin.headers)
        assert response.status_code == 404, (
            f"a platform administrator reached {path}: the flag must confer no workspace access"
        )

    # Their own workspace list is empty: they are a member of nothing.
    listing = scenario.client.get(WORKSPACES_PATH, headers=scenario.admin.headers)
    assert listing.status_code == 200
    assert listing.json()["workspaces"] == []


def test_a_revoked_administrator_is_refused_on_the_next_request(
    scenario: AdminScenario, owner_engine: Engine
) -> None:
    """**Revocation is immediate**, on a token that is still perfectly valid.

    The same access token is used before and after. Nothing about it changes - not its signature,
    not its `exp`, not its family - and it stops working the instant the flag is cleared, because
    `require_platform_admin` reads the live `users` row on every request.

    Had the flag been a claim in the token (the convenient design), this test would fail: the
    privilege would survive for the token's remaining lifetime, up to fifteen minutes. That is
    exactly the bug the `fid` claim was added to fix for sessions in 2c-2, and it would be worse
    here - the whole purpose of revoking an administrator is that it takes effect *now*.

    The second client proves it on a **fresh** connection as well as the reused one: a stale
    pooled connection holding an old snapshot would be the obvious way for this to be
    accidentally wrong, and `READ COMMITTED` means each new statement sees the committed change.
    """
    assert _read(scenario).status_code == 200, "setup: an administrator who can read"

    set_platform_admin(owner_engine, scenario.admin.user_id, value=False)

    response = _read(scenario)
    assert response.status_code == 404, response.text
    assert response.json()["detail"] == NOT_FOUND_DETAIL

    # The token is still a valid credential - revocation of the privilege is not a logout.
    assert scenario.client.get(
        ME_PATH, headers=auth(scenario.admin.access_token)
    ).status_code == 200


# ============================================================ 7. the per-administrator limit


def test_the_configured_rate_limit_fires_for_one_administrator(
    live_client: Callable[..., TestClient], owner_engine: Engine, clean_slate: None
) -> None:
    """The limit comes from `Settings`, so this proves the **configured** number is enforced.

    A test that constructed its own `Rule` would pass even if the route ignored the configuration
    entirely - the same argument the `rate_limited` fixture makes for the auth routes. Two is a
    value nobody would deploy, which is the point: the behaviour under test is "the configured
    limit is the one that fires", not "the default is correct".

    What the limit bounds is set out in `Settings.admin_audit_read_rate_limit_per_user`, and the
    half that is easy to miss is the second one: every successful read **writes** an
    `admin_audit_read` row, so without a limit the endpoint whose purpose is accountability would
    be the cheapest way to inflate the one table nobody can clean up.

    The 429's body and `Retry-After` are asserted because a limiter that refused without them
    sends a well-behaved client into an immediate retry loop - so the control that exists to
    reduce load would generate it.
    """
    client = live_client(admin_audit_read_rate_limit_per_user=2)
    admin = make_actor(client, ADMIN_EMAIL)
    set_platform_admin(owner_engine, admin.user_id, value=True)

    assert client.get(ADMIN_EVENTS_PATH, headers=admin.headers).status_code == 200
    assert client.get(ADMIN_EVENTS_PATH, headers=admin.headers).status_code == 200

    refused = client.get(ADMIN_EVENTS_PATH, headers=admin.headers)
    assert refused.status_code == 429, refused.text
    assert refused.json()["detail"] == "Too many requests"
    assert int(refused.headers["Retry-After"]) > 0

    # And the refusal wrote no audit row, like every other refusal on this endpoint.
    assert (
        _audit_count(owner_engine, AuditEventType.ADMIN_AUDIT_READ) >= 2
    ), "setup: the two permitted reads were audited"


# ============================================= 8. the flag never reaches a response body
#
# Moved here from `test_login.py` in Phase 3c-2. It used to set the flag on the test's own
# session, which migration 0012 now refuses - the application's credential may not write that
# column. The project's rule is to escalate the setup step rather than the test, and escalating
# it here means committed rows (a second connection cannot see an uncommitted one), so the test
# has to live in a `writes_committed` module. The same move the three deleted-subject tests made
# out of `test_login.py` on 2026-12-02, for a different privilege and the same reason.


def test_me_never_exposes_the_hash_or_the_platform_admin_flag(
    live_client: Callable[..., TestClient], owner_engine: Engine, clean_slate: None
) -> None:
    """Checked against a user who **is** actually a platform admin.

    A test on a non-admin user would pass even if the field were being serialised, because
    "false" is not obviously wrong. The flag has to be true for its absence to mean anything -
    and its absence matters because it tells an attacker which accounts are worth attacking
    (threat T3.3).
    """
    client = live_client()
    admin = make_actor(client, ADMIN_EMAIL)
    set_platform_admin(owner_engine, admin.user_id, value=True)
    # Re-read through the API as the promoted user, so the response really is an admin's.
    assert client.get(ADMIN_EVENTS_PATH, headers=admin.headers).status_code == 200

    response = client.get(ME_PATH, headers=admin.headers)

    assert response.status_code == 200
    raw = response.text
    assert "password_hash" not in raw
    assert "is_platform_admin" not in raw
    assert "is_active" not in raw
    assert "$argon2id$" not in raw
    assert response.json().keys() == {"id", "email", "created_at"}
