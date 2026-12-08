"""The admin surface as seen by somebody who may not use it. Phase 3c-2.

Everything in this module is about a caller who is **not** a platform administrator, which is
why it can run inside the suite's ordinary rolled-back transaction: an ordinary user needs no
privileged arrangement. The tests that need a real platform administrator are in
`test_admin_audit_events.py` and have to commit, because as of migration 0012 the application's
credential cannot write `users.is_platform_admin` at all - which is the whole point of the
migration, and which makes "arrange a platform admin" an operator's act even in a test.

The split is deliberate and worth keeping: these are the fast, isolated tests of the refusal
path, and the refusal path is the one that protects everybody.

Three groups:

1. **The refusals** - who is turned away, with what status, and that nothing is recorded.
2. **The 404 that is a 404** - a non-administrator cannot distinguish the admin surface from a
   path that does not exist, asserted byte-for-byte.
3. **The admin-route inventory** - every operation under `/api/v1/admin` must refuse an ordinary
   caller, enumerated from the application's own published schema, with a non-vacuity case that
   adds an unguarded admin route and shows the test failing.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import NOT_FOUND_DETAIL, CurrentUser
from app.api.v1.router import API_V1_PREFIX
from app.models.audit import AuditEvent
from app.models.user import User
from tests.integration.auth_helpers import REGISTER_PATH
from tests.integration.workspace_helpers import (
    GENEROUS_AUTH_LIMITS,
    Actor,
    create_workspace,
    make_actor,
)

pytestmark = pytest.mark.integration

ADMIN_PREFIX = f"{API_V1_PREFIX}/admin"
AUDIT_EVENTS_PATH = f"{ADMIN_PREFIX}/audit-events"

#: A path that is routed nowhere. The comparison target for group 2, and deliberately shaped like
#: a plausible admin route rather than like junk: `/api/v1/admin/users` is the endpoint a scanner
#: would try next, so it is the honest thing to compare against.
UNROUTED_PATH = f"{ADMIN_PREFIX}/users"


def _audit_count(db: Session) -> int:
    count = db.scalar(select(func.count()).select_from(AuditEvent))
    return count or 0


@pytest.fixture
def surface_client(app_factory: Callable[..., FastAPI]) -> TestClient:
    """A client with the auth limits raised, because these tests register several users.

    Only the auth limits. The admin read limit keeps its configured default, so the rule this
    phase introduces is the one *not* adjusted to suit the harness - the same choice
    `workspace_client` makes about the member-add rule.
    """
    with TestClient(app_factory(**GENEROUS_AUTH_LIMITS)) as client:
        yield client


# ======================================================================== 1. the refusals


def test_a_plain_user_is_refused_and_nothing_is_recorded(
    surface_client: TestClient, db_session: Session
) -> None:
    """An ordinary authenticated caller gets 404, and the audit table does not grow.

    The second half is the one worth having. A refused read writing an `admin_audit_read` row
    would hand any authenticated caller a write amplifier on an append-only table - the DoS shape
    `audit_service` refuses for `rate_limited` - and it would also fill the trail with the noise
    of every probe, burying the successful reads that are the thing somebody actually watches
    for. Refusals go to the **log**, where they can be rotated; the table records what happened,
    not what was attempted.
    """
    actor = make_actor(surface_client, "plain-user@example.com")
    before = _audit_count(db_session)

    response = surface_client.get(AUDIT_EVENTS_PATH, headers=actor.headers)

    assert response.status_code == 404
    assert response.json()["detail"] == NOT_FOUND_DETAIL
    assert _audit_count(db_session) == before, (
        "a refused admin read must write nothing: otherwise any authenticated caller can grow "
        "an append-only table at will"
    )


def test_a_workspace_owner_is_refused_too(
    surface_client: TestClient, db_session: Session
) -> None:
    """Owning a workspace confers **nothing** at the platform level (decision D1 / D2).

    The test exists because "owner" is the most privileged role this API has, and the intuition
    that a hierarchy of roles should eventually reach the top is exactly the intuition that
    produces a platform-wide privilege nobody granted. Roles are workspace-scoped: `owner` in
    workspace A is the owner of workspace A and nothing else, and the platform-admin flag is a
    separate column set by a separate credential.
    """
    owner = make_actor(surface_client, "workspace-owner@example.com")
    create_workspace(surface_client, owner, "Owned Workspace")
    before = _audit_count(db_session)

    response = surface_client.get(AUDIT_EVENTS_PATH, headers=owner.headers)

    assert response.status_code == 404
    assert _audit_count(db_session) == before


def test_an_unauthenticated_caller_is_401_not_404(surface_client: TestClient) -> None:
    """The ordering of the two gates, from outside.

    Authentication comes first, so a caller with no credential gets the generic 401 with its
    `WWW-Authenticate` challenge rather than the admin surface's 404. That is correct and it is
    also the reason the 404 above means what it says: it is reached only by somebody who *is*
    authenticated, so it is a statement about their privileges and not about their credentials.

    It is also what keeps the route in the project-wide inventory test
    (`test_every_published_operation_requires_authentication_or_is_explicitly_public`), which
    requires a 401 from every operation that is not on the public allowlist.
    """
    response = surface_client.get(AUDIT_EVENTS_PATH)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_a_deleted_or_unknown_filter_is_not_a_way_in(surface_client: TestClient) -> None:
    """No query parameter changes the answer for a caller who may not be here.

    The guard is a dependency, so it runs before the handler and before any parameter is parsed.
    Asserted rather than assumed because the opposite ordering is a real and common bug: a
    handler that validates its input first answers **422** for a malformed parameter and 404 for
    a well-formed one, and the difference tells an unauthorised caller that the endpoint exists
    and what shape its arguments are.
    """
    actor = make_actor(surface_client, "curious-user@example.com")
    for query in (
        "?limit=50",
        "?limit=99999",  # would be 422 from Query(le=50) if validation ran first
        "?event_type=not_a_real_event_type",  # would be 422 from the allow-list validator
        "?cursor=!!!not-base64!!!",  # would be 422 from the cursor decoder
        f"?workspace_id={uuid.uuid4()}",
        "?since=not-a-date",  # would be 422 from the datetime parser
    ):
        response = surface_client.get(AUDIT_EVENTS_PATH + query, headers=actor.headers)
        assert response.status_code == 404, (
            f"{query!r} produced {response.status_code}: the platform-admin guard must run "
            "before any parameter is validated, or the status code becomes an oracle"
        )


# ============================================================ 2. the 404 that is really a 404


def test_a_non_admin_cannot_tell_the_admin_surface_from_a_typo(
    surface_client: TestClient,
) -> None:
    """**The 403-vs-404 decision, asserted byte-for-byte.**

    The claim the choice of 404 rests on is not "404 is vaguer than 403" - it is that the
    response is *indistinguishable* from the one Starlette serves for a path that is routed
    nowhere. A 404 with a distinctive body (`"Not a platform administrator"`, say) would be a 403
    wearing a different number: it would confirm the endpoint exists and that a platform-admin
    tier exists in this deployment.

    Note the pinned `X-Request-ID`. This project's error envelope carries a request id that
    differs per request by design, so the two bodies could never be byte-identical unless the two
    requests shared one. Supplying the same (boring) id holds constant the one field that is
    *supposed* to differ, so any remaining difference is a real leak. The same technique as
    `test_the_three_failure_responses_are_byte_identical` in `test_login.py`, and for the same
    reason: a test that normalised the bodies could be made to pass by normalising away the thing
    it should catch.

    The honest limit of what this buys is in `require_platform_admin._admin_surface_not_found`:
    against a reader of this public repository it conceals nothing. What it buys is that a caller
    who *probed* learns nothing from the probe.
    """
    actor = make_actor(surface_client, "indistinguishable@example.com")
    shared = {**actor.headers, "X-Request-ID": "identical-request-id"}

    guarded = surface_client.get(AUDIT_EVENTS_PATH, headers=shared)
    unrouted = surface_client.get(UNROUTED_PATH, headers=shared)

    assert guarded.status_code == unrouted.status_code == 404
    assert guarded.content == unrouted.content, (
        "the admin surface's refusal must be byte-identical to a path that does not exist, or "
        "the status code is a 403 in disguise"
    )


def test_the_unrouted_comparison_path_is_really_unrouted(surface_client: TestClient) -> None:
    """Non-vacuity for the test above: its comparison target must not become a real route.

    Without this, somebody adding `GET /api/v1/admin/users` in a later phase would turn the
    byte-identity test into a comparison of two admin refusals - which it would pass, while no
    longer asserting anything about an unrouted path. The failure would be invisible, and the
    test would keep reporting a control it had stopped checking.
    """
    schema_paths = set(surface_client.app.openapi()["paths"])
    assert UNROUTED_PATH not in schema_paths, (
        f"{UNROUTED_PATH} is now a real route, so it can no longer stand for 'a path that does "
        "not exist' in test_a_non_admin_cannot_tell_the_admin_surface_from_a_typo"
    )


# ============================================================== 3. the admin-route inventory


def _admin_operations(app: FastAPI) -> list[tuple[str, str]]:
    """Every (METHOD, path) operation published under `/api/v1/admin`.

    From `app.openapi()`, for the reason `test_workspaces.py::_published_operations` sets out at
    length: the first version of that helper walked `app.routes` for `APIRoute` instances, found
    none on FastAPI 0.165 because `include_router` now installs a lazy placeholder, and therefore
    **passed vacuously**. An inventory must come from a published interface, and it must not be
    able to come back empty without a test noticing - which is what the next test is for.
    """
    schema = app.openapi()
    return sorted(
        (method.upper(), path)
        for path, operations in schema["paths"].items()
        for method in operations
        if method.lower() in {"get", "post", "put", "patch", "delete"}
        if path.startswith(ADMIN_PREFIX)
    )


def _unguarded_admin_operations(
    client: TestClient, app: FastAPI, actor: Actor
) -> list[str]:
    """Probe every admin operation as an ordinary caller; return the ones it did not refuse.

    **The inventory's actual check, as a function**, so that the test asserting it is empty and
    the test proving it is not vacuous run the *same code*. A non-vacuity test that re-implemented
    the probe would only prove its own copy works - and the copy is the one thing that cannot
    have drifted in the version that matters.
    """
    unguarded: list[str] = []
    for method, path in _admin_operations(app):
        concrete = re.sub(r"\{[^}]+\}", lambda _: str(uuid.uuid4()), path)
        kwargs = {"json": {}} if method in {"POST", "PUT", "PATCH"} else {}
        response = client.request(method, concrete, headers=actor.headers, **kwargs)
        refused = (
            response.status_code == 404
            and response.json().get("detail") == NOT_FOUND_DETAIL
        )
        if not refused:
            unguarded.append(f"{method} {path} -> {response.status_code}")
    return unguarded


def test_the_admin_route_inventory_is_not_empty(app: FastAPI) -> None:
    """The guard against the vacuity described above, as its own test.

    Its own test rather than an assertion inside the inventory test, because when the enumeration
    breaks this is the failure that explains why: "no admin route was discovered" is a different
    finding from "an admin route is unguarded", and conflating them is what let the workspace
    inventory report a control it did not have.
    """
    assert _admin_operations(app), (
        "no operation was discovered under /api/v1/admin, which means the enumeration is broken "
        "rather than that the admin surface is empty"
    )


def test_every_admin_route_refuses_an_ordinary_authenticated_caller(
    surface_client: TestClient, app: FastAPI
) -> None:
    """**The admin-route inventory.** A new admin route without the guard fails this, by name.

    Behavioural, not declarative, and the distinction matters as much here as it did for the
    workspace inventory. An earlier shape of this test would inspect each route's dependency tree
    for `require_platform_admin`; asserting the **refusal** is strictly stronger, because a
    declared dependency that returned instead of raising would satisfy a declaration check and
    leave the endpoint open. It also survives a framework change that moves where dependencies
    are recorded, which a declarative version would not.

    Why mechanically at all: OWASP API5 is a bug of omission. The admin surface will grow - a
    user list, a deactivation endpoint, a workspace list are all plausible - and the one somebody
    adds while thinking about the feature is the one that forgets the guard. No amount of care
    prevents that; an inventory does.

    Path parameters are filled with a random UUID (every path parameter in this API is one) and a
    body is sent for every method that can carry one, deliberately empty - if the guard ran after
    validation this would come back 422 and the assertion would catch it.
    """
    actor = make_actor(surface_client, "inventory-probe@example.com")

    assert _unguarded_admin_operations(surface_client, app, actor) == [], (
        "these operations under /api/v1/admin answered something other than the platform-admin "
        "404 for an ordinary authenticated caller. Every admin route must depend on "
        "require_platform_admin."
    )


def test_the_inventory_fails_for_an_unguarded_admin_route(
    app_factory: Callable[..., FastAPI],
) -> None:
    """**Non-vacuity, demonstrated rather than claimed.**

    An admin route is added here *without* the guard - exactly the mistake the inventory exists
    to catch - and the inventory must report it. Without this test, the one above would pass just
    as happily on a deployment where the enumeration silently matched nothing, or where every
    admin route had been removed.

    It runs the **same** `_unguarded_admin_operations` the real test asserts is empty, rather
    than a re-implementation: a non-vacuity test with its own copy of the probe proves only that
    the copy works, and the copy is the one thing that cannot have drifted in the version that
    matters.

    The unguarded route is added to a throwaway application built by the factory, so nothing
    about the real router is touched: the route exists only for the lifetime of this test's
    application object. `CurrentUser` is declared on it so that it is *authenticated* and still
    unauthorised - which is the realistic version of the mistake. A route with no dependencies at
    all would also fail the test, and for the less interesting reason.
    """
    application = app_factory(**GENEROUS_AUTH_LIMITS)
    oversight = APIRouter(prefix="/admin", tags=["admin"])

    @oversight.get("/forgot-the-guard", summary="an admin route that forgot the guard")
    def forgot_the_guard(current_user: CurrentUser) -> dict[str, str]:
        # Authenticated, and that is all. No require_platform_admin.
        return {"leaked": "every tenant's audit trail would be here"}

    router = APIRouter(prefix=API_V1_PREFIX)
    router.include_router(oversight)
    application.include_router(router)
    # The schema is cached once generated, so it has to be cleared for the new route to appear.
    application.openapi_schema = None

    with TestClient(application) as client:
        actor = make_actor(client, "non-vacuity-probe@example.com")
        assert ("GET", f"{ADMIN_PREFIX}/forgot-the-guard") in _admin_operations(application), (
            "the unguarded route was not discovered, so this test cannot demonstrate anything"
        )
        reported = _unguarded_admin_operations(client, application, actor)

    assert reported == [f"GET {ADMIN_PREFIX}/forgot-the-guard -> 200"], (
        "the inventory did not report the deliberately unguarded admin route, so it is not "
        f"checking what it claims to check. It reported: {reported}"
    )


# ======================================================= 4. is_platform_admin as an input


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"is_platform_admin": True}, id="true"),
        # `false` too: a schema that accepted the field and ignored it would pass a test that
        # only ever sent `true` and read the resulting row, because the row's default is false.
        pytest.param({"is_platform_admin": False}, id="false"),
        pytest.param({"is_platform_admin": "yes"}, id="not-even-a-boolean"),
        # The flag alongside a field that IS accepted, which is the realistic shape of a mass
        # assignment attempt: a valid registration with one extra key.
        pytest.param({"is_active": True, "is_platform_admin": True}, id="with-is-active"),
    ],
)
def test_is_platform_admin_in_a_registration_body_is_422_and_creates_nothing(
    surface_client: TestClient, db_session: Session, payload: dict[str, object]
) -> None:
    """Mass assignment (OWASP API3 / threat T3.4), decision D2's first layer.

    `UserCreate` sets `extra="forbid"`, so the field is refused by the schema **before any
    handler code runs** - which is why the assertion is not only on the status but on the absence
    of a row: a schema that ignored unknown fields would answer 201 and create a non-admin
    account, and a test checking only `is_platform_admin is False` on the new row would pass.
    "Nothing was created" is the stronger claim, and it is the one that distinguishes *refused*
    from *silently dropped*.

    This is the layer that was the **whole** of D2's enforcement until migration 0012. It is a
    real control and it stops this attack at the edge. What it cannot do is constrain code that
    does not pass through a Pydantic model, which is why the privilege layer now stands behind it
    (`test_database_privileges.py::test_the_runtime_role_cannot_update[is_platform_admin]`). Two
    independent mechanisms, neither relying on the other.
    """
    email = f"mass-assign-{uuid.uuid4().hex[:8]}@example.com"
    before = db_session.scalar(select(func.count()).select_from(User)) or 0

    response = surface_client.post(
        REGISTER_PATH,
        json={"email": email, "password": "correct horse battery staple", **payload},
    )

    assert response.status_code == 422, response.text
    assert (db_session.scalar(select(func.count()).select_from(User)) or 0) == before, (
        "a refused registration must create nothing"
    )
    assert db_session.scalar(select(User).where(User.email == email)) is None


def test_the_same_registration_without_the_flag_succeeds_and_is_not_an_admin(
    surface_client: TestClient, db_session: Session
) -> None:
    """Non-vacuity for the four cases above, and the column default in one assertion.

    Without this, every case above would pass on an endpoint that answered 422 for *all*
    registrations - including valid ones - which is an outage rather than a control. It also
    asserts the other half of D2's "privilege can never be the result of an omission": the row
    created by a registration that said nothing about the flag has it `false`, from the column's
    server default rather than from anything the application chose to write.
    """
    email = f"ordinary-{uuid.uuid4().hex[:8]}@example.com"

    response = surface_client.post(
        REGISTER_PATH, json={"email": email, "password": "correct horse battery staple"}
    )

    assert response.status_code == 201, response.text
    created = db_session.scalar(select(User).where(User.email == email))
    assert created is not None
    assert created.is_platform_admin is False
    # And the response does not mention the flag at all - the three-field allow-list of UserRead.
    assert "is_platform_admin" not in response.text


def test_the_flag_is_in_no_input_schema_at_all(surface_client: TestClient) -> None:
    """Decision D2's "it appears in no input schema", read off the published schema.

    A broader statement than the per-endpoint test above and cheaper than probing every route:
    if the field is in no request body component anywhere, no endpoint can accept it whatever its
    `extra` setting. Enumerated from the application's own OpenAPI document, so a schema added in
    a later phase is covered without anybody remembering to extend this test.

    Response schemas are deliberately **not** excluded from the search: the flag must not appear
    in either direction, and `UserRead`'s three-field allow-list is what keeps it out of the
    outbound half (T3.3).
    """
    schema = surface_client.app.openapi()
    offenders = [
        name
        for name, component in schema.get("components", {}).get("schemas", {}).items()
        if "is_platform_admin" in (component.get("properties") or {})
    ]
    assert offenders == [], (
        f"is_platform_admin appears in these published schemas: {offenders}. Per decision D2 it "
        "belongs in no input schema and in no response."
    )
