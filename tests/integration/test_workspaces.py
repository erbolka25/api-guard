"""Workspaces, memberships and the tenant boundary, against the real database.

This is the project's first suite about **other people's data**. Everything before Phase 3 was
either `/users/me`-shaped - no identifier in the request at all - or scoped by a `WHERE` clause
over the caller's own rows. `GET /api/v1/workspaces/{id}` is the first endpoint that takes the
identifier of a shared object, which makes it the first real OWASP **API1 (BOLA)** surface.

The groups, and why they are separate claims:

1. **The tenant boundary (API1 / T1.3).** A user from workspace B asking for workspace A gets a
   404 that is byte-identical to the 404 for an id that never existed. Both tenants have data, so
   a query that returned nothing could not pass.
2. **Function-level authorization (API5 / T5.1, T5.2).** Every role x every action, enforced
   through HTTP, plus the three escalation attempts that the second permission table exists for.
3. **Property-level authorization (API3 / T3.1, T3.2).** Forbidden fields are a 422 **and** write
   nothing - two different claims, both asserted.
4. **Structural controls.** Every registered route requires authentication, and no route queries
   the workspace tables itself. These are the tests that keep working as the API grows, which the
   behavioural ones above do not.
5. **Audit coverage.** Both new events are written, in the same transaction, with the right
   workspace_id.

What this file does **not** claim is in the last section, written down rather than left for
somebody to assume.
"""

from __future__ import annotations

import inspect
import io
import itertools
import re
import uuid
from collections.abc import Callable

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.router import API_V1_PREFIX
from app.core.permissions import Action, Role
from app.models.audit import AuditEvent, AuditEventType
from app.models.workspace import ROLE_VALUES, Workspace, WorkspaceMembership
from tests.integration.auth_helpers import events
from tests.integration.workspace_helpers import (
    GENEROUS_AUTH_LIMITS,
    INVITED_USER_NOT_FOUND_DETAIL,
    MEMBER_ALREADY_EXISTS_DETAIL,
    PERMISSION_DENIED_DETAIL,
    WORKSPACE_NOT_FOUND_DETAIL,
    WORKSPACES_PATH,
    Actor,
    Tenant,
    TwoTenants,
    add_member,
    create_workspace,
    list_workspaces,
    make_actor,
    read_workspace,
)

pytestmark = pytest.mark.integration


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


# =============================================================== 1. the tenant boundary (API1)


def test_a_user_from_another_tenant_gets_404_identical_to_a_nonexistent_workspace(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """The central API1 assertion of this phase, and the reason it is 404 and not 403.

    Workspace A exists and has three members. B's owner is not one of them. The response they get
    must be **byte-identical** to the response for a random UUID that was never a workspace -
    because if it were not, the status code or the body would be an existence oracle: an attacker
    with any valid account could sort ids into "real workspace I am not in" and "no such
    workspace", and confirmation is what turns a leaked identifier into a target.

    Compared byte-for-byte including headers, with a shared `X-Request-ID` holding constant the
    one field that is designed to differ. The same technique the login and refresh suites use,
    for the same reason: "both are 404" is a much weaker claim than "a client cannot tell these
    apart".
    """
    shared = {"X-Request-ID": "identical-request-id"}

    cross_tenant = read_workspace(
        workspace_client, two_tenants.b.owner, two_tenants.a.workspace_id, headers=shared
    )
    never_existed = read_workspace(
        workspace_client, two_tenants.b.owner, uuid.uuid4(), headers=shared
    )

    assert cross_tenant.status_code == never_existed.status_code == 404
    assert cross_tenant.content == never_existed.content
    assert dict(cross_tenant.headers) == dict(never_existed.headers)
    assert cross_tenant.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL


@pytest.mark.parametrize("role", list(Role), ids=lambda role: role.value)
def test_no_role_in_one_tenant_can_read_the_other_tenant(
    workspace_client: TestClient, two_tenants: TwoTenants, role: Role
) -> None:
    """Every role in B, against A. Parametrised because "not a member" must beat every role.

    The bug this catches is a check that resolves the caller's role from *any* membership they
    hold rather than from one on *this* workspace - decision D1 implemented wrongly. Under that
    bug B's owner would read A happily, and a test that only used B's `member` would pass,
    because a member has the fewest privileges and would be refused for the wrong reason.
    """
    response = read_workspace(
        workspace_client, two_tenants.b.actor_for(role), two_tenants.a.workspace_id
    )
    assert response.status_code == 404


def test_the_list_endpoint_never_shows_another_tenants_workspace(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """Both tenants have a workspace, so a filter returning nothing cannot pass.

    This is the non-vacuity property that matters on a list endpoint and is the easiest to get
    wrong: a test with one populated tenant passes against a handler that returns an empty list
    for everybody. Here each side must see **exactly** its own, so the test fails both for a
    handler that leaks and for one that returns nothing.
    """
    for tenant, other in ((two_tenants.a, two_tenants.b), (two_tenants.b, two_tenants.a)):
        for actor in tenant.actors:
            response = list_workspaces(workspace_client, actor)
            assert response.status_code == 200
            ids = {workspace["id"] for workspace in response.json()["workspaces"]}
            assert ids == {str(tenant.workspace_id)}
            assert str(other.workspace_id) not in ids


def test_the_list_endpoint_reports_each_callers_own_role(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """`role` in the response is the READER's role, so three members of one workspace see three
    different values. A handler that returned the workspace's "a role" - the owner's, or the
    first row's - would pass a test that only looked at the owner."""
    for role in Role:
        actor = two_tenants.a.actor_for(role)
        body = list_workspaces(workspace_client, actor).json()
        assert [workspace["role"] for workspace in body["workspaces"]] == [role.value]


def test_a_user_who_belongs_to_nothing_gets_an_empty_page_and_not_a_404(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """An empty collection is a successful answer to a well-formed question.

    404 here would be saying the endpoint does not exist, which is a different claim and breaks
    clients that reasonably treat 404 as "stop asking".
    """
    outsider = make_actor(workspace_client, "nomad@example.com")
    response = list_workspaces(workspace_client, outsider)
    assert response.status_code == 200
    assert response.json() == {"workspaces": [], "next_cursor": None}


def test_a_non_member_cannot_probe_email_existence(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """The ordering control on the member-add endpoint, which is what makes its two 404s safe.

    The endpoint answers 404 with one body for "no such workspace / you are not a member" and a
    **different** body for "no registered user with that address". That looks like an oracle and
    is not - but only because the membership check runs first, unconditionally.

    So this asserts the property the distinct bodies depend on: a non-member gets the *workspace*
    404 whatever address they send, for a registered address and an unregistered one alike. If
    the email were resolved first, a non-member could probe address existence against any
    workspace id at all and the distinct bodies would genuinely leak.
    """
    intruder = two_tenants.b.owner

    for email in (two_tenants.a.member.email, "definitely-nobody@example.com"):
        response = add_member(
            workspace_client,
            intruder,
            two_tenants.a.workspace_id,
            email=email,
            role=Role.MEMBER,
        )
        assert response.status_code == 404
        assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL, (
            "a non-member must not be able to distinguish a registered address from an "
            "unregistered one"
        )


def test_a_cross_tenant_add_attempt_writes_no_membership(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """404 is the response; "changed nothing" is the other half of the claim.

    A handler that refused the *response* while the service had already inserted would pass a
    status-code test and have handed over a tenant.
    """
    before = _count(db_session, WorkspaceMembership)
    response = add_member(
        workspace_client,
        two_tenants.b.owner,
        two_tenants.a.workspace_id,
        email=two_tenants.b.member.email,
        role=Role.MEMBER,
    )
    assert response.status_code == 404
    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == before


# =========================================================== 2. function-level authorization

#: Each action, with a request that exercises it and the status a permitted caller receives.
#:
#: Driven from the `Action` enum by the completeness test below, so an action added without a
#: corresponding HTTP probe is a failing test rather than a matrix cell that is enforced in
#: `authorize()` and reachable through no endpoint.
def _probe_workspace_read(client: TestClient, tenant: Tenant, actor: Actor):
    return read_workspace(client, actor, tenant.workspace_id)


def _probe_member_add(client: TestClient, tenant: Tenant, actor: Actor):
    # A fresh address per call, so a permitted caller gets a clean 201 rather than the 409 a
    # repeat would produce - the thing under test is the permission, not the conflict.
    newcomer = make_actor(client, f"probe-{uuid.uuid4().hex[:12]}@example.com")
    return add_member(client, actor, tenant.workspace_id, email=newcomer.email, role=Role.MEMBER)


def _probe_note_create(client: TestClient, tenant: Tenant, actor: Actor):
    """Phase 3b. The workspace-level half of the note policy.

    A `private` note, deliberately: this probe is about whether the caller may write a note in
    this workspace at all, and `private` is the visibility that involves no other party - so a
    failure here cannot be confused with a failure of the object-level policy, which this test
    does not exercise and `tests/integration/test_notes.py` covers exhaustively.
    """
    return client.post(
        "/api/v1/notes",
        json={
            "workspace_id": str(tenant.workspace_id),
            "title": f"probe {uuid.uuid4().hex[:8]}",
            "content": "",
            "visibility": "private",
        },
        headers=actor.headers,
    )


def _probe_note_list(client: TestClient, tenant: Tenant, actor: Actor):
    return client.get(
        "/api/v1/notes",
        params={"workspace_id": str(tenant.workspace_id)},
        headers=actor.headers,
    )


def _probe_member_role_change(client: TestClient, tenant: Tenant, actor: Actor):
    """Phase 3c-1. A **member -> member** change, which is a no-op change on purpose.

    The probe has to isolate the *coarsest* of the three checks a role change passes - "may this
    role change anybody's role at all?" - and every other choice of target or new role would
    confound it with one of the other two:

    - a *member -> admin* change would be refused for an admin caller by `may_assign`, so the
      cell would read as denied for a reason the matrix does not describe;
    - anything aimed at the admin or the owner would be refused by `may_manage`;
    - anything involving `owner` would also trip the freshness gate.

    Re-setting a member's existing role touches none of those: it passes `may_manage` (a member
    is manageable by both permitted roles) and `may_assign` (both may grant `member`), so what
    remains is exactly the `PERMISSIONS` cell. It writes no audit row either, which keeps this
    probe from polluting the audit-count assertions in the same fixture.
    """
    return client.patch(
        f"{WORKSPACES_PATH}/{tenant.workspace_id}/members/{tenant.member.user_id}",
        json={"role": Role.MEMBER.value},
        headers=actor.headers,
    )


def _probe_member_remove(client: TestClient, tenant: Tenant, actor: Actor):
    """A fresh member, added and then removed, so a permitted caller gets a clean 204.

    The newcomer is added as a `member` by the tenant's owner rather than reusing
    `tenant.member`: the target's role decides `may_manage`, and `member` is the one role both
    permitted callers may act on - so again the only thing this probe measures is the
    `PERMISSIONS` cell. A fresh user per call also keeps the probe repeatable, the way
    `_probe_member_add` does.
    """
    newcomer = make_actor(client, f"probe-{uuid.uuid4().hex[:12]}@example.com")
    added = add_member(
        client, tenant.owner, tenant.workspace_id, email=newcomer.email, role=Role.MEMBER
    )
    assert added.status_code == 201, added.text
    return client.delete(
        f"{WORKSPACES_PATH}/{tenant.workspace_id}/members/{newcomer.user_id}",
        headers=actor.headers,
    )


def _probe_member_leave(client: TestClient, tenant: Tenant, actor: Actor):
    """The caller removes **themselves**. A second owner is promoted first, for every caller.

    Promoting a spare owner unconditionally - even when the caller is the admin or the member, who
    do not need one - is what keeps this probe a measurement of one thing. The owner leaving a
    workspace where they are the only owner is refused by the **last-owner invariant** with a
    409, which is a state rule and not a permission; a probe that hit it would report
    `member:leave` as denied for `owner` and the matrix would be read as saying owners may not
    leave. Doing it for all three callers means the probe has no branch in it, so it cannot be
    the branch that is wrong.

    The spare owner is promoted by the tenant's own owner, who logged in moments ago inside this
    test, so the freshness gate on a promotion to `owner` is satisfied by a genuinely recent
    password verification rather than by anything the harness arranges.
    """
    spare = make_actor(client, f"spare-owner-{uuid.uuid4().hex[:10]}@example.com")
    added = add_member(
        client, tenant.owner, tenant.workspace_id, email=spare.email, role=Role.OWNER
    )
    assert added.status_code == 201, added.text
    return client.delete(
        f"{WORKSPACES_PATH}/{tenant.workspace_id}/members/{actor.user_id}",
        headers=actor.headers,
    )


def _probe_workspace_delete(client: TestClient, tenant: Tenant, actor: Actor):
    """Delete the whole workspace, confirming it by name.

    The name is read off the fixture (`Tenant.name`, carried for exactly this reason) and not
    rebuilt from the prefix. A probe that sent the wrong name would get a 409 for every caller
    including the owner, so the permitted cell would read as denied - which is the failure mode
    the `confirm_name` control is most likely to cause in a test harness, and it is what happened
    the first time this probe ran, with `f"Workspace {tenant.name.upper()}"` producing
    "Workspace WORKSPACE ALPHA".

    Freshness is unconditional here and is satisfied the same way: every actor in the fixture
    logged in during this test.
    """
    return client.request(
        "DELETE",
        f"{WORKSPACES_PATH}/{tenant.workspace_id}",
        json={"confirm_name": tenant.name},
        headers=actor.headers,
    )


ACTION_PROBES = {
    Action.WORKSPACE_READ: (_probe_workspace_read, 200),
    Action.MEMBER_ADD: (_probe_member_add, 201),
    Action.NOTE_CREATE: (_probe_note_create, 201),
    Action.NOTE_LIST: (_probe_note_list, 200),
    Action.MEMBER_ROLE_CHANGE: (_probe_member_role_change, 200),
    Action.MEMBER_REMOVE: (_probe_member_remove, 204),
    Action.MEMBER_LEAVE: (_probe_member_leave, 204),
    Action.WORKSPACE_DELETE: (_probe_workspace_delete, 204),
}


def test_every_action_has_an_http_probe() -> None:
    """An action in the matrix with no endpoint behind it is a policy about nothing.

    This is the mirror of `test_every_action_has_a_declared_policy` in the unit suite: that one
    catches an endpoint whose policy was never declared, this one catches a policy whose
    enforcement is never exercised through HTTP. Both directions have to be closed or the matrix
    and the API drift apart while every test stays green.
    """
    assert set(ACTION_PROBES) == set(Action)


@pytest.mark.parametrize(
    ("role", "action"),
    list(itertools.product(Role, Action)),
    ids=lambda value: value.value,
)
def test_the_permission_matrix_is_enforced_over_http(
    workspace_client: TestClient, two_tenants: TwoTenants, role: Role, action: Action
) -> None:
    """Every role x every action, through the real API. The exhaustive API5 test.

    Generated from the two enums with `itertools.product`, so it grows by itself: adding an
    `Action` adds three cases here and fails `test_every_action_has_an_http_probe` until a probe
    exists, and adding a `Role` adds one case per action.

    The expectation is taken from `EXPECTED_MATRIX` in `tests/unit/test_permissions.py` - the
    independently written table, not from `PERMISSIONS`. Reading the policy out of the module
    under test would make this assert that the code agrees with itself, which it would do even
    if a member could add owners.
    """
    from tests.unit.test_permissions import EXPECTED_MATRIX

    probe, success_status = ACTION_PROBES[action]
    response = probe(workspace_client, two_tenants.a, two_tenants.a.actor_for(role))

    if EXPECTED_MATRIX[(role, action)]:
        assert response.status_code == success_status, response.text
    else:
        assert response.status_code == 403, response.text
        assert response.json()["detail"] == PERMISSION_DENIED_DETAIL


@pytest.mark.parametrize("granted", list(Role), ids=lambda role: role.value)
def test_a_member_cannot_add_anybody_at_any_role(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session, granted: Role
) -> None:
    """A member is refused for every role they might try to grant, and writes nothing."""
    before = _count(db_session, WorkspaceMembership)
    response = add_member(
        workspace_client,
        two_tenants.a.member,
        two_tenants.a.workspace_id,
        email=two_tenants.b.member.email,
        role=granted,
    )
    assert response.status_code == 403
    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == before


@pytest.mark.parametrize("granted", [Role.ADMIN, Role.OWNER], ids=lambda role: role.value)
def test_an_admin_cannot_grant_admin_or_owner(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session, granted: Role
) -> None:
    """**The privilege-escalation test of this phase** (OWASP API5 / threat T5.2).

    An admin is *legitimately allowed to call this endpoint* - they pass the `MEMBER_ADD` check -
    so no check on the endpoint could catch this. What catches it is the second table,
    `ASSIGNABLE_ROLES`, consulted after the first.

    Why it matters concretely: an admin who can grant `admin` has a peer they did not have to
    convince anybody about, and an admin who can grant `owner` can create an account they control
    as owner and take the workspace. Both are one POST away without this check.

    The side effect is asserted too, because "403" and "no membership row" are different claims
    and only the second one means the escalation did not happen.
    """
    before = _count(db_session, WorkspaceMembership)
    outsider = make_actor(workspace_client, f"escalation-{granted.value}@example.com")

    response = add_member(
        workspace_client,
        two_tenants.a.admin,
        two_tenants.a.workspace_id,
        email=outsider.email,
        role=granted,
    )

    assert response.status_code == 403
    assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == before


def test_an_admin_can_grant_member(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """Non-vacuity for the test above: the admin is refused for `admin` and `owner` **because of
    the role being granted**, not because admins cannot add anybody.

    Without this, excluding `admin` from `MEMBER_ADD` entirely would pass the escalation tests -
    and would be a different, more restrictive product that nobody decided on.
    """
    newcomer = make_actor(workspace_client, "added-by-admin@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.admin,
        two_tenants.a.workspace_id,
        email=newcomer.email,
        role=Role.MEMBER,
    )
    assert response.status_code == 201, response.text
    assert response.json()["role"] == Role.MEMBER.value


def test_an_owner_can_grant_admin(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """The permitted half of the same comparison, so the deny cases are not passing because the
    endpoint refuses everybody."""
    newcomer = make_actor(workspace_client, "second-admin@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=newcomer.email,
        role=Role.ADMIN,
    )
    assert response.status_code == 201, response.text
    assert response.json()["role"] == Role.ADMIN.value


def test_the_escalation_attempt_is_logged_as_one(
    workspace_client: TestClient, two_tenants: TwoTenants, captured_logs: io.StringIO
) -> None:
    """An admin trying to create an admin is not a user bumping into a boundary.

    It is the shape of a privilege-escalation attempt and must be findable as one: a distinct
    message at WARNING, naming the actor, the workspace, the role they hold and the role they
    asked for. The response stays generic (D6 - the response is for the caller, the log is for
    us), so the log is the only place this distinction can live.
    """
    outsider = make_actor(workspace_client, "escalation-logged@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.admin,
        two_tenants.a.workspace_id,
        email=outsider.email,
        role=Role.OWNER,
    )
    assert response.status_code == 403

    denials = [e for e in events(captured_logs) if e.get("msg") == "role_assignment_denied"]
    assert len(denials) == 1, "the escalation attempt must be logged exactly once"
    denial = denials[0]
    assert denial["level"] == "WARNING"
    assert denial["actor_role"] == Role.ADMIN.value
    assert denial["requested_role"] == Role.OWNER.value
    assert denial["workspace_id"] == str(two_tenants.a.workspace_id)
    assert denial["user_id"] == str(two_tenants.a.admin.user_id)


# ========================================================== 3. property-level authorization


@pytest.mark.parametrize(
    "forbidden",
    [
        # The two the task names, and the shape of the API3 attack: ask to own what you create,
        # or to be created at a role you may not grant yourself.
        {"name": "Injected", "owner_id": str(uuid.UUID(int=1))},
        {"name": "Injected", "role": "owner"},
        # An id of the caller's choosing would let them probe which ids exist by watching for a
        # conflict.
        {"name": "Injected", "id": str(uuid.UUID(int=2))},
        # A timestamp of the caller's choosing would let them insert a workspace at an arbitrary
        # position in the keyset ordering - including before every existing page.
        {"name": "Injected", "created_at": "2000-01-01T00:00:00Z"},
        # The flag D2 exists to keep out of every input schema (T3.4).
        {"name": "Injected", "is_platform_admin": True},
        # Not a field of anything. Included because `extra="forbid"` must refuse what it does not
        # recognise, not just the fields somebody thought to fear.
        {"name": "Injected", "nonsense": "x"},
    ],
    ids=["owner_id", "role", "id", "created_at", "is_platform_admin", "nonsense"],
)
def test_a_forbidden_field_on_create_is_422_and_creates_no_workspace(
    workspace_client: TestClient,
    two_tenants: TwoTenants,
    db_session: Session,
    forbidden: dict,
) -> None:
    """422 **and** no row. Two claims, and only the second is about the database.

    Pydantic's default is to *drop* an unknown field, which is the dangerous option because it
    looks safe: the caller would get a 201, the field silently discarded, and would reasonably
    believe it had been honoured. Worse, the day somebody adds a `role` field to this model for
    an unrelated reason, every one of those old requests starts working.

    The side-effect half is what makes this a security test rather than a validation test. A
    handler that validated after writing would return 422 and have created the workspace.
    """
    before_workspaces = _count(db_session, Workspace)
    before_memberships = _count(db_session, WorkspaceMembership)

    response = workspace_client.post(
        WORKSPACES_PATH, json=forbidden, headers=two_tenants.a.owner.headers
    )

    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, Workspace) == before_workspaces
    assert _count(db_session, WorkspaceMembership) == before_memberships


@pytest.mark.parametrize(
    "forbidden",
    [
        {"email": "x@example.com", "role": "member", "user_id": str(uuid.UUID(int=3))},
        {"email": "x@example.com", "role": "member", "workspace_id": str(uuid.UUID(int=4))},
        {"email": "x@example.com", "role": "member", "is_platform_admin": True},
    ],
    ids=["user_id", "workspace_id", "is_platform_admin"],
)
def test_a_forbidden_field_on_member_add_is_422(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session, forbidden: dict
) -> None:
    """`workspace_id` is the interesting one: it is the T3.1 move, trying to redirect the write
    to another tenant through the body while the path says this one."""
    before = _count(db_session, WorkspaceMembership)
    response = workspace_client.post(
        f"{WORKSPACES_PATH}/{two_tenants.a.workspace_id}/members",
        json=forbidden,
        headers=two_tenants.a.owner.headers,
    )
    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == before


@pytest.mark.parametrize(
    "role_value", ["superuser", "Owner", "OWNER", "", "owner ", "admin,owner"]
)
def test_an_undeclared_role_value_is_refused_before_any_handler_runs(
    workspace_client: TestClient, two_tenants: TwoTenants, role_value: str
) -> None:
    """`role` is typed as the enum, so the framework refuses an undeclared value with a 422.

    `"Owner"` and `"owner "` are in the list on purpose: a case-insensitive or whitespace-tolerant
    comparison somewhere would make them work, and a role stored as `"Owner"` matches no
    permission set - so that member's access would silently break rather than loudly fail.
    """
    response = workspace_client.post(
        f"{WORKSPACES_PATH}/{two_tenants.a.workspace_id}/members",
        json={"email": "someone@example.com", "role": role_value},
        headers=two_tenants.a.owner.headers,
    )
    assert response.status_code == 422


def test_a_non_uuid_workspace_id_is_422(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """From the framework, before any handler code runs.

    Without the `uuid.UUID` type on the path parameter, `"not-a-uuid"` would reach the service and
    be handed to the driver as a string - producing a 500, which is both an availability bug and
    a response distinguishable from the 404 the endpoint is careful to make uniform.
    """
    for bad in ("not-a-uuid", "123", "00000000-0000-0000-0000-00000000000", "1 OR 1=1"):
        response = read_workspace(workspace_client, two_tenants.a.owner, bad)
        assert response.status_code == 422, f"{bad!r} returned {response.status_code}"


def test_a_path_traversal_attempt_reaches_no_workspace(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """``../../etc/passwd`` as a workspace id answers **404, not 422**, and that is correct.

    Worth its own test because the obvious expectation is wrong, and finding out why is the
    point: the client and the ASGI router normalise the path before matching, so the request never
    matches ``/api/v1/workspaces/{workspace_id}`` at all - there is no route, hence 404, and the
    UUID validator is never reached.

    So the assertion is the one that actually matters: whatever the status, nothing belonging to
    another tenant comes back. A test demanding 422 here would have been a test about path
    normalisation in the HTTP client, asserted against the wrong layer.
    """
    for bad in ("../../etc/passwd", "..%2f..%2fetc%2fpasswd"):
        response = read_workspace(workspace_client, two_tenants.a.owner, bad)
        assert response.status_code in {404, 422}, f"{bad!r} returned {response.status_code}"
        assert str(two_tenants.b.workspace_id) not in response.text


def test_a_traversal_that_normalises_to_the_list_endpoint_is_still_scoped_to_the_caller(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """``/workspaces/{id}/..`` normalises to ``/workspaces`` and answers **200** - correctly.

    Found by writing the test above with this case in it and watching it fail on a 200. The
    client collapses the ``..`` before the request is sent, so the server receives a plain
    ``GET /api/v1/workspaces`` and answers it: the list endpoint, which is a real endpoint the
    caller is entitled to. Nothing has been traversed and nothing has escaped.

    It is kept as its own test rather than deleted, because the interesting question is not the
    status code - it is whether a request that *arrives somewhere other than where it was aimed*
    is still scoped. It is, for a reason that has nothing to do with path handling: the list
    endpoint takes no identifier at all and its predicate is the caller's own id. A redirect,
    a rewrite or a proxy that landed a request on the wrong handler could not produce another
    tenant's data here, because no handler in this module can.
    """
    response = read_workspace(
        workspace_client, two_tenants.a.owner, f"{two_tenants.a.workspace_id}/.."
    )
    assert response.status_code == 200
    body = response.json()
    assert {workspace["id"] for workspace in body["workspaces"]} == {
        str(two_tenants.a.workspace_id)
    }
    assert str(two_tenants.b.workspace_id) not in response.text


def test_the_workspace_response_carries_exactly_the_allowed_fields(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """The response is an allow-list, asserted as an exact field set (OWASP API3 / T3.3).

    Exact equality, not "does not contain a secret". A deny-list of field names only refuses the
    fields somebody thought of, and the fields that leak are the ones nobody thought of - a
    member list and its email addresses, for instance, which a later phase might add to the model
    for an unrelated endpoint.
    """
    body = read_workspace(
        workspace_client, two_tenants.a.owner, two_tenants.a.workspace_id
    ).json()
    assert set(body) == {"id", "name", "created_at", "role"}

    page = list_workspaces(workspace_client, two_tenants.a.owner).json()
    assert set(page) == {"workspaces", "next_cursor"}
    assert set(page["workspaces"][0]) == {"id", "name", "created_at", "role"}


def test_the_membership_response_does_not_echo_the_email(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """Three fields, and the address is not one of them.

    The caller sent it, so echoing it tells them nothing - and a response model that carries
    another user's address is a model that will eventually be reused on an endpoint where the
    reader did not supply it.
    """
    newcomer = make_actor(workspace_client, "no-echo@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=newcomer.email,
        role=Role.MEMBER,
    )
    assert response.status_code == 201
    assert set(response.json()) == {"id", "user_id", "role"}
    assert newcomer.email not in response.text


# ============================================================================ 4. conflicts


def test_adding_an_existing_member_returns_409_and_creates_no_second_row(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """Decided by the unique index, not by a pre-check.

    A duplicate membership is not cosmetic: two rows for one user in one workspace means every
    authorization decision depends on which row the query returns first, so a future demotion
    would leave the old role in place and intermittently effective - a privilege bug that
    reproduces only under the right row order.
    """
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=two_tenants.a.member.email,
        role=Role.MEMBER,
    )
    assert response.status_code == 409
    assert response.json()["detail"] == MEMBER_ALREADY_EXISTS_DETAIL

    db_session.expire_all()
    rows = db_session.scalar(
        select(func.count())
        .select_from(WorkspaceMembership)
        .where(WorkspaceMembership.workspace_id == two_tenants.a.workspace_id)
    )
    assert rows == 3


def test_adding_an_existing_member_at_a_different_role_is_still_a_conflict(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """A 409 and **not** a promotion. This endpoint adds; it does not change roles.

    If a repeat add silently updated the role, `POST .../members` would be an undocumented
    role-change endpoint - one with none of the checks Phase 3c will put on the real one, and
    reachable by an admin who may not grant `admin`. Asserted on the stored role, because a 409
    would also be returned by a handler that updated and then failed.
    """
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=two_tenants.a.member.email,
        role=Role.ADMIN,
    )
    assert response.status_code == 409

    db_session.expire_all()
    stored = db_session.scalar(
        select(WorkspaceMembership.role).where(
            WorkspaceMembership.user_id == two_tenants.a.member.user_id,
            WorkspaceMembership.workspace_id == two_tenants.a.workspace_id,
        )
    )
    assert stored == Role.MEMBER.value, "a duplicate add must not promote anybody"


def test_an_unregistered_email_is_404_for_a_permitted_caller(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """Accepted risk **R9**, asserted so the disclosure is a recorded behaviour and not a
    surprise.

    This is a real leak: an owner or admin learns whether an address has an account here. It is
    accepted because the alternatives are worse - answering 201 regardless tells the caller they
    added somebody who will never arrive, and the right fix (an invitation by email) needs a
    channel this project does not have. What bounds it is that the caller must already be an
    owner or admin of this workspace, and the per-caller rate limit below.
    """
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email="not-registered-anywhere@example.com",
        role=Role.MEMBER,
    )
    assert response.status_code == 404
    assert response.json()["detail"] == INVITED_USER_NOT_FOUND_DETAIL


# ======================================================================= 5. structural controls


def _published_operations(app: FastAPI) -> list[tuple[str, str]]:
    """Every (METHOD, path) operation the application exposes, from ``app.openapi()``.

    **Why the OpenAPI schema and not ``app.routes``.** The first version of this test walked
    ``app.routes`` looking for ``fastapi.routing.APIRoute`` instances. On FastAPI 0.165 it found
    **none**: ``include_router`` no longer copies routes onto the parent, it installs a lazy
    ``_IncludedRouter`` placeholder, and the real routes live behind private attributes
    (``effective_route_contexts``) resolved on demand.

    So the test enumerated an empty list, found no unprotected routes, and **passed vacuously** -
    a route-inventory test that inventoried nothing, which is worse than no test because it
    reports a control that is not there. It was caught only because a second test asserted the
    public allowlist was not stale, and that one failed with all five entries "missing".

    The lesson shapes this helper: an inventory must come from an interface that is **published
    rather than internal**, and it must not be able to come back empty without a test noticing.
    ``app.openapi()`` is FastAPI's public, documented surface, and it is additionally the right
    thing conceptually - it is the list of operations this API *claims to offer*, which is
    exactly the inventory OWASP **API9 (Improper Inventory Management)** is about.
    """
    schema = app.openapi()
    return sorted(
        (method.upper(), path)
        for path, operations in schema["paths"].items()
        for method in operations
        if method.lower() in {"get", "post", "put", "patch", "delete"}
    )


#: Operations that are public **by design**, each with the reason it must be.
#:
#: An allowlist rather than a pattern, so a new public route has to be added here deliberately by
#: somebody writing down why. The exemption list is as load-bearing as the check: "public" has to
#: be a decision with a reason attached, never an oversight that looks identical to one.
PUBLIC_OPERATIONS: dict[tuple[str, str], str] = {
    ("GET", "/api/v1/health"): "liveness; must answer before anything is configured",
    ("GET", "/api/v1/health/ready"): "readiness; polled by an orchestrator with no credential",
    ("POST", "/api/v1/auth/register"): "creating the first credential cannot require one",
    ("POST", "/api/v1/auth/login"): "exchanging a password for a token is the entry point",
    ("POST", "/api/v1/auth/refresh"): (
        "the refresh token IS the credential, and it travels in the body rather than in an "
        "Authorization header, so this route has no bearer dependency by design"
    ),
}

#: A floor on the inventory, which is the guard against the vacuity described above. It does not
#: track the route count exactly - that would be a second hand-written list to maintain - it only
#: has to be high enough that an enumeration which silently returns nothing fails here instead of
#: passing everything.
MINIMUM_EXPECTED_OPERATIONS = 11


def _unauthenticated_probe(client: TestClient, method: str, path: str):
    """Call one operation with no credential at all.

    Path parameters are filled with a random UUID: every path parameter in this API is a UUID, so
    a placeholder that was not one would be refused at validation and the probe would measure the
    wrong thing. A body is sent for every method that can carry one, deliberately an **empty**
    object - if authentication were checked after validation this would come back 422, and the
    assertion would catch it.
    """
    concrete = re.sub(r"\{[^}]+\}", lambda _: str(uuid.uuid4()), path)
    kwargs = {"json": {}} if method in {"POST", "PUT", "PATCH"} else {}
    return client.request(method, concrete, **kwargs)


def _unprotected_operations(client: TestClient, app: FastAPI) -> list[str]:
    """Every published operation that answers something other than 401 and is not allow-listed.

    Extracted from the inventory test so that the non-vacuity test below can run **this** probe
    rather than a copy of it: a non-vacuity test with its own implementation proves that the copy
    works, which is the one thing nobody needed to know.
    """
    unprotected: list[str] = []
    for method, path in _published_operations(app):
        if (method, path) in PUBLIC_OPERATIONS:
            continue
        response = _unauthenticated_probe(client, method, path)
        if response.status_code != 401:
            unprotected.append(f"{method} {path} -> {response.status_code}")
    return unprotected


def test_the_route_inventory_is_not_empty(app: FastAPI) -> None:
    """The guard that stops every test below from passing vacuously.

    Its own test rather than an assertion inside the inventory test, because when the enumeration
    breaks this is the failure that explains why: "the inventory is empty" is a different finding
    from "a route is unprotected", and conflating them is what let the first version of this file
    report a control it did not have.
    """
    operations = _published_operations(app)
    assert len(operations) >= MINIMUM_EXPECTED_OPERATIONS, (
        f"only {len(operations)} operations were discovered, which means the enumeration is "
        f"broken rather than that the API shrank: {operations}"
    )


def test_every_published_operation_requires_authentication_or_is_explicitly_public(
    workspace_client: TestClient, app: FastAPI
) -> None:
    """The route-inventory test. **The control that keeps working as the API grows.**

    Every behavioural test in this file checks a route somebody remembered to write a test for.
    This one enumerates the operations from the application itself and requires each to be either
    refused without a credential (401) or listed in ``PUBLIC_OPERATIONS`` with a reason.

    Why mechanically: OWASP API5 is a bug of omission, and the phase that adds eleven endpoints at
    once is the phase in which one of them is public by accident. No amount of care prevents
    that; an inventory does.

    **Behavioural, not declarative.** An earlier version inspected each route's dependency tree
    for ``get_current_user``. Asserting the refusal is strictly stronger - a declared dependency
    that returned ``None`` instead of raising would satisfy a declaration check and leave the
    endpoint open - and it is what survives a framework change, which the declarative version did
    not.
    """
    unprotected = _unprotected_operations(workspace_client, app)

    assert unprotected == [], (
        "these operations answered something other than 401 without a credential, and are not "
        f"in PUBLIC_OPERATIONS with a reason: {unprotected}"
    )


def test_the_inventory_reports_a_route_that_ships_without_authentication(
    app_factory: Callable[..., FastAPI],
) -> None:
    """**Non-vacuity for the inventory itself: the mistake is made, and must be caught.**

    The three tests around this one guard the inventory from different sides - the floor on the
    operation count catches an enumeration that returns nothing, and the two allowlist tests
    catch an exemption list that is all-broken or stale. None of them performs *the actual
    mistake*: shipping a route that needs no credential and is in no allowlist. This one does.

    It runs the **same** ``_unprotected_operations`` the real test asserts is empty, rather than
    a re-implementation. A non-vacuity test with its own copy of the probe proves only that the
    copy works - and the copy is the one thing that cannot have drifted in the version that
    matters. Same reasoning as
    ``test_admin_surface.py::test_the_inventory_fails_for_an_unguarded_admin_route``.

    The route is added to a throwaway application from the factory, so the real router is never
    touched: it exists only for the lifetime of this test's application object.
    """
    application = app_factory(**GENEROUS_AUTH_LIMITS)
    forgotten = APIRouter(prefix=API_V1_PREFIX, tags=["workspaces"])

    @forgotten.get("/widgets", summary="a route that forgot to require a credential")
    def forgot_the_credential() -> dict[str, str]:
        return {"leaked": "whatever this endpoint would have returned"}

    application.include_router(forgotten)
    # FastAPI caches the schema once generated, so it must be cleared for the route to appear in
    # the inventory - which reads `app.openapi()` rather than `app.routes` (see
    # `_published_operations` for why).
    application.openapi_schema = None

    with TestClient(application) as client:
        assert ("GET", f"{API_V1_PREFIX}/widgets") in _published_operations(application), (
            "the unauthenticated route was not discovered, so this test demonstrates nothing"
        )
        reported = _unprotected_operations(client, application)

    assert reported == [f"GET {API_V1_PREFIX}/widgets -> 200"], (
        "the inventory did not report a route that ships without authentication, so it is not "
        f"checking what it claims to check. It reported: {reported}"
    )


def test_the_public_operations_are_genuinely_reachable_without_a_credential(
    workspace_client: TestClient, app: FastAPI
) -> None:
    """Non-vacuity for the allowlist, from the other side.

    Without this, the test above would pass if **every** operation answered 401 - including the
    ones that must not, such as login. An exemption list whose entries are all secretly broken
    looks exactly like an exemption list that is working.

    A public operation must answer *something other than 401*. Not 200: an empty body on login is
    legitimately a 422 and readiness can legitimately fail. The claim is only that authentication
    is not what stopped it.
    """
    for method, path in PUBLIC_OPERATIONS:
        response = _unauthenticated_probe(workspace_client, method, path)
        assert response.status_code != 401, (
            f"{method} {path} is listed as public but demands a credential"
        )


def test_the_public_operation_allowlist_has_no_stale_entries(app: FastAPI) -> None:
    """Every exemption must name an operation that exists.

    A stale entry is not harmless: ``("GET", "/api/v1/workspaces")`` left behind after a rename
    would exempt nothing today and silently exempt the real thing the day a route reappears at
    that path.

    This is also the test that **caught the vacuity** described in ``_published_operations``: when
    the enumeration returned nothing, this failed with all five entries reported missing while the
    inventory test above passed.
    """
    published = set(_published_operations(app))
    stale = sorted(key for key in PUBLIC_OPERATIONS if key not in published)
    assert stale == [], f"PUBLIC_OPERATIONS names operations that do not exist: {stale}"


def test_no_route_is_hidden_from_the_published_schema() -> None:
    """The one gap in enumerating from OpenAPI, closed mechanically.

    ``app.openapi()`` lists only operations with ``include_in_schema=True``. A route declared with
    ``include_in_schema=False`` would be live, serving requests, and **invisible to the inventory
    test above** - which is precisely the OWASP **API9** failure: an endpoint that exists and is
    on nobody's list.

    There is no public API for "routes excluded from the schema", so this asserts the simpler
    property that makes the gap unreachable: no route module uses the flag. If a future phase
    genuinely needs a hidden route, this test is where the argument has to be made.
    """
    import app.api.v1.auth as auth_module
    import app.api.v1.health as health_module
    import app.api.v1.users as users_module
    import app.api.v1.workspaces as workspaces_module

    offenders = [
        module.__name__
        for module in (workspaces_module, users_module, auth_module, health_module)
        if "include_in_schema" in inspect.getsource(module)
    ]
    assert offenders == [], (
        f"a route hidden from the schema is invisible to the route inventory (API9): {offenders}"
    )


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", WORKSPACES_PATH),
        ("GET", WORKSPACES_PATH),
        ("GET", f"{WORKSPACES_PATH}/{uuid.uuid4()}"),
        ("POST", f"{WORKSPACES_PATH}/{uuid.uuid4()}/members"),
    ],
)
def test_every_workspace_route_answers_401_without_a_token(
    workspace_client: TestClient, method: str, path: str
) -> None:
    """This phase's four routes, named explicitly as well as inventoried.

    Redundant with the inventory test on purpose. The inventory is generic and could break again
    in a framework upgrade; these four name the paths literally, so a regression on *this phase's*
    endpoints fails with the endpoint in the summary line even if the generic machinery is broken.

    The body sent is valid for one POST route and invalid for the other, and both must still be
    401 - so authentication is proved to come before validation. That matters: otherwise an
    unauthenticated caller could use the difference between 401 and 422 to learn their body was
    well-formed, and on the members route the body contains an email address.
    """
    response = workspace_client.request(method, path, json={"name": "x"})
    assert response.status_code == 401


def test_routes_do_not_query_workspace_tables_directly() -> None:
    """No route module may touch `workspaces` or `workspace_memberships`.

    The structural control behind the whole phase. OWASP API1 is a handler that loads an object
    by its path id and forgets to ask whose it is; the way to be certain no handler does that is
    for no handler to be able to load one at all. Every route goes through
    `authorization_service`, where the scoping predicate lives in a single query.

    Read from the source rather than enforced by convention, because a convention is what gets
    forgotten in the phase that adds eleven endpoints - and a reviewer cannot grep for a rule
    they have not been told about.

    The check is deliberately crude (names of models and tables, in any route module) and
    therefore catches more than it needs to - a route that mentioned `Workspace` in a type
    annotation would fail. That is the right direction for a tripwire: a false positive is a
    sentence of explanation, a false negative is a BOLA.
    """
    import app.api.v1.auth as auth_module
    import app.api.v1.health as health_module
    import app.api.v1.users as users_module
    import app.api.v1.workspaces as workspaces_module

    forbidden = ("WorkspaceMembership", "workspace_memberships", "select(Workspace")
    offenders: list[str] = []
    for module in (workspaces_module, users_module, auth_module, health_module):
        source = inspect.getsource(module)
        for line_number, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            # Comments and docstring prose discuss these names on purpose; the rule is about code.
            if stripped.startswith("#") or stripped.startswith("`"):
                continue
            for name in forbidden:
                if name in line and "`" not in line:
                    offenders.append(f"{module.__name__}:{line_number}: {stripped}")

    assert offenders == [], (
        "route modules must reach workspaces only through authorization_service: "
        f"{offenders}"
    )


def test_the_role_check_constraint_matches_the_role_enum() -> None:
    """The model's `ROLE_VALUES` and migration 0009's are two lists of the same thing.

    A migration may not import application code, so the role vocabulary is necessarily written
    twice. This is the test that makes that duplication safe: a fourth role added to the enum
    without a migration would be storable in Python and refused by the database, which is a
    failure at the first write rather than at review time.
    """
    assert set(ROLE_VALUES) == {role.value for role in Role}

    assert set(_migration_module().ROLE_VALUES) == {role.value for role in Role}, (
        "migration 0009's role list no longer matches the Role enum"
    )


def _migration_module():
    """Load migration 0009 by path, since `alembic/versions` is not an importable package."""
    import importlib.util
    import pathlib

    path = pathlib.Path("alembic/versions/0009_workspaces_and_memberships.py")
    spec = importlib.util.spec_from_file_location("migration_0009", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ============================================================================= 6. audit events


def test_creating_a_workspace_writes_one_audit_event_with_the_workspace_id(
    workspace_client: TestClient, db_session: Session
) -> None:
    """The event, its workspace_id, and that it shares the creation's transaction."""
    creator = make_actor(workspace_client, "audited-creator@example.com")
    workspace_id = create_workspace(workspace_client, creator, "Audited")

    db_session.expire_all()
    rows = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == AuditEventType.WORKSPACE_CREATED,
                AuditEvent.actor_user_id == creator.user_id,
            )
        )
    )
    assert len(rows) == 1
    event = rows[0]
    assert event.workspace_id == workspace_id
    assert event.resource_type == "workspace"
    assert event.resource_id == workspace_id
    # The name is deliberately NOT recorded: it is user-supplied text that can be changed later,
    # and a frozen copy in an append-only table would be a second place a workspace's name lives.
    assert event.event_metadata == {}


def test_adding_a_member_writes_one_audit_event_naming_the_role_but_not_the_email(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """`role` is what makes the escalation question answerable afterwards; the address is not
    stored at all.

    A trail of `member_added` events with `role=admin` is what an investigation reads to find out
    when a workspace acquired administrators. The invited person's email stays out because it is
    somebody else's identifier, it is the *input* to the endpoint (so it is the value sitting in
    scope at the call site, which is exactly what gets added by somebody being helpful), and
    `audit_events` has no deletion path at all (R6).
    """
    newcomer = make_actor(workspace_client, "audited-member@example.com")
    response = add_member(
        workspace_client,
        two_tenants.a.owner,
        two_tenants.a.workspace_id,
        email=newcomer.email,
        role=Role.ADMIN,
    )
    assert response.status_code == 201

    db_session.expire_all()
    rows = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == AuditEventType.MEMBER_ADDED,
                AuditEvent.resource_id == uuid.UUID(response.json()["id"]),
            )
        )
    )
    assert len(rows) == 1
    event = rows[0]
    assert event.workspace_id == two_tenants.a.workspace_id
    assert event.actor_user_id == two_tenants.a.owner.user_id
    assert event.event_metadata == {
        "member_user_id": str(newcomer.user_id),
        "role": Role.ADMIN.value,
    }
    assert newcomer.email not in str(event.event_metadata)


def test_a_refused_member_add_writes_no_audit_event(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """The audit row and the action share a transaction, so a refusal records nothing.

    Asserted because the opposite design - writing an event for the attempt - is defensible and
    is NOT what this project does: `audit_events` is append-only with no retention policy (R6)
    and an attacker-driven write amplifier on it is the denial-of-service
    `audit_service`'s docstring refuses elsewhere. The attempt is in the LOG, at WARNING, which
    is where volume is survivable. Logs are for us, audit rows are for the account holder.
    """
    outsider = make_actor(workspace_client, "refused-add@example.com")
    # Counted AFTER the actor exists, because `make_actor` both registers and logs in and both
    # are audited (`user_registered`, `login_succeeded`). The baseline has to be taken where the
    # measurement starts, or this becomes a test about how many events registration happens to
    # write - which is what the first version accidentally asserted, and it was wrong by one.
    before = _count(db_session, AuditEvent)

    response = add_member(
        workspace_client,
        two_tenants.a.admin,
        two_tenants.a.workspace_id,
        email=outsider.email,
        role=Role.OWNER,
    )
    assert response.status_code == 403

    db_session.expire_all()
    assert _count(db_session, AuditEvent) == before


def test_every_audit_workspace_id_refers_to_a_real_workspace(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """The replacement for the foreign key this schema deliberately does not have.

    `audit_events.workspace_id` has no FK, because every referential action either destroys
    evidence or breaks workspace deletion outright - the reasoning is in migration 0009 and in
    `app/models/audit.py`. The cost is that nothing in the database stops a garbage value, so
    this asserts the property the FK would have given: every workspace_id written by the
    application resolves to a workspace that exists.

    **CORRECTED IN PHASE 3c-1 (2026-12-07).** This test used to scan the *whole table* and its
    docstring said: *"Inside this test's transaction no workspace has been deleted, so every row
    must resolve."* That reasoning was wrong in a way nothing could reveal until this phase: the
    scan covered rows **committed by earlier sessions**, not only this transaction's, and it was
    true only because nothing in the system had ever been able to delete a committed workspace.
    3c-1 added `DELETE /api/v1/workspaces/{id}`, and from that moment an orphaned
    `workspace_id` is the **designed** outcome of an ordinary, authorised action - so the
    whole-table version of this test would go red for every real deletion and for every
    `writes_committed` test that performs one. (It went red first for a privilege probe that left
    one such row behind; see `docs/DEVELOPMENT_LOG.md` 2026-12-07.)

    So the scan is now **scoped to the rows this test's own fixture wrote**, by actor. That is a
    narrower claim, stated plainly: *every workspace_id the application writes names a workspace
    that exists at the time of writing.* It is still the property the foreign key would have
    given, and it is still non-vacuous - `two_tenants` produces `workspace_created` and
    `member_added` rows for six actors, and the assertion below fails if there are none.

    The complementary half - that an audit row **survives** the workspace it names - is the point
    of the no-FK decision and is asserted directly in
    `test_membership_actions.py::test_a_deletion_leaves_the_audit_trail_behind`.
    """
    db_session.expire_all()
    fixture_actors = [
        actor.user_id
        for tenant in (two_tenants.a, two_tenants.b)
        for actor in tenant.actors
    ]
    rows = list(
        db_session.scalars(
            select(AuditEvent.workspace_id).where(
                AuditEvent.actor_user_id.in_(fixture_actors),
                AuditEvent.workspace_id.isnot(None),
            )
        )
    )
    assert rows, (
        "the fixture wrote no workspace-scoped audit events, so this test would pass "
        "vacuously - the enumeration is broken rather than the property holding"
    )
    live = set(db_session.scalars(select(Workspace.id)))
    orphans = sorted({str(workspace_id) for workspace_id in rows if workspace_id not in live})
    assert orphans == [], f"audit rows name workspaces that do not exist: {orphans}"


def test_authentication_events_still_carry_no_workspace_id(
    workspace_client: TestClient, db_session: Session
) -> None:
    """Non-vacuity for the test above, and a real property: a login is not scoped to a tenant.

    Without this, a `record_event` that stamped some default workspace id onto every event would
    pass the orphan test (the id would resolve) while making `workspace_id` meaningless - a
    column whose NULLs no longer distinguish anything.
    """
    actor = make_actor(workspace_client, "no-workspace-events@example.com")
    db_session.expire_all()
    rows = list(
        db_session.scalars(
            select(AuditEvent.workspace_id).where(
                AuditEvent.actor_user_id == actor.user_id,
                AuditEvent.event_type.in_(
                    (AuditEventType.USER_REGISTERED, AuditEventType.LOGIN_SUCCEEDED)
                ),
            )
        )
    )
    assert rows, "the test would pass vacuously with no authentication events"
    assert all(workspace_id is None for workspace_id in rows)


# ================================================================== 7. the per-caller rate limit


def test_the_member_add_endpoint_is_limited_per_caller_not_per_ip(
    app_factory, db_session: Session
) -> None:
    """The bound on accepted risk **R9**, and that it is keyed on the account.

    Two assertions in one test because they are one claim:

    1. A caller who exhausts the limit gets 429 - so the address-existence oracle is bounded.
    2. **A different caller from the same address is unaffected** - so the key really is the
       user and not the IP. A limiter keyed on IP would fail this half, and would also be no
       bound at all against an attacker who can change address, which is the whole reason this
       endpoint uses the third dimension.

    The limit comes from `Settings`, not from a constructed `Rule`, so this proves the
    *configured* number is the one enforced.
    """
    limit = 2
    application = app_factory(
        member_add_rate_limit_per_user=limit,
        member_add_rate_limit_per_user_window_seconds=3_600,
        register_rate_limit_per_ip=100,
        login_rate_limit_per_ip=100,
    )
    with TestClient(application) as client:
        first = make_actor(client, "limited-owner@example.com")
        second = make_actor(client, "unlimited-owner@example.com")
        workspace_one = create_workspace(client, first, "One")
        workspace_two = create_workspace(client, second, "Two")

        # Spend the first caller's allowance on addresses that do not exist: a 404 counts, which
        # is the point - `hit()` rather than check-then-record, because the oracle is learned
        # just as well from a success as from a miss.
        for index in range(limit):
            response = add_member(
                client,
                first,
                workspace_one,
                email=f"probe{index}@example.com",
                role=Role.MEMBER,
            )
            assert response.status_code == 404, response.text

        refused = add_member(
            client, first, workspace_one, email="probe-over@example.com", role=Role.MEMBER
        )
        assert refused.status_code == 429
        assert "Retry-After" in refused.headers

        # Same source address, different account: unaffected.
        allowed = add_member(
            client, second, workspace_two, email="probe-other@example.com", role=Role.MEMBER
        )
        assert allowed.status_code == 404, (
            "the limit must be keyed on the caller, not on the source address"
        )


# ============================================================ what this file does NOT establish
#
# Written down rather than left to be assumed, because the DoD says a report must state what was
# not checked.
#
# - **Owner invariants are NOT enforced.** Nothing stops a workspace having two owners: an owner
#   may grant `owner` (the matrix says so), and there is no "exactly one owner" constraint and no
#   transfer-of-ownership endpoint. Phase 3c. Asserting it here would be asserting a control that
#   does not exist.
# - **Role changes and member removal are NOT tested**, because there are no endpoints for them -
#   and the runtime role holds no UPDATE or DELETE on `workspace_memberships`, so they are not
#   reachable even by a compromised process.
# - **Notes are NOT in this phase** (3b), so no note-level BOLA is covered. The `two_tenants`
#   fixture exists in the shape it does so 3b inherits the tenants rather than inventing them.
# - **Concurrency is NOT tested here.** Two simultaneous adds of the same user race on
#   `uq_workspace_memberships_user_workspace`, and the argument that the unique index is the only
#   atomic arbiter is the same one `test_register_concurrency.py` demonstrates for `users`. It is
#   reasoned, not demonstrated, for memberships.
# - **The matrix is small** - two actions - so "exhaustive" means exhaustive over a small set.
#   The property that makes it worth having is that it grows by itself.
