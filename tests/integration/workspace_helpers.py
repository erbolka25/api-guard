"""Constants and helpers for the workspace/authorization tests.

A plain module, not a conftest, for the reason `auth_helpers.py` records: pytest collects
*fixtures* from conftest files, and importing a fixture by name across test modules looks like it
works and then fails lint as a redefinition. So: fixtures in `conftest.py`, helpers here.

This module exists mainly so that Phase 3b (notes) and 3c (role changes, removal) inherit the
`two_tenants` vocabulary instead of each inventing their own two-workspace setup. Two files that
each build their own idea of "workspace A and workspace B" would eventually disagree about which
users are in which, and a cross-tenant test is only meaningful if you are certain the tenants are
really separate.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi.testclient import TestClient

from app.core.permissions import Role

WORKSPACES_PATH = "/api/v1/workspaces"

#: Response bodies, as constants, so a test asserts against the same string the route sends and
#: a reworded message is a failing test rather than a test that silently stops checking anything.
WORKSPACE_NOT_FOUND_DETAIL = "Workspace not found"
PERMISSION_DENIED_DETAIL = "Insufficient permissions for this workspace"
INVITED_USER_NOT_FOUND_DETAIL = "No registered user with that email address"
MEMBER_ALREADY_EXISTS_DETAIL = "That user is already a member of this workspace"

PASSWORD = "correct horse battery staple"

#: Registration is limited to 5 per IP per hour by default, and `two_tenants` registers six
#: users from one address. So the fixture's app raises the *auth* limits - and only those.
#:
#: The limiter stays **enabled**, deliberately. Turning it off would be one override instead of
#: four, and it would mean every test built on this fixture runs against an application shaped
#: differently from production in a way that is easy to forget. The member-add limit is left at
#: its configured default, because the fixture makes four member additions spread across two
#: workspaces and two actors - well inside 20/hour - so the rule that matters most here is the
#: one *not* raised.
GENEROUS_AUTH_LIMITS: dict[str, int] = {
    "register_rate_limit_per_ip": 100,
    "register_rate_limit_per_ip_window_seconds": 3_600,
    "login_rate_limit_per_ip": 100,
    "login_rate_limit_per_ip_window_seconds": 3_600,
}


@dataclass(frozen=True)
class Actor:
    """One registered user, with a live access token and the headers to use it."""

    user_id: uuid.UUID
    email: str
    access_token: str

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}


@dataclass(frozen=True)
class Tenant:
    """One workspace and the three members that cover every role in it."""

    workspace_id: uuid.UUID
    #: The workspace's name, carried on the fixture rather than reconstructed by each test.
    #:
    #: Added in 3c-1 because `DELETE /workspaces/{id}` requires the name as a confirmation
    #: (OWASP API6), so a test that wants to delete a tenant needs it. Carrying it is better than
    #: letting each test rebuild `f"Workspace {prefix.upper()}"`: a second copy of the naming
    #: scheme would make renaming the fixture a change that breaks tests in a way that looks like
    #: the confirmation control failing, which is the most confusing failure available here.
    name: str
    owner: Actor
    admin: Actor
    member: Actor

    def actor_for(self, role: Role) -> Actor:
        """The member of this tenant holding ``role``.

        Lets a test be parametrised over `Role` and ask the fixture for the matching caller,
        which is what makes the exhaustive role x action matrix test a loop over the enum rather
        than three near-identical blocks.
        """
        return {Role.OWNER: self.owner, Role.ADMIN: self.admin, Role.MEMBER: self.member}[role]

    @property
    def actors(self) -> tuple[Actor, ...]:
        return (self.owner, self.admin, self.member)


@dataclass(frozen=True)
class TwoTenants:
    """Two fully populated, completely disjoint workspaces.

    Disjoint is the property the cross-tenant tests rest on: **no user is a member of both**, so
    any access by one tenant's user to the other's workspace is unambiguously a cross-tenant
    access rather than a legitimate one that happens to look like it.

    Both tenants have all three roles rather than, say, B having only an owner. Symmetry costs
    one extra registration and buys the ability to assert the *same* matrix from both sides -
    which is what catches a scoping bug that happens to be correct in one direction. It is also
    what 3b needs: a note test has to ask whether B's admin can reach A's notes, and B's admin
    has to exist for that question to be asked.
    """

    a: Tenant
    b: Tenant


def register(client: TestClient, email: str) -> uuid.UUID:
    response = client.post(
        "/api/v1/auth/register", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 201, response.text
    return uuid.UUID(response.json()["id"])


def login(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    token: str = response.json()["access_token"]
    return token


def make_actor(client: TestClient, email: str) -> Actor:
    """Register **through the API** and log in, rather than inserting a row.

    Going through `POST /auth/register` means the stored hash is whatever registration really
    produces and the user is in whatever state the real code leaves them in. A fixture that
    inserted a hand-made row could pass while the two halves of the system disagreed - the same
    argument the `user` fixture in conftest.py already makes.
    """
    user_id = register(client, email)
    return Actor(user_id=user_id, email=email, access_token=login(client, email))


def create_workspace(client: TestClient, actor: Actor, name: str) -> uuid.UUID:
    response = client.post(WORKSPACES_PATH, json={"name": name}, headers=actor.headers)
    assert response.status_code == 201, response.text
    return uuid.UUID(response.json()["id"])


def add_member(
    client: TestClient,
    actor: Actor,
    workspace_id: uuid.UUID,
    *,
    email: str,
    role: Role,
    **kwargs: object,
):
    """POST a membership. Returns the response; the caller asserts the status.

    Not asserting 201 here on purpose: most of the tests using this helper are about the
    *refusal*, and a helper that asserted success would be unusable for exactly the cases that
    matter.
    """
    headers = {**actor.headers, **(kwargs.pop("headers", None) or {})}
    return client.post(
        f"{WORKSPACES_PATH}/{workspace_id}/members",
        json={"email": email, "role": role.value},
        headers=headers,
        **kwargs,
    )


def read_workspace(client: TestClient, actor: Actor, workspace_id: uuid.UUID | str, **kwargs):
    """GET one workspace. Extra ``headers`` are MERGED with the actor's, not passed alongside.

    Passing them alongside is a ``TypeError`` ("got multiple values for keyword argument
    'headers'") rather than a silent override, which is how this was found - the byte-identity
    test needs to add a shared ``X-Request-ID`` to a request that already carries an
    ``Authorization`` header.
    """
    headers = {**actor.headers, **(kwargs.pop("headers", None) or {})}
    return client.get(f"{WORKSPACES_PATH}/{workspace_id}", headers=headers, **kwargs)


def list_workspaces(client: TestClient, actor: Actor, **params: object):
    return client.get(WORKSPACES_PATH, headers=actor.headers, params=params)


def build_tenant(client: TestClient, prefix: str) -> Tenant:
    """One workspace with an owner, an admin and a member - built through the real endpoints.

    Every step is an HTTP request: the owner registers, creates the workspace (becoming its
    owner by construction), and then *uses the member-add endpoint* to promote the other two.
    Nothing is inserted directly.

    That matters more than it looks. A fixture that INSERTed membership rows would build its
    tenants through a path no user can take, so the arrangement could succeed in states the API
    cannot produce - a workspace with two owners, a member with an undeclared role - and the
    tests would then assert behaviour on data that cannot exist. Here the fixture is itself a
    test of the happy path: if `owner adds admin` ever broke, every test using this fixture
    fails at setup with the real status code in the message.
    """
    owner = make_actor(client, f"{prefix}-owner@example.com")
    name = f"Workspace {prefix.upper()}"
    workspace_id = create_workspace(client, owner, name)

    admin = make_actor(client, f"{prefix}-admin@example.com")
    response = add_member(client, owner, workspace_id, email=admin.email, role=Role.ADMIN)
    assert response.status_code == 201, response.text

    member = make_actor(client, f"{prefix}-member@example.com")
    response = add_member(client, owner, workspace_id, email=member.email, role=Role.MEMBER)
    assert response.status_code == 201, response.text

    return Tenant(
        workspace_id=workspace_id, name=name, owner=owner, admin=admin, member=member
    )


# ------------------------------------------------------------------ the destructive three (3c-1)
#
# None of these asserts a status code, for the reason `add_member` already records: most of the
# tests using them are about the *refusal*, and a helper that asserted success would be unusable
# for exactly the cases that matter.

#: Response bodies for the 3c-1 refusals, as constants, so a test asserts against the same string
#: the route sends.
MEMBER_NOT_FOUND_DETAIL = "Member not found"
LAST_OWNER_DETAIL = "A workspace must always have at least one owner"
NAME_MISMATCH_DETAIL = "The confirmation does not match this workspace's name"


def change_member_role(
    client: TestClient,
    actor: Actor,
    workspace_id: uuid.UUID,
    target_user_id: uuid.UUID,
    *,
    role: Role | str,
    **kwargs: object,
):
    """PATCH a member's role. ``role`` accepts a raw string so a test can send an invalid one."""
    headers = {**actor.headers, **(kwargs.pop("headers", None) or {})}
    body = kwargs.pop("json", None)
    if body is None:
        body = {"role": role.value if isinstance(role, Role) else role}
    return client.patch(
        f"{WORKSPACES_PATH}/{workspace_id}/members/{target_user_id}",
        json=body,
        headers=headers,
        **kwargs,
    )


def remove_member(
    client: TestClient,
    actor: Actor,
    workspace_id: uuid.UUID,
    target_user_id: uuid.UUID,
    **kwargs: object,
):
    """DELETE a membership. The target may be the actor themselves - that is "leave"."""
    headers = {**actor.headers, **(kwargs.pop("headers", None) or {})}
    return client.delete(
        f"{WORKSPACES_PATH}/{workspace_id}/members/{target_user_id}",
        headers=headers,
        **kwargs,
    )


def delete_workspace(
    client: TestClient,
    actor: Actor,
    workspace_id: uuid.UUID | str,
    *,
    confirm_name: str,
    **kwargs: object,
):
    """DELETE a workspace with its name as the confirmation.

    Sent through ``client.request("DELETE", ...)`` rather than ``client.delete(...)``, because
    httpx's ``delete`` convenience method takes no ``json`` argument at all - a DELETE with a body
    is unusual enough that the library makes you say so explicitly. Worth a note rather than a
    silent workaround: that friction in a mainstream HTTP client is the same friction the
    endpoint's own docstring records as the cost of putting the confirmation in a DELETE body
    rather than inventing a POST.
    """
    headers = {**actor.headers, **(kwargs.pop("headers", None) or {})}
    body = kwargs.pop("json", None)
    if body is None:
        body = {"confirm_name": confirm_name}
    return client.request(
        "DELETE",
        f"{WORKSPACES_PATH}/{workspace_id}",
        json=body,
        headers=headers,
        **kwargs,
    )


def promote_a_second_owner(client: TestClient, tenant: Tenant, email: str) -> Actor:
    """Register somebody and make them a **second owner** of ``tenant``. Returns them.

    The arrangement every last-owner test needs: the invariant refuses the removal or demotion of
    the *only* owner, so a test about anything else an owner can do has to put a spare owner in
    place first.

    Two requests, both real endpoints - add as a member, then promote - rather than adding them as
    an owner directly. Both paths exist and are permitted; this one is used because it is the
    ownership-transfer flow the API actually documents, so every test built on this helper also
    exercises that flow rather than a shortcut around it.
    """
    newcomer = make_actor(client, email)
    added = add_member(
        client, tenant.owner, tenant.workspace_id, email=newcomer.email, role=Role.MEMBER
    )
    assert added.status_code == 201, added.text
    promoted = change_member_role(
        client, tenant.owner, tenant.workspace_id, newcomer.user_id, role=Role.OWNER
    )
    assert promoted.status_code == 200, promoted.text
    return newcomer


@dataclass(frozen=True)
class ManagedTenant:
    """One workspace with **two** members at every role: three actors and three targets.

    The arrangement the Phase 3c-1 matrix needs, and the reason it is six people rather than
    three is the `admin` / `admin` cell. With one member per role, "an admin acts on an admin"
    can only be the admin acting on **themselves** - which is a different question with a
    different answer (`MEMBER_LEAVE` permits every role to remove themselves), so a three-person
    fixture cannot tell "an admin may not demote a peer" from "an admin may not demote
    themselves" and would report one policy while exercising the other.

    So every actor is `tenant.actor_for(role)` and every target is `target_for(role)`, and the two
    are never the same person. The self cases are tested separately and named as such.

    **A second owner is part of the fixture, not an afterthought.** The last-owner invariant
    refuses the demotion or removal of the *only* owner with a 409, so without a spare owner every
    cell aimed at `owner` would come back 409 and the matrix would read as "nobody may act on an
    owner" - a state rule misreported as a permission. The invariant gets its own tests, where it
    is the subject rather than the noise.
    """

    tenant: Tenant
    co_owner: Actor
    co_admin: Actor
    co_member: Actor

    @property
    def workspace_id(self) -> uuid.UUID:
        return self.tenant.workspace_id

    @property
    def name(self) -> str:
        return self.tenant.name

    def actor_for(self, role: Role) -> Actor:
        """The caller holding ``role``."""
        return self.tenant.actor_for(role)

    def target_for(self, role: Role) -> Actor:
        """Somebody **else** holding ``role``, for an action to be aimed at."""
        return {
            Role.OWNER: self.co_owner,
            Role.ADMIN: self.co_admin,
            Role.MEMBER: self.co_member,
        }[role]


def build_managed_tenant(client: TestClient, prefix: str) -> ManagedTenant:
    """`build_tenant`, plus a second person at each role. **Built through the real endpoints.**

    Every step is an HTTP request, for the reason `build_tenant` records at length: a fixture that
    INSERTed membership rows would build its state through a path no user can take, so the
    arrangement could succeed in states the API cannot produce and the tests would assert
    behaviour on impossible data.

    The second owner is added **as an owner** through `POST .../members` rather than added as a
    member and promoted. Both paths exist and both are permitted; this one is used here because it
    is one request instead of two and because member-add does not consult the freshness gate - so
    a fixture built under a test's fake clock cannot fail at setup for a reason that has nothing
    to do with what the test is about. The promote-then-step-down flow is exercised where it is
    the subject: `promote_a_second_owner` and the transfer tests.
    """
    tenant = build_tenant(client, prefix)

    def add(email: str, role: Role) -> Actor:
        actor = make_actor(client, email)
        response = add_member(
            client, tenant.owner, tenant.workspace_id, email=actor.email, role=role
        )
        assert response.status_code == 201, response.text
        return actor

    return ManagedTenant(
        tenant=tenant,
        co_owner=add(f"{prefix}-co-owner@example.com", Role.OWNER),
        co_admin=add(f"{prefix}-co-admin@example.com", Role.ADMIN),
        co_member=add(f"{prefix}-co-member@example.com", Role.MEMBER),
    )
