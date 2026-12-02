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
    workspace_id = create_workspace(client, owner, f"Workspace {prefix.upper()}")

    admin = make_actor(client, f"{prefix}-admin@example.com")
    response = add_member(client, owner, workspace_id, email=admin.email, role=Role.ADMIN)
    assert response.status_code == 201, response.text

    member = make_actor(client, f"{prefix}-member@example.com")
    response = add_member(client, owner, workspace_id, email=member.email, role=Role.MEMBER)
    assert response.status_code == 201, response.text

    return Tenant(workspace_id=workspace_id, owner=owner, admin=admin, member=member)
