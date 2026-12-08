"""The destructive membership and workspace actions (Phase 3c-1).

Three endpoints, and what distinguishes this file from `test_workspaces.py` next door is the
**shape of the authorization question**. 3a's matrix is keyed by *(role, action)*, so
`test_the_permission_matrix_is_enforced_over_http` can enumerate it completely: three roles, N
actions, every cell. That enumeration is still the right control for "may this caller call this
endpoint at all", and the four actions this phase added are in it.

It is not sufficient here, for the same reason 3b's note tests needed their own file. A role
change and a removal depend on **who the target is** - specifically on the role the target holds
right now - so the decision has three inputs and the complete table is *(actor role, target role,
requested role)*. That is 27 cells for the role change and 9 for the removal, and they are
enumerated below against an expectation written independently of
`app/core/permissions.py`.

What is tested here, in order
-----------------------------
1. **The relational matrix**, generated from the enums: every actor role x every target role x
   every requested role, plus the removal grid and the self cases. Every refusal asserts the
   **row is unchanged** afterwards, because "returns 403" and "wrote nothing" are different
   claims and only the second one is about the database.
2. **Cross-tenant (OWASP API1)**: both directions, for all three id-bearing routes, with the
   database asserted unchanged. These are the three tests `BOLA_COVERAGE` in `test_notes.py`
   names.
3. **The last-owner invariant**, sequentially. The concurrent half is
   `test_last_owner_concurrency.py`, which really commits and really races.
4. **Freshness** (the 2c-4 gate, reused): the line between the actions that require a recent
   password and the ones that do not, in both directions.
5. **The removed member**: access ends immediately on a still-valid token, and their notes are
   deliberately left in place (accepted risk R10).
6. **Workspace deletion**: the cascade, the audit trail that survives it, and the `confirm_name`
   confirmation.
7. **Audit content**: the three new event types and the fields that make each decision checkable
   after the row it describes is gone.

What is NOT here: the policy tables themselves (`tests/unit/test_permissions.py`, which can
enumerate them without a database) and the route inventory (`test_workspaces.py`). A correct
policy that no endpoint consults and a faithfully enforced policy that says the wrong thing fail
identically and are fixed in different files.
"""

from __future__ import annotations

import itertools
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import Role, Visibility
from app.models.audit import AuditEvent, AuditEventType
from app.models.note import Note
from app.models.workspace import Workspace, WorkspaceMembership
from tests.integration.note_helpers import (
    NOTE_NOT_FOUND_DETAIL,
    create_note,
    created_note_id,
    list_notes,
    read_note,
)
from tests.integration.workspace_helpers import (
    GENEROUS_AUTH_LIMITS,
    LAST_OWNER_DETAIL,
    MEMBER_NOT_FOUND_DETAIL,
    NAME_MISMATCH_DETAIL,
    PERMISSION_DENIED_DETAIL,
    WORKSPACE_NOT_FOUND_DETAIL,
    ManagedTenant,
    TwoTenants,
    add_member,
    build_managed_tenant,
    change_member_role,
    delete_workspace,
    make_actor,
    promote_a_second_owner,
    read_workspace,
    remove_member,
)

pytestmark = pytest.mark.integration


# ------------------------------------------------------------------ small readers


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def _role_of(db: Session, workspace_id: uuid.UUID, user_id: uuid.UUID) -> str | None:
    """The target's role as the **database** has it, or None if there is no membership row.

    Read from the database rather than from a response body, which is the whole point of
    asserting it: a refused write that returned 403 and changed the row anyway would satisfy
    every status-code assertion in this file.
    """
    db.expire_all()
    return db.scalar(
        select(WorkspaceMembership.role).where(
            WorkspaceMembership.workspace_id == workspace_id,
            WorkspaceMembership.user_id == user_id,
        )
    )


def _owner_count(db: Session, workspace_id: uuid.UUID) -> int:
    db.expire_all()
    return (
        db.scalar(
            select(func.count())
            .select_from(WorkspaceMembership)
            .where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.role == Role.OWNER.value,
            )
        )
        or 0
    )


def _notes_in(db: Session, workspace_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count()).select_from(Note).where(Note.workspace_id == workspace_id)
        )
        or 0
    )


def _members_in(db: Session, workspace_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(WorkspaceMembership)
            .where(WorkspaceMembership.workspace_id == workspace_id)
        )
        or 0
    )


def _events_of_type(db: Session, event_type: str) -> list[AuditEvent]:
    db.expire_all()
    return list(
        db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type))
    )


@pytest.fixture
def managed(workspace_client: TestClient) -> ManagedTenant:
    """One workspace, two people at every role. `ManagedTenant` says why six and not three."""
    return build_managed_tenant(workspace_client, "charlie")


# ====================================================== 1. the relational matrix (OWASP API5)
#
# The three-input table, written out INDEPENDENTLY of the code. The duplication is the point and
# not an oversight, exactly as `EXPECTED_MATRIX` in the unit suite records: a test that computed
# its expectation from `MANAGEABLE_ROLES` and `ASSIGNABLE_ROLES` would be asserting that three
# dict lookups are three dict lookups, and would pass for a policy in which an admin may promote
# themselves to owner.

#: (actor's role, target's current role, requested role) -> expected HTTP status.
#:
#: 200 where the change is permitted, 403 where it is not. No 409s appear: the fixture carries a
#: second owner, so no cell here can reach the last-owner invariant - that is its own section.
EXPECTED_ROLE_CHANGE: dict[tuple[Role, Role, Role], int] = {
    # ------------------------------------------------------------------ actor: owner
    # The owner may change anybody to anything. All nine, including the no-op cells (setting the
    # role somebody already has), which are permitted and write no audit event.
    **{
        (Role.OWNER, target, requested): 200
        for target in Role
        for requested in Role
    },
    # ------------------------------------------------------------------ actor: admin
    # An admin may act on a MEMBER only, and may grant `member` only. So exactly one of the nine
    # cells is permitted, and the eight refusals divide into the two escalation families this
    # phase's three tables exist to separate:
    #
    #   - rows where the TARGET is out of reach (`may_manage`): an admin reaching for an owner's
    #     or a peer admin's membership. Refusing the owner stops a takeover by demotion; refusing
    #     the peer stops one admin from demoting every other admin and being the only
    #     administrator left.
    #   - rows where the REQUESTED ROLE is out of reach (`may_assign`): an admin promoting a
    #     member to admin (a peer they did not have to convince anybody about) or to owner (a
    #     takeover).
    #
    # Both are reached through an endpoint the admin is *legitimately allowed to call*, which is
    # why no check on the endpoint could catch either.
    (Role.ADMIN, Role.OWNER, Role.OWNER): 403,
    (Role.ADMIN, Role.OWNER, Role.ADMIN): 403,
    (Role.ADMIN, Role.OWNER, Role.MEMBER): 403,
    (Role.ADMIN, Role.ADMIN, Role.OWNER): 403,
    (Role.ADMIN, Role.ADMIN, Role.ADMIN): 403,
    (Role.ADMIN, Role.ADMIN, Role.MEMBER): 403,
    (Role.ADMIN, Role.MEMBER, Role.OWNER): 403,
    (Role.ADMIN, Role.MEMBER, Role.ADMIN): 403,
    (Role.ADMIN, Role.MEMBER, Role.MEMBER): 200,
    # ------------------------------------------------------------------ actor: member
    # A member may change nobody's role, including another member's and including to `member`.
    # Refused by the coarsest check of the three, so the target and the requested role never
    # matter - and the nine cells are written out anyway rather than generated, because "a member
    # is refused for every combination" is the claim and a comprehension would hide a cell that
    # somebody later special-cased.
    (Role.MEMBER, Role.OWNER, Role.OWNER): 403,
    (Role.MEMBER, Role.OWNER, Role.ADMIN): 403,
    (Role.MEMBER, Role.OWNER, Role.MEMBER): 403,
    (Role.MEMBER, Role.ADMIN, Role.OWNER): 403,
    (Role.MEMBER, Role.ADMIN, Role.ADMIN): 403,
    (Role.MEMBER, Role.ADMIN, Role.MEMBER): 403,
    (Role.MEMBER, Role.MEMBER, Role.OWNER): 403,
    (Role.MEMBER, Role.MEMBER, Role.ADMIN): 403,
    (Role.MEMBER, Role.MEMBER, Role.MEMBER): 403,
}

#: (actor's role, target's current role) -> expected HTTP status, for removing **somebody else**.
#:
#: 204 where permitted. The grid is `may_manage` restricted to the two roles that may remove
#: anybody at all, and it is written out for the same reason the one above is.
EXPECTED_REMOVAL: dict[tuple[Role, Role], int] = {
    # An owner may remove anybody, an owner included - which is how a workspace sheds a co-owner
    # after a transfer.
    (Role.OWNER, Role.OWNER): 204,
    (Role.OWNER, Role.ADMIN): 204,
    (Role.OWNER, Role.MEMBER): 204,
    # An admin may remove members only. Removing an owner would be a takeover; removing a peer
    # admin is the quieter version of the same thing.
    (Role.ADMIN, Role.OWNER): 403,
    (Role.ADMIN, Role.ADMIN): 403,
    (Role.ADMIN, Role.MEMBER): 204,
    # A member may remove nobody but themselves, and that is a different action.
    (Role.MEMBER, Role.OWNER): 403,
    (Role.MEMBER, Role.ADMIN): 403,
    (Role.MEMBER, Role.MEMBER): 403,
}


def test_the_expected_role_change_grid_covers_every_combination() -> None:
    """The independent expectation must itself be complete, or a combination goes unasserted.

    Without this a new role would add cells to the parametrisation that fail on a `KeyError` -
    which is a failure, but one that reads as a broken test rather than as "you added a role and
    did not say what it may do to whom". This one fails with the combinations named.
    """
    assert set(EXPECTED_ROLE_CHANGE) == set(itertools.product(Role, Role, Role))


def test_the_expected_removal_grid_covers_every_pair() -> None:
    assert set(EXPECTED_REMOVAL) == set(itertools.product(Role, Role))


@pytest.mark.parametrize(
    ("actor_role", "target_role", "requested_role"),
    list(itertools.product(Role, Role, Role)),
    ids=lambda value: value.value,
)
def test_changing_a_role_as_every_identity_and_the_row_is_unchanged_when_refused(
    workspace_client: TestClient,
    managed: ManagedTenant,
    db_session: Session,
    actor_role: Role,
    target_role: Role,
    requested_role: Role,
) -> None:
    """All 27 cells, through the real API, with the database checked after every refusal.

    One case per cell rather than one test looping over them, so a failure names the cell in the
    summary line - `[admin-member-owner]` is "an admin tried to promote a member to owner" - and
    the reader does not have to work out which of 27 comparisons failed.

    **The row is asserted after a refusal**, not only the status code. A 403 that changed the row
    anyway would pass a status-only test, and that is not a hypothetical shape of bug: it is what
    happens when a check is added after the assignment rather than before it, which reads
    perfectly well in a diff.
    """
    actor = managed.actor_for(actor_role)
    target = managed.target_for(target_role)
    expected = EXPECTED_ROLE_CHANGE[(actor_role, target_role, requested_role)]

    response = change_member_role(
        workspace_client, actor, managed.workspace_id, target.user_id, role=requested_role
    )
    assert response.status_code == expected, response.text

    role_now = _role_of(db_session, managed.workspace_id, target.user_id)
    if expected == 200:
        assert role_now == requested_role.value
        assert response.json() == {
            "id": response.json()["id"],
            "user_id": str(target.user_id),
            "role": requested_role.value,
        }
    else:
        assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
        assert role_now == target_role.value, (
            "a refused role change must leave the membership exactly as it was"
        )


@pytest.mark.parametrize(
    ("actor_role", "target_role"),
    list(itertools.product(Role, Role)),
    ids=lambda value: value.value,
)
def test_removing_a_member_as_every_identity_and_the_row_survives_when_refused(
    workspace_client: TestClient,
    managed: ManagedTenant,
    db_session: Session,
    actor_role: Role,
    target_role: Role,
) -> None:
    """All 9 removal cells, with the membership asserted to survive every refusal."""
    actor = managed.actor_for(actor_role)
    target = managed.target_for(target_role)
    expected = EXPECTED_REMOVAL[(actor_role, target_role)]

    response = remove_member(
        workspace_client, actor, managed.workspace_id, target.user_id
    )
    assert response.status_code == expected, response.text

    role_now = _role_of(db_session, managed.workspace_id, target.user_id)
    if expected == 204:
        assert response.content == b"", "204 must carry no body"
        assert role_now is None, "a permitted removal must delete the membership row"
    else:
        assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
        assert role_now == target_role.value, (
            "a refused removal must leave the membership in place"
        )


# ------------------------------------------------------------------ the self cases
#
# Separate from the grids above, because "acting on somebody who happens to hold my role" and
# "acting on myself" are two different questions with two different answers - and a fixture with
# one member per role could not tell them apart, which is why `ManagedTenant` has six people.


@pytest.mark.parametrize("role", list(Role), ids=lambda role: role.value)
def test_every_role_may_remove_themselves(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, role: Role
) -> None:
    """Leaving, for all three roles including `owner`.

    The owner case is the one worth stating: an owner who could not leave would be in a workspace
    with no way out but deleting it, which destroys everybody else's content to solve one person's
    problem. The fixture carries a second owner, so the last-owner invariant - a state rule, not a
    permission - does not fire here; it has its own section below.

    Note what this proves about the `admin` row of the management table: an admin may not act on
    an admin, and an admin is an admin, so running a departure through `may_manage` would trap
    every admin in every workspace. It does not, because leaving is a different `Action`.
    """
    actor = managed.actor_for(role)

    response = remove_member(workspace_client, actor, managed.workspace_id, actor.user_id)

    assert response.status_code == 204, response.text
    assert _role_of(db_session, managed.workspace_id, actor.user_id) is None


def test_an_owner_may_demote_themselves_when_another_owner_exists(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """The second half of the ownership-transfer flow, and the reason `(owner, owner)` is `True`.

    There is no transfer endpoint: the flow is *promote a successor, then step down*, and
    stepping down is an owner changing an owner's role - their own. A management table that
    excluded `owner` from the owner's row would make a workspace impossible to hand over.
    """
    owner = managed.actor_for(Role.OWNER)

    response = change_member_role(
        workspace_client, owner, managed.workspace_id, owner.user_id, role=Role.MEMBER
    )

    assert response.status_code == 200, response.text
    assert _role_of(db_session, managed.workspace_id, owner.user_id) == Role.MEMBER.value
    assert _owner_count(db_session, managed.workspace_id) == 1


@pytest.mark.parametrize("role", [Role.ADMIN, Role.MEMBER], ids=lambda role: role.value)
def test_an_admin_and_a_member_cannot_change_their_own_role(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, role: Role
) -> None:
    """Self-demotion is refused for both, by two different tables, and the row is unchanged.

    An **admin** is refused by `may_manage`: an admin may not act on an admin, and they are one.
    A **member** is refused by `authorize`: a member may not change anybody's role at all. Both
    get the same 403, which is correct - they are the same answer to the caller - and the
    difference is in the log.

    The consequence for the admin is intended and named rather than discovered: an admin who
    wants to stop being an admin **leaves** (the test above) or asks an owner. The alternative -
    letting an admin demote themselves - would mean widening `may_manage(admin, admin)`, and that
    same cell is what stops one admin demoting every other admin.
    """
    actor = managed.actor_for(role)

    response = change_member_role(
        workspace_client, actor, managed.workspace_id, actor.user_id, role=Role.MEMBER
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
    assert _role_of(db_session, managed.workspace_id, actor.user_id) == role.value


@pytest.mark.parametrize(
    "requested_role", [Role.ADMIN, Role.OWNER], ids=lambda role: role.value
)
def test_a_member_cannot_promote_themselves(
    workspace_client: TestClient,
    managed: ManagedTenant,
    db_session: Session,
    requested_role: Role,
) -> None:
    """The self-promotion case, called out on its own because it is the one an attacker tries.

    It is already a cell in the grid above (`member` acting on a `member`), and it is written
    again here aimed at the caller's **own** membership, because that is the request somebody
    actually sends: not "promote that person", but "promote me". The two go through different
    inputs - one path id is a stranger's, the other is the caller's own - and only a test that
    sends the caller's own id proves the self case is not special-cased open.
    """
    member = managed.actor_for(Role.MEMBER)

    response = change_member_role(
        workspace_client, member, managed.workspace_id, member.user_id, role=requested_role
    )

    assert response.status_code == 403, response.text
    assert _role_of(db_session, managed.workspace_id, member.user_id) == Role.MEMBER.value


def test_an_admin_cannot_delete_the_workspace(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """`workspace:delete` is `owner` alone, and the right name is not a way around that.

    The admin sends the **correct** `confirm_name`, which is the point: the confirmation is a
    deliberation control and not an authorization factor, so supplying it correctly must not
    advance a caller who may not do this. A 403 before the name is even compared is what the
    service's ordering guarantees, and this is the test that would notice if the two were ever
    swapped.
    """
    before = _count(db_session, Workspace)

    response = delete_workspace(
        workspace_client,
        managed.actor_for(Role.ADMIN),
        managed.workspace_id,
        confirm_name=managed.name,
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
    db_session.expire_all()
    assert _count(db_session, Workspace) == before


# ============================================================== 2. cross-tenant (OWASP API1)
#
# The three tests `BOLA_COVERAGE` in test_notes.py names. All three assert **both directions** -
# A's owner against B, and B's owner against A - because a scoping bug that happens to be correct
# one way round is exactly the bug a single-direction test misses, and `two_tenants` is
# deliberately symmetric so the question can be asked from both sides.


def test_a_cross_tenant_role_change_is_404_and_changes_no_row(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """An owner of one workspace cannot change a role in another, in either direction.

    The refusal is the **workspace** 404 and not the member 404: the caller's own membership is
    resolved first, finds nothing, and the request stops there - so the response cannot tell the
    attacker whether the user id they sent is a member of the workspace they are probing. That
    ordering is the control, and the body is what proves which gate answered.
    """
    pairs = ((two_tenants.a, two_tenants.b), (two_tenants.b, two_tenants.a))
    for attacker, victim in pairs:
        response = change_member_role(
            workspace_client,
            attacker.owner,
            victim.workspace_id,
            victim.member.user_id,
            role=Role.OWNER,
        )
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL
        assert (
            _role_of(db_session, victim.workspace_id, victim.member.user_id)
            == Role.MEMBER.value
        )


def test_a_cross_tenant_removal_is_404_and_removes_no_row(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """Same, for removal: no membership in the other tenant is destroyed, in either direction."""
    before = _count(db_session, WorkspaceMembership)
    pairs = ((two_tenants.a, two_tenants.b), (two_tenants.b, two_tenants.a))
    for attacker, victim in pairs:
        response = remove_member(
            workspace_client, attacker.owner, victim.workspace_id, victim.admin.user_id
        )
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL
        assert (
            _role_of(db_session, victim.workspace_id, victim.admin.user_id)
            == Role.ADMIN.value
        )

    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == before


def test_a_cross_tenant_deletion_is_404_and_deletes_nothing(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """An owner of one workspace cannot delete another, **even knowing its exact name**.

    The name is supplied correctly on purpose. A reader could otherwise suspect this test only
    proves that the attacker guessed the confirmation wrong - and the `confirm_name` control is
    explicitly **not** an authorization factor, so it must not be what refuses a stranger. The
    404 arrives before the name is compared, which is also why the body is the workspace 404
    rather than the name-mismatch 409: a 409 here would confirm the workspace exists.
    """
    before_workspaces = _count(db_session, Workspace)
    before_memberships = _count(db_session, WorkspaceMembership)

    pairs = ((two_tenants.a, two_tenants.b), (two_tenants.b, two_tenants.a))
    for attacker, victim in pairs:
        response = delete_workspace(
            workspace_client, attacker.owner, victim.workspace_id, confirm_name=victim.name
        )
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL

    db_session.expire_all()
    assert _count(db_session, Workspace) == before_workspaces
    assert _count(db_session, WorkspaceMembership) == before_memberships


# ------------------------------------------------------------------ the target 404


def test_a_user_who_is_not_a_member_is_byte_identical_to_a_user_who_does_not_exist(
    workspace_client: TestClient, managed: ManagedTenant
) -> None:
    """Three refusals that must be indistinguishable, compared **byte for byte**.

    The three cases: a user id that exists and is a member of no workspace, a user id that exists
    and is a member of a *different* workspace, and a user id that belongs to nobody at all. A
    caller who could tell them apart would have an account-existence oracle reachable with
    nothing but a guessed or leaked id.

    It is identical **structurally** rather than carefully: `_target_membership` asks one question
    - "is there a membership row for this workspace and this user id?" - so at the point of
    refusal the service does not know whether the user exists. There is no branch that could leak
    it, because there is no knowledge to leak.

    `X-Request-ID` is pinned, because the error body carries a per-request id and without pinning
    this would compare two bodies that differ at index 41. Pinning is stronger than excluding the
    field: it proves the bodies are identical rather than identical-apart-from-what-we-chose-not-
    to-look-at. (The lesson is 3b's, recorded in its report.)
    """
    owner = managed.actor_for(Role.OWNER)
    headers = {"X-Request-ID": "a" * 32}

    a_stranger = make_actor(workspace_client, "stranger-in-no-workspace@example.com")
    elsewhere = build_managed_tenant(workspace_client, "delta")
    nobody = uuid.uuid4()

    responses = [
        change_member_role(
            workspace_client,
            owner,
            managed.workspace_id,
            target,
            role=Role.ADMIN,
            headers=headers,
        )
        for target in (a_stranger.user_id, elsewhere.co_member.user_id, nobody)
    ]

    for response in responses:
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == MEMBER_NOT_FOUND_DETAIL
    assert len({response.content for response in responses}) == 1, (
        "the three refusals differ: " + str([r.content for r in responses])
    )


def test_a_removal_aimed_at_a_non_member_is_the_same_404(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """The removal endpoint's target 404, and nothing is removed anywhere.

    Worth its own test rather than being folded into the one above: the two endpoints resolve the
    target through the same function, and a test that only covered the PATCH would pass if the
    DELETE had been written with `db.get(WorkspaceMembership, ...)` instead - which would answer
    404 for a nonexistent id and **succeed** for a membership of another workspace.
    """
    before = _count(db_session, WorkspaceMembership)
    elsewhere = build_managed_tenant(workspace_client, "echo")
    after_setup = _count(db_session, WorkspaceMembership)
    assert after_setup > before

    response = remove_member(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        elsewhere.co_member.user_id,
    )

    assert response.status_code == 404, response.text
    assert response.json()["detail"] == MEMBER_NOT_FOUND_DETAIL
    db_session.expire_all()
    assert _count(db_session, WorkspaceMembership) == after_setup
    assert (
        _role_of(db_session, elsewhere.workspace_id, elsewhere.co_member.user_id)
        == Role.MEMBER.value
    )


def test_a_member_probing_a_user_id_learns_nothing_about_membership(
    workspace_client: TestClient, managed: ManagedTenant
) -> None:
    """A caller without the permission gets 403 before the target is ever looked up.

    This is the ordering that keeps the member 404 from being a wider oracle than it is. A plain
    member of the workspace may not change roles, so they are refused by the action check - and
    they get the identical 403 whether the id they sent is a member, a stranger or nobody. If the
    target lookup ran first, every member of every workspace would be able to enumerate its
    membership one id at a time.
    """
    member = managed.actor_for(Role.MEMBER)
    stranger = make_actor(workspace_client, "probe-target@example.com")

    responses = [
        change_member_role(
            workspace_client, member, managed.workspace_id, target, role=Role.MEMBER
        )
        for target in (
            managed.co_member.user_id,
            stranger.user_id,
            uuid.uuid4(),
        )
    ]

    for response in responses:
        assert response.status_code == 403, response.text
        assert response.json()["detail"] == PERMISSION_DENIED_DETAIL


# ======================================================= 3. the last-owner invariant (sequential)
#
# "A workspace always has at least one owner." The concurrent half - two owners demoting each
# other at the same instant - is `test_last_owner_concurrency.py`, which really commits and
# really races. These tests establish the *behaviour*: which requests the invariant refuses, with
# which status, and that it refuses them without changing anything.
#
# Note what the invariant is NOT: "exactly one owner". Phase 3a wrote that down and 3c-1 found it
# to be the wrong invariant - a workspace with two owners is the intermediate state of every
# ownership transfer, since there is no transfer endpoint. What may never happen is zero.


@pytest.fixture
def sole_owner_tenant(workspace_client: TestClient) -> ManagedTenant:
    """A workspace whose owner is its **only** owner. The arrangement the invariant acts on.

    `build_tenant` already produces exactly this - one owner, one admin, one member - so this
    fixture is `managed` with the co-owner removed by its own owner. Built that way rather than
    by skipping the co-owner's creation, because removing them is itself the permitted action
    `EXPECTED_REMOVAL[(owner, owner)]` describes, so the arrangement proves the API can reach
    this state rather than assuming it.
    """
    managed = build_managed_tenant(workspace_client, "foxtrot")
    removed = remove_member(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_owner.user_id,
    )
    assert removed.status_code == 204, removed.text
    return managed


def test_the_fixture_really_leaves_exactly_one_owner(
    sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """Non-vacuity for everything below.

    Every test in this section asserts a 409, and a 409 is also what a *two*-owner workspace
    would produce if the invariant were implemented wrongly in the other direction (refusing
    every demotion). So the arrangement is checked first: one owner, not two and not none.
    """
    assert _owner_count(db_session, sole_owner_tenant.workspace_id) == 1


def test_demoting_the_last_owner_is_409_and_the_role_is_unchanged(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """The headline refusal: the only owner cannot demote themselves.

    **409 and not 403**, and the distinction is the whole reason the invariant is kept apart from
    the permission tables. The caller's role permits this exactly - an owner may act on an owner
    and may grant `member` - so a 403 would tell them something false ("your role does not permit
    this") and point them at the wrong fix. What refuses them is the *state* of the workspace, and
    the action that resolves it is "promote a successor", not "get a different role".

    The body carries no owner count, because a refusal that narrated the count would be a refusal
    that stays accurate as the policy changes - a different thing from a document somebody has to
    update.
    """
    owner = sole_owner_tenant.actor_for(Role.OWNER)

    response = change_member_role(
        workspace_client, owner, sole_owner_tenant.workspace_id, owner.user_id, role=Role.MEMBER
    )

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == LAST_OWNER_DETAIL
    assert (
        _role_of(db_session, sole_owner_tenant.workspace_id, owner.user_id) == Role.OWNER.value
    )
    assert _owner_count(db_session, sole_owner_tenant.workspace_id) == 1


def test_the_last_owner_cannot_leave(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """The same refusal reached through the other endpoint, and it must be the same refusal.

    Two endpoints can remove an owner - a demotion and a removal - so the invariant has to hold
    on both. This is the test that would notice an implementation where only the role change
    checked it, which is the natural mistake: the demotion is where somebody *thinks* about
    ownership, and the removal looks like it is about membership.
    """
    owner = sole_owner_tenant.actor_for(Role.OWNER)

    response = remove_member(
        workspace_client, owner, sole_owner_tenant.workspace_id, owner.user_id
    )

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == LAST_OWNER_DETAIL
    assert (
        _role_of(db_session, sole_owner_tenant.workspace_id, owner.user_id) == Role.OWNER.value
    )


def test_an_admin_is_refused_before_the_invariant_is_consulted(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant
) -> None:
    """An admin aiming at the last owner gets **403, not 409**, and the order is the reason.

    A 409 here would be a disclosure: it would tell an admin that the workspace has exactly one
    owner, which is a fact about the workspace's governance that the admin is not otherwise told
    and that an attacker planning a takeover would want first. Authorization runs before the
    state check, so the admin is refused for what they are, and learns nothing about how many
    owners there are.
    """
    response = remove_member(
        workspace_client,
        sole_owner_tenant.actor_for(Role.ADMIN),
        sole_owner_tenant.workspace_id,
        sole_owner_tenant.actor_for(Role.OWNER).user_id,
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == PERMISSION_DENIED_DETAIL


def test_the_whole_ownership_transfer_flow(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """Promote a successor, then step down. **Two requests, no transfer endpoint.**

    This is the flow the API documents instead of a `POST .../transfer`, and the sequence matters:
    the demotion that was refused above succeeds here *because* the promotion came first. So this
    test is both the happy path and the proof that the refusal is about state rather than about
    the caller - the same caller, the same endpoint, the same target, a different workspace state,
    a different answer.

    The end state is asserted completely: one owner, and it is the successor, and the old owner is
    an ordinary member. A test that only checked the status codes would pass for an implementation
    that promoted the successor and left the old owner an owner too.
    """
    old_owner = sole_owner_tenant.actor_for(Role.OWNER)
    successor = sole_owner_tenant.co_member

    promoted = change_member_role(
        workspace_client,
        old_owner,
        sole_owner_tenant.workspace_id,
        successor.user_id,
        role=Role.OWNER,
    )
    assert promoted.status_code == 200, promoted.text
    assert _owner_count(db_session, sole_owner_tenant.workspace_id) == 2

    stepped_down = change_member_role(
        workspace_client,
        old_owner,
        sole_owner_tenant.workspace_id,
        old_owner.user_id,
        role=Role.MEMBER,
    )
    assert stepped_down.status_code == 200, stepped_down.text

    assert _owner_count(db_session, sole_owner_tenant.workspace_id) == 1
    assert (
        _role_of(db_session, sole_owner_tenant.workspace_id, successor.user_id)
        == Role.OWNER.value
    )
    assert (
        _role_of(db_session, sole_owner_tenant.workspace_id, old_owner.user_id)
        == Role.MEMBER.value
    )


def test_the_successor_can_then_remove_the_former_owner(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """The other ending: transfer, then eviction - which is the one that must not be a takeover.

    After a transfer the **new** owner can remove the old one, and that is correct and is also the
    sequence a reader should be suspicious of. What makes it safe is that it required the old
    owner's own consent: the promotion is the only way to create a second owner, and only an owner
    may issue it (`may_assign(admin, owner)` is false). Nobody reaches this state without the
    incumbent handing it over.
    """
    old_owner = sole_owner_tenant.actor_for(Role.OWNER)
    successor = promote_a_second_owner(
        workspace_client, sole_owner_tenant.tenant, "successor@example.com"
    )

    response = remove_member(
        workspace_client, successor, sole_owner_tenant.workspace_id, old_owner.user_id
    )

    assert response.status_code == 204, response.text
    assert _role_of(db_session, sole_owner_tenant.workspace_id, old_owner.user_id) is None
    assert _owner_count(db_session, sole_owner_tenant.workspace_id) == 1


def test_deleting_a_workspace_is_not_blocked_by_the_invariant(
    workspace_client: TestClient, sole_owner_tenant: ManagedTenant, db_session: Session
) -> None:
    """The sole owner CAN delete the workspace, and the invariant must not stand in the way.

    Deliberate, and the asymmetry is worth being explicit about: deleting a workspace leaves it
    with no owner, which looks like precisely what the invariant forbids. The invariant is about a
    workspace that **continues to exist** - "there must always be somebody who can administer
    this" - and a workspace that is gone needs no administrator. An implementation that took the
    lock here would make the last owner unable either to leave or to delete, which is a workspace
    nobody can get out of.
    """
    response = delete_workspace(
        workspace_client,
        sole_owner_tenant.actor_for(Role.OWNER),
        sole_owner_tenant.workspace_id,
        confirm_name=sole_owner_tenant.name,
    )

    assert response.status_code == 204, response.text
    db_session.expire_all()
    assert db_session.get(Workspace, sole_owner_tenant.workspace_id) is None


# ================================================================ 4. freshness (the 2c-4 gate)
#
# The phase-wide DoD requires the first destructive action to reuse `require_fresh_authentication`
# rather than grow a second mechanism, and these tests are what hold the *line* - which actions
# demand a recent password and which do not. The policy itself is enumerated without a database in
# `tests/unit/test_permissions.py`; here it is enforced over HTTP, through the real gate, against
# a session whose token is beyond reproach and whose password proof is too old.
#
# Nothing sleeps. `time_controlled` replaces `app.api.deps.get_now` with a clock the test assigns,
# for the reason 2c-4 recorded: a window measured in minutes is either faked or waited for, and a
# suite that waited would have to shrink the window to a value nobody would deploy.

#: The RFC 9470 challenge a stale caller must get. The same constant `test_auth_freshness.py`
#: uses, written again here rather than imported, so this file states the string a client parses.
STEP_UP_ERROR = 'error="insufficient_user_authentication"'

#: `security_events_max_auth_age_minutes` default. Named rather than inlined so the arithmetic
#: below reads as "past the configured window" and not as a magic number.
DEFAULT_MAX_AGE_MINUTES = 10


def _assert_step_up_challenge(response) -> None:
    """A stale caller gets a 401, the generic body, and the RFC 9470 challenge.

    All three together, because each alone would pass a broken implementation: a 403 with the
    right header is the wrong status (there IS something to retry), a 401 with a narrating body
    breaks the identical-failures rule (D6), and a 401 with a bare `Bearer` challenge sends a
    correct client into a refresh loop it cannot escape - refreshing cannot restore freshness, by
    construction.
    """
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == "Could not validate credentials"
    challenge = response.headers["WWW-Authenticate"]
    assert challenge.startswith("Bearer ")
    assert STEP_UP_ERROR in challenge


@pytest.fixture
def stale(time_controlled):
    """A `ManagedTenant` built under a clock the test owns, then aged past the window.

    Returns `(api, managed)`. Everything is built **before** the clock is advanced, so every
    actor's `auth_time` is the fixture's own login and the staleness is a property of the session
    rather than of the harness. The tokens are untouched - advancing `get_now` ages the password
    verification, not the credential - which is exactly the attacker's position: a token that is
    cryptographically perfect, unexpired, un-revoked, from a live family, and backed by a password
    proof from an hour ago.
    """
    api = time_controlled(**GENEROUS_AUTH_LIMITS)
    managed = build_managed_tenant(api.client, "golf")
    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES + 1)
    return api, managed


def test_a_stale_caller_cannot_promote_anybody_to_owner(
    stale, db_session: Session
) -> None:
    """Granting `owner` requires a recent password. The promotion a thief would make first.

    This is the single most valuable cell in the freshness policy: `owner` is the role that can
    delete the workspace and grant itself to anybody else, so a thief who can mint one has the
    tenant permanently. Freshness is the only control available against them - they hold a live
    token from a live family, so the `fid` check and reuse detection have nothing to fire on - and
    it works because `auth_time` is written **only** by `start_session`, which runs only after a
    password verifies. A thief can refresh the family every minute for a week and never be fresh.
    """
    api, managed = stale

    response = change_member_role(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_member.user_id,
        role=Role.OWNER,
    )

    _assert_step_up_challenge(response)
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_member.user_id)
        == Role.MEMBER.value
    )


def test_a_stale_caller_cannot_demote_an_owner(stale, db_session: Session) -> None:
    """Revoking `owner` requires it too, which is the half a per-endpoint policy would miss.

    Promotion and demotion are the same endpoint and opposite intentions, and both need the gate:
    a promotion hands the tenant over, a demotion takes it away from the person whose it is. The
    policy is keyed on the **role touched** rather than on the direction, so one rule covers both
    - and `FRESHNESS_REQUIRED_ROLES` is what makes the third case (removing an owner) covered
    without anybody having to remember it.
    """
    api, managed = stale

    response = change_member_role(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_owner.user_id,
        role=Role.MEMBER,
    )

    _assert_step_up_challenge(response)
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_owner.user_id)
        == Role.OWNER.value
    )


def test_a_stale_caller_cannot_remove_an_owner(stale, db_session: Session) -> None:
    """Removing an owner is the third way to take `owner` away, and it is gated the same."""
    api, managed = stale

    response = remove_member(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_owner.user_id,
    )

    _assert_step_up_challenge(response)
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_owner.user_id)
        == Role.OWNER.value
    )


def test_a_stale_owner_cannot_leave_a_workspace_they_own(stale, db_session: Session) -> None:
    """Leaving as an owner is the removal of an owner, whoever issued it.

    The policy is keyed on the role being taken away and not on who asked, so self-removal by an
    owner needs the gate exactly as an eviction does. Worth asserting rather than assuming,
    because the call site is a different branch: a reader of `remove_member` sees two `Action`
    members chosen by one comparison, and only one of them is obviously destructive.
    """
    api, managed = stale
    owner = managed.actor_for(Role.OWNER)

    response = remove_member(api.client, owner, managed.workspace_id, owner.user_id)

    _assert_step_up_challenge(response)
    assert _role_of(db_session, managed.workspace_id, owner.user_id) == Role.OWNER.value


def test_a_stale_caller_cannot_delete_a_workspace(stale, db_session: Session) -> None:
    """Workspace deletion requires freshness **unconditionally**, name or no name.

    The confirmation is supplied correctly here, which is the point: `confirm_name` is a
    deliberation control that any member can satisfy, so a thief who has read the workspace passes
    it. The gate that stops them is this one, and the three controls on this endpoint are
    independent precisely so that passing two of them is not enough.
    """
    api, managed = stale
    before = _count(db_session, Workspace)

    response = delete_workspace(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        confirm_name=managed.name,
    )

    _assert_step_up_challenge(response)
    db_session.expire_all()
    assert _count(db_session, Workspace) == before


def test_a_stale_caller_may_still_change_a_member_to_an_admin(
    stale, db_session: Session
) -> None:
    """**The other side of the line**, and the test that makes the whole section non-vacuous.

    Without this, every freshness test above would pass for an implementation that demanded a
    recent password for *everything* - which is a different policy, with a real cost (a password
    prompt in the middle of ordinary administration, which is how users learn to type their
    password whenever asked) and no extra safety for the thing freshness protects.

    The justification for the line: a member promoted to admin, or an admin demoted to member, is
    put back with **one more request** by an owner who still holds the workspace. The damage is
    recoverable, and the owner is what freshness is protecting. `member`/`admin` changes are
    therefore left to the ordinary authorization checks.
    """
    api, managed = stale

    response = change_member_role(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_member.user_id,
        role=Role.ADMIN,
    )

    assert response.status_code == 200, response.text
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_member.user_id)
        == Role.ADMIN.value
    )


def test_a_stale_caller_may_still_remove_a_plain_member(stale, db_session: Session) -> None:
    """Also on the permitted side, and this is the cost of the line, stated as a test.

    **A thief with a live token can evict every plain member of a workspace without ever proving
    they know the password.** That is accepted, not overlooked: an evicted member is re-added with
    one request, and - by this phase's retention decision - their notes were never touched, so the
    eviction is genuinely reversible. The alternative, gating every removal, spends a password
    prompt on routine administration to protect something recoverable.

    If that trade is ever judged wrong, the fix is one line in `FRESHNESS_REQUIRED_ACTIONS` and
    this test is the one that would turn red to say so.
    """
    api, managed = stale

    response = remove_member(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_member.user_id,
    )

    assert response.status_code == 204, response.text
    assert _role_of(db_session, managed.workspace_id, managed.co_member.user_id) is None


@pytest.mark.parametrize("role", [Role.ADMIN, Role.MEMBER], ids=lambda role: role.value)
def test_a_stale_non_owner_may_still_leave(stale, db_session: Session, role: Role) -> None:
    """Leaving is not gated unless the leaver is an owner.

    An honest user coming back to a tab after an hour and clicking "leave workspace" should not be
    asked for their password: the action affects nobody but them, takes nothing away from anybody,
    and the worst an attacker achieves with it is removing their victim's own access - which the
    victim notices immediately and an owner restores with one request.
    """
    api, managed = stale
    actor = managed.actor_for(role)

    response = remove_member(api.client, actor, managed.workspace_id, actor.user_id)

    assert response.status_code == 204, response.text
    assert _role_of(db_session, managed.workspace_id, actor.user_id) is None


def test_a_fresh_caller_may_do_all_of_it(time_controlled, db_session: Session) -> None:
    """The gate opens. Same requests, a session whose password was verified a minute ago.

    Non-vacuity in the other direction: every "stale" test above would also pass if these
    endpoints were simply broken, or if the fake clock had invalidated the tokens rather than
    aged the session. Here the clock advances **inside** the window and all four gated actions
    succeed.
    """
    api = time_controlled(**GENEROUS_AUTH_LIMITS)
    managed = build_managed_tenant(api.client, "hotel")
    api.clock.advance(minutes=DEFAULT_MAX_AGE_MINUTES - 1)
    owner = managed.actor_for(Role.OWNER)

    promoted = change_member_role(
        api.client, owner, managed.workspace_id, managed.co_member.user_id, role=Role.OWNER
    )
    assert promoted.status_code == 200, promoted.text

    demoted = change_member_role(
        api.client, owner, managed.workspace_id, managed.co_owner.user_id, role=Role.MEMBER
    )
    assert demoted.status_code == 200, demoted.text

    evicted = remove_member(
        api.client, owner, managed.workspace_id, managed.co_member.user_id
    )
    assert evicted.status_code == 204, evicted.text

    deleted = delete_workspace(
        api.client, owner, managed.workspace_id, confirm_name=managed.name
    )
    assert deleted.status_code == 204, deleted.text
    db_session.expire_all()
    assert db_session.get(Workspace, managed.workspace_id) is None


def test_a_stale_session_is_refused_but_not_logged_out(stale) -> None:
    """Freshness is a gate on an action, not a session expiry. The 2c-4 property, re-asserted.

    If staleness ended the session, the configured window would silently become the maximum
    session length for anybody who administers a workspace - and the first operator to notice
    would raise it to 60 minutes and take the control with it. So the same stale caller must still
    be able to do everything that asks only for authentication.
    """
    api, managed = stale
    owner = managed.actor_for(Role.OWNER)

    _assert_step_up_challenge(
        delete_workspace(api.client, owner, managed.workspace_id, confirm_name=managed.name)
    )
    # The same token, on routes that ask only for authentication.
    assert api.client.get("/api/v1/users/me", headers=owner.headers).status_code == 200
    assert read_workspace(api.client, owner, managed.workspace_id).status_code == 200


def test_the_freshness_refusal_comes_after_authorization(stale) -> None:
    """A caller who is not entitled is refused **403**, not asked for their password.

    The ordering decision, asserted. A stale *admin* attempting to demote an owner fails both the
    authorization check and the freshness check, and must be told the first: asking somebody to
    re-enter their password and then refusing them anyway trains them to type it on request, which
    is the behaviour every credential-phishing attack needs.

    It costs nothing to get right - freshness bounds what a token thief may do, and a thief who
    fails authorization has already been stopped - and it is the kind of ordering that silently
    inverts the day somebody moves the gate into the route's signature, where it would run first.
    """
    api, managed = stale

    response = change_member_role(
        api.client,
        managed.actor_for(Role.ADMIN),
        managed.workspace_id,
        managed.co_owner.user_id,
        role=Role.MEMBER,
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == PERMISSION_DENIED_DETAIL
    assert "WWW-Authenticate" not in response.headers


def test_a_no_op_role_change_does_not_demand_a_password(stale, db_session: Session) -> None:
    """Re-asserting the role somebody already has is permitted and needs no freshness.

    `owner -> owner` on a co-owner would be a gated change if it changed anything, and it changes
    nothing. The reason this matters is not tidiness: if a no-op demanded freshness, an attacker
    could summon a password prompt on an honest owner's screen at will, with a request that does
    nothing and therefore looks harmless in any log.
    """
    api, managed = stale

    response = change_member_role(
        api.client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_owner.user_id,
        role=Role.OWNER,
    )

    assert response.status_code == 200, response.text
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_owner.user_id)
        == Role.OWNER.value
    )


# ========================================================== 5. the removed member (immediacy)
#
# Two decisions are tested here, and they pull in opposite directions on purpose.
#
# ACCESS ends immediately. Nothing is revoked to make that true: every workspace-scoped request
# resolves the caller's membership row on the way in, so the row's absence IS the revocation.
# There is no cache, no copy of the role in the token, and nothing to expire.
#
# CONTENT is kept. The removed member's notes stay exactly where they are, which is accepted risk
# R10 and the clearest trade-off in this phase. It is written up in THREAT_MODEL.md and tested
# below in both directions - the content survives, and nobody can read the private part of it
# while the author is out.


@pytest.fixture
def evicted(workspace_client: TestClient, db_session: Session):
    """A member with notes, removed from the workspace, still holding a valid token.

    Returns `(managed, victim, note_ids)`. The notes are created **before** the removal, through
    the real endpoints, so they are a genuine author's notes rather than rows planted to be
    counted - one private and one shared, because the two have different answers afterwards.
    """
    managed = build_managed_tenant(workspace_client, "india")
    victim = managed.co_member

    private = create_note(
        workspace_client,
        victim,
        managed.workspace_id,
        title="Private",
        visibility=Visibility.PRIVATE.value,
    )
    assert private.status_code == 201, private.text
    shared = create_note(
        workspace_client,
        victim,
        managed.workspace_id,
        title="Shared",
        visibility=Visibility.WORKSPACE.value,
    )
    assert shared.status_code == 201, shared.text

    removed = remove_member(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        victim.user_id,
    )
    assert removed.status_code == 204, removed.text

    return managed, victim, (created_note_id(private), created_note_id(shared))


def test_a_removed_member_loses_the_workspace_immediately_on_a_valid_token(
    workspace_client: TestClient, evicted
) -> None:
    """The token still authenticates. The workspace is gone. **Both halves matter.**

    The token is not revoked and must not be: eviction from one workspace is not a logout from the
    product, and a user who is removed from one of five workspaces should not be signed out of the
    other four. What ends is *authorization*, and it ends on the next request because authorization
    is a database read rather than a token claim.

    This is the test that would fail if the membership were ever cached, copied into the access
    token, or resolved once per session - all three of which are the natural performance fix for
    "we query the membership table on every request", and all three of which would turn a removal
    into "access ends within fifteen minutes".
    """
    managed, victim, _ = evicted

    # The credential is still perfectly good.
    assert workspace_client.get("/api/v1/users/me", headers=victim.headers).status_code == 200
    # The workspace is not merely forbidden - it does not exist, as far as they can tell.
    response = read_workspace(workspace_client, victim, managed.workspace_id)
    assert response.status_code == 404, response.text
    assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL


def test_a_removed_member_cannot_list_or_read_the_notes_they_wrote(
    workspace_client: TestClient, evicted
) -> None:
    """Authorship is not access. Their own notes are 404 to them the moment they are out.

    Note permissions are workspace-scoped: a note is reached *through* a workspace the caller is a
    member of, and authorship only widens what a member may do inside one. So the author of a note
    who is no longer a member is refused at the same gate as a stranger, and gets the same 404 -
    which is right, because the alternative is a note-shaped hole through which a removed member
    keeps reading a workspace they were removed from.
    """
    managed, victim, (private_id, shared_id) = evicted

    listed = list_notes(workspace_client, victim, managed.workspace_id)
    assert listed.status_code == 404, listed.text
    assert listed.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL

    for note_id in (private_id, shared_id):
        response = read_note(workspace_client, victim, note_id)
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == NOTE_NOT_FOUND_DETAIL


def test_a_removed_members_notes_are_kept_not_deleted(evicted, db_session: Session) -> None:
    """**Accepted risk R10, asserted as a test.** Removal destroys no content.

    The decision: a removal takes away access and nothing else. Two reasons, and the second is the
    one that settles it.

    1. Removal is reversible - one request re-adds somebody - and content destruction is not. A
       control whose misfire is unrecoverable needs a much better reason than one whose misfire is
       a re-invitation.
    2. If a removal deleted the member's notes, then **removing somebody would be a way to destroy
       the workspace's shared content**, available to any admin, in a single request that reads as
       routine administration. The workspace-visible notes a departing colleague wrote are the
       team's working material; eviction must not be a content-destruction tool wearing an
       access-control name.

    The cost is named, and it is real: the private notes of a removed member are unreachable by
    *anybody* while they are out. The author has no membership, and no other role may read another
    member's private note. The rows sit there, invisible, until the member is re-added or an
    administrator goes to the database. That is tested below, both halves.
    """
    managed, victim, (private_id, shared_id) = evicted

    db_session.expire_all()
    for note_id in (private_id, shared_id):
        note = db_session.get(Note, note_id)
        assert note is not None, "a removal must not delete the member's notes"
        assert note.owner_user_id == victim.user_id
        assert note.workspace_id == managed.workspace_id


def test_nobody_can_read_the_private_notes_of_a_removed_member(
    workspace_client: TestClient, evicted
) -> None:
    """The cost of keeping them, stated as a test rather than as a sentence in a document.

    The owner of the workspace cannot read a removed member's private note, and that is not an
    oversight to be fixed later: `visibility=private` means private, and a rule that made it
    readable "once the author leaves" would mean every private note is one removal away from being
    readable by whoever can issue the removal. The owner holding that power is precisely why it
    must not unlock it.

    So the honest description of the state is: the note exists, it is counted, it is backed up, and
    it is reachable by nobody through the API until the author returns.
    """
    managed, _victim, (private_id, shared_id) = evicted

    for actor in (managed.actor_for(Role.OWNER), managed.actor_for(Role.ADMIN)):
        response = read_note(workspace_client, actor, private_id)
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == NOTE_NOT_FOUND_DETAIL

    # The shared one was and remains the workspace's. Nothing about the removal touched it.
    still_shared = read_note(workspace_client, managed.actor_for(Role.OWNER), shared_id)
    assert still_shared.status_code == 200, still_shared.text


def test_re_adding_the_member_restores_access_to_their_own_notes(
    workspace_client: TestClient, evicted
) -> None:
    """The other side of R10: the state is recoverable, which is what makes the cost acceptable.

    Re-adding restores exactly what was lost, including the private notes nobody could read in the
    meantime, and it restores it **because nothing was deleted**. If removal had deleted the notes,
    this request would restore an empty workspace and the "reversible" claim above would be false.

    Note the re-add is at `member`, not at whatever role they held. That is the add endpoint's
    existing behaviour - a role is granted, not remembered - and it is the right default: a
    reinstated admin should be a deliberate decision, not a side effect of being re-invited.
    """
    managed, victim, (private_id, shared_id) = evicted

    added = add_member(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        email=victim.email,
        role=Role.MEMBER,
    )
    assert added.status_code == 201, added.text

    for note_id in (private_id, shared_id):
        response = read_note(workspace_client, victim, note_id)
        assert response.status_code == 200, response.text
    assert read_workspace(workspace_client, victim, managed.workspace_id).status_code == 200


def test_removing_a_member_does_not_touch_other_peoples_notes(
    workspace_client: TestClient, evicted, db_session: Session
) -> None:
    """The cascade stops at the membership row. Asserted from the database.

    `workspace_memberships` is the parent of nothing: deleting a membership deletes a membership.
    The reason to test it is that the opposite - a `notes.workspace_id` + `notes.author_id`
    composite FK onto the membership, which is a perfectly reasonable-looking schema - would make
    every removal a content deletion silently, at the database level, with no application code to
    review.
    """
    managed, victim, note_ids = evicted
    owner_note = create_note(
        workspace_client, managed.actor_for(Role.OWNER), managed.workspace_id, title="Owner's"
    )
    assert owner_note.status_code == 201, owner_note.text

    second = remove_member(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_admin.user_id,
    )
    assert second.status_code == 204, second.text

    db_session.expire_all()
    assert db_session.get(Note, created_note_id(owner_note)) is not None
    for note_id in note_ids:
        assert db_session.get(Note, note_id) is not None
    assert _role_of(db_session, managed.workspace_id, victim.user_id) is None


# ===================================================== 6. workspace deletion (OWASP API6 + cascade)


def test_deleting_a_workspace_cascades_memberships_and_notes(
    workspace_client: TestClient, db_session: Session
) -> None:
    """The cascade, measured: every membership and every note of that workspace, and only those.

    The counts are taken **before** the deletion and the surviving tenant is counted too, because
    "the notes are gone" and "the notes of that workspace are gone" are different claims and a
    `DELETE FROM notes` with a forgotten `WHERE` satisfies the first. The cascade is declared in
    the schema (`ondelete="CASCADE"`), so what is being tested is that the declaration is really
    there and really reaches both children - there is no application code doing this.

    A privilege note that the migration records and this test depends on: the runtime role holds
    DELETE on `workspaces` and **no DELETE on `notes` at all**, yet this succeeds. PostgreSQL runs
    referential actions as internal triggers that do not check the caller's privileges on the
    child table. So one grant on the parent is, in effect, a grant to destroy every row that
    depends on it, and the authorization that matters for this endpoint is entirely in the
    application.
    """
    victim = build_managed_tenant(workspace_client, "juliett")
    survivor = build_managed_tenant(workspace_client, "kilo")

    for tenant, author in ((victim, victim.co_member), (survivor, survivor.co_member)):
        for visibility in (Visibility.PRIVATE.value, Visibility.WORKSPACE.value):
            created = create_note(
                workspace_client, author, tenant.workspace_id, visibility=visibility
            )
            assert created.status_code == 201, created.text

    db_session.expire_all()
    victim_notes = _notes_in(db_session, victim.workspace_id)
    victim_members = _members_in(db_session, victim.workspace_id)
    survivor_notes = _notes_in(db_session, survivor.workspace_id)
    survivor_members = _members_in(db_session, survivor.workspace_id)
    assert victim_notes == 2
    assert victim_members == 6

    response = delete_workspace(
        workspace_client,
        victim.actor_for(Role.OWNER),
        victim.workspace_id,
        confirm_name=victim.name,
    )
    assert response.status_code == 204, response.text

    db_session.expire_all()
    assert db_session.get(Workspace, victim.workspace_id) is None
    assert _notes_in(db_session, victim.workspace_id) == 0
    assert _members_in(db_session, victim.workspace_id) == 0
    assert _notes_in(db_session, survivor.workspace_id) == survivor_notes
    assert _members_in(db_session, survivor.workspace_id) == survivor_members


def test_a_deletion_leaves_the_audit_trail_behind(
    workspace_client: TestClient, db_session: Session
) -> None:
    """**The point of `audit_events.workspace_id` having no foreign key.** Named in migration 0009.

    Every referential action available on that column destroys or corrupts the record of the
    deletion at the moment it is made: `CASCADE` erases the trail of the workspace's whole life
    including its deletion, `SET NULL` detaches every event from the tenant it happened in, and
    `RESTRICT` makes the workspace undeletable. So the column carries no FK at all, deliberately
    and permanently, and this test is what the decision is worth.

    What is asserted: the `workspace_deleted` event exists afterwards, it still names the
    now-nonexistent workspace, and the events from the workspace's lifetime - its creation, its
    member additions - are all still there. The audit table outlives its subjects, which is the
    only arrangement in which "what happened to that workspace?" has an answer.
    """
    doomed = build_managed_tenant(workspace_client, "lima")
    db_session.expire_all()
    before = set(
        db_session.scalars(
            select(AuditEvent.id).where(AuditEvent.workspace_id == doomed.workspace_id)
        )
    )
    assert before, "the fixture wrote no audit events, so this test would prove nothing"

    response = delete_workspace(
        workspace_client,
        doomed.actor_for(Role.OWNER),
        doomed.workspace_id,
        confirm_name=doomed.name,
    )
    assert response.status_code == 204, response.text

    db_session.expire_all()
    assert db_session.get(Workspace, doomed.workspace_id) is None
    after = list(
        db_session.scalars(
            select(AuditEvent).where(AuditEvent.workspace_id == doomed.workspace_id)
        )
    )
    assert before.issubset({event.id for event in after}), (
        "the workspace's earlier audit events did not survive its deletion"
    )
    types = [event.event_type for event in after]
    assert AuditEventType.WORKSPACE_DELETED in types
    assert AuditEventType.WORKSPACE_CREATED in types


def test_the_wrong_confirmation_name_deletes_nothing(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """**409, and nothing is deleted.** The confirmation is a deliberation control (OWASP API6).

    Why the endpoint asks for the name at all: a `DELETE /workspaces/{id}` with an empty body is
    one request away from being sent by a mis-wired client, a double-clicked button, a retried
    script or a CSRF-shaped request from another origin, and the result is unrecoverable. Requiring
    the caller to *type the name of the thing* makes the request impossible to send by accident
    while leaving it entirely possible to send on purpose. That is the whole of what it does.

    What it is **not**: authentication, authorization, or a secret. Every member of the workspace
    knows the name. It stops accidents, not attackers - the attacker is stopped by `owner`-only
    authorization and by freshness - and treating it as a second factor would be the mistake this
    docstring exists to prevent.

    **409 rather than 422.** The body is well-formed and the field is the right type and length:
    the request is processable, and the server processed it. What failed is a comparison against
    the resource's current state, which is exactly what 409 Conflict describes - and what 422
    would describe is a client that sent the wrong *shape*, sending its author looking for a bug in
    their serializer. (A blank or missing field is a shape error and really is 422, below.)

    The refusal echoes neither name. Not the real one, because the response would then hand the
    confirmation to whoever asked for it and the control would be self-defeating; and not the
    submitted one, because reflecting input into an error body is how a log-injection or a
    stored-XSS lands in a tool that renders it.
    """
    before_workspaces = _count(db_session, Workspace)
    before_memberships = _count(db_session, WorkspaceMembership)

    for wrong in (
        managed.name.upper(),
        managed.name.lower(),
        managed.name + "x",
        "Workspace",
        "a totally different workspace",
    ):
        response = delete_workspace(
            workspace_client,
            managed.actor_for(Role.OWNER),
            managed.workspace_id,
            confirm_name=wrong,
        )
        assert response.status_code == 409, f"{wrong!r} -> {response.text}"
        assert response.json()["detail"] == NAME_MISMATCH_DETAIL
        assert managed.name not in response.text, "the refusal must not echo the real name"
        assert wrong not in response.text, "the refusal must not echo the submitted value"

    db_session.expire_all()
    assert _count(db_session, Workspace) == before_workspaces
    assert _count(db_session, WorkspaceMembership) == before_memberships


def test_the_confirmation_is_case_sensitive_but_whitespace_is_trimmed(
    workspace_client: TestClient, db_session: Session
) -> None:
    """Where the leniency is, and why it stops there.

    **Trimmed:** surrounding whitespace. A name copied out of a UI brings a trailing space with it
    often enough that refusing it would teach users the control is broken rather than careful, and
    a stray space is not a different intention.

    **Not folded:** case. `managed.name.upper()` is refused above. Case folding is where "delete
    the workspace called Production" starts matching "production", and the whole value of the
    control is that the caller reproduced the exact string they are looking at.
    """
    tenant = build_managed_tenant(workspace_client, "mike")

    response = delete_workspace(
        workspace_client,
        tenant.actor_for(Role.OWNER),
        tenant.workspace_id,
        confirm_name=f"  {tenant.name}  ",
    )

    assert response.status_code == 204, response.text
    db_session.expire_all()
    assert db_session.get(Workspace, tenant.workspace_id) is None


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"confirm_name": ""},
        {"confirm_name": "   "},
        {"confirm_name": None},
        {"confirm_name": 42},
        {"confirm_name": ["a", "b"]},
        {"name": "whatever"},
    ],
    ids=["missing", "empty", "blank", "null", "number", "list", "wrong-field-name"],
)
def test_a_malformed_confirmation_is_422_and_deletes_nothing(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, body: dict
) -> None:
    """A body of the wrong *shape* is 422, which is the line between this and the 409 above.

    422 says "I cannot process this request"; 409 says "I processed it and it conflicts with the
    state". A missing field, a null, a number, a list and a misspelled field name are all the
    first. `"   "` is deliberately in this list rather than the 409 list: the validator trims
    before checking the length, so a blank string is an *absent* confirmation and never reaches
    the comparison.

    The last case is the mass-assignment one: `{"name": ...}` is not a near-miss that the schema
    should be helpful about. `extra="forbid"` refuses it, so a client that renamed the field and a
    client that forgot it get the same answer - and nothing is ever silently ignored.
    """
    before = _count(db_session, Workspace)

    response = delete_workspace(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        confirm_name="placeholder",
        json=body,
    )

    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, Workspace) == before


# ------------------------------------------------------------------ mass assignment (OWASP API3)


@pytest.mark.parametrize(
    "body",
    [
        {"role": Role.OWNER.value, "user_id": "00000000-0000-0000-0000-000000000001"},
        {"role": Role.OWNER.value, "workspace_id": "00000000-0000-0000-0000-000000000001"},
        {"role": Role.MEMBER.value, "is_platform_admin": True},
        {"role": Role.MEMBER.value, "from_role": Role.OWNER.value},
        {"role": Role.MEMBER.value, "id": "00000000-0000-0000-0000-000000000001"},
        {"roles": [Role.OWNER.value]},
        {},
        {"role": "superuser"},
        {"role": "OWNER"},
        {"role": None},
    ],
    ids=[
        "user-id",
        "workspace-id",
        "platform-admin",
        "from-role",
        "membership-id",
        "plural",
        "missing",
        "invented-role",
        "wrong-case",
        "null",
    ],
)
def test_the_role_change_body_accepts_exactly_one_field(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, body: dict
) -> None:
    """`extra="forbid"`, enumerated with the fields somebody would actually try to smuggle.

    The two ids are the interesting ones. `user_id` and `workspace_id` are already in the **path**,
    where authorization reads them, so a body copy would be a second source for the same value -
    and the classic form of this bug is a handler that authorizes against the path and writes
    against the body. There is no such field to disagree with, which is a stronger guarantee than
    a test that the two agree.

    `is_platform_admin` is here because it is decision D2's whole claim: the flag appears in no
    input schema anywhere in this API, so sending it is a 422 rather than a privilege escalation.
    This endpoint is a new place to try it, so it is tried.

    `"OWNER"` is refused while `"owner"` is accepted: the role is an enum of exact lowercase
    strings, not a case-insensitive match, because a case-insensitive comparison in an
    authorization path is where `"Admin"`-shaped bypasses live.
    """
    target_role_before = _role_of(db_session, managed.workspace_id, managed.co_member.user_id)

    response = change_member_role(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_member.user_id,
        role=Role.MEMBER,
        json=body,
    )

    assert response.status_code == 422, response.text
    assert (
        _role_of(db_session, managed.workspace_id, managed.co_member.user_id)
        == target_role_before
    )


def test_a_malformed_target_id_is_422_before_anything_is_read(
    workspace_client: TestClient, managed: ManagedTenant
) -> None:
    """A path id that is not a UUID is refused by the type, not by a query.

    Worth asserting because the alternative - a string path parameter interpolated into a
    comparison - is where an injection would go if there were ever raw SQL in this project, and
    because a 500 here would be an information leak of a different kind (a stack trace shaped by
    the input).
    """
    response = change_member_role(
        workspace_client,
        managed.actor_for(Role.OWNER),
        f"{managed.workspace_id}",
        "not-a-uuid",
        role=Role.MEMBER,
    )
    assert response.status_code == 422, response.text


# ================================================================== 7. audit content (OWASP API9)
#
# The route-level question - "does every destructive route write an event?" - is answered by the
# `AUDITED_INVOCATIONS` inventory in test_notes.py, which enumerates the routes from the OpenAPI
# document so a new one cannot be forgotten. What is tested here is the *content*: whether the row
# still answers the question it was written for after the thing it describes is gone.


def test_a_role_change_records_who_what_and_from_what(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """`from_role` is the field that makes the event reconstructible rather than merely present.

    Without it the trail reads "somebody set Dana to member" and the question an investigator is
    actually asking - *was Dana an owner yesterday?* - needs the previous event for the same
    person, and the one before that, and the hope that none is missing. With it each row stands
    alone, which is what matters when the row is the only surviving trace of a workspace.

    The actor is the caller and the subject is the target, and the two are different columns on
    purpose: `actor_user_id` answers "who did this" and the metadata's `member_user_id` answers
    "to whom". An event that conflated them would be unable to describe a self-demotion and an
    eviction in the same vocabulary.
    """
    response = change_member_role(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_admin.user_id,
        role=Role.MEMBER,
    )
    assert response.status_code == 200, response.text

    events = [
        event
        for event in _events_of_type(db_session, AuditEventType.MEMBER_ROLE_CHANGED)
        if event.workspace_id == managed.workspace_id
    ]
    assert len(events) == 1, events
    event = events[0]
    assert event.actor_user_id == managed.actor_for(Role.OWNER).user_id
    assert event.event_metadata == {
        "member_user_id": str(managed.co_admin.user_id),
        "from_role": Role.ADMIN.value,
        "to_role": Role.MEMBER.value,
    }


def test_a_no_op_role_change_writes_no_audit_event(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """Setting the role somebody already has is a 200 and writes nothing.

    The trail is for changes. A row saying "the role was set to admin, from admin" is noise in the
    one place where noise is expensive: an append-only table that an investigator reads by hand,
    and that an attacker can flood by sending the same harmless request in a loop. The request
    still succeeds, because refusing it would make every client have to read before writing.
    """
    before = len(_events_of_type(db_session, AuditEventType.MEMBER_ROLE_CHANGED))

    response = change_member_role(
        workspace_client,
        managed.actor_for(Role.OWNER),
        managed.workspace_id,
        managed.co_admin.user_id,
        role=Role.ADMIN,
    )

    assert response.status_code == 200, response.text
    assert len(_events_of_type(db_session, AuditEventType.MEMBER_ROLE_CHANGED)) == before


def test_a_refused_action_writes_no_audit_event(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session
) -> None:
    """Refusals go to the **log**, not to `audit_events`. The D6 split, applied to this phase.

    The audit table records what happened to the data; the application log records what was
    attempted. Keeping refusals out of the audit table is not indifference to them - a denied
    privilege escalation is logged at WARNING with the actor, the target and both roles - it is
    what keeps an append-only, user-visible table from being floodable by anybody with a token and
    a loop.
    """
    before_changed = len(_events_of_type(db_session, AuditEventType.MEMBER_ROLE_CHANGED))
    before_removed = len(_events_of_type(db_session, AuditEventType.MEMBER_REMOVED))

    refused_change = change_member_role(
        workspace_client,
        managed.actor_for(Role.ADMIN),
        managed.workspace_id,
        managed.co_owner.user_id,
        role=Role.MEMBER,
    )
    assert refused_change.status_code == 403, refused_change.text
    refused_removal = remove_member(
        workspace_client,
        managed.actor_for(Role.MEMBER),
        managed.workspace_id,
        managed.co_admin.user_id,
    )
    assert refused_removal.status_code == 403, refused_removal.text

    assert len(_events_of_type(db_session, AuditEventType.MEMBER_ROLE_CHANGED)) == before_changed
    assert len(_events_of_type(db_session, AuditEventType.MEMBER_REMOVED)) == before_removed


@pytest.mark.parametrize("by_self", [False, True], ids=["evicted", "left"])
def test_a_removal_records_the_role_at_removal_and_whether_it_was_voluntary(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, by_self: bool
) -> None:
    """`by_self` separates "they left" from "they were removed", which the rows cannot otherwise.

    Both are the deletion of a membership row by somebody holding a token, and after the fact the
    row is gone - so without this flag an investigator comparing `actor_user_id` to
    `member_user_id` would be *inferring* consent from an id match. That inference is correct today
    and would stop being correct the moment a platform admin or a support tool can remove somebody
    on their behalf, and nothing would tell the reader the meaning had changed.

    `role_at_removal` exists because the membership row is gone: after an eviction there is no
    longer anywhere to look up what the removed person was. "An owner was removed" and "a member
    was removed" are very different events and only this field distinguishes them afterwards.
    """
    actor = (
        managed.target_for(Role.MEMBER) if by_self else managed.actor_for(Role.OWNER)
    )
    target = managed.target_for(Role.MEMBER)

    response = remove_member(workspace_client, actor, managed.workspace_id, target.user_id)
    assert response.status_code == 204, response.text

    events = [
        event
        for event in _events_of_type(db_session, AuditEventType.MEMBER_REMOVED)
        if event.workspace_id == managed.workspace_id
    ]
    assert len(events) == 1, events
    event = events[0]
    assert event.actor_user_id == actor.user_id
    assert event.event_metadata == {
        "member_user_id": str(target.user_id),
        "by_self": by_self,
        "role_at_removal": Role.MEMBER.value,
    }


def test_a_workspace_deletion_records_what_it_destroyed(
    workspace_client: TestClient, db_session: Session
) -> None:
    """The counts are the only surviving measure of the blast radius.

    After the cascade there is nothing left to count: the memberships and the notes are gone, and
    no row anywhere says how many there were. So the event records them, taken inside the same
    transaction that does the deleting - which is what makes them the real numbers rather than a
    reading from before somebody else's concurrent write.

    **A limitation, named rather than left to be discovered:** one event is written for the whole
    deletion, not one `member_removed` per evicted member. So a member who asks "why did I lose
    access to that workspace?" finds a `workspace_deleted` event and a count, not a row about
    themselves. The alternative - N audit rows for one action - makes a workspace deletion able to
    write unboundedly many rows into an append-only table, which is a worse property than an
    imprecise answer to that question. It is recorded in `audit_service` and in the phase report.
    """
    doomed = build_managed_tenant(workspace_client, "november")
    for visibility in (Visibility.PRIVATE.value, Visibility.WORKSPACE.value):
        created = create_note(
            workspace_client, doomed.co_member, doomed.workspace_id, visibility=visibility
        )
        assert created.status_code == 201, created.text

    response = delete_workspace(
        workspace_client,
        doomed.actor_for(Role.OWNER),
        doomed.workspace_id,
        confirm_name=doomed.name,
    )
    assert response.status_code == 204, response.text

    events = [
        event
        for event in _events_of_type(db_session, AuditEventType.WORKSPACE_DELETED)
        if event.workspace_id == doomed.workspace_id
    ]
    assert len(events) == 1, events
    event = events[0]
    assert event.actor_user_id == doomed.actor_for(Role.OWNER).user_id
    assert event.event_metadata == {"member_count": 6, "note_count": 2}


def test_no_audit_event_or_log_line_carries_the_workspace_name(
    workspace_client: TestClient, managed: ManagedTenant, db_session: Session, caplog
) -> None:
    """The confirmation value is never written anywhere, and neither is the real name.

    It is not a secret - every member knows it - so this is not about confidentiality. It is about
    not copying caller-supplied text into a log that something else renders, and about the
    confirmation control not leaking its own answer into a place an attacker might read before they
    have the workspace. The event identifies the workspace by **id**, which is what every other
    event in the table does.
    """
    with caplog.at_level("INFO"):
        mismatch = delete_workspace(
            workspace_client,
            managed.actor_for(Role.OWNER),
            managed.workspace_id,
            confirm_name="a-name-that-should-never-be-logged",
        )
        assert mismatch.status_code == 409, mismatch.text
        deleted = delete_workspace(
            workspace_client,
            managed.actor_for(Role.OWNER),
            managed.workspace_id,
            confirm_name=managed.name,
        )
        assert deleted.status_code == 204, deleted.text

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert "a-name-that-should-never-be-logged" not in logged
    assert managed.name not in logged

    events = _events_of_type(db_session, AuditEventType.WORKSPACE_DELETED)
    for event in events:
        assert managed.name not in str(event.event_metadata)
