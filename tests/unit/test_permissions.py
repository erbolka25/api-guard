"""The permission matrix, enumerated exhaustively. No database, no application, no HTTP.

These are unit tests because `app/core/permissions.py` is a pure function of two enums, and that
is the whole reason it was built that way: **3 roles x N actions is a finite set, so the policy
can be checked completely rather than sampled.** A policy you can only reach through a request is
a policy nobody enumerates - you end up testing the four combinations somebody thought of, which
are the four that are right.

The integration tests next door (`tests/integration/test_workspaces.py`) assert that the API
*enforces* this policy. These assert that the policy *is what we decided*. Both are needed: a
correct matrix that no endpoint consults, and a faithfully enforced matrix that says the wrong
thing, fail in exactly the same way and are fixed in different files.

The three tests that matter most here are not the allow/deny cases - they are the three
completeness tests, because those are what make this file keep working as the enum grows. A table
test over today's enum passes forever while somebody adds an action nobody decided about.
"""

from __future__ import annotations

import itertools

import pytest

from app.core.permissions import (
    ASSIGNABLE_ROLES,
    MANAGEABLE_ROLES,
    PERMISSIONS,
    ROLE_ORDER,
    Action,
    Role,
    UndeclaredActionError,
    authorize,
    may_assign,
    may_manage,
    requires_fresh_authentication,
)

# ----------------------------------------------------------------- completeness (the real control)


def test_every_action_has_a_declared_policy() -> None:
    """Adding an `Action` without deciding who may perform it must fail HERE.

    This is the test the whole module is built around. Without it, a new action would reach
    `authorize()` with no entry, and whatever `authorize()` did on a miss would become the policy
    - a policy nobody wrote, for an endpoint somebody shipped.

    Asserted as **equality**, not as a subset. A subset check in one direction would pass with an
    action nobody decided about; in the other direction it would pass with a stale entry for an
    action that no longer exists, which is a decision about nothing that a reader would
    reasonably take for a live rule.
    """
    assert set(PERMISSIONS) == set(Action)


def test_every_role_has_a_declared_assignment_policy() -> None:
    """Adding a `Role` without deciding what it may grant must fail HERE.

    Same shape, and the consequence of missing it is worse: a fourth role with no entry would
    raise inside a request, so the first person to hold the new role would get a 500 on the
    member-add endpoint. Equality again - a stale entry for a removed role is as much a finding
    as a missing one for a new one.
    """
    assert set(ASSIGNABLE_ROLES) == set(Role)


def test_role_order_lists_every_role_exactly_once() -> None:
    """`ROLE_ORDER` is used by the documentation renderer, so an omission silently drops a row.

    A role missing from `ROLE_ORDER` would simply not appear in the table in
    `docs/SECURITY_ARCHITECTURE.md` - and a permission table with a missing row does not look
    broken, it looks like a role that has no permissions.
    """
    assert sorted(ROLE_ORDER) == sorted(Role)
    assert len(ROLE_ORDER) == len(set(ROLE_ORDER))


# ----------------------------------------------------------------- the matrix, every cell
#
# Generated from the enums with `itertools.product`, so the parametrisation grows by itself when
# either enum does - and every new cell arrives as an explicit expectation in EXPECTED_MATRIX
# below or as a KeyError here. A hand-written list of cases would be a list somebody has to
# remember to extend, which is the thing this file exists to avoid.

#: The decisions, written out INDEPENDENTLY of `PERMISSIONS`.
#:
#: This duplication is the point and not an oversight. A test that asked
#: `authorize(role, action) == (role in PERMISSIONS[action])` would be asserting that a dict
#: lookup is a dict lookup: it would pass for *any* matrix, including one where a member may add
#: owners. The expectation has to be stated separately for the test to be able to disagree with
#: the code - which is exactly what should happen when somebody edits the matrix without
#: intending a policy change.
EXPECTED_MATRIX: dict[tuple[Role, Action], bool] = {
    # Every member may read a workspace they belong to. A `member` who could not read the
    # workspace they are a member of would make membership meaningless.
    (Role.OWNER, Action.WORKSPACE_READ): True,
    (Role.ADMIN, Action.WORKSPACE_READ): True,
    (Role.MEMBER, Action.WORKSPACE_READ): True,
    # Owners and admins may add members; a member may not. Which ROLE may be granted is a
    # separate question - see the assignment matrix below - and an admin passing this cell while
    # failing `may_assign(admin, admin)` is the central API5 case of this phase.
    (Role.OWNER, Action.MEMBER_ADD): True,
    (Role.ADMIN, Action.MEMBER_ADD): True,
    (Role.MEMBER, Action.MEMBER_ADD): False,
    # Phase 3b. Every role may write a note in a workspace they belong to - a `member` who could
    # not would be a spectator - and every role may ask for the list. Both rows are all-yes, and
    # both are still decisions: what a caller may do TO a note once it exists is the object-level
    # policy's question (see tests/unit/test_note_permissions.py), not this table's.
    (Role.OWNER, Action.NOTE_CREATE): True,
    (Role.ADMIN, Action.NOTE_CREATE): True,
    (Role.MEMBER, Action.NOTE_CREATE): True,
    (Role.OWNER, Action.NOTE_LIST): True,
    (Role.ADMIN, Action.NOTE_LIST): True,
    (Role.MEMBER, Action.NOTE_LIST): True,
    # Phase 3c-1, the destructive four.
    #
    # Changing somebody's role, and removing somebody: owners and admins may ask, members may
    # not. These cells are the COARSEST of the three checks each of those actions must pass -
    # an admin passes here and must still fail `may_manage` for an admin or an owner and
    # `may_assign` for anything above `member`. A reader who takes these two `True`s for "an
    # admin may demote an owner" has read one table of three.
    (Role.OWNER, Action.MEMBER_ROLE_CHANGE): True,
    (Role.ADMIN, Action.MEMBER_ROLE_CHANGE): True,
    (Role.MEMBER, Action.MEMBER_ROLE_CHANGE): False,
    (Role.OWNER, Action.MEMBER_REMOVE): True,
    (Role.ADMIN, Action.MEMBER_REMOVE): True,
    (Role.MEMBER, Action.MEMBER_REMOVE): False,
    # Leaving: every role, owner included. An owner who could not leave would be in a workspace
    # with no way out but deleting it, which destroys everybody else's content to solve one
    # person's problem. What stops the LAST owner walking away is the invariant - a 409 and a
    # state rule - not a missing permission, and keeping the two apart is what lets the caller be
    # told which of the two refused them.
    (Role.OWNER, Action.MEMBER_LEAVE): True,
    (Role.ADMIN, Action.MEMBER_LEAVE): True,
    (Role.MEMBER, Action.MEMBER_LEAVE): True,
    # Deleting a workspace: the owner alone. Not an admin - this is the only action in the API
    # that irreversibly destroys content belonging to users who did not ask for it.
    (Role.OWNER, Action.WORKSPACE_DELETE): True,
    (Role.ADMIN, Action.WORKSPACE_DELETE): False,
    (Role.MEMBER, Action.WORKSPACE_DELETE): False,
}


def test_the_expected_matrix_covers_every_cell() -> None:
    """The independent expectation must itself be complete, or a cell goes unasserted.

    Without this, a new action would add three cells to the parametrisation, each of which would
    fail on a `KeyError` - which *is* a failure, but one that reads as a broken test rather than
    as "you added an action and did not say who may do it". This one fails with the cells named.
    """
    assert set(EXPECTED_MATRIX) == set(itertools.product(Role, Action))


@pytest.mark.parametrize(
    ("role", "action"),
    list(itertools.product(Role, Action)),
    ids=lambda value: value.value,
)
def test_every_role_action_pair_matches_the_decision(role: Role, action: Action) -> None:
    """Every cell of the matrix, allow and deny alike, as its own test case.

    One case per cell rather than one test looping over them, so a failure names the pair in the
    summary line - `[owner-member:add]` - instead of reporting that a dict did not match a dict.
    """
    assert authorize(role, action) is EXPECTED_MATRIX[(role, action)]


# ----------------------------------------------------------------- role assignment, every cell

#: Who may grant what, stated independently of `ASSIGNABLE_ROLES` for the same reason as above.
#:
#: The two `False` cells on the `admin` row are the privilege-escalation control of this phase
#: (OWASP API5 / threat T5.2). An admin who could grant `admin` would have a peer they did not
#: have to convince anybody about; one who could grant `owner` would have a takeover. Both are
#: reached through an endpoint the admin is *legitimately allowed to call*, which is why no check
#: on the endpoint could catch either.
EXPECTED_ASSIGNMENTS: dict[tuple[Role, Role], bool] = {
    (Role.OWNER, Role.OWNER): True,
    (Role.OWNER, Role.ADMIN): True,
    (Role.OWNER, Role.MEMBER): True,
    (Role.ADMIN, Role.OWNER): False,
    (Role.ADMIN, Role.ADMIN): False,
    (Role.ADMIN, Role.MEMBER): True,
    (Role.MEMBER, Role.OWNER): False,
    (Role.MEMBER, Role.ADMIN): False,
    (Role.MEMBER, Role.MEMBER): False,
}


def test_the_expected_assignments_cover_every_pair() -> None:
    assert set(EXPECTED_ASSIGNMENTS) == set(itertools.product(Role, Role))


@pytest.mark.parametrize(
    ("actor_role", "target_role"),
    list(itertools.product(Role, Role)),
    ids=lambda value: value.value,
)
def test_every_assignment_pair_matches_the_decision(
    actor_role: Role, target_role: Role
) -> None:
    assert may_assign(actor_role, target_role) is EXPECTED_ASSIGNMENTS[(actor_role, target_role)]


def test_nobody_may_grant_a_role_above_their_own() -> None:
    """The invariant behind the assignment table, asserted as a property rather than a list.

    `EXPECTED_ASSIGNMENTS` is nine literal booleans; this says *why* they are those nine. If
    somebody later widens a cell - letting an admin grant `admin`, say - the cell test fails with
    "this is not what we decided" and this one fails with "this breaks the rule the decisions
    were derived from". The second message is the one that explains the first.

    The property: the privilege ceiling of a workspace cannot be raised from inside it. Phrased
    as a rank comparison over `ROLE_ORDER`, which is the one place in the project where ranking
    roles is legitimate - it is a test *about* the table, not a shortcut used to implement it.
    """
    rank = {role: index for index, role in enumerate(ROLE_ORDER)}
    for actor_role, target_role in itertools.product(Role, Role):
        if rank[target_role] > rank[actor_role]:
            assert not may_assign(actor_role, target_role), (
                f"{actor_role.value} must not be able to grant the higher role "
                f"{target_role.value}"
            )


def test_a_member_may_grant_nothing_at_all() -> None:
    """Called out separately because an empty set is the easiest thing to get wrong.

    An absent key and an empty value behave identically at runtime and differently to a reader,
    and the completeness test above would accept neither silently - but this asserts the
    *behaviour* rather than the table's shape, so it holds even if the representation changes.
    """
    assert ASSIGNABLE_ROLES[Role.MEMBER] == frozenset()
    for target_role in Role:
        assert not may_assign(Role.MEMBER, target_role)


# ----------------------------------------------------------------- fail-closed, and loudly


def test_an_undeclared_action_raises_rather_than_denying_silently() -> None:
    """A hole in the policy table must be diagnosable, not merely safe.

    Both options are fail-closed. Returning `False` on a miss would deny every caller including
    the owner, which looks like a policy somebody chose and gets investigated as "why can't
    owners do this?" rather than as "this action was never declared". Raising says which.

    The condition is unreachable while `test_every_action_has_a_declared_policy` passes, and is
    asserted anyway, because "unreachable" is a statement about today's table and this is the
    behaviour that catches the day it stops being true.
    """
    # A plausible future action that is deliberately NOT declared. It was `workspace:delete`
    # until Phase 3c-1 declared that one, which is the test doing its job on itself: a sentinel
    # that becomes real stops being a sentinel, and the failure said so by name.
    undeclared = "workspace:rename"
    with pytest.raises(UndeclaredActionError, match="has no entry in PERMISSIONS"):
        authorize(Role.OWNER, undeclared)  # type: ignore[arg-type]


def test_an_undeclared_role_raises_rather_than_granting_nothing_silently() -> None:
    with pytest.raises(UndeclaredActionError, match="has no entry in ASSIGNABLE_ROLES"):
        may_assign("superuser", Role.MEMBER)  # type: ignore[arg-type]


def test_the_matrix_has_no_platform_admin_escape_hatch() -> None:
    """Decision D2 / threat T5.5, asserted as the absence it is.

    A "platform admins may do anything" short-circuit is the standard way a tenant boundary
    stops meaning anything, and it is usually added in good faith for a support tool. The way not
    to have it is not to write it - and the way to notice somebody writing it is to assert that
    nothing in this module mentions it, which a reader cannot do by inspection once the file is
    long.
    """
    import inspect

    import app.core.permissions as permissions_module

    source = inspect.getsource(permissions_module)
    # The docstring discusses it on purpose, so the assertion is about CODE: no attribute access
    # and no comparison against the flag.
    code_lines = [
        line
        for line in source.splitlines()
        if "is_platform_admin" in line and not line.lstrip().startswith("#")
    ]
    offending = [line for line in code_lines if "``" not in line and "`" not in line]
    assert offending == [], f"permissions.py must not read is_platform_admin: {offending}"


def test_authorize_is_a_pure_function_of_its_arguments() -> None:
    """No request, no session, no user, no workspace - and therefore nothing to mock.

    Asserted against the signature rather than trusted, because the value of this property is
    that it cannot quietly erode: the moment somebody adds a `db` or `request` parameter "just to
    log something", the policy stops being enumerable without an application and this file stops
    being able to check it completely.
    """
    import inspect

    from app.core.permissions import authorize as authorize_function

    parameters = list(inspect.signature(authorize_function).parameters)
    assert parameters == ["role", "action"]


# ================================================================= management, every cell (3c-1)
#
# The THIRD table, and the one Phase 3c-1 added because the first two could not express its
# question. `PERMISSIONS` is keyed by *(role, action)* and `ASSIGNABLE_ROLES` by *(actor role,
# role granted)*; neither has a key for the **target's current role**, which is what "an admin
# may not touch another admin" is about.


def test_every_role_has_a_declared_management_policy() -> None:
    """Adding a `Role` without deciding whose membership it may touch must fail HERE.

    The same shape as the other two completeness tests and with the same consequence of missing
    it: a fourth role with no entry would raise inside a request, so the first person to hold the
    new role would get a 500 on the role-change endpoint rather than a decision.

    Equality, not a subset, in both directions - a stale entry for a removed role is a decision
    about nothing that a reader would reasonably take for a live rule.
    """
    assert set(MANAGEABLE_ROLES) == set(Role)


#: Whose membership each role may act on, stated independently of `MANAGEABLE_ROLES`.
#:
#: The three `False` cells on the `admin` row are the eviction-and-demotion half of this phase's
#: privilege-escalation control (OWASP API5 / threat T5.2). `(ADMIN, OWNER)` is the takeover: an
#: admin who could act on an owner could evict the owner and be alone in the workspace with the
#: highest remaining role. `(ADMIN, ADMIN)` is the quieter one and is the cell most likely to be
#: argued with - see the test below for why it is not merely "tidier" to refuse it.
EXPECTED_MANAGEMENT: dict[tuple[Role, Role], bool] = {
    # The owner may act on anybody, themselves included. Self-inclusion is load-bearing: the
    # ownership-transfer flow is "promote a successor, then step down", and the second half is an
    # owner acting on an owner. Without this cell a workspace could never be handed over.
    (Role.OWNER, Role.OWNER): True,
    (Role.OWNER, Role.ADMIN): True,
    (Role.OWNER, Role.MEMBER): True,
    # An admin may act on members and on nobody else - not on an owner, and not on another admin
    # (which also means not on themselves, so an admin cannot self-demote; they leave instead).
    (Role.ADMIN, Role.OWNER): False,
    (Role.ADMIN, Role.ADMIN): False,
    (Role.ADMIN, Role.MEMBER): True,
    # A member may act on nobody. Leaving is a different action and is not filtered through this
    # table at all, which is why this row does not trap anybody.
    (Role.MEMBER, Role.OWNER): False,
    (Role.MEMBER, Role.ADMIN): False,
    (Role.MEMBER, Role.MEMBER): False,
}


def test_the_expected_management_cells_cover_every_pair() -> None:
    assert set(EXPECTED_MANAGEMENT) == set(itertools.product(Role, Role))


@pytest.mark.parametrize(
    ("actor_role", "target_role"),
    list(itertools.product(Role, Role)),
    ids=lambda value: value.value,
)
def test_every_management_pair_matches_the_decision(
    actor_role: Role, target_role: Role
) -> None:
    assert may_manage(actor_role, target_role) is EXPECTED_MANAGEMENT[(actor_role, target_role)]


def test_nobody_may_act_on_a_role_above_their_own() -> None:
    """The property the nine literals above were derived from, asserted as a property.

    Same relationship to `EXPECTED_MANAGEMENT` as `test_nobody_may_grant_a_role_above_their_own`
    has to the assignment table: the cells say *what* and this says *why*, so widening one cell
    produces two failures - "this is not what we decided" and "this breaks the rule the decisions
    came from". The second message explains the first.

    The rule: a workspace's privilege ceiling cannot be reached from below. An admin who could
    act on an owner's membership could remove the owner, which is a takeover performed through an
    endpoint the admin is legitimately allowed to call.
    """
    rank = {role: index for index, role in enumerate(ROLE_ORDER)}
    for actor_role, target_role in itertools.product(Role, Role):
        if rank[target_role] > rank[actor_role]:
            assert not may_manage(actor_role, target_role), (
                f"{actor_role.value} must not be able to act on the higher role "
                f"{target_role.value}"
            )


def test_an_admin_may_not_act_on_a_peer_admin() -> None:
    """Called out on its own, because this cell is the one that looks like excess caution.

    It is not about rank - two admins are equals, so the rule above does not reach it. Refusing
    it closes a specific sequence: one admin demotes or removes every other admin, one request
    each, and is then the only administrator the owner has left to rely on. Nothing in that
    sequence is a privilege the admin did not have, and no individual step is suspicious.

    The cost is that an admin cannot demote *themselves* to `member`, since they are an admin
    too. Accepted, and small: an admin who wants out leaves, which `MEMBER_LEAVE` permits to
    every role.
    """
    assert not may_manage(Role.ADMIN, Role.ADMIN)
    assert MANAGEABLE_ROLES[Role.ADMIN] == frozenset({Role.MEMBER})


def test_a_member_may_act_on_nobody_at_all() -> None:
    """An empty set is the easiest thing to get wrong, so the behaviour is asserted, not the
    table's shape."""
    assert MANAGEABLE_ROLES[Role.MEMBER] == frozenset()
    for target_role in Role:
        assert not may_manage(Role.MEMBER, target_role)


def test_an_undeclared_role_raises_rather_than_managing_nothing_silently() -> None:
    with pytest.raises(UndeclaredActionError, match="has no entry in MANAGEABLE_ROLES"):
        may_manage("superuser", Role.MEMBER)  # type: ignore[arg-type]


def test_the_three_checks_are_independent_for_an_admin() -> None:
    """The reason there are three tables, as a single assertion a reviewer can read.

    Two escalation attempts an admin can make, each of which passes two of the three checks and
    is stopped by the third. A single combined check would have to catch both at once, and the
    version somebody writes in a hurry (`if target_role is Role.OWNER: raise`) catches only the
    first:

    - **promoting a member to admin** passes `authorize` (an admin may change roles) and
      `may_manage` (an admin may act on a member), and must fail `may_assign`.
    - **demoting a peer admin to member** passes `authorize` and `may_assign` (an admin may grant
      `member`), and must fail `may_manage`.

    If this test ever passes with one of the tables deleted, the tables were not independent.
    """
    assert authorize(Role.ADMIN, Action.MEMBER_ROLE_CHANGE)

    # Promotion: stopped only by the assignment table.
    assert may_manage(Role.ADMIN, Role.MEMBER)
    assert not may_assign(Role.ADMIN, Role.ADMIN)

    # Demotion of a peer: stopped only by the management table.
    assert may_assign(Role.ADMIN, Role.MEMBER)
    assert not may_manage(Role.ADMIN, Role.ADMIN)


# ================================================================= the freshness policy (3c-1)
#
# `requires_fresh_authentication` decides WHICH actions need a recent password verification. The
# mechanism that enforces it - reading `auth_time` off the family row, comparing it against the
# configured window, answering the RFC 9470 challenge - is 2c-4's `require_fresh_authentication`
# in `app/api/deps.py` and is tested over HTTP in `tests/integration/test_membership_actions.py`.
# These tests are about the policy only, which is why they need no database and no clock.

#: Every (action, roles-touched) combination the three call sites can produce, with the decision.
#:
#: Written out independently of `FRESHNESS_REQUIRED_ACTIONS` and `FRESHNESS_REQUIRED_ROLES` for
#: the reason `EXPECTED_MATRIX` is: a test that asked `requires_fresh_authentication(a, r) ==
#: (a in FRESHNESS_REQUIRED_ACTIONS or ...)` would be asserting that a set lookup is a set
#: lookup, and would pass for a policy that required freshness for nothing at all.
EXPECTED_FRESHNESS: dict[tuple[Action, tuple[Role, ...]], bool] = {
    # Workspace deletion: unconditional, and the only action in that set. Irreversible, and it
    # destroys the notes of people who did not ask.
    (Action.WORKSPACE_DELETE, ()): True,
    # Role changes: the two-role form, because a change has a role it leaves and a role it takes.
    # `owner` on EITHER end requires freshness - a promotion hands over total control of the
    # tenant, a demotion takes a workspace away from the person whose it is.
    (Action.MEMBER_ROLE_CHANGE, (Role.MEMBER, Role.OWNER)): True,
    (Action.MEMBER_ROLE_CHANGE, (Role.ADMIN, Role.OWNER)): True,
    (Action.MEMBER_ROLE_CHANGE, (Role.OWNER, Role.ADMIN)): True,
    (Action.MEMBER_ROLE_CHANGE, (Role.OWNER, Role.MEMBER)): True,
    # member <-> admin: NOT required. Recoverable with one more request, by an owner who still
    # holds the workspace - and the owner is what freshness protects.
    (Action.MEMBER_ROLE_CHANGE, (Role.MEMBER, Role.ADMIN)): False,
    (Action.MEMBER_ROLE_CHANGE, (Role.ADMIN, Role.MEMBER)): False,
    # Removal: the one-role form, the role the target holds right now.
    (Action.MEMBER_REMOVE, (Role.OWNER,)): True,
    (Action.MEMBER_REMOVE, (Role.ADMIN,)): False,
    (Action.MEMBER_REMOVE, (Role.MEMBER,)): False,
    # Leaving: same rule, applied to the leaver's own role. An owner stepping out of a workspace
    # is the removal of an owner whoever issued it.
    (Action.MEMBER_LEAVE, (Role.OWNER,)): True,
    (Action.MEMBER_LEAVE, (Role.ADMIN,)): False,
    (Action.MEMBER_LEAVE, (Role.MEMBER,)): False,
    # The read-only and additive actions, for completeness: freshness is for destruction.
    (Action.WORKSPACE_READ, ()): False,
    (Action.MEMBER_ADD, (Role.MEMBER,)): False,
    (Action.MEMBER_ADD, (Role.ADMIN,)): False,
    # Adding somebody AS an owner does require it, and this is the cell that shows the policy is
    # keyed on the role rather than on the endpoint. The member-add endpoint does not consult the
    # gate today (it is additive, and 3a shipped before the gate existed) - so this row is the
    # policy being ready for an endpoint that is not yet asking, which is recorded in the roadmap
    # as an inconsistency rather than claimed as a control.
    (Action.MEMBER_ADD, (Role.OWNER,)): True,
    (Action.NOTE_CREATE, ()): False,
    (Action.NOTE_LIST, ()): False,
}


def test_the_freshness_policy_covers_every_action() -> None:
    """Every `Action` must appear somewhere in the expectation above.

    Not a full product - the number of roles an action touches differs by action, so the product
    would contain combinations no call site can produce - but every action must be *named*, which
    is what makes a new destructive action without a freshness decision a failing test here.
    """
    covered = {action for action, _ in EXPECTED_FRESHNESS}
    assert covered == set(Action), (
        "every Action must have at least one freshness expectation. Missing: "
        f"{sorted(a.value for a in set(Action) - covered)}"
    )


@pytest.mark.parametrize(
    ("action", "roles"),
    sorted(EXPECTED_FRESHNESS, key=lambda key: (key[0].value, [r.value for r in key[1]])),
    ids=lambda value: (
        value.value if isinstance(value, Action) else "+".join(r.value for r in value) or "none"
    ),
)
def test_every_freshness_decision_matches(action: Action, roles: tuple[Role, ...]) -> None:
    assert requires_fresh_authentication(action, *roles) is EXPECTED_FRESHNESS[(action, roles)]


def test_freshness_is_required_for_owner_in_either_direction() -> None:
    """The property behind the table: the rule follows the privilege, not the endpoint.

    Promoting to `owner`, demoting from `owner` and removing an `owner` are three operations and
    one risk. A policy keyed per action would have to name all three and would silently miss the
    fourth the day somebody adds one - which is exactly why `FRESHNESS_REQUIRED_ROLES` is keyed
    on the role.
    """
    for other in Role:
        assert requires_fresh_authentication(Action.MEMBER_ROLE_CHANGE, other, Role.OWNER)
        assert requires_fresh_authentication(Action.MEMBER_ROLE_CHANGE, Role.OWNER, other)


def test_no_freshness_requirement_is_satisfied_by_an_empty_role_list() -> None:
    """A role-dependent action asked with no roles must answer False, not True.

    The failure mode this guards: a call site that forgot to pass the roles would get "fresh
    required: no" - which is the safe-looking answer and the wrong one. It is asserted so that
    the *absence* of a requirement is visibly a consequence of the policy rather than of a
    missing argument, and the integration tests are what prove the call sites really pass them.
    """
    assert not requires_fresh_authentication(Action.MEMBER_ROLE_CHANGE)
    assert not requires_fresh_authentication(Action.MEMBER_REMOVE)
    # And the unconditional one is unaffected by having no roles, which is the point of it being
    # in the action set rather than the role set.
    assert requires_fresh_authentication(Action.WORKSPACE_DELETE)


def test_an_undeclared_action_raises_rather_than_answering_no_freshness() -> None:
    """A gate that opens when its input is missing is not a gate.

    An action with no entry in `PERMISSIONS` is a programming error, and answering "no freshness
    needed" for one would be the dangerous direction of fail-open - so this raises, exactly as
    `authorize` does for the same input.
    """
    with pytest.raises(UndeclaredActionError, match="has no entry in PERMISSIONS"):
        requires_fresh_authentication("workspace:rename")  # type: ignore[arg-type]
