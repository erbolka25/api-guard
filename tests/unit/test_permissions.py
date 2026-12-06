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
    PERMISSIONS,
    ROLE_ORDER,
    Action,
    Role,
    UndeclaredActionError,
    authorize,
    may_assign,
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
    undeclared = "workspace:delete"  # a real Phase 3c action, deliberately not declared yet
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
