"""The permission matrix: who may do what, in one table, as code.

This module is the answer to OWASP **API5:2023 (Broken Function Level Authorization)**, and the
shape of the answer matters more than its contents.

Why a table and not checks in the routes
----------------------------------------
The classic API5 bug is not a wrong check. It is a **missing** one: eleven endpoints land in one
phase, ten of them say ``if role != "owner": raise``, and the eleventh does not, because the
person writing it was thinking about the feature. Nothing fails. No test is red. The endpoint
works perfectly for everybody, which is the problem.

Scattered checks fail that way because there is no artifact that *lists the decisions*. Here
there is one: :data:`PERMISSIONS` maps every :class:`Action` to the roles allowed to perform it,
and ``tests/integration/test_permissions.py`` asserts that **every member of the enum appears in
the table**. So adding an action without deciding who may do it is a red test naming the action,
at the moment the enum grows - not a discovery during an incident.

The second property is that the matrix is *readable*. A reviewer can answer "what can an admin
do?" by reading one dict, instead of grepping for role comparisons and hoping the grep was
exhaustive. `docs/SECURITY_ARCHITECTURE.md` renders the same table for humans, and a test
asserts the document and this module agree - so the documentation cannot drift into being a
description of what the code used to do.

Why this module knows nothing about HTTP or the database
--------------------------------------------------------
:func:`authorize` is a pure function of two enums. It does not take a request, a session, a user
or a workspace id, and it cannot raise an ``HTTPException``. That is deliberate:

- it is exhaustively testable without a database or an application - 3 roles x N actions is a
  parametrised table test, and a pure function is the only kind you can enumerate completely;
- the *enforcement* - deciding that a denial is a 403, and that a non-member is a 404 - is a
  separate decision that lives in ``app/services/authorization_service.py``. Mixing the two
  would mean the policy could only be tested through a request, and a policy you can only reach
  through HTTP is a policy nobody enumerates.

Workspace **creation** is deliberately absent from the matrix
-------------------------------------------------------------
``POST /api/v1/workspaces`` has no entry here, and that is not an oversight. The matrix maps
*(role, action)*, and at the moment a workspace is created the caller has **no role in it** -
the workspace does not exist, so no membership can. Creation is gated by authentication alone.
Putting a ``WORKSPACE_CREATE`` action in this table would require inventing a role for a caller
who has none, which is exactly the kind of fiction that later gets used to answer a real
question wrongly.

(What *does* bound creation is rate limiting and, in a later phase, a per-user workspace cap.
Neither is an authorization question.)

Decision D1, restated because it is the thing most easily lost
--------------------------------------------------------------
Roles are **workspace-scoped**. A :class:`Role` value is meaningless on its own; it is always
the role on *one* membership row. ``admin`` in workspace A confers nothing in workspace B, and
nothing in this module takes a role without also having been handed the workspace it came from
(see the service layer, which resolves the membership before it ever calls :func:`authorize`).

``User.is_platform_admin`` appears nowhere in this file, per decision **D2**: it guards
``/api/v1/admin/*`` only and never bypasses a workspace check. A short-circuit here - "platform
admins may do anything" - is threat **T5.5**, and the way to not have it is to not write it.
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    """A membership's role. **Workspace-scoped** (D1): meaningful only with its workspace.

    ``StrEnum`` rather than a plain class of constants, which is the opposite of the choice made
    for ``AuditEventType`` - and the difference is worth stating, because the reasoning is not
    "whichever felt nicer".

    ``AuditEventType`` is a plain class because its values have to be written into a ``CHECK``
    constraint inside a migration, and a migration cannot import application code; so the list
    necessarily exists twice and a test asserts the two agree. That is also true of ``Role``'s
    values - they are in migration 0009's ``CHECK`` too - but ``Role`` has a second job
    ``AuditEventType`` does not: it is a **key into the permission matrix**, and it is compared,
    iterated and used as a parameter type throughout the service layer. An enum gives that an
    exhaustive membership (``set(Role)``), which is what lets the matrix tests prove they cover
    every role rather than every role somebody remembered. ``StrEnum`` specifically, so the
    value stored in the database is the plain string ``"owner"`` and a comparison against one
    cannot silently be false.
    """

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


#: Every role, in increasing order of privilege. Used by the documentation renderer and by the
#: tests; **not** by :func:`authorize`, which looks roles up rather than comparing them.
#:
#: Why authorization is not ``caller_role >= required_role``. A rank comparison assumes
#: privilege is a total order and that every action is "this level and above". The moment one
#: action is *not* - an audit log an admin may read and an owner may also read, say, or a future
#: action restricted to exactly one role - a rank check has to be special-cased, and the
#: special case is written by whoever adds the action rather than reviewed as a policy change.
#: An explicit set per action cannot have that bug: there is nothing to be clever with.
ROLE_ORDER: tuple[Role, ...] = (Role.MEMBER, Role.ADMIN, Role.OWNER)


class Action(StrEnum):
    """Every permission-checked operation in the API.

    One member per thing a caller can *ask the system to do* that depends on their role. The
    names are ``<resource>:<verb>`` so a new resource's actions group together when the enum is
    read top to bottom.

    This enum is small because Phase 3a is small: workspaces and memberships exist, notes do not
    (3b), and member removal and role changes do not (3c). It is **not** pre-populated with
    actions for endpoints that do not exist yet, because an action with no call site has a
    policy nobody can verify against behaviour - the matrix would claim a decision the system
    cannot honour, which is worse than an empty row.
    """

    #: Read a workspace's own record: ``GET /api/v1/workspaces/{id}``.
    #: Every member may; that is what membership means.
    WORKSPACE_READ = "workspace:read"

    #: Add a member: ``POST /api/v1/workspaces/{id}/members``.
    #: Permission to add *somebody* . **Which role may be granted is a separate decision** -
    #: see :data:`ASSIGNABLE_ROLES`, and the note below on why the two are not one table.
    MEMBER_ADD = "member:add"


#: **The matrix.** action -> the roles permitted to perform it.
#:
#: ``frozenset`` rather than a list: the order of the roles in a permission set carries no
#: meaning, and an immutable value cannot be mutated by a caller who got a reference to it -
#: which for a policy table is the difference between a constant and a global variable.
#:
#: Every :class:`Action` MUST appear as a key. ``test_every_action_has_a_declared_policy``
#: asserts it, which is what makes a new action without a decision a failing test rather than an
#: endpoint that quietly behaves however :func:`authorize` happens to behave on a miss.
PERMISSIONS: dict[Action, frozenset[Role]] = {
    # Reading the workspace you belong to. All three roles, deliberately: a `member` who could
    # not read the workspace they are a member of would make membership meaningless, and the
    # interesting authorization question on this endpoint is the one the service answers first -
    # whether the caller is a member at all (a non-member gets 404, not 403).
    Action.WORKSPACE_READ: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # Adding a member. `owner` and `admin` may; `member` may not.
    #
    # `admin` is included because inviting colleagues is the day-to-day work an admin exists to
    # do without the owner being a bottleneck. The escalation risk that comes with it -
    # an admin adding another admin, or an owner - is NOT handled by excluding admin from this
    # action. It is handled by ASSIGNABLE_ROLES below, which is a different question with a
    # different answer.
    Action.MEMBER_ADD: frozenset({Role.OWNER, Role.ADMIN}),
}


#: **The role-assignment rules.** actor's role -> the roles that actor may grant to someone else.
#:
#: Separate from :data:`PERMISSIONS`, and the separation is the control rather than a modelling
#: preference. "May this caller add a member?" and "may this caller create a member *at this
#: level*?" are two questions, and collapsing them into one table is precisely how privilege
#: escalation gets built:
#:
#: - An admin who may add members, with no second check, can add an ``admin`` - or an ``owner``.
#:   One POST and they have a peer, or a superior they control, and from there the workspace is
#:   theirs. That is threat **T5.2** (an admin reaching an owner-only function) arriving through
#:   an endpoint the admin is legitimately allowed to call, which is why no check on *the
#:   endpoint* can catch it.
#: - It is also the self-promotion family of bugs: nobody may grant a role above their own, so
#:   the privilege ceiling of the workspace cannot be raised from inside it.
#:
#: Every :class:`Role` MUST appear as a key, asserted by
#: ``test_every_role_has_a_declared_assignment_policy`` - so a fourth role added later cannot
#: default to "can grant nothing" (safe but silent) or to a ``KeyError`` in a request.
ASSIGNABLE_ROLES: dict[Role, frozenset[Role]] = {
    # The owner may grant any role, including `owner`. Note what this does NOT say: it does not
    # say the workspace may have two owners, nor that the original owner stops being one.
    # "Exactly one owner" is a separate invariant, and transfer-of-ownership is a Phase 3c
    # endpoint; until it exists, the permission is declared here and the invariant that
    # constrains it is recorded in docs/ROADMAP.md as not yet enforced.
    Role.OWNER: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # An admin may grant `member` and nothing else. Not `admin` (a peer they did not have to
    # convince anybody about), not `owner` (a takeover).
    Role.ADMIN: frozenset({Role.MEMBER}),
    # A member may grant nothing. The empty set is written out rather than omitted: an absent
    # key and an empty value are the same at runtime and completely different to a reader, and
    # the test above would accept neither silently.
    Role.MEMBER: frozenset(),
}


class UndeclaredActionError(RuntimeError):
    """An :class:`Action` reached :func:`authorize` with no entry in :data:`PERMISSIONS`.

    A programming error, not a permission decision, and raised rather than answered.

    The alternative - return ``False`` on a miss - is also fail-closed, and that is exactly why
    it is the worse of the two. A silent deny makes a misconfigured endpoint refuse every caller
    including the owner, which looks like a policy somebody chose; it would be investigated as
    "why can't owners do this?" rather than as "this action was never declared". Both options
    deny; only one of them is diagnosable.

    It is unreachable while ``test_every_action_has_a_declared_policy`` passes, and the class
    exists anyway, because "unreachable" is a statement about today's table.
    """


def authorize(role: Role, action: Action) -> bool:
    """May a caller holding ``role`` perform ``action``? A pure lookup.

    Deny by default: membership in an explicitly declared set is the only thing that returns
    ``True``. There is no ranking, no inheritance, no wildcard and no ``is_platform_admin``
    short-circuit (D2 / T5.5) - three features whose absence is the reason this function is two
    lines and can be read in full by somebody deciding whether to trust it.

    ``role`` is always a role **on a specific workspace's membership row**, resolved by
    ``app/services/authorization_service.py`` before this is called. This function cannot check
    that, which is the one thing worth knowing about its limits: handed the right role from the
    wrong workspace it would answer cheerfully. That is why the service resolves the membership
    and passes its role, and why no route is allowed to query memberships itself
    (``test_routes_do_not_query_workspace_tables_directly``).
    """
    allowed = PERMISSIONS.get(action)
    if allowed is None:
        raise UndeclaredActionError(
            f"action {action!r} has no entry in PERMISSIONS; every Action must declare a policy"
        )
    return role in allowed


def may_assign(actor_role: Role, target_role: Role) -> bool:
    """May a caller holding ``actor_role`` grant ``target_role`` to somebody else?

    The second half of the member-add decision, and it is **not** implied by the first. A caller
    must pass both: :func:`authorize` for ``MEMBER_ADD`` (may they add anyone at all?) and this
    (may they create a membership at that level?). An admin passes the first and fails the
    second for ``admin`` and ``owner``, which is the privilege-escalation case API5 is about.

    Same deny-by-default shape, same reason for raising on an undeclared role: a role missing
    from the table is a bug, and a bug that silently grants nothing is a bug nobody finds.
    """
    assignable = ASSIGNABLE_ROLES.get(actor_role)
    if assignable is None:
        raise UndeclaredActionError(
            f"role {actor_role!r} has no entry in ASSIGNABLE_ROLES; every Role must declare one"
        )
    return target_role in assignable
