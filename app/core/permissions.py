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
exhaustive.

There are now **three** workspace-level tables, and the count is not drift. Each is keyed
differently because each answers a different question, and no two of them can be collapsed
without inventing a cell that means nothing:

===========================  ======================================  ==========================
Table                        Key                                     Question
===========================  ======================================  ==========================
:data:`PERMISSIONS`          *(role, action)*                        may you do this kind of
                                                                     thing at all?
:data:`MANAGEABLE_ROLES`     *(actor role, target's current role)*    whose membership may you
                                                                     act on?
:data:`ASSIGNABLE_ROLES`     *(actor role, role being granted)*       what level may you create?
===========================  ======================================  ==========================

An admin passes the first for every destructive membership action and must fail the second for an
admin or an owner, and the third for anything above ``member``. That is privilege escalation
arriving through endpoints the admin is *legitimately allowed to call* - which is why one table
with a cleverer key would not do.

`docs/SECURITY_ARCHITECTURE.md` renders all three tables for humans, and a test asserts the
document and this module agree - so the documentation cannot drift into being a description of
what the code used to do.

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

    The enum is **not** pre-populated with actions for endpoints that do not exist yet, because
    an action with no call site has a policy nobody can verify against behaviour - the matrix
    would claim a decision the system cannot honour, which is worse than an empty row. It has
    grown once per sub-phase for exactly that reason: two members in 3a (workspaces and
    memberships), two in 3b (notes), four in 3c-1 (the destructive actions), and nothing ahead
    of its endpoint.
    """

    #: Read a workspace's own record: ``GET /api/v1/workspaces/{id}``.
    #: Every member may; that is what membership means.
    WORKSPACE_READ = "workspace:read"

    #: Add a member: ``POST /api/v1/workspaces/{id}/members``.
    #: Permission to add *somebody* . **Which role may be granted is a separate decision** -
    #: see :data:`ASSIGNABLE_ROLES`, and the note below on why the two are not one table.
    MEMBER_ADD = "member:add"

    #: Create a note in a workspace: ``POST /api/v1/notes``.
    #:
    #: Phase 3b. Workspace-level and not object-level, which is the distinction this enum and
    #: :class:`NoteAction` divide between: at the moment of creation there is **no object yet**,
    #: so there is no author, no visibility and no owner to compare the caller against. The only
    #: question available is "may a caller holding this role write a note in this workspace?",
    #: which is exactly a *(role, action)* pair and belongs here.
    NOTE_CREATE = "note:create"

    #: List a workspace's notes: ``GET /api/v1/notes?workspace_id=...``.
    #:
    #: Also workspace-level, for a reason worth stating because it looks like it should be
    #: object-level: a *list* has no object id in the request. The caller names a workspace, and
    #: **which notes come back is decided per row by** :data:`NOTE_PERMISSIONS` **inside the
    #: query**, not by this cell. So this action answers only "may this role ask the question at
    #: all?" and the object-level policy answers "and which rows may they see?".
    #:
    #: All three roles may, like :attr:`WORKSPACE_READ` - and it is declared anyway rather than
    #: being left to membership alone, so that "who may list notes?" is answerable from the
    #: matrix instead of by reading a route. A row that currently says yes to everybody is still
    #: a decision somebody made; an undeclared gate is not.
    NOTE_LIST = "note:list"

    #: Change somebody else's role: ``PATCH /api/v1/workspaces/{id}/members/{user_id}``.
    #:
    #: Phase 3c-1, and this cell answers **only the weakest of the three questions a role change
    #: has to pass**: may a caller holding this role change anybody's role at all? It says
    #: nothing about *whose* role (see :data:`MANAGEABLE_ROLES`) and nothing about *which* role
    #: may be granted (see :data:`ASSIGNABLE_ROLES`). An admin passes this cell and must still
    #: fail the other two for an admin, an owner, and any promotion above ``member`` - which is
    #: exactly the privilege-escalation shape API5 is about, arriving through an endpoint the
    #: admin is legitimately allowed to call.
    MEMBER_ROLE_CHANGE = "member:role_change"

    #: Remove **somebody else** from a workspace:
    #: ``DELETE /api/v1/workspaces/{id}/members/{user_id}`` where the target is not the caller.
    #:
    #: Split from :attr:`MEMBER_LEAVE` rather than being one action with an ``is_self`` flag,
    #: and the split is the control. One action would mean the decision "may this caller remove
    #: this person?" is a cell plus a conditional, and the conditional is where the bug goes:
    #: ``if is_self or authorize(role, MEMBER_REMOVE)`` reads fine and silently lets a *member*
    #: remove anybody the day somebody inverts it. Two actions means the self case has its own
    #: row in the matrix that a reviewer can read, and the generated table in
    #: `docs/SECURITY_ARCHITECTURE.md` shows both.
    MEMBER_REMOVE = "member:remove"

    #: Remove **yourself** from a workspace - leaving.
    #:
    #: All three roles, and it is declared rather than being treated as "always allowed, no check
    #: needed", for the same reason :attr:`NOTE_LIST` is declared: an all-yes row is still a
    #: decision somebody made, and an undeclared gate is not reviewable. It is also not quite
    #: unconditional - an owner leaving is still subject to the last-owner invariant, which is a
    #: *state* rule and not a permission, and the two are kept apart deliberately (a 409, not a
    #: 403).
    MEMBER_LEAVE = "member:leave"

    #: Delete a workspace and everything in it: ``DELETE /api/v1/workspaces/{id}``.
    #:
    #: ``owner`` alone. Not admin: this is the only action in the API that destroys other
    #: people's content - every membership and every note in the tenant go with it, through the
    #: ``ON DELETE CASCADE`` on both tables - and it is irreversible. An admin exists to run a
    #: workspace day to day, which does not include ending it.
    WORKSPACE_DELETE = "workspace:delete"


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
    # Writing a note. All three roles: a `member` who could not write anything would be a
    # spectator, and "member" in this product means somebody who participates. The interesting
    # authorization questions about a note are all about the note *once it exists* - who may read
    # it, change it, delete it - and those are in NOTE_PERMISSIONS, keyed by the note's
    # visibility and the caller's relationship to it, not by role alone.
    Action.NOTE_CREATE: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # Asking for a workspace's notes. All three roles, and the per-row filtering is the control -
    # see NOTE_PERMISSIONS and `note_service.visible_notes_statement`. A caller who may ask the
    # question still receives only the rows the object-level policy admits, so an all-yes row
    # here is not a wide gate; it is a gate in front of a narrower one.
    Action.NOTE_LIST: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # Changing somebody's role. `owner` and `admin` may ask; `member` may not. An admin is here
    # for the same reason they are on MEMBER_ADD - running the workspace day to day is the job an
    # admin exists to do without the owner being a bottleneck - and the escalation that comes
    # with it is NOT handled by this cell. It is handled by MANAGEABLE_ROLES (an admin may not
    # touch an admin or an owner) and ASSIGNABLE_ROLES (an admin may not grant anything above
    # `member`). Three tables, three questions; this one is the coarsest.
    Action.MEMBER_ROLE_CHANGE: frozenset({Role.OWNER, Role.ADMIN}),
    # Removing somebody else. Same two roles, same division of labour: this cell says an admin
    # may evict *somebody*, and MANAGEABLE_ROLES says it may only be a member.
    Action.MEMBER_REMOVE: frozenset({Role.OWNER, Role.ADMIN}),
    # Leaving. Every role, including `owner`.
    #
    # An owner is included deliberately, and it is the cell most likely to look like a mistake.
    # The alternative - an owner may not leave - would make a workspace a thing you cannot get
    # out of, and the way out would be to delete it, which destroys everybody else's content to
    # solve one person's problem. What stops the last owner walking away from a workspace that
    # still has members is the last-owner invariant (a 409 and a state rule), not a missing
    # permission: the owner's route out is to promote a successor first. Keeping those two
    # mechanisms apart is what lets "I want to leave" and "this workspace would have no owner"
    # be two different answers to the caller.
    Action.MEMBER_LEAVE: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # Deleting a workspace. The owner alone - see the Action's own comment for why not an admin.
    Action.WORKSPACE_DELETE: frozenset({Role.OWNER}),
}


#: **Which roles' memberships an actor may act on.** actor's role -> the target roles they may
#: touch.
#:
#: The **third** table, and the reason there are three rather than two is that Phase 3c-1 added a
#: question the first two cannot express. :data:`PERMISSIONS` is keyed by *(role, action)* and
#: :data:`ASSIGNABLE_ROLES` by *(actor role, role being granted)*. Neither can say *"an admin may
#: not touch another admin"*, because that is a fact about the **target's current role**, which
#: appears in neither key.
#:
#: Without it, the obvious implementation is a conditional in the service::
#:
#:     if actor_role is Role.ADMIN and target_role is not Role.MEMBER:
#:         raise Forbidden
#:
#: That line is correct today and it is the shape this project keeps refusing. It lives in one
#: service function, so the *second* function that needs the same rule - role change and removal
#: are two endpoints - either repeats it or forgets it, and the one that forgets is the one where
#: an admin can evict an owner. Written as a table it is one lookup used by both, every cell is
#: visible to a reviewer, and the generated table in `docs/SECURITY_ARCHITECTURE.md` shows it
#: next to the other two.
#:
#: **This table is about somebody else's membership, never the caller's own.** Leaving is
#: :attr:`Action.MEMBER_LEAVE` and is not filtered through here, which is why an `admin` row that
#: excludes `admin` does not trap an admin in a workspace.
#:
#: Every :class:`Role` MUST appear as a key, asserted by
#: ``test_every_role_has_a_declared_management_policy`` - so a fourth role cannot default to
#: "may touch nothing" (safe but silent) or to a ``KeyError`` inside a request.
MANAGEABLE_ROLES: dict[Role, frozenset[Role]] = {
    # The owner may act on anybody, themselves included. "Themselves included" is load-bearing
    # rather than permissive: the ownership-transfer flow is *promote a successor, then demote or
    # remove yourself*, and the second half is the owner acting on an owner. There is no separate
    # transfer endpoint, so if this cell excluded `owner` there would be no way to hand a
    # workspace over at all.
    Role.OWNER: frozenset({Role.OWNER, Role.ADMIN, Role.MEMBER}),
    # An admin may act on members and on nobody else. Not on an owner (that is a takeover by
    # eviction), and **not on another admin** - which also means not on themselves, so an admin
    # cannot self-demote to `member`. That last consequence is intended and the cost is small:
    # an admin who wants out leaves, which is MEMBER_LEAVE and permitted to every role.
    #
    # Excluding `admin` rather than only `owner` is the deliberate half. If an admin could act on
    # an admin, two admins could remove each other, and - worse - one admin could demote every
    # other admin and then be the only administrator the owner has left to rely on. A peer is
    # not somebody you get to overrule.
    Role.ADMIN: frozenset({Role.MEMBER}),
    # A member may act on nobody. Written out rather than omitted: an absent key and an empty
    # value are the same at runtime and completely different to a reader.
    Role.MEMBER: frozenset(),
}


#: **Which actions require a recent password verification** (RFC 9470 step-up, the 2c-4 gate).
#:
#: Phase 3c-1 is the first phase with a destructive action, and the phase-wide DoD requires that
#: action to reuse ``require_fresh_authentication`` rather than grow a second mechanism. What
#: belongs *here* is only the policy - **which** actions - because the mechanism (read
#: ``auth_time`` off the family row, compare against the configured window, answer the RFC 9470
#: challenge) must have exactly one implementation, and it is in `app/api/deps.py`.
#:
#: Why these and not every write. Freshness is not free: every requirement is a password prompt
#: for an honest user in the middle of their work, and a control that fires constantly is a
#: control users route around (they stay logged in to a shell session, they keep a tab open, they
#: pick a shorter password). So it is spent where the damage is **irreversible or total**, and
#: withheld where the action can be undone by one more request:
#:
#: - :attr:`Action.WORKSPACE_DELETE` - unconditional. Every membership and every note in the
#:   tenant are destroyed and nothing in the API brings them back.
#: - anything that **grants or revokes `owner`** - see :data:`FRESHNESS_REQUIRED_ROLES`. Granting
#:   it hands over total control of the tenant, including the ability to delete it; revoking it
#:   takes a workspace away from the person whose it is. Both are reachable by a thief holding a
#:   live access token, and both are exactly the move such a thief would make.
#:
#: Deliberately **not** required: removing a member, leaving, and any change within
#: ``member``/``admin``. An evicted member is re-added with one request and their notes were
#: never touched (3c-1's retention decision), so the action is recoverable; a demoted admin is
#: re-promoted the same way. The honest statement of the cost: **a thief with a live token can
#: evict every plain member of a workspace and demote every admin without ever proving they know
#: the password.** That is accepted, because it is recoverable by an owner who still holds the
#: workspace - and the owner is what freshness protects.
FRESHNESS_REQUIRED_ACTIONS: frozenset[Action] = frozenset({Action.WORKSPACE_DELETE})

#: Roles whose **granting or revocation** requires freshness, whatever the action doing it.
#:
#: Keyed on the role rather than on the action, because the requirement follows the privilege and
#: not the endpoint: promoting to `owner`, demoting from `owner` and removing an `owner` are three
#: different operations and one risk. A per-action table would have to name all three and would
#: silently miss the fourth the day somebody adds it.
FRESHNESS_REQUIRED_ROLES: frozenset[Role] = frozenset({Role.OWNER})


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
    #
    # Phase 3a left a note here saying the invariant constraining this was unenforced. 3c-1
    # enforces it, and the invariant turned out to be a DIFFERENT one from the one 3a wrote
    # down: not "exactly one owner" but **at least one owner**. A workspace with two owners is
    # legitimate and necessary - it is the intermediate state of every ownership transfer, since
    # there is no transfer endpoint and the flow is "promote a successor, then step down". What
    # may never happen is a workspace with none, which is enforced as a locked state check (a
    # 409), not as a permission. The correction is recorded in docs/DEVELOPMENT_LOG.md.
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


def may_manage(actor_role: Role, target_role: Role) -> bool:
    """May a caller holding ``actor_role`` act on a membership whose role is ``target_role``?

    The third of three checks a destructive membership action must pass, and the one that needs
    the target's **current** role rather than the role being requested. A caller must pass all
    of:

    1. :func:`authorize` for ``MEMBER_ROLE_CHANGE`` or ``MEMBER_REMOVE`` - may they do this kind
       of thing at all?
    2. **this** - is the person they are pointing at somebody they may touch?
    3. :func:`may_assign` for the new role, on a role change only - may they create a membership
       at that level?

    An admin passes (1) for both actions and fails (2) for an admin or an owner, which is the
    eviction-and-demotion half of privilege escalation: the endpoint is one the admin is
    *allowed* to call, so no check on the endpoint can catch it. An admin promoting a member
    passes (1) and (2) and fails (3) for ``admin`` and ``owner``, which is the promotion half.
    Three questions, three tables, and no single-table version of this is expressible - the keys
    are different.

    ``target_role`` is read off the membership row the service just loaded for **this**
    workspace, never from the request. A caller-supplied "current role" would be an unverified
    claim deciding an authorization question, which is the same class of mistake as trusting
    ``sub`` without checking a signature.

    Same deny-by-default shape and the same reason for raising on an undeclared role as
    :func:`may_assign`: a role missing from the table is a bug, and a bug that silently grants
    nothing is a bug nobody finds.
    """
    manageable = MANAGEABLE_ROLES.get(actor_role)
    if manageable is None:
        raise UndeclaredActionError(
            f"role {actor_role!r} has no entry in MANAGEABLE_ROLES; every Role must declare one"
        )
    return target_role in manageable


def requires_fresh_authentication(action: Action, *roles_touched: Role) -> bool:
    """Does this action, aimed at these roles, require a recent password verification?

    A pure function over the two declared sets, so "which actions need freshness?" is answerable
    from one place and testable exhaustively over ``Action`` x ``Role`` x ``Role`` without a
    database, an application or a clock.

    ``roles_touched`` is varargs because the three call sites supply different numbers of roles
    and all of them are "roles this request would grant or take away":

    - a role change supplies **two** - the role being left and the role being taken - so a
      promotion *to* owner and a demotion *from* owner are both caught by the same rule, with
      no call site having to remember that it is two cases.
    - a removal supplies **one**, the role the target holds right now.
    - a workspace deletion supplies **none**: it is in
      :data:`FRESHNESS_REQUIRED_ACTIONS` unconditionally, because what it destroys does not
      depend on anybody's role.

    This function decides **whether**, never **how**. The comparison of ``auth_time`` against the
    window, and the RFC 9470 401 challenge, are ``require_fresh_authentication`` in
    `app/api/deps.py` - the 2c-4 mechanism, reused rather than reimplemented. Two definitions of
    "recently authenticated" would be free to drift, and the one nobody is thinking about is the
    one that would quietly start treating token rotation as a re-authentication.
    """
    if action not in PERMISSIONS:
        # The same reasoning as `authorize`: an action with no declared policy is a programming
        # error, and answering "no freshness needed" for one would be a gate that opens when its
        # input is missing.
        raise UndeclaredActionError(
            f"action {action!r} has no entry in PERMISSIONS; every Action must declare a policy"
        )
    if action in FRESHNESS_REQUIRED_ACTIONS:
        return True
    return any(role in FRESHNESS_REQUIRED_ROLES for role in roles_touched)


# ===========================================================================================
# Object-level policy: notes (Phase 3b, OWASP API1 / BOLA)
# ===========================================================================================
#
# Everything above answers *"may a caller holding this role do this kind of thing in this
# workspace?"*. That question is not enough for a note, and the gap between the two is precisely
# where **API1 (Broken Object Level Authorization)** lives.
#
# A workspace-level matrix can only say "members may read notes". It cannot say "...except the
# private ones that are not theirs", because the answer depends on the **object**: who wrote it
# and how it is marked. So the policy below is keyed on ``(action, visibility)`` and resolved
# against the caller's *relationship* to that one row - author, or a role in its workspace.
#
# Why this is a second table rather than three ``if`` statements in the service
# -----------------------------------------------------------------------------
# The same argument that put PERMISSIONS in a table, with one extra turn of the screw. A note
# has three operations and two visibilities, so there are **six** decisions. Written as
# conditionals they would be spread across three service functions, each reading plausibly on
# its own, and nothing would list them. The specific bug that produces: ``delete`` grows a
# moderation branch for workspace-visible notes (a real requirement), somebody writes
# ``if is_author or role in (OWNER, ADMIN)`` - and now a workspace owner can delete a private
# note, because the branch tests the *role* without re-testing the *visibility*. One missing
# conjunct, in a line that looks finished.
#
# Here that bug is not expressible. ``(DELETE, PRIVATE)`` and ``(DELETE, WORKSPACE)`` are two
# different keys with two different answers, so the visibility cannot be forgotten: it is half
# of the lookup.


class Visibility(StrEnum):
    """How widely a note is shared. Stored on the note row; half of every policy lookup.

    ``StrEnum`` for the reasons :class:`Role` gives: the value stored in the database is the
    plain string, it is a key into a policy table, and ``set(Visibility)`` is what lets the tests
    prove they cover every value rather than every value somebody remembered.

    Two values and no third, deliberately. ``"public"`` is not here: this API has no
    unauthenticated read path at all, and a visibility level whose enforcement does not exist
    would be a policy the system cannot honour - the same reason :class:`Action` is not
    pre-populated with actions for endpoints that have not been built.
    """

    #: The author's alone. Not the workspace's owner's, not its admins' - see
    #: :data:`NOTE_PERMISSIONS` for the reasoning, which is the one decision in this phase most
    #: likely to be argued with.
    PRIVATE = "private"

    #: Readable by every member of the note's workspace, and moderatable by its owner and admins.
    WORKSPACE = "workspace"


class NoteAction(StrEnum):
    """The three things a caller can ask to do to a note **that already exists**.

    Separate from :class:`Action` rather than folded into it, and the split is the point: an
    :class:`Action` is decided by *(role)*, a :class:`NoteAction` by *(role, authorship,
    visibility)*. Putting them in one enum would mean one lookup function taking a role and
    returning an answer for both kinds - and the object-level inputs would be optional
    parameters, which is how a caller ends up getting a decision about a note without passing
    the note.

    Creation is **not** here; it is :attr:`Action.NOTE_CREATE`. There is no object to be in a
    relationship with before it exists.
    """

    #: ``GET /api/v1/notes/{id}``, and per-row inclusion in the list endpoint. The same action
    #: governs both, which is what makes "the list cannot show you a note you could not fetch"
    #: true by construction rather than by two implementations agreeing.
    READ = "note:read"

    #: ``PATCH /api/v1/notes/{id}`` - title, content or visibility.
    EDIT = "note:edit"

    #: ``DELETE /api/v1/notes/{id}``.
    DELETE = "note:delete"


class NoteGrant(StrEnum):
    """One way of being entitled to a note: by authorship, or by a role in its workspace.

    A single vocabulary for both, so a policy cell is one flat set instead of a pair of sets
    (``roles`` plus an ``author`` boolean) that every reader has to combine in their head. The
    cell ``{AUTHOR}`` then *reads* as what it means - only the author - and ``{AUTHOR,
    WORKSPACE_OWNER, WORKSPACE_ADMIN}`` reads as "the author, or somebody moderating".

    ``AUTHOR`` is deliberately in the same enum as the roles even though it is a different *kind*
    of thing. The alternative - roles in the set, authorship as a special case in the function -
    means the function contains a rule that the table does not show, and a reviewer reading the
    table would not know the special case existed.
    """

    #: The caller wrote this note (``note.owner_user_id == caller.id``).
    AUTHOR = "author"

    WORKSPACE_OWNER = "workspace:owner"
    WORKSPACE_ADMIN = "workspace:admin"
    WORKSPACE_MEMBER = "workspace:member"


#: Which :class:`NoteGrant` a workspace role confers. A total function over :class:`Role`.
#:
#: Written as a mapping rather than by string-munging ``f"workspace:{role.value}"``, which would
#: work today and is the kind of cleverness that turns a renamed enum value into a silent policy
#: change: a role whose value changed would produce a grant name that matches nothing in any
#: cell, and :func:`authorize_note` would quietly deny everything for that role.
#: ``test_every_role_maps_to_a_grant`` asserts completeness.
ROLE_GRANTS: dict[Role, NoteGrant] = {
    Role.OWNER: NoteGrant.WORKSPACE_OWNER,
    Role.ADMIN: NoteGrant.WORKSPACE_ADMIN,
    Role.MEMBER: NoteGrant.WORKSPACE_MEMBER,
}


#: **The object-level matrix.** (action, visibility) -> the grants that permit it.
#:
#: Every ``(NoteAction, Visibility)`` pair MUST appear as a key;
#: ``test_every_note_action_and_visibility_has_a_declared_policy`` asserts it over the full
#: product, so a third visibility or a fourth action is a failing test naming the missing cells
#: rather than an endpoint behaving however a dict miss happens to behave.
NOTE_PERMISSIONS: dict[tuple[NoteAction, Visibility], frozenset[NoteGrant]] = {
    # ------------------------------------------------------------------ read
    #
    # A private note is readable by its author and by NOBODY ELSE - not the workspace's owner,
    # not its admins. This is the decision in Phase 3b most likely to be challenged, so the
    # reasoning is written out rather than asserted.
    #
    # The case for letting owners read everything is real: it is their workspace, they may be
    # accountable for what is in it, and every corporate tool works that way. It is rejected
    # here for three reasons that compound:
    #
    # 1. **A privacy control with an administrative exception is not a privacy control.** If the
    #    product offers "private", a user reasonably reads that as "nobody else sees this". If an
    #    owner can read it, the honest label is "private from your colleagues", and users would
    #    behave differently if they knew. Promising confidentiality and quietly excepting the
    #    most powerful account is the worst of both: the data is exposed *and* the user has been
    #    told it is not.
    # 2. **It makes workspace ownership a data-exfiltration path.** Roles are grantable
    #    (ASSIGNABLE_ROLES: an owner may grant `owner`), so "owners may read private notes"
    #    means the way to read somebody's private notes is to become an owner - one `member_added`
    #    event, which the current owner can write. The blast radius of a compromised owner
    #    account grows from "the shared content of this workspace" to "everything anybody ever
    #    wrote in it", including notes written before the attacker arrived.
    # 3. **The alternative is available and visible.** A user who wants their note moderatable or
    #    readable by their team sets `visibility=workspace`. That is an explicit act, it is
    #    recorded (`note_visibility_changed`), and it leaves the decision with the person whose
    #    content it is. Nothing is lost except the ability to take it without asking.
    #
    # The cost, stated plainly and not minimised: **a workspace owner cannot moderate, review or
    # export content they are nominally responsible for while it is marked private, and cannot
    # discover that it exists** (the scoped query makes it a 404, so it is invisible rather than
    # forbidden). An organisation with a legal duty to inspect everything in its workspaces
    # cannot meet it with this design, and the right answer for such a deployment is not a
    # back door in this table - it is a declared, audited, consent-visible access path, which
    # this project does not have and would have to build as a feature with its own threat model.
    (NoteAction.READ, Visibility.PRIVATE): frozenset({NoteGrant.AUTHOR}),
    # A workspace note is readable by every member of its workspace. That is what the visibility
    # level means, and the author is included explicitly rather than by implication - they are a
    # member too, but a cell that relies on that is a cell that breaks the day a note outlives
    # its author's membership.
    (NoteAction.READ, Visibility.WORKSPACE): frozenset(
        {
            NoteGrant.AUTHOR,
            NoteGrant.WORKSPACE_OWNER,
            NoteGrant.WORKSPACE_ADMIN,
            NoteGrant.WORKSPACE_MEMBER,
        }
    ),
    # ------------------------------------------------------------------ edit
    #
    # **The author alone, at both visibilities.** Editing is the operation where a moderation
    # exception would be most harmful and is least needed: an admin who could edit a colleague's
    # note could alter what that person is recorded as having written, under their name, with no
    # trace in the note itself. That is not moderation, it is attribution forgery - and the
    # moderation need (something must be done about this note) is already served by DELETE, which
    # removes content without rewriting authorship.
    #
    # Note what this implies and is intended: a workspace-visible note cannot be corrected by
    # anybody but its author, even by the owner, even for a typo. Accepted.
    (NoteAction.EDIT, Visibility.PRIVATE): frozenset({NoteGrant.AUTHOR}),
    (NoteAction.EDIT, Visibility.WORKSPACE): frozenset({NoteGrant.AUTHOR}),
    # ------------------------------------------------------------------ delete
    #
    # The author always. **Plus the workspace's owner and admins, for workspace-visible notes
    # only** - the moderation case, and the only cell in this table where somebody acts on
    # somebody else's object.
    #
    # The asymmetry with EDIT is deliberate: deleting says "this does not belong in our shared
    # space", which is a judgement a workspace's administrators legitimately make about content
    # shared *into* that space. Editing says "this is what you wrote", which is not theirs to
    # say. And the visibility condition is what keeps moderation proportionate to exposure: a
    # note shared with the workspace is the workspace's business; a private note never was.
    #
    # A moderator delete is audited with `by_moderator=True` and the author's id, because "an
    # admin removed a member's note" is exactly the event that must be answerable afterwards.
    (NoteAction.DELETE, Visibility.PRIVATE): frozenset({NoteGrant.AUTHOR}),
    (NoteAction.DELETE, Visibility.WORKSPACE): frozenset(
        {NoteGrant.AUTHOR, NoteGrant.WORKSPACE_OWNER, NoteGrant.WORKSPACE_ADMIN}
    ),
}


def authorize_note(
    action: NoteAction, visibility: Visibility, *, is_author: bool, role: Role
) -> bool:
    """May a caller do ``action`` to a note with this ``visibility``? A pure lookup.

    The three inputs are the three things that can matter, and all three are **required**:

    - ``visibility`` - half of the key, so it cannot be omitted from a decision. The moderation
      bug this table is designed against (an admin reaching a private note) is a missing
      visibility test, and here there is no way to look up a cell without supplying it.
    - ``is_author`` - resolved by the caller from ``note.owner_user_id == user.id``. A ``bool``
      rather than two ids, so this function cannot compare the wrong pair; the comparison happens
      once, in ``note_service``, next to the query that loaded the row.
    - ``role`` - the caller's role **in the note's own workspace**, from the membership row the
      scoped query resolved. Decision D1 again: a role is meaningless without the workspace it
      came from, and this function cannot check that it got the right one - which is why no route
      may call it and no route may query the tables.

    Keyword-only for the last two, because ``authorize_note(action, visibility, True, role)``
    reads as nothing in particular, and a boolean positional argument is how an inverted
    condition survives review.

    Deny by default, and raising rather than returning ``False`` on an undeclared cell - both for
    the reasons :func:`authorize` sets out: a silent deny makes a policy gap look like a policy.
    """
    grants = NOTE_PERMISSIONS.get((action, visibility))
    if grants is None:
        raise UndeclaredActionError(
            f"note action {action!r} has no entry in NOTE_PERMISSIONS for visibility "
            f"{visibility!r}; every (NoteAction, Visibility) pair must declare a policy"
        )

    if is_author and NoteGrant.AUTHOR in grants:
        return True

    grant = ROLE_GRANTS.get(role)
    if grant is None:
        raise UndeclaredActionError(
            f"role {role!r} has no entry in ROLE_GRANTS; every Role must map to a NoteGrant"
        )
    return grant in grants
