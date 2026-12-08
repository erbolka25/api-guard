"""Workspaces and memberships: creating, listing, adding members, and the destructive actions.

The authorization decisions live next door in `authorization_service.py`; this module is the
work that happens once a caller has been allowed to do it, plus the two rules that are about
*what* may be written rather than *who* may write it (the role-assignment check and the
duplicate-membership conflict).

The keyset cursor codec is **not here**: it is `app.core.pagination`, shared with the
security-events and note list endpoints, and re-exported below so the route's imports do not
change. This module's share of pagination is the ordering, the index it matches and the `WHERE`
clause that makes the window the caller's own.

Everything here writes inside one transaction per operation, with the audit event in the same
transaction as the thing it records - the property `audit_service.record_event` exists to
provide. A workspace that was created without a `workspace_created` row, or a member added
without a `member_added` row, is a state this module cannot produce.

The file has two halves, and the dividing line is **destructiveness**. Above the Phase 3c-1
banner everything is additive; below it, three operations take something away, and they need
three mechanisms the additive half does not: a third authorization table keyed on the target's
current role, a row lock (because the last-owner invariant is a property of a *set* of rows and
no Python check can hold one), and a conditionally-consulted freshness gate. The banner's comment
says why each is there.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable

from sqlalchemy import func, select, tuple_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from app.core.pagination import (
    Cursor,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
)
from app.core.permissions import (
    Action,
    Role,
    may_assign,
    may_manage,
    requires_fresh_authentication,
)
from app.models.audit import AuditEventType
from app.models.note import Note
from app.models.user import User, normalize_email
from app.models.workspace import Workspace, WorkspaceMembership
from app.services.audit_service import (
    MemberAddedMetadata,
    MemberRemovedMetadata,
    MemberRoleChangedMetadata,
    NoMetadata,
    WorkspaceDeletedMetadata,
    record_event,
)
from app.services.authorization_service import (
    WorkspaceAccess,
    authorize_action,
)

logger = logging.getLogger(__name__)

#: The unique index that arbitrates a duplicate membership. Matched against the `IntegrityError`
#: message, so if the constraint is ever renamed the insert would re-raise as a 500 instead of a
#: 409 - which is why `test_adding_an_existing_member_returns_409` asserts the name indirectly by
#: asserting the status code, and the migration keeps the name explicit.
UNIQUE_MEMBERSHIP_CONSTRAINT = "uq_workspace_memberships_user_workspace"

#: This endpoint's page sizes. Deliberately **not** hoisted into `app.core.pagination` with
#: the codec: a page size is a policy decision per endpoint - how much of this collection is
#: reasonable to serve at once - and a shared constant could not be changed for one endpoint
#: without changing it for all three. The codec is a mechanism; these are decisions.
DEFAULT_LIMIT = 20
MAX_LIMIT = 50

#: `Cursor`, `InvalidCursorError`, `encode_cursor` and `decode_cursor` come from
#: `app.core.pagination` and are re-exported, so the route keeps importing its whole cursor
#: vocabulary from the service it calls rather than from two modules.
__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "UNIQUE_MEMBERSHIP_CONSTRAINT",
    "Cursor",
    "InvalidCursorError",
    "InvitedUserNotFoundError",
    "LastOwnerError",
    "MemberAlreadyExistsError",
    "MemberManagementDeniedError",
    "MemberNotFoundError",
    "RoleAssignmentDeniedError",
    "WorkspaceNameMismatchError",
    "add_member",
    "change_member_role",
    "create_workspace",
    "decode_cursor",
    "delete_workspace",
    "encode_cursor",
    "list_workspaces_for_user",
    "read_workspace",
    "remove_member",
]


class MemberAlreadyExistsError(Exception):
    """That user already has a membership of that workspace. Becomes a 409."""


class InvitedUserNotFoundError(Exception):
    """No registered user has that email address. Becomes a 404.

    **This is accepted risk R9, and it is a real disclosure**: an owner or admin learns whether
    an address is registered. It is accepted rather than closed because the alternative designs
    are worse for the user and no better for the attacker:

    - *Answer 201 regardless.* The caller is then told they added somebody who is not there, and
      the person never arrives. A workspace owner cannot distinguish "invited" from "typo", which
      makes the feature unusable and produces exactly the support load an API should not create.
    - *Send an invitation by email instead.* The right answer, and it needs an email channel this
      project does not have. Recorded in the roadmap as the fix, not as a maybe.

    What bounds it: the endpoint is authenticated, the caller must already be an owner or admin
    of the workspace (so a stranger cannot probe at all), and it is rate limited **per caller**
    rather than per IP - see `app/api/rate_limit.py`. Per caller is what makes the bound real
    here: an attacker can change IP freely and cannot change which account the token belongs to
    without logging in again.
    """


class RoleAssignmentDeniedError(Exception):
    """The caller may add members, but not at the role they asked for. Becomes a 403.

    Separate from `PermissionDeniedError` because it is a different finding: that one means "you
    cannot do this at all", this one means "you can do this, but not that". Both are 403 - the
    caller is a member, so existence is not a secret from them - and keeping the types apart is
    what lets the escalation attempt be logged as the escalation attempt it is.
    """

    def __init__(self, actor_role: Role, target_role: Role) -> None:
        super().__init__(f"role {actor_role.value!r} may not grant {target_role.value!r}")
        self.actor_role = actor_role
        self.target_role = target_role


def create_workspace(db: Session, creator: User, name: str) -> Workspace:
    """Create a workspace, make the creator its owner, and audit it. **One transaction.**

    The three writes are not three operations that usually happen together; they are one fact.
    If the workspace row committed and the membership did not, the result is a workspace with no
    members - unreachable through every endpoint in the API (they all resolve a membership
    first), invisible in its creator's list, and impossible to delete, because deletion will also
    be owner-only. It would be an orphan nobody could see or remove.

    So all three go in one transaction and the commit is at the end. The ids are generated in
    Python rather than by the database precisely so this is possible: the membership and the audit
    row both need the workspace's id before anything is committed.

    There is **no authorization check here**, and that is the decision recorded in
    `app/core/permissions.py`: at this moment the caller has no role in a workspace that does not
    yet exist, so there is no (role, action) pair to look up. Authentication is the whole gate.
    """
    workspace = Workspace(name=name)
    db.add(workspace)
    # Flush HERE, before the membership is constructed, not once at the end.
    #
    # `Workspace.id` carries a *Python-side column default* (`default=uuid.uuid4`), and
    # SQLAlchemy evaluates that at INSERT time - so `workspace.id` is still `None` immediately
    # after `Workspace(name=...)`. The membership below references it, so building both objects
    # and flushing once produces `workspace_id = NULL` and a NotNullViolation. Found by running
    # it, not by reading it, which is the honest reason this comment exists: the ordering looks
    # arbitrary and is load-bearing.
    #
    # This is still one transaction. A flush is not a commit - it sends the INSERT and keeps the
    # transaction open, so the three writes still share a fate.
    db.flush()

    membership = WorkspaceMembership(
        user_id=creator.id,
        workspace_id=workspace.id,
        # The creator is the owner. Not configurable, and not taken from the request body - see
        # `WorkspaceCreate`, which has no role field and forbids extras, so a caller cannot ask
        # to be created as something else (OWASP API3 / mass assignment).
        role=Role.OWNER.value,
    )
    db.add(membership)

    # And again before the audit write, so the membership exists in the transaction too and any
    # constraint violation surfaces here rather than from inside the audit path, where it would
    # look like an audit failure.
    db.flush()

    record_event(
        db,
        AuditEventType.WORKSPACE_CREATED,
        actor_user_id=creator.id,
        metadata=NoMetadata(),
        resource_type="workspace",
        resource_id=workspace.id,
        # The first audit event in this project that names a tenant. `workspace_id` is passed to
        # `record_event` rather than assigned on the row afterwards, and that is not a style
        # choice: assigning it after the fact leaves the row INSERTed without it and makes
        # SQLAlchemy issue an UPDATE on the next flush - which `audit_events` refuses, because
        # the append-only trigger permits exactly one shape of UPDATE and this is not it. The
        # first version of this function did it the wrong way round.
        workspace_id=workspace.id,
    )

    db.commit()
    logger.info(
        "workspace_created",
        extra={"user_id": str(creator.id), "workspace_id": str(workspace.id)},
    )
    return workspace


def list_workspaces_for_user(
    db: Session, user: User, *, limit: int, cursor: Cursor | None = None
) -> tuple[list[tuple[Workspace, str]], str | None]:
    """The workspaces this caller belongs to, newest membership first, plus the next cursor.

    Returns `(workspace, role)` pairs: the caller's role in each is part of what a list of "your
    workspaces" means, and fetching it in the same query avoids a per-row lookup that would be
    N+1 queries and a second place the role could come from.

    The authorization control is the ``WHERE`` clause
    -------------------------------------------------
    ``WorkspaceMembership.user_id == user.id`` is in the query. The route takes **no user
    identifier at all** - no path, query or body parameter - so the only id this can be called
    with is the one resolved from a verified token. That is deliberately stronger than an
    authorization check on a `?user_id=` parameter: there is no input to get the check wrong
    about. (The same property `GET /users/me/security-events` has, and the reason it was built
    that way in 2c-3.)

    Keyset pagination, and why not ``OFFSET``
    -----------------------------------------
    ``OFFSET n`` makes the database produce and discard *n* rows before returning any, so page
    *k* costs more than page 1 - a lever an authenticated caller can pull cheaply. The decisive
    reason is correctness though: memberships are created while a user is paging through them,
    and with ``OFFSET`` a row inserted between page 1 and page 2 serves the last row of page 1
    again as the first row of page 2, while a deletion skips one.

    Keyset asks for "the rows after this exact position", so inserts at the top of the ordering
    cannot disturb a window further down. It is also an index seek:
    ``ix_workspace_memberships_user_created`` is ``(user_id, created_at DESC, id DESC)`` -
    exactly this predicate and ordering.

    ``id`` is in the ordering as a tiebreak and is **not** optional: two memberships written in
    one transaction share a ``created_at`` (``now()`` is the transaction timestamp), which is
    precisely what happens the day a "create a workspace and invite three people" endpoint
    exists. Without a second key the order of tied rows is undefined between queries, which
    reintroduces the duplicate-or-skip bug keyset pagination exists to remove. The row-wise
    comparison ``(created_at, id) < (:ts, :id)`` is one comparison rather than a hand-written
    ``OR`` chain, so it cannot be written subtly wrong and still matches the index.
    """
    statement = (
        select(Workspace, WorkspaceMembership.role)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(WorkspaceMembership.user_id == user.id)
        .order_by(WorkspaceMembership.created_at.desc(), WorkspaceMembership.id.desc())
        # One more than asked for, which is how "is there a next page?" is answered without a
        # second COUNT over the same rows. The extra row is dropped before returning.
        .limit(limit + 1)
    )
    if cursor is not None:
        statement = statement.where(
            tuple_(WorkspaceMembership.created_at, WorkspaceMembership.id)
            < tuple_(cursor.timestamp, cursor.row_id)
        )

    # The membership's created_at and id are selected too, because the cursor is built from them
    # and they are not on the Workspace row.
    statement = statement.add_columns(
        WorkspaceMembership.created_at, WorkspaceMembership.id
    )

    rows = db.execute(statement).all()
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1][2], page[-1][3]) if has_more and page else None
    )
    return [(workspace, role) for workspace, role, _, _ in page], next_cursor


def add_member(
    db: Session,
    actor: User,
    workspace_id: uuid.UUID,
    *,
    email: str,
    role: Role,
) -> WorkspaceMembership:
    """Add a registered user to a workspace at ``role``. **Two checks, then one transaction.**

    The order of the checks is the security of this endpoint, so it is written out:

    1. **May the caller add members at all?** `authorize_action(..., MEMBER_ADD)` - which first
       resolves the membership (a non-member gets 404, never 403) and then consults the matrix.
       Everything after this point is reached only by an owner or admin *of this workspace*.
    2. **May the caller grant this particular role?** `may_assign`. This is the privilege
       escalation check (OWASP **API5** / threat **T5.2**) and it is a *separate* question from
       the first: an admin legitimately passes check 1, and must fail check 2 for `admin` and
       `owner`. No check on the endpoint could catch that, because the admin is allowed to call
       the endpoint - which is exactly why the two tables in `app/core/permissions.py` are two
       tables.
    3. Only then is the email resolved. Deliberately last among the checks: the email lookup is
       the part that discloses something (R9), so nobody who has failed 1 or 2 ever reaches it.

    The duplicate is decided by the database
    ----------------------------------------
    Insert-then-catch, not check-then-insert, for the reason `register_user` sets out: a
    ``SELECT`` followed by an ``INSERT`` is a time-of-check-to-time-of-use race, two concurrent
    requests both see "no membership", and whichever commits second either creates a duplicate
    (with no constraint) or raises anyway (with one). The pre-check never removes the need to
    handle the error; it only makes the bug rarer and harder to reproduce. The unique index is
    the only atomic arbiter.

    And a duplicate membership is not cosmetic here - two rows for one user in one workspace
    means every authorization decision depends on which row the query returns first, so a future
    demotion would leave the old role in place and intermittently effective.
    """
    access = authorize_action(db, actor, workspace_id, Action.MEMBER_ADD)

    if not may_assign(access.role, role):
        logger.warning(
            # WARNING, not INFO, and not the same message as an ordinary denial. An admin trying
            # to create an admin is not a user bumping into a permission boundary; it is the
            # shape of a privilege-escalation attempt, and it should be findable as one.
            "role_assignment_denied",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                "actor_role": access.role.value,
                "requested_role": role.value,
            },
        )
        raise RoleAssignmentDeniedError(access.role, role)

    invited = db.scalar(select(User).where(User.email == normalize_email(email)))
    if invited is None:
        logger.info(
            "member_add_unknown_email",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                # The address is NOT logged. It is somebody's identifier, it is the input to an
                # endpoint that already discloses more than we would like (R9), and the log
                # redaction filter would catch `email` anyway. The count of these events per
                # actor is the operationally useful signal - somebody enumerating addresses
                # produces a lot of them - and that needs the actor, not the address.
                "reason": "no_such_user",
            },
        )
        raise InvitedUserNotFoundError

    membership = WorkspaceMembership(
        user_id=invited.id,
        workspace_id=workspace_id,
        role=role.value,
    )
    db.add(membership)
    try:
        db.flush()
        record_event(
            db,
            AuditEventType.MEMBER_ADDED,
            actor_user_id=actor.id,
            metadata=MemberAddedMetadata(member_user_id=str(invited.id), role=role.value),
            resource_type="membership",
            resource_id=membership.id,
            workspace_id=workspace_id,
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if UNIQUE_MEMBERSHIP_CONSTRAINT in str(getattr(exc, "orig", exc)):
            raise MemberAlreadyExistsError from exc
        # Anything else is a bug, not a conflict, and is re-raised so it becomes a 500 and a
        # log line rather than a 409 that tells the caller something untrue.
        raise

    logger.info(
        "member_added",
        extra={
            "user_id": str(actor.id),
            "workspace_id": str(workspace_id),
            "member_user_id": str(invited.id),
            "granted_role": role.value,
        },
    )
    return membership


def read_workspace(db: Session, user: User, workspace_id: uuid.UUID) -> WorkspaceAccess:
    """One workspace, for a member of it. A thin wrapper, kept for one reason.

    It exists so the route layer has a verb for "read this workspace" and never names
    `authorize_action` or an `Action` itself. The route then contains no authorization decision
    at all - not even which action to check - so a route cannot check the wrong one, and the
    mapping from endpoint to action is reviewable in one file.
    """
    return authorize_action(db, user, workspace_id, Action.WORKSPACE_READ)


# ===========================================================================================
# Phase 3c-1: the destructive actions
# ===========================================================================================
#
# Three operations that take something away: a role change, a removal, and a workspace deletion.
# Everything above this line is additive - a workspace that did not exist, a membership that did
# not exist - and the difference is not rhetorical. An additive operation that is wrongly
# permitted can be undone; a destructive one that is wrongly permitted cannot, and in two of
# these three cases the thing destroyed belongs to somebody other than the caller.
#
# So three mechanisms appear here that the additive half does not need:
#
# 1. **A third authorization table.** `may_manage` (MANAGEABLE_ROLES) answers "whose membership
#    may you act on?", which is a question about the TARGET's current role - a key neither of the
#    first two tables has. Without it the rule lives as a conditional in each of two service
#    functions, and the one that forgets it is the one where an admin can evict an owner.
#
# 2. **A row lock, because a count is not a guard.** "A workspace always has at least one owner"
#    is an invariant over a SET of rows, and Python cannot hold one: two requests that each read
#    "there are 2 owners" and each demote a different one leave zero. See
#    `_lock_owner_memberships`.
#
# 3. **A freshness gate, consulted conditionally.** The policy is declared in
#    `app.core.permissions.requires_fresh_authentication` and the mechanism is 2c-4's
#    `require_fresh_authentication`, handed in as an opaque callable so this module stays free of
#    HTTP. It is invoked AFTER authorization, never before - see `_require_freshness_if_needed`.


class MemberNotFoundError(Exception):
    """No membership of this workspace for that ``user_id``. Becomes a 404.

    **Byte-identical to a user id that does not exist at all**, and structurally so rather than
    carefully: `_target_membership` asks one question - "is there a membership row for this
    workspace and this user id?" - so at the point of refusal nothing here knows whether the user
    exists. The same property `get_membership_or_404` has for workspaces, applied one level in.

    Why it matters: a caller who could tell "that user is real but not in this workspace" from
    "no such user" has an account-existence oracle, reachable with nothing but a stolen or
    guessed user id. The oracle would be bounded - the caller must already be an owner or admin
    of a real workspace - and it would still be a disclosure the API has no reason to make.
    """


class MemberManagementDeniedError(Exception):
    """The caller may manage members, but **not this one**. Becomes a 403.

    The third distinct 403 in this service, and the three are kept apart because they are three
    different findings about an attempt:

    - `PermissionDeniedError` - "you cannot do this at all" (a member trying to evict somebody).
    - this - "you may do this, but not to *them*" (an admin trying to evict an owner).
    - `RoleAssignmentDeniedError` - "you may do this, but not at *that level*" (an admin trying
      to promote somebody to admin).

    All three answer the caller identically. They are logged differently, because the second and
    third are the shape of a privilege-escalation attempt and the first is somebody bumping into
    a boundary, and an incident reviewer should not have to infer which happened.
    """

    def __init__(self, actor_role: Role, target_role: Role) -> None:
        super().__init__(f"role {actor_role.value!r} may not act on {target_role.value!r}")
        self.actor_role = actor_role
        self.target_role = target_role


class LastOwnerError(Exception):
    """The operation would leave the workspace with no owner. Becomes a **409**.

    A conflict and not a 403, deliberately. 403 would say "your role does not permit this", which
    is false and misleading: an owner demoting themselves is doing something their role permits
    exactly. What refuses it is the **state** of the workspace - there is nobody else to be the
    owner - and the correct action is not "get a different role", it is "promote a successor and
    try again". 409 is the status whose meaning is "the request conflicts with the current state
    of the resource", which is precisely this.

    It carries **no count and no ids**, and the response body is a fixed generic string. The
    number of owners a workspace has is not a secret from a member of it, but a refusal that
    narrated the count would be a refusal that keeps being accurate as the policy changes - the
    same argument that keeps the single 403 body generic.
    """


class WorkspaceNameMismatchError(Exception):
    """``confirm_name`` did not match the workspace's name. Becomes a **409**, nothing deleted.

    Not a 422, and the distinction is worth stating because 422 is what this project uses for
    every other bad body. A 422 means the request could not be processed *as a request*: a
    missing field, a wrong type, an unknown key. This body is well-formed and perfectly
    processable - the value in it is simply not true of the resource right now. That is a
    conflict with server state, which is 409, and keeping them apart is what lets a client tell
    "you typed the name wrong" from "your request was malformed". Only one of those is worth
    showing the user.

    The refusal does **not** echo the real name. Not because the name is a secret - any member
    can read it from `GET /workspaces/{id}` - but because echoing it would complete the
    confirmation on the caller's behalf, which is the one thing a confirmation must not do.
    """


def _target_membership(
    db: Session, workspace_id: uuid.UUID, target_user_id: uuid.UUID
) -> WorkspaceMembership:
    """The membership being acted on, or :class:`MemberNotFoundError`. **One scoped query.**

    Both predicates are in the ``WHERE`` clause, which is the same control
    `authorization_service.get_membership_or_404` applies to the caller's own access: there is no
    state in which this function holds a membership row from another workspace, because no query
    here can produce one. A `db.get(WorkspaceMembership, ...)` followed by
    ``if row.workspace_id != workspace_id`` would be the fetch-then-check shape that
    `note_service` documents at length as the origin of API1 - the check is optional, the fetch
    is not, and removing the check breaks no test written from a user's point of view.

    It takes a ``target_user_id``, which is an id straight from the request path - the one place
    in this service where that happens. That is safe only because of where it is *used*: it goes
    into a predicate alongside the workspace id, and the workspace id has already been proved to
    be one the caller is a member of. The id names a row; it never names an authority.
    """
    membership = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.workspace_id == workspace_id,
            WorkspaceMembership.user_id == target_user_id,
        )
    )
    if membership is None:
        raise MemberNotFoundError
    return membership


def _lock_owner_memberships(db: Session, workspace_id: uuid.UUID) -> list[uuid.UUID]:
    """Lock every owner membership of this workspace and return their user ids. **The invariant.**

    This is the mechanism that makes "a workspace always has at least one owner" true under
    concurrency, and the reasoning for choosing it over the two alternatives is the most
    important thing in this module.

    Why a Python check cannot do it
    -------------------------------
    The obvious implementation reads the owner count and then writes::

        owners = db.scalar(select(count()).where(role == 'owner'))   # 2
        if owners == 1 and target_is_owner:
            raise LastOwnerError
        membership.role = 'member'                                   # demote

    With two owners and two concurrent requests - each demoting the other, which is what two
    co-owners falling out looks like - **both** transactions read 2, both pass the check, both
    write, both commit, and the workspace has **zero** owners. Nothing is overwritten and no
    constraint is violated; the invariant is broken by two individually-correct operations. This
    is time-of-check-to-time-of-use, the same race `register_user` and `rotate_refresh_token`
    already answer, and the reason it cannot be fixed by reading more carefully is that the two
    transactions **cannot see each other's uncommitted writes**. A pre-check cannot observe the
    conflict it exists to prevent.

    What the lock does
    ------------------
    ``SELECT ... WHERE role = 'owner' FOR UPDATE`` takes a row lock on every owner membership
    *before* the count is read. The second transaction blocks on the first owner row it meets and
    waits for the first transaction to commit or roll back. When it resumes, PostgreSQL
    re-evaluates the predicate against the **new** row version (READ COMMITTED re-checks a locked
    row, which is the property `test_refresh_concurrency.py` already demonstrates for a
    conditional ``UPDATE``): the row the winner demoted no longer has ``role = 'owner'``, so it
    drops out of the loser's result, the loser counts **1**, and the loser is refused with a 409.
    Exactly one of the two succeeds, under every interleaving, with the database doing the
    arbitration.

    Why not a database trigger
    --------------------------
    A ``CONSTRAINT TRIGGER`` counting owners after each statement is the design that looks most
    robust and **does not solve this**. A trigger runs inside the writing transaction and sees
    that transaction's snapshot, so in the race above each trigger counts one remaining owner -
    its own view of the table still has the other one as an owner - and both pass. To be correct
    the trigger would have to take the same lock, at which point it is this code in PL/pgSQL,
    further from the test suite and invisible in a pull-request diff. (A deferred trigger does not
    rescue it either: deferring moves the check to commit time, where each transaction still has
    its own snapshot.)

    Why not lock the `workspaces` row instead
    -----------------------------------------
    ``SELECT ... FROM workspaces WHERE id = :w FOR UPDATE`` would be a single mutex per workspace
    and is in some ways tidier. It was rejected on **privilege** grounds, after measuring:
    PostgreSQL requires the ``UPDATE`` privilege for a row lock - the probe in
    `docs/DEVELOPMENT_LOG.md` (2026-12-07) shows ``FOR UPDATE``, ``FOR SHARE`` and
    ``FOR KEY SHARE`` all refused to a role holding only ``SELECT``, ``INSERT`` and ``DELETE``.
    So locking the workspace row would mean granting the runtime role ``UPDATE ON workspaces``:
    a privilege with **no endpoint behind it** (there is no rename), handed to a credential whose
    compromise would then allow rewriting the very name that `confirm_name` checks against.
    Locking the membership rows needs ``UPDATE ON workspace_memberships``, which the role change
    needs anyway. **The lock costs nothing extra.**

    Only the owner rows are locked, not every membership. A lock exists to serialise operations
    that could break the invariant, and only an operation that *removes* an owner can: adding one
    cannot take the count to zero, so promotions are deliberately left un-serialised rather than
    made to contend. The visible consequence is one false refusal: if the last owner demotes
    themselves at the same moment somebody else is promoted to owner, the demotion is refused
    with a 409 even though the promotion would have made it safe. That is conservative, transient,
    and fixed by retrying - and the alternative (locking promotions too) would turn it into the
    same refusal reached after a wait.
    """
    return list(
        db.scalars(
            select(WorkspaceMembership.user_id)
            .where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.role == Role.OWNER.value,
            )
            # The lock. `with_for_update()` and not a `text()` statement, so the predicate and the
            # lock are one expression that cannot drift apart - and so Ruff's S608 never has an
            # f-string to complain about.
            .with_for_update()
        )
    )


def _refuse_if_last_owner(
    db: Session, workspace_id: uuid.UUID, target_user_id: uuid.UUID, target_role: Role
) -> None:
    """Take the lock, then refuse if this operation would remove the workspace's only owner.

    The lock is taken **only when the target is an owner**, because only then can the operation
    reduce the owner count - and a lock taken on an operation that cannot break the invariant is
    contention bought for nothing. The ordering inside is what matters: lock first, count second,
    write third (by the caller, in the same transaction). A count taken before the lock is the
    unsafe version with a lock bolted on afterwards.
    """
    if target_role is not Role.OWNER:
        return

    owner_ids = _lock_owner_memberships(db, workspace_id)
    if owner_ids == [target_user_id]:
        logger.warning(
            # WARNING rather than INFO: this is the invariant doing its job, and a burst of them
            # means either a client retrying blindly or two owners fighting over a workspace.
            # Both are worth seeing without grepping for them.
            "last_owner_refused",
            extra={
                "workspace_id": str(workspace_id),
                "member_user_id": str(target_user_id),
            },
        )
        raise LastOwnerError


def _refuse_if_the_row_vanished(exc: StaleDataError, workspace_id: uuid.UUID) -> None:
    """Turn "the membership I was about to write is gone" into the 404 it is.

    SQLAlchemy raises `StaleDataError` when a flush's UPDATE or DELETE matches zero rows - which,
    for a membership, means somebody else removed that membership between this request reading it
    and this request writing it. The window is real and it is narrow, and it is not closed by the
    owner lock: that lock is only taken when the *target* is an owner, because a lock on an
    operation that cannot break the invariant is contention bought for nothing.

    **Found by a test, not reasoned about in advance.** The concurrency suite raced "Alice demotes
    Bob" against "Bob leaves" and got `StaleDataError` out of the loser, which over HTTP is a 500
    - an unhandled exception, a stack trace in the logs, and a response that tells the caller
    nothing true. The right answer is the one the caller would have got a millisecond later: that
    user is not a member of this workspace. So it becomes `MemberNotFoundError`, which is the same
    404 as every other "no such membership", and the same 404 as a user id that never existed.

    Note what is **not** done here: a retry. A role change whose target just left is not an
    operation to complete on the caller's behalf - the target of the change is gone, and silently
    re-applying a role to a membership that has since been recreated by somebody else would be a
    worse outcome than an honest 404.

    It is logged at WARNING with the workspace, because a burst of these is a signal: either two
    administrators are working on the same workspace at the same moment, or something is retrying
    a removal in a loop.
    """
    logger.warning(
        "membership_vanished_under_write",
        extra={"workspace_id": str(workspace_id), "error": type(exc).__name__},
    )
    raise MemberNotFoundError from exc


def _require_freshness_if_needed(
    gate: Callable[[], None], action: Action, *roles_touched: Role
) -> None:
    """Consult the freshness policy, and invoke 2c-4's gate if it says so.

    Two decisions are recorded in these three lines.

    **The policy is not here.** `requires_fresh_authentication` is a pure function over two
    declared sets in `app/core/permissions.py`, so "which actions need a recent password?" is
    answerable from the policy module and testable over the whole product of actions and roles.
    This function is the wiring.

    **The gate runs AFTER authorization, never before.** Every call site below has already passed
    the membership check (404), the action check (403), the manageability check (403) and - for a
    role change - the assignment check (403) by the time this is reached. So a password re-prompt
    only ever happens on a request that would otherwise have succeeded.

    That ordering is a deliberate choice against the more obvious one. A declared
    ``Depends(require_fresh_authentication)`` on the route would run *first*, which means a
    caller who is not a member of the workspace at all, or an admin attempting something their
    role forbids, would be told to re-authenticate - and would then be refused anyway. Asking
    somebody to type their password to be told "no" trains them to type it on request, which is
    the behaviour every credential-phishing attack needs. It also costs nothing to get right:
    freshness bounds what a token *thief* may do, and a thief who fails authorization has already
    been stopped by authorization.

    The cost of this ordering, stated: the refusals are now ordered, so a caller learns their
    403 "before" their 401. Nothing is disclosed by that - a caller already knows their own role
    - but it does mean the two gates are not independent, and a reviewer should know which runs
    first rather than assuming.
    """
    if requires_fresh_authentication(action, *roles_touched):
        gate()


def change_member_role(
    db: Session,
    actor: User,
    workspace_id: uuid.UUID,
    target_user_id: uuid.UUID,
    *,
    role: Role,
    freshness_gate: Callable[[], None],
) -> WorkspaceMembership:
    """Change one member's role. **Four checks, a lock, then one transaction.**

    The checks in order, because the order is the security of this endpoint:

    1. **May the caller change roles at all?** `authorize_action(..., MEMBER_ROLE_CHANGE)`, which
       resolves the membership first - so a non-member gets 404, never 403, and never learns
       whether the workspace exists.
    2. **Is the target a member of this workspace?** `_target_membership`, scoped. A 404 that is
       identical for "not in this workspace" and "no such user".
    3. **May the caller act on somebody holding *that* role?** `may_manage`. This is where an
       admin is stopped from touching an admin or an owner.
    4. **May the caller grant *this* role?** `may_assign`. This is where an admin is stopped from
       promoting anybody above `member`.

    Checks 3 and 4 are both needed and neither implies the other. An admin demoting an admin to
    member passes 4 (`admin` may grant `member`) and must fail 3. An admin promoting a member to
    admin passes 3 (`admin` may act on a `member`) and must fail 4. A single combined check would
    have to get both right at once, and the version somebody writes in a hurry is
    ``if target_role == Role.OWNER: raise`` - which stops the takeover and lets the admin
    quietly demote every other admin.

    Then freshness (only if `owner` is on either end of the change), then the last-owner lock
    (only if the target is currently an owner), then the write and the audit row in one
    transaction.

    **Ownership transfer is this endpoint used twice**, and there is no third endpoint for it.
    Promote the successor to `owner`, then demote or remove yourself. Two requests, each of which
    is individually meaningful, each audited, and each refusable on its own merits - instead of
    one "transfer" endpoint that would have to do both writes and would be the only place in the
    API where a single call both grants and revokes the highest privilege there is. The
    intermediate state (two owners) is legitimate rather than tolerated: see the note on
    `MANAGEABLE_ROLES`.

    A no-op change - setting the role the member already has - is permitted and writes **no audit
    event**, the same way re-setting a note's visibility does. The alternative, a 409, would make
    an idempotent client's retry into an error.
    """
    access = authorize_action(db, actor, workspace_id, Action.MEMBER_ROLE_CHANGE)
    membership = _target_membership(db, workspace_id, target_user_id)
    current_role = Role(membership.role)

    if not may_manage(access.role, current_role):
        logger.warning(
            # WARNING and its own message: an admin reaching for an owner's membership is not a
            # user bumping into a boundary, it is the shape of an escalation attempt, and it
            # should be findable as one.
            "member_management_denied",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                "actor_role": access.role.value,
                "target_role": current_role.value,
                "member_user_id": str(target_user_id),
            },
        )
        raise MemberManagementDeniedError(access.role, current_role)

    if not may_assign(access.role, role):
        logger.warning(
            "role_assignment_denied",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                "actor_role": access.role.value,
                "requested_role": role.value,
            },
        )
        raise RoleAssignmentDeniedError(access.role, role)

    if current_role is role:
        # Nothing changes, so nothing is recorded. Returned before the freshness gate as well as
        # before the lock: a request that changes nothing has nothing to be fresh for, and
        # demanding a password to re-assert the status quo would be a password prompt an attacker
        # could summon at will.
        logger.info(
            "member_role_unchanged",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                "member_user_id": str(target_user_id),
                "role": role.value,
            },
        )
        return membership

    _require_freshness_if_needed(freshness_gate, Action.MEMBER_ROLE_CHANGE, current_role, role)
    _refuse_if_last_owner(db, workspace_id, target_user_id, current_role)

    membership.role = role.value
    # Flushed before the audit write so the UPDATE is issued inside this transaction and a
    # constraint violation surfaces here rather than from inside the audit path, where it would
    # look like an audit failure. The same ordering `add_member` and `update_note` use.
    #
    # The flush is also where a concurrent removal of this very membership surfaces: the UPDATE
    # matches zero rows and SQLAlchemy raises. See `_refuse_if_the_row_vanished`.
    try:
        db.flush()
    except StaleDataError as exc:
        db.rollback()
        _refuse_if_the_row_vanished(exc, workspace_id)
    record_event(
        db,
        AuditEventType.MEMBER_ROLE_CHANGED,
        actor_user_id=actor.id,
        metadata=MemberRoleChangedMetadata(
            member_user_id=str(target_user_id),
            # Read off the row BEFORE it was written to, which is why `current_role` is captured
            # at the top rather than re-read here. The caller never sends a "previous" role - an
            # unverified claim about the past, in an append-only table, is worse than no field.
            from_role=current_role.value,
            to_role=role.value,
        ),
        resource_type="membership",
        resource_id=membership.id,
        workspace_id=workspace_id,
    )
    db.commit()

    logger.info(
        "member_role_changed",
        extra={
            "user_id": str(actor.id),
            "workspace_id": str(workspace_id),
            "member_user_id": str(target_user_id),
            "from_role": current_role.value,
            "to_role": role.value,
        },
    )
    return membership


def remove_member(
    db: Session,
    actor: User,
    workspace_id: uuid.UUID,
    target_user_id: uuid.UUID,
    *,
    freshness_gate: Callable[[], None],
) -> None:
    """Remove a member, or leave. **One endpoint, two actions, chosen by the id in the path.**

    Whether this is an eviction or a departure is decided by one comparison - is the target the
    caller? - and that comparison selects a different :class:`Action`, not a different branch of
    one permission check:

    - **somebody else** -> `MEMBER_REMOVE`, then `may_manage`. An owner may remove anybody; an
      admin may remove members only; a member may remove nobody.
    - **yourself** -> `MEMBER_LEAVE`, which every role may do, and `may_manage` is **not**
      consulted. That is the reason the two actions are separate enum members rather than one
      action plus an ``is_self`` flag: an admin may not act on an admin, so running a departure
      through `may_manage` would trap every admin in every workspace they are in.

    Why one endpoint and not two (`DELETE .../members/{id}` and `POST .../leave`). The resource
    being destroyed is the same row, the authorization question is the same shape, and two
    endpoints would mean two places that have to agree about the last-owner invariant - with the
    "leave" one being the one somebody writes quickly because it looks harmless. The cost is that
    "a member left" and "a member was evicted" are the same request in an access log, which is
    exactly why `MemberRemovedMetadata.by_self` exists.

    **The removed member's notes are deliberately left alone.** No note is deleted, moved or
    reassigned. The full reasoning is in `docs/SECURITY_ARCHITECTURE.md` section 6 and accepted
    risk **R10**; the short version is that removal is reversible and content destruction is not,
    so a removal that silently deleted a colleague's shared notes would make eviction a
    content-destruction tool - and the author's own private notes become unreachable *while they
    are out* and readable again the moment they are re-added, which is the behaviour a mistaken
    or temporary removal needs.

    **Access ends immediately**, with nothing to revoke. The removed member's access token stays
    cryptographically valid and buys them nothing in this workspace: every workspace-scoped
    request resolves the membership row from the database on the way in
    (`get_membership_or_404`), so the next request after the commit is a 404. Token revocation is
    not involved and must not be - the token still authenticates them, which is correct, because
    being evicted from a workspace is not being logged out.
    """
    by_self = target_user_id == actor.id
    access = authorize_action(
        db,
        actor,
        workspace_id,
        # The action is chosen from the path id alone, before anything is loaded, so a caller
        # cannot reach the self-removal policy by pointing at somebody else.
        Action.MEMBER_LEAVE if by_self else Action.MEMBER_REMOVE,
    )
    membership = _target_membership(db, workspace_id, target_user_id)
    target_role = Role(membership.role)

    if not by_self and not may_manage(access.role, target_role):
        logger.warning(
            "member_management_denied",
            extra={
                "user_id": str(actor.id),
                "workspace_id": str(workspace_id),
                "actor_role": access.role.value,
                "target_role": target_role.value,
                "member_user_id": str(target_user_id),
            },
        )
        raise MemberManagementDeniedError(access.role, target_role)

    _require_freshness_if_needed(
        freshness_gate,
        Action.MEMBER_LEAVE if by_self else Action.MEMBER_REMOVE,
        target_role,
    )
    _refuse_if_last_owner(db, workspace_id, target_user_id, target_role)

    # The audit row is written BEFORE the delete and in the same transaction, the ordering
    # `delete_note` documents: the metadata is read off a row that is about to stop existing, and
    # the two writes share a fate - there is no state in which somebody lost access and nothing
    # records it. If the audit insert fails, the removal rolls back and the caller gets a 500.
    record_event(
        db,
        AuditEventType.MEMBER_REMOVED,
        actor_user_id=actor.id,
        metadata=MemberRemovedMetadata(
            member_user_id=str(target_user_id),
            by_self=by_self,
            role_at_removal=target_role.value,
        ),
        resource_type="membership",
        resource_id=membership.id,
        workspace_id=workspace_id,
    )
    db.delete(membership)
    # Same window as the role change above, reached from the other side: two callers removing the
    # same membership at the same moment. One of them deletes nothing, and is told so.
    try:
        db.commit()
    except StaleDataError as exc:
        db.rollback()
        _refuse_if_the_row_vanished(exc, workspace_id)

    logger.log(
        # WARNING when one user removes another, INFO when somebody leaves. An eviction is a
        # legitimate action AND the shape of an abuse of administrative privilege; a departure is
        # routine. The fields are identical either way, so a query over them stays uniform - the
        # same arrangement `note_deleted` uses for a moderator delete.
        logging.INFO if by_self else logging.WARNING,
        "member_removed",
        extra={
            "user_id": str(actor.id),
            "workspace_id": str(workspace_id),
            "member_user_id": str(target_user_id),
            "by_self": by_self,
            "actor_role": access.role.value,
            "role_at_removal": target_role.value,
        },
    )


def delete_workspace(
    db: Session,
    actor: User,
    workspace_id: uuid.UUID,
    *,
    confirm_name: str,
    freshness_gate: Callable[[], None],
) -> None:
    """Delete a workspace and everything in it. **Owner only, confirmed, and fresh.**

    The most destructive operation in the API: the ``ON DELETE CASCADE`` on
    `workspace_memberships` and on `notes` means one statement removes every membership and every
    note in the tenant, including notes written by people who are not the caller and did not
    agree. There is no undo and no soft-delete flag - for the reason `app/models/note.py` records
    about `is_deleted`, a soft-delete column means every read path must remember
    ``WHERE deleted = false`` and the one that forgets serves deleted content.

    Three gates, each closing a different failure
    ---------------------------------------------
    - **Authorization** (`WORKSPACE_DELETE`, owner only) stops somebody who may not.
    - **`confirm_name`** stops somebody who *may* and did not mean to - OWASP **API6
      (Unrestricted Access to Sensitive Business Flows)**. API6 is about flows that are
      individually authorised and harmful when executed without deliberation, and this is the
      clearest one in the project: a correctly-signed, correctly-authorised
      ``DELETE /workspaces/{id}`` is indistinguishable from a mis-clicked button, a retried
      script, a copied cURL line, or a request an attacker got a logged-in owner's browser to
      make. Requiring the workspace's name in the body means the request cannot be *assembled*
      without naming what it destroys. It is a **deliberation** control and not an authorization
      one: any member can read the name, so it is not a second credential, and it is not
      presented as one.
    - **Freshness** (unconditional, 2c-4) stops somebody holding a stolen token, by requiring the
      one thing a token holder cannot renew - a recent password verification.

    The three are independent, which is the point of having all three: a thief passes the first
    (they are the owner, as far as the system can tell) and can pass the second (they can read
    the name), and is stopped by the third. A tired owner passes the first and third and is
    stopped by the second.

    **The invariant does not apply here.** Deleting a workspace leaves it with no owner, which is
    the entire intention - the invariant is about a workspace that continues to exist. So no lock
    is taken, and an owner deleting the last workspace they own is not refused.

    **No ``member_removed`` events are written for the people who lose access.** The cascade
    removes their rows without passing through `remove_member`, so the trail carries one
    `workspace_deleted` event with the two counts rather than N removals. That is a real
    limitation of the audit trail and it is recorded in `docs/SECURITY_ARCHITECTURE.md` section 7
    rather than left for somebody to discover: a reader following one user's access sees it end
    with no event naming them.

    The audit row **survives the workspace**, because `audit_events.workspace_id` has no foreign
    key - the permanent decision from Phase 3a, whose whole purpose is this moment. Every one of
    the three referential actions would either destroy the evidence or make this endpoint
    impossible; the reasoning is in `app/models/audit.py` and section 8 of the architecture
    document.
    """
    access = authorize_action(db, actor, workspace_id, Action.WORKSPACE_DELETE)

    if confirm_name != access.workspace.name:
        logger.info(
            # INFO, not WARNING: by far the most likely cause is a typo by somebody who is
            # entitled to do this, and the control is working. The name is NOT logged - neither
            # the real one nor the submitted one - because a log line holding both would hand a
            # reader of the logs the confirmation value for every workspace.
            "workspace_delete_name_mismatch",
            extra={"user_id": str(actor.id), "workspace_id": str(workspace_id)},
        )
        raise WorkspaceNameMismatchError

    _require_freshness_if_needed(freshness_gate, Action.WORKSPACE_DELETE)

    # Counted INSIDE the deleting transaction and BEFORE the delete, so the numbers in the audit
    # row are the state that was really destroyed rather than an estimate. A count taken
    # afterwards would find nothing, and one taken in a separate transaction could be stale.
    member_count = db.scalar(
        select(func.count())
        .select_from(WorkspaceMembership)
        .where(WorkspaceMembership.workspace_id == workspace_id)
    )
    note_count = db.scalar(
        select(func.count()).select_from(Note).where(Note.workspace_id == workspace_id)
    )

    record_event(
        db,
        AuditEventType.WORKSPACE_DELETED,
        actor_user_id=actor.id,
        metadata=WorkspaceDeletedMetadata(
            member_count=int(member_count or 0),
            note_count=int(note_count or 0),
        ),
        resource_type="workspace",
        resource_id=workspace_id,
        workspace_id=workspace_id,
    )
    db.delete(access.workspace)
    db.commit()

    logger.warning(
        # WARNING unconditionally. Every other write in this service logs at INFO on the happy
        # path; this one is the single irreversible action in the API, so the line that records
        # it should not need a filter to be found.
        "workspace_deleted",
        extra={
            "user_id": str(actor.id),
            "workspace_id": str(workspace_id),
            "member_count": int(member_count or 0),
            "note_count": int(note_count or 0),
        },
    )
