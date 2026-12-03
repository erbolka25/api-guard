"""Creating workspaces, listing the caller's own, and adding members.

The authorization decisions live next door in `authorization_service.py`; this module is the
work that happens once a caller has been allowed to do it, plus the two rules that are about
*what* may be written rather than *who* may write it (the role-assignment check and the
duplicate-membership conflict).

Everything here writes inside one transaction per operation, with the audit event in the same
transaction as the thing it records - the property `audit_service.record_event` exists to
provide. A workspace that was created without a `workspace_created` row, or a member added
without a `member_added` row, is a state this module cannot produce.
"""

from __future__ import annotations

import base64
import binascii
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, tuple_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import Action, Role, may_assign
from app.models.audit import AuditEventType
from app.models.user import User, normalize_email
from app.models.workspace import Workspace, WorkspaceMembership
from app.services.audit_service import MemberAddedMetadata, NoMetadata, record_event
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

DEFAULT_LIMIT = 20
MAX_LIMIT = 50

_CURSOR_SEPARATOR = "|"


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


@dataclass(frozen=True)
class Cursor:
    """A decoded keyset position: the membership's `created_at` and `id`."""

    created_at: datetime
    membership_id: uuid.UUID


class InvalidCursorError(Exception):
    """The cursor could not be decoded. Carries no detail; see the route."""


def encode_cursor(created_at: datetime, membership_id: uuid.UUID) -> str:
    """Opaque continuation token: base64 of `<iso8601>|<uuid>`.

    Opaque **by contract, not by obscurity** - anybody can decode it and nothing is protected by
    their not doing so. The encoding exists so clients treat it as a token instead of building
    their own, which is what lets the keyset change later without a breaking API change.

    Deliberately **not signed**, the same decision as the security-events cursor: the query is
    scoped to the authenticated caller whatever the cursor says, so the worst a forged cursor can
    do is move the caller's own window within their own memberships. Signing it would add key
    management to protect nothing - and, worse, would imply the value is trusted.
    """
    raw = f"{created_at.isoformat()}{_CURSOR_SEPARATOR}{membership_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str) -> Cursor:
    """Parse a cursor, or raise :class:`InvalidCursorError`.

    Every failure mode becomes one exception, because the caller answers the same way for all of
    them and a decoder that raised three types would eventually let one escape as a 500 - which
    is both an availability bug and, since a 500 is distinguishable from a 422, an oracle. Same
    discipline as `decode_access_token` and the security-events cursor.
    """
    try:
        padding = "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(cursor + padding).decode("utf-8")
        timestamp, _, membership_id = raw.partition(_CURSOR_SEPARATOR)
        parsed_time = datetime.fromisoformat(timestamp)
        parsed_id = uuid.UUID(membership_id)
    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise InvalidCursorError from exc

    if parsed_time.tzinfo is None:
        parsed_time = parsed_time.replace(tzinfo=UTC)
    return Cursor(created_at=parsed_time, membership_id=parsed_id)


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
            < tuple_(cursor.created_at, cursor.membership_id)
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
