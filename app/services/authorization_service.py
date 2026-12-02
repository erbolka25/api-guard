"""The authorization gate: resolving a caller's access to one workspace, or refusing.

Every workspace-scoped request in the API passes through this module, and **no route is allowed
to query `workspaces` or `workspace_memberships` itself** - asserted mechanically by
`test_routes_do_not_query_workspace_tables_directly`, because a rule a reviewer has to remember
is the rule that gets forgotten in the phase that adds eleven endpoints at once.

Why that matters more than it looks: the OWASP **API1 (BOLA)** bug is not usually a wrong check,
it is a handler that loads an object by its path id and then forgets to ask whose it is. A route
that cannot load the object without going through this module cannot have that bug, because
there is no path from a request to a workspace row that skips the predicate.

404 or 403? Two different answers to two different questions
------------------------------------------------------------
This is the decision in this file most worth understanding, and getting it backwards is a real
vulnerability rather than a style error.

**A non-member gets 404, byte-identical to a workspace that does not exist.**

If a non-member got 403, the status code would be an *existence oracle*. An attacker with any
valid account could POST ids at `GET /api/v1/workspaces/{id}` and sort the answers into two
piles: 403 means "this workspace is real and I am not in it", 404 means "no such workspace".
That is cross-tenant information disclosure delivered by the control that is supposed to prevent
it. UUIDs make blind guessing impractical (122 bits), which is why this is defence in depth and
not the whole story - but ids leak constantly through routes nobody thinks of as leaks: a shared
link, a copied URL in a support ticket, a referrer header, a screenshot, a log aggregator. The
moment an attacker *has* an id, 403 confirms it and 404 does not. Confirmation is what turns a
leaked identifier into a target.

So `get_membership_or_404` raises the same exception for both cases, and it does so
**structurally rather than carefully**: the query asks a single question - "is there a membership
row for this user and this workspace?" - so at the point of refusal the function *does not know*
whether the workspace exists. There is no branch here that could leak it, because there is no
knowledge to leak. That is the difference between a response that happens to be identical and
one that cannot differ.

**A member who lacks the privilege gets 403.**

The opposite answer, for a reason that is the mirror image: this caller already knows the
workspace exists, because they are in it. 403 reveals nothing they did not have, and it tells a
correct client the one thing it needs - *do not retry, this needs a different role* - which a
404 would turn into a lie ("there is no such workspace") that breaks clients and sends users to
support with the wrong question.

The rule in one line: **404 protects existence; 403 is correct once the caller is already known
to know.**

What this module deliberately does not consider
-----------------------------------------------
`User.is_platform_admin` is not read here, per decision **D2**. There is no short-circuit for a
platform admin, and a platform admin with no membership gets the same 404 as anybody else. That
absence is threat **T5.5** not being present, and the way not to have it is not to write it.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.permissions import Action, Role, authorize
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMembership

logger = logging.getLogger(__name__)


class WorkspaceNotFoundError(Exception):
    """No workspace with that id that this caller is a member of.

    One exception for two situations - the workspace does not exist, and the caller is not a
    member - because the API answers them identically and a caller must not be able to tell
    which. Carrying a reason would be a field somebody eventually puts in a response.
    """


class PermissionDeniedError(Exception):
    """The caller **is** a member, and their role does not permit this action.

    Distinct from :class:`WorkspaceNotFoundError` on purpose: these two become different status
    codes, and conflating them would mean either leaking existence (if both became 403) or
    lying to legitimate members (if both became 404).
    """

    def __init__(self, action: Action, role: Role) -> None:
        super().__init__(f"role {role.value!r} may not perform {action.value!r}")
        self.action = action
        self.role = role


@dataclass(frozen=True)
class WorkspaceAccess:
    """A caller's resolved access to one workspace: the workspace, and their role in it.

    Returned by :func:`get_membership_or_404` rather than just the membership row, so that the
    **scoping predicate exists in exactly one query in the codebase**. The alternative - return
    the membership, then have the caller load the workspace separately - means a second place
    that fetches a workspace by id, and a second place is a second opportunity to fetch it
    without the predicate. One query, both objects, no second chance to get it wrong.

    Frozen, because this is the authorization decision for the request. A mutable
    ``access.role = Role.OWNER`` further down a handler would be an escalation written by
    accident.
    """

    workspace: Workspace
    membership: WorkspaceMembership

    @property
    def role(self) -> Role:
        """The caller's role, as an enum.

        Converted at this boundary and nowhere else. The column is a plain string (so the
        vocabulary lives in a CHECK constraint rather than a PostgreSQL ENUM), and the
        permission matrix is keyed by :class:`Role` - so exactly one place has to turn one into
        the other. A row whose ``role`` is not a declared value raises ``ValueError`` here,
        which is correct and unreachable: the CHECK constraint refuses to store one.
        """
        return Role(self.membership.role)


def get_membership_or_404(
    db: Session, user: User, workspace_id: uuid.UUID
) -> WorkspaceAccess:
    """Resolve this caller's access to this workspace, or raise :class:`WorkspaceNotFoundError`.

    **The authorization control is the ``WHERE`` clause.** ``WorkspaceMembership.user_id ==
    user.id`` is part of the query, not a filter applied to a wider result and not a check
    performed after loading. That distinction is the whole of OWASP API1: a post-hoc check is one
    forgotten ``if`` away from returning everything, and a function that can *construct* a result
    holding another tenant's row is one refactor away from returning it. Here no intermediate
    value ever holds a workspace the caller is not a member of.

    The join is an inner join, which is what makes the two refusal cases indistinguishable
    without any code deciding so. A workspace that does not exist produces no row; a workspace
    that exists with no membership for this user produces no row. Same query, same absence, same
    exception - and the function cannot tell them apart even if a future maintainer wanted it to.

    ``user`` is a ``User`` object and not a ``user_id``, deliberately. The only way to obtain one
    is ``get_current_user``, which resolves it from a verified token against the live database on
    every request. A ``user_id`` parameter would accept an id from anywhere - including a path or
    query parameter somebody added "for admin convenience", which is the standard shape of the
    bug this module exists to prevent.
    """
    row = db.execute(
        select(Workspace, WorkspaceMembership)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(
            WorkspaceMembership.user_id == user.id,
            Workspace.id == workspace_id,
        )
    ).first()

    if row is None:
        # Logged, because the server needs to know: a single miss is a stale bookmark, and a
        # hundred from one account in a minute is somebody walking the id space. The response
        # says nothing (D6 - the response is for the caller, the log is for us).
        logger.info(
            "workspace_access_denied",
            extra={
                "user_id": str(user.id),
                "workspace_id": str(workspace_id),
                # Deliberately NOT "does the workspace exist?". Answering that here would mean
                # issuing a second query for the sole purpose of writing down the fact this
                # endpoint refuses to disclose - and a log is a file that gets copied.
                "reason": "no_membership_or_no_workspace",
            },
        )
        raise WorkspaceNotFoundError

    workspace, membership = row
    return WorkspaceAccess(workspace=workspace, membership=membership)


def authorize_action(
    db: Session, user: User, workspace_id: uuid.UUID, action: Action
) -> WorkspaceAccess:
    """Resolve access **and** require that the caller's role permits ``action``.

    The order is the control, and it is not interchangeable:

    1. :func:`get_membership_or_404` first, so a non-member is refused with a 404 before any
       question about privileges is asked. Checking the permission first would mean a non-member
       could receive a 403 - the existence oracle this module is built to avoid - for any action
       their (nonexistent) role happened to fail.
    2. :func:`~app.core.permissions.authorize` second, on the role from the membership row that
       was just loaded for *this* workspace. That is what makes decision D1 (roles are
       workspace-scoped) true in practice rather than by convention: there is no way to reach
       this call with a role that came from somewhere else.

    Returns the access object, so a caller that needs the workspace or the role does not have to
    resolve it twice.
    """
    access = get_membership_or_404(db, user, workspace_id)
    if not authorize(access.role, action):
        logger.info(
            "workspace_action_denied",
            extra={
                "user_id": str(user.id),
                "workspace_id": str(workspace_id),
                "role": access.role.value,
                "action": action.value,
            },
        )
        raise PermissionDeniedError(action, access.role)
    return access
