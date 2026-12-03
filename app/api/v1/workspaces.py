"""Workspace routes: create, list your own, read one, add a member.

**No route in this file makes an authorization decision, and none of them queries `workspaces`
or `workspace_memberships`.** Every handler calls one service function and translates its
outcome into a status code. That is the phase's design in one sentence, and it is enforced
mechanically rather than by review:
`tests/integration/test_workspaces.py::test_routes_do_not_query_workspace_tables_directly`
reads this module's source and fails if it names either model or either table.

Why the routes are this thin
----------------------------
The OWASP **API1 (BOLA)** bug is a handler that loads an object by its path id and then forgets
to ask whose it is. The OWASP **API5 (BFLA)** bug is the eleventh endpoint in a phase of eleven,
where the author was thinking about the feature and not about the role check. Both are bugs of
*omission*, and neither is prevented by being careful - they are prevented by there being
nothing in the route to omit. A handler that cannot reach a workspace row except through
`authorize_action` cannot forget the check, because the check is the only door.

The cost, stated: a reader of this file cannot see what the authorization rules *are*. They can
only see that there are some. That is the right trade - the rules are reviewable in one place
(`app/core/permissions.py`) and rendered as a table in `docs/SECURITY_ARCHITECTURE.md` - but it
does mean "read the route to see if it is safe" is the wrong way to review this module. Read the
matrix, then read the one-line test that says no route bypasses it.

Status codes, and the one that is a security decision
-----------------------------------------------------
- **404** for a workspace the caller is not a member of, byte-identical to one that does not
  exist. A 403 here would be an existence oracle - full reasoning in
  `app/services/authorization_service.py`.
- **403** for a member whose role does not permit the action, and for an escalation attempt
  (an admin trying to grant `admin`). The caller already knows the workspace exists, so 403
  discloses nothing new and tells a correct client not to retry.
- **409** for a duplicate membership, decided by a unique index rather than a pre-check.
- **422** for a malformed body or a non-UUID path id, both from the framework before any handler
  code runs.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser
from app.api.rate_limit import MEMBER_ADD_SCOPE, enforce_user_limit
from app.core.permissions import Role
from app.db.session import get_db
from app.schemas.workspace import (
    MemberAdd,
    MembershipRead,
    WorkspaceCreate,
    WorkspacePage,
    WorkspaceRead,
)
from app.services.authorization_service import (
    PermissionDeniedError,
    WorkspaceNotFoundError,
)
from app.services.workspace_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    InvalidCursorError,
    InvitedUserNotFoundError,
    MemberAlreadyExistsError,
    RoleAssignmentDeniedError,
    add_member,
    create_workspace,
    decode_cursor,
    list_workspaces_for_user,
    read_workspace,
)

router = APIRouter(prefix="/workspaces", tags=["workspaces"])

# The single body for "no such workspace, or you are not in it". One constant, used by every
# handler that can raise it, because the whole point is that the two cases are indistinguishable
# - and two string literals in two handlers are two strings free to drift into being
# distinguishable.
WORKSPACE_NOT_FOUND_DETAIL = "Workspace not found"
PERMISSION_DENIED_DETAIL = "Insufficient permissions for this workspace"
INVITED_USER_NOT_FOUND_DETAIL = "No registered user with that email address"
MEMBER_ALREADY_EXISTS_DETAIL = "That user is already a member of this workspace"


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail=WORKSPACE_NOT_FOUND_DETAIL
    )


def _forbidden() -> HTTPException:
    """The single 403. Identical for a denied action and for a denied role assignment.

    The two are logged differently - an admin trying to create an admin is the shape of a
    privilege-escalation attempt and is logged at WARNING, while an ordinary permission boundary
    is INFO - but they answer the caller identically. Telling an admin "you may add members but
    not admins" rather than "insufficient permissions" would be a small kindness and a map of
    the permission matrix handed out one request at a time; the matrix is public in
    `docs/SECURITY_ARCHITECTURE.md`, so the information is not secret, but a response that
    enumerates it is a response that stays accurate as the matrix changes, which is a different
    thing from a document that somebody has to update.
    """
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN, detail=PERMISSION_DENIED_DETAIL
    )


#: The path parameter, declared once. Typed `uuid.UUID`, so a non-UUID id is a **422 from the
#: framework** before any handler code runs - which matters beyond tidiness: without the type,
#: `"abc"` would reach the service, be interpolated into a query as a string, and produce either
#: a 500 from the driver (an availability bug, and a distinguishable one) or - with string
#: concatenation, which this project bans - something worse.
WorkspaceId = Annotated[
    uuid.UUID,
    Path(description="The workspace's UUID."),
]


@router.post(
    "",
    response_model=WorkspaceRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a workspace; the caller becomes its owner",
)
def create(
    payload: WorkspaceCreate,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> WorkspaceRead:
    """Create a workspace. The caller becomes its `owner`, in one transaction.

    **The owner is not an input.** There is no `owner_id` field on `WorkspaceCreate` and no
    `role` field, and with `extra="forbid"` sending either is a 422 with no row created. The
    owner is `current_user`, resolved from a verified token in exactly one place in this
    codebase. That is stronger than validating an `owner_id` against the caller's own id, because
    there is no input to get the comparison wrong about (OWASP API3 / T3.1).

    **No permission check, deliberately.** At this moment the caller has no role in a workspace
    that does not exist, so there is no `(role, action)` pair to look up - which is why
    `Action` has no `WORKSPACE_CREATE` member. Authentication is the whole gate. The reasoning is
    written out in `app/core/permissions.py`, because an absent check should be a decision
    somebody can find rather than a gap somebody notices.
    """
    workspace = create_workspace(db, current_user, payload.name)
    # `role` is not on the Workspace row - it is the caller's role in it - so the response is
    # built explicitly rather than by validating the ORM object. The creator is the owner by
    # construction, which is the one case where this is known without a query.
    return WorkspaceRead(
        id=workspace.id,
        name=workspace.name,
        created_at=workspace.created_at,
        # The creator is the owner by construction - `create_workspace` writes exactly that
        # row - which is the one case where the caller's role is known without a second query.
        role=Role.OWNER,
    )


@router.get(
    "",
    response_model=WorkspacePage,
    summary="The workspaces the caller belongs to",
)
def list_mine(
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[
        int,
        Query(ge=1, le=MAX_LIMIT, description=f"How many to return (1-{MAX_LIMIT})."),
    ] = DEFAULT_LIMIT,
    cursor: Annotated[
        str | None,
        Query(
            max_length=256,
            description="Opaque continuation token from a previous page's next_cursor.",
        ),
    ] = None,
) -> WorkspacePage:
    """Only the workspaces the caller is a member of. Keyset-paginated, newest membership first.

    **This route takes no user identifier** - no path parameter, no query parameter, no field in
    a body. The identity comes from `CurrentUser`, and the scoping predicate lives in the
    query's `WHERE` clause (`list_workspaces_for_user`), so no intermediate value ever holds a
    workspace the caller does not belong to. Two independent reasons the answer cannot contain
    another tenant's workspace, and the first one means there is no input to get a check wrong
    about (OWASP API1 / T1.3).

    A caller who belongs to nothing gets `{"workspaces": [], "next_cursor": null}` and a 200 -
    not a 404. An empty collection is a successful answer to a well-formed question; 404 would
    be saying the endpoint does not exist.
    """
    parsed_cursor = None
    if cursor is not None:
        try:
            parsed_cursor = decode_cursor(cursor)
        except InvalidCursorError:
            # 422 with a generic body, and no echo of the cursor. The same shape as the
            # security-events endpoint: one exception type for every decode failure, so none of
            # them can escape as a 500.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid cursor",
            ) from None

    rows, next_cursor = list_workspaces_for_user(
        db, current_user, limit=limit, cursor=parsed_cursor
    )
    return WorkspacePage(
        workspaces=[
            WorkspaceRead(
                id=workspace.id,
                name=workspace.name,
                created_at=workspace.created_at,
                role=role,  # type: ignore[arg-type]  # validated against Role by the schema
            )
            for workspace, role in rows
        ],
        next_cursor=next_cursor,
    )


@router.get(
    "/{workspace_id}",
    response_model=WorkspaceRead,
    summary="One workspace the caller is a member of",
    responses={
        404: {
            "description": (
                "No such workspace, **or** the caller is not a member. The two are "
                "deliberately indistinguishable - see the module docstring."
            )
        },
    },
)
def read_one(
    workspace_id: WorkspaceId,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> WorkspaceRead:
    """Members only. A non-member gets the same 404 as a workspace that does not exist.

    This is the project's first endpoint that takes an **object identifier belonging to a shared
    resource**, which makes it the first real OWASP API1 surface (T1.3). Everything before it was
    either `/users/me`-shaped - no identifier at all - or scoped by a `WHERE` clause on the
    caller's own rows.

    The check is not in this function. `read_workspace` resolves the caller's membership of
    *this* workspace, and the query that does so has the caller's id in its `WHERE` clause, so
    there is no state in which this handler holds a workspace the caller is not a member of.
    """
    try:
        access = read_workspace(db, current_user, workspace_id)
    except WorkspaceNotFoundError:
        raise _not_found() from None
    except PermissionDeniedError:
        # Unreachable while every role may read a workspace it belongs to, and handled anyway:
        # the matrix is data, and a future edit narrowing WORKSPACE_READ must not turn this
        # handler into a 500. An unhandled service exception here would be an availability bug
        # introduced by a policy change, which is the kind nobody tests for.
        raise _forbidden() from None

    return WorkspaceRead(
        id=access.workspace.id,
        name=access.workspace.name,
        created_at=access.workspace.created_at,
        role=access.role,
    )


@router.post(
    "/{workspace_id}/members",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
    summary="Add a registered user to a workspace",
    responses={
        403: {"description": "The caller's role does not permit adding a member at that role"},
        404: {
            "description": (
                "No such workspace / the caller is not a member, **or** no registered user has "
                "that email address (accepted risk R9)"
            )
        },
        409: {"description": "That user is already a member"},
        429: {"description": "Too many member additions by this caller"},
    },
)
def add_one_member(
    workspace_id: WorkspaceId,
    payload: MemberAdd,
    request: Request,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> MembershipRead:
    """Add a user to this workspace, enforcing both the action and the role-assignment rules.

    **Rate limit first**, and called at the top of the handler rather than declared as a
    `dependencies=[Depends(...)]` - the same choice the auth routes make, for the same reason:
    with a dependency the ordering is a property of FastAPI's resolution order, true today,
    invisible in the route and verifiable only by somebody who knows the framework's internals.
    Here it is the first thing a reviewer reads.

    It is keyed on the **authenticated caller**, which is the only dimension in the policy that
    the caller cannot change for free, and that is what makes it a real bound on accepted risk
    **R9**: this endpoint tells an owner or admin whether an email address is registered, so the
    limit is literally "how many address-existence checks one account may make per hour". An IP
    limit would be no limit at all against somebody who can change address.

    Why a 404 for an unknown email is safe here even though the workspace 404 has a different
    body
    --------------------------------------------------------------------------------------------
    The two 404s carry **different** detail strings, which looks like an oracle and is not. To
    reach the "no such user" branch a caller must already have passed the membership check - so
    they are provably an owner or admin of this workspace and already know it exists. A
    non-member, whatever email they send, always gets the workspace 404 and learns nothing: the
    membership check runs first, unconditionally, and nothing about the email is evaluated
    before it.

    That ordering is the control, not the wording. If the email were resolved first, a non-member
    could probe address existence against any workspace id at all, and the distinct bodies would
    then genuinely leak. The service enforces the order
    (`authorize_action` -> `may_assign` -> email lookup) and
    `test_a_non_member_cannot_probe_email_existence` asserts it.
    """
    enforce_user_limit(request, MEMBER_ADD_SCOPE, current_user.id)

    try:
        membership = add_member(
            db,
            current_user,
            workspace_id,
            email=payload.email,
            role=payload.role,
        )
    except WorkspaceNotFoundError:
        raise _not_found() from None
    except (PermissionDeniedError, RoleAssignmentDeniedError):
        raise _forbidden() from None
    except InvitedUserNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=INVITED_USER_NOT_FOUND_DETAIL
        ) from None
    except MemberAlreadyExistsError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=MEMBER_ALREADY_EXISTS_DETAIL
        ) from None

    return MembershipRead.model_validate(membership)
