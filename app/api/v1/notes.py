"""Note routes: create, list, read one, edit, delete.

**No route in this file makes an authorization decision, and none of them queries `notes`,
`workspaces` or `workspace_memberships`.** Every handler calls one service function and
translates its outcome into a status code - the same design as `workspaces.py`, enforced the same
way: `tests/integration/test_notes.py::test_note_routes_do_not_query_tables_directly` reads this
module's source and fails if it names a model or a table.

Why the routes are this thin, restated for API1
-----------------------------------------------
In `workspaces.py` the argument was about API5: a missing role check on the eleventh endpoint.
Here it is about **API1**, and the stakes are higher because the omission is smaller. A note
handler needs to load an object by its path id in order to do anything at all. If the handler is
the thing that loads it, then the handler is also the thing that must scope the load - and a
handler that loads first and scopes second is one deleted line away from serving every note in
the database, with no failing test, because the happy path is unaffected.

So no handler here has a note. They call `read_note` / `update_note` / `delete_note`, which start
from `visible_notes_statement` - one query carrying both the membership join and the visibility
predicate. There is no `db.get(Note, ...)` in this file and no way to write one without naming a
model the test refuses to find.

Status codes, and which of them are security decisions
------------------------------------------------------
- **404** for a note the caller may not see. This covers three cases on purpose: no such note, a
  note in another tenant, and **a private note belonging to a colleague in the caller's own
  workspace**. All three are byte-identical. The third is the one to understand - a 403 there
  would confirm the note exists, letting a workspace owner enumerate ids and learn how many
  private notes a colleague keeps and when they were written, without reading one.
- **403** for a note the caller *can* see but may not change: a workspace-visible note they did
  not write. They already know it exists - it is in their list - so 403 discloses nothing new and
  tells a correct client not to retry.
- **404** for `workspace_id` on create and list when the caller is not a member, which comes from
  the workspace gate before anything about a note is evaluated. So neither endpoint can be used
  to probe which workspace ids exist.
- **422** for a malformed body, a non-UUID path id, an oversized title or content, an explicit
  `null`, and for `workspace_id` or `owner_user_id` sent to PATCH - the last two because the
  fields do not exist on the model, not because a check refuses them.
- **204** for a successful delete: the row is gone, so there is nothing to return, and a body
  describing what was deleted would be a copy of content the caller just asked to be rid of.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import CurrentUser
from app.api.rate_limit import NOTE_WRITE_SCOPE, enforce_user_limit
from app.db.session import get_db
from app.schemas.note import NoteCreate, NotePage, NoteRead, NoteUpdate
from app.services.authorization_service import (
    PermissionDeniedError,
    WorkspaceNotFoundError,
)
from app.services.note_service import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    InvalidCursorError,
    NoteNotFoundError,
    NotePermissionDeniedError,
    create_note,
    decode_cursor,
    delete_note,
    list_notes,
    read_note,
    update_note,
)

router = APIRouter(prefix="/notes", tags=["notes"])

#: The single body for "no such note, or you may not see it". One constant used by every handler
#: that can raise it, because the whole point is that the cases are indistinguishable - and three
#: string literals in three handlers are three strings free to drift into being distinguishable.
NOTE_NOT_FOUND_DETAIL = "Note not found"

#: The single 403 body. Says only that the operation is not permitted - not which rule refused it,
#: and not that the caller would be allowed if they were the author. The policy is published in
#: `docs/SECURITY_ARCHITECTURE.md`, so the information is not secret; a response that enumerates
#: it per request is a different thing from a document somebody maintains.
NOTE_PERMISSION_DENIED_DETAIL = "Insufficient permissions for this note"

#: Reused verbatim from the workspace routes. The caller named a workspace they are not a member
#: of (or that does not exist), and the answer must be the same one `GET /workspaces/{id}` gives,
#: or the pair of endpoints becomes an existence oracle by disagreeing.
WORKSPACE_NOT_FOUND_DETAIL = "Workspace not found"


def _note_not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOTE_NOT_FOUND_DETAIL)


def _note_forbidden() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN, detail=NOTE_PERMISSION_DENIED_DETAIL
    )


def _workspace_not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail=WORKSPACE_NOT_FOUND_DETAIL
    )


#: The path parameter, declared once. Typed `uuid.UUID`, so a non-UUID id is a **422 from the
#: framework** before any handler code runs - and, as 3a found, `../../etc/passwd` is normalised
#: by the time it reaches the router, so it is a 404 rather than a 422.
NoteId = Annotated[uuid.UUID, Path(description="The note's UUID.")]


@router.post(
    "",
    response_model=NoteRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a note in a workspace the caller belongs to",
    responses={
        404: {"description": "No such workspace, **or** the caller is not a member"},
        429: {"description": "Too many note writes by this caller"},
    },
)
def create(
    payload: NoteCreate,
    request: Request,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> NoteRead:
    """Create a note. The caller is its author, by construction.

    **The author is not an input.** `NoteCreate` has no `owner_user_id` field and `extra="forbid"`
    makes sending one a 422 with no row created. The author is `current_user`, resolved from a
    verified token in exactly one place in this codebase - stronger than validating a submitted
    id against the caller's own, because there is no input to get the comparison wrong about
    (OWASP API3 / T3.1).

    The caller must be a member of the workspace they name, which is checked as
    `Action.NOTE_CREATE` before anything about the note is evaluated - so a non-member gets the
    workspace 404 and cannot learn whether the workspace exists by trying to write to it.
    """
    enforce_user_limit(request, NOTE_WRITE_SCOPE, current_user.id)

    try:
        note = create_note(
            db,
            current_user,
            payload.workspace_id,
            title=payload.title,
            content=payload.content,
            visibility=payload.visibility,
        )
    except WorkspaceNotFoundError:
        raise _workspace_not_found() from None
    except PermissionDeniedError:
        # Unreachable while every role may create a note, and handled anyway: the matrix is data,
        # and a future edit narrowing NOTE_CREATE must not turn this handler into a 500. An
        # unhandled service exception here would be an availability bug introduced by a policy
        # change, which is the kind nobody tests for.
        raise _note_forbidden() from None

    return NoteRead.model_validate(note)


@router.get(
    "",
    response_model=NotePage,
    summary="The notes in one workspace that the caller may see",
    responses={404: {"description": "No such workspace, **or** the caller is not a member"}},
)
def list_in_workspace(
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
    workspace_id: Annotated[
        uuid.UUID, Query(description="Only notes in this workspace. Required.")
    ],
    limit: Annotated[
        int, Query(ge=1, le=MAX_LIMIT, description=f"How many to return (1-{MAX_LIMIT}).")
    ] = DEFAULT_LIMIT,
    cursor: Annotated[
        str | None,
        Query(
            max_length=256,
            description="Opaque continuation token from a previous page's next_cursor.",
        ),
    ] = None,
) -> NotePage:
    """Only the notes this caller may see, inside one workspace. Keyset-paginated, newest first.

    `workspace_id` is **required**, not optional, and that is a deliberate narrowing. A
    cross-workspace "all my notes" feed would be a second query shape with its own predicate -
    a second place for the tenant boundary to be written, which is one more than this project
    wants. A client that needs the union makes one request per workspace, which it can do because
    `GET /api/v1/workspaces` tells it which workspaces it has.

    **Two independent reasons another tenant's note cannot appear here**: the workspace gate
    refuses a non-member before the query runs, and the query itself joins through the caller's
    membership. Either alone would be sufficient; both are present because the first is an
    authorization check (which could be deleted) and the second is the shape of the query (which
    could not be deleted without breaking it).

    A member of a workspace with no visible notes gets `{"notes": [], "next_cursor": null}` and a
    200 - not a 404. An empty collection is a successful answer to a well-formed question.
    """
    parsed_cursor = None
    if cursor is not None:
        try:
            parsed_cursor = decode_cursor(cursor)
        except InvalidCursorError:
            # 422 with a generic body and no echo of the cursor, the same shape as the other two
            # paginated endpoints: one exception type for every decode failure, so none of them
            # can escape as a 500.
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Invalid cursor"
            ) from None

    try:
        notes, next_cursor = list_notes(
            db, current_user, workspace_id, limit=limit, cursor=parsed_cursor
        )
    except WorkspaceNotFoundError:
        raise _workspace_not_found() from None
    except PermissionDeniedError:
        raise _note_forbidden() from None

    return NotePage(
        notes=[NoteRead.model_validate(note) for note in notes], next_cursor=next_cursor
    )


@router.get(
    "/{note_id}",
    response_model=NoteRead,
    summary="One note the caller may read",
    responses={
        404: {
            "description": (
                "No such note, **or** it is in another workspace, **or** it is a private note "
                "the caller did not write. All three are deliberately indistinguishable - see "
                "the module docstring."
            )
        },
    },
)
def read_one(
    note_id: NoteId,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> NoteRead:
    """Read one note. The core OWASP API1 surface of this project.

    The check is not in this function, and there is no state in which this handler holds a note
    the caller may not read: `read_note` resolves it through the scoped query, so a note that
    fails either predicate produces no row at all.
    """
    try:
        access = read_note(db, current_user, note_id)
    except NoteNotFoundError:
        raise _note_not_found() from None
    except NotePermissionDeniedError:
        # Unreachable today - anything the scoped query returns is readable, because the query's
        # visibility predicate and `NOTE_PERMISSIONS[(READ, ...)]` encode the same rule - and
        # handled anyway. The two are *deliberately* the same rule in two places (a query cannot
        # consult a policy table), and if they ever disagree this must be a 403 rather than a 500.
        raise _note_forbidden() from None

    return NoteRead.model_validate(access.note)


@router.patch(
    "/{note_id}",
    response_model=NoteRead,
    summary="Edit a note's title, content or visibility (author only)",
    responses={
        403: {"description": "The caller may see this note but did not write it"},
        404: {"description": "No such note, or the caller may not see it"},
        422: {
            "description": (
                "A malformed body, an oversized field, an explicit `null`, **or** a "
                "`workspace_id` / `owner_user_id` field - which do not exist on the model, so "
                "they are refused by validation and nothing is changed"
            )
        },
        429: {"description": "Too many note writes by this caller"},
    },
)
def update(
    note_id: NoteId,
    payload: NoteUpdate,
    request: Request,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> NoteRead:
    """Edit a note. **The author only**, at either visibility.

    Not even a workspace owner may edit a colleague's note. The reasoning is in
    `app/core/permissions.py` and is worth repeating here because this is the endpoint it governs:
    an admin who could edit a member's note could change what that person is recorded as having
    written, under their name. That is attribution forgery rather than moderation, and the
    moderation need - something must be done about this note - is served by DELETE, which removes
    content without rewriting authorship.

    `workspace_id` and `owner_user_id` are **not fields on `NoteUpdate`**, so moving a note to
    another workspace and transferring its ownership are not operations this API has. They are
    422s from validation rather than refusals by a check; see the schema module for why absence is
    the stronger control.
    """
    enforce_user_limit(request, NOTE_WRITE_SCOPE, current_user.id)

    try:
        note = update_note(
            db,
            current_user,
            note_id,
            title=payload.title,
            content=payload.content,
            visibility=payload.visibility,
        )
    except NoteNotFoundError:
        raise _note_not_found() from None
    except NotePermissionDeniedError:
        raise _note_forbidden() from None

    return NoteRead.model_validate(note)


@router.delete(
    "/{note_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a note (author, or a moderator for a shared note)",
    responses={
        204: {"description": "Deleted. No body."},
        403: {
            "description": (
                "The caller may see this note and may not delete it - a workspace-visible note "
                "they did not write, when they are a plain member"
            )
        },
        404: {"description": "No such note, or the caller may not see it"},
        429: {"description": "Too many note writes by this caller"},
    },
)
def delete(
    note_id: NoteId,
    request: Request,
    current_user: CurrentUser,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete a note. The author always; a workspace owner or admin **only if it is shared**.

    The one operation in this API where a user may act on another user's object, which is why it
    is the note operation that is audited: `note_deleted` records the author's id, whether a
    moderator rather than the author did it, and the note's visibility at the moment of deletion -
    the last being what makes the trail able to show that the rule was honoured, since the note
    does not exist afterwards.

    A *private* note is never deletable by anybody but its author, and the refusal is a **404
    rather than a 403**: the scoped query never returns it, so a workspace admin cannot even
    establish that it exists.

    204 with no body. There is nothing left to describe, and echoing the deleted note's content
    back would be a copy of exactly what the caller asked to be rid of.
    """
    enforce_user_limit(request, NOTE_WRITE_SCOPE, current_user.id)

    try:
        delete_note(db, current_user, note_id)
    except NoteNotFoundError:
        raise _note_not_found() from None
    except NotePermissionDeniedError:
        raise _note_forbidden() from None

    # An explicit empty 204 rather than `return None`: FastAPI would otherwise serialise `null`
    # into the body, which is a one-byte body on a status code defined to have none, and some
    # clients treat that as a protocol error.
    return Response(status_code=status.HTTP_204_NO_CONTENT)
