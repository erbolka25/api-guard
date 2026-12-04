"""Notes: fetch-and-authorize in **one** query, which is the whole answer to OWASP API1.

This module is the centre of Phase 3b, and almost all of it exists to make one thing impossible.

Fetch-then-check is where BOLA comes from
-----------------------------------------
The natural way to write a note endpoint is two steps::

    note = db.get(Note, note_id)            # step 1: load the object
    if note.owner_user_id != user.id:       # step 2: check whose it is
        raise Forbidden

That code is **correct**. It is also the single most common source of OWASP **API1 (Broken
Object Level Authorization)** findings in real APIs, and the reason is structural rather than a
matter of care:

1. **Step 2 is optional and step 1 is not.** Step 1 is required for the endpoint to do anything
   at all, so it is never forgotten. Step 2 does not affect the happy path - remove it and every
   test written from the user's point of view still passes, the feature still works, and the
   endpoint now serves every note in the database. A control whose absence is invisible in
   testing is a control that will eventually be absent.
2. **It has to be repeated once per handler.** Four endpoints means the check is written four
   times, and API1 is a bug of *omission*: the fourth one, written in a hurry or by somebody
   else, is the one that ships without it. The matrix in `app/core/permissions.py` solved the
   same problem for roles by making the policy a single table; this module solves it for objects
   by making the *query* a single statement.
3. **The intermediate value is the vulnerability.** After step 1 the handler is holding another
   tenant's row. Everything after that point - a log line, an early `return`, an exception
   handler that renders `note.title`, a refactor that moves the check into a branch - is an
   opportunity to leak it. The object does not need to be *returned* to leak; being loaded is
   enough.

So this module never loads a note the caller may not see. :func:`visible_notes_statement` carries
both predicates - the membership join *and* the visibility test - and **every read in this file
starts from it**. There is no `db.get(Note, ...)` anywhere, and no function here takes a
``user_id``: the caller is a :class:`~app.models.user.User` resolved from a verified token, for
the reason `authorization_service` records.

The consequence worth stating: a missing check cannot be a bug here, because there is no step
where the check is a separate statement that could be removed. Removing the predicate changes the
*query*, which is one line in one function used by four endpoints, and
`test_the_visibility_predicate_is_not_vacuous` plus every cross-tenant test fail together.

404 or 403 - the same rule as workspaces, applied to objects
-------------------------------------------------------------
**Not visible -> 404, byte-identical to a note id that does not exist.** This covers two cases
that must stay indistinguishable: a note in another tenant entirely, and *a private note
belonging to a colleague in the caller's own workspace*. The second is the interesting one. An
admin of workspace A asking for a member's private note gets "no such note" - not "forbidden" -
because 403 would confirm that the note exists, and that confirmation is itself the disclosure: a
workspace owner could enumerate ids and learn how many private notes a colleague keeps and when
they were written, without reading one. Here the refusal is **structural**: the scoped query
returns no row, so at the point of refusal this module does not know whether the note exists.

**Visible but not permitted -> 403.** A workspace-visible note that the caller may read but not
edit is already known to them; 403 tells a correct client "do not retry, this is not yours to
change", and a 404 there would be a lie about an object the caller can see in their own list.

The rule, as in `authorization_service`: **404 protects existence; 403 is correct once the caller
is already known to know.**
"""

from __future__ import annotations

import base64
import binascii
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Select, or_, select, tuple_
from sqlalchemy.orm import Session

from app.core.permissions import (
    Action,
    NoteAction,
    Role,
    Visibility,
    authorize_note,
)
from app.models.audit import AuditEventType
from app.models.note import Note
from app.models.user import User
from app.models.workspace import WorkspaceMembership
from app.services.audit_service import (
    NoteDeletedMetadata,
    NoteVisibilityChangedMetadata,
    record_event,
)
from app.services.authorization_service import authorize_action

logger = logging.getLogger(__name__)

DEFAULT_LIMIT = 20
MAX_LIMIT = 50

_CURSOR_SEPARATOR = "|"


class NoteNotFoundError(Exception):
    """No note with that id that this caller may see.

    **One exception for three situations** - the note does not exist, it belongs to another
    tenant, or it is a private note belonging to somebody else in the caller's own workspace -
    because the API answers all three identically and a caller must not be able to tell which.

    Carrying a reason would be a field somebody eventually puts in a response, and the third case
    is the one that would hurt: "this note is private" names a note the caller is not allowed to
    know about.
    """


class NotePermissionDeniedError(Exception):
    """The caller **can see** this note and may not do this to it. Becomes a 403.

    Distinct from :class:`NoteNotFoundError` on purpose: these two become different status codes,
    and conflating them would mean either leaking existence (if both became 403) or lying to
    callers about notes in their own list (if both became 404).
    """

    def __init__(self, action: NoteAction, visibility: Visibility, *, is_author: bool) -> None:
        super().__init__(
            f"{action.value!r} refused on a {visibility.value} note (is_author={is_author})"
        )
        self.action = action
        self.visibility = visibility
        self.is_author = is_author


@dataclass(frozen=True)
class NoteAccess:
    """A caller's resolved access to one note: the row, their role in its workspace, authorship.

    The three inputs :func:`~app.core.permissions.authorize_note` needs, resolved **by the one
    query that proved the caller may see the note at all**. That is why this is a dataclass and
    not three loose values: a function that took them separately could be handed a role from one
    workspace and a note from another, which is the bug D1 exists to prevent.

    Frozen, for the reason `WorkspaceAccess` is frozen: this is the authorization decision for
    the request, and ``access.is_author = True`` further down a handler would be a privilege
    escalation written by accident.
    """

    note: Note
    role: Role
    is_author: bool

    @property
    def visibility(self) -> Visibility:
        """The note's visibility, as an enum. Converted here and nowhere else.

        The column is a plain string (the vocabulary lives in a CHECK constraint rather than a
        PostgreSQL ENUM), and the policy table is keyed by :class:`Visibility` - so exactly one
        place turns one into the other. A row whose value is not declared raises ``ValueError``
        here, which is correct and unreachable: the CHECK constraint refuses to store one.
        """
        return Visibility(self.note.visibility)


# ------------------------------------------------------------------ the one scoped statement


def visible_notes_statement(
    user: User, *, workspace_id: uuid.UUID | None = None
) -> Select[tuple[Note, str]]:
    """Notes this caller may see, as a statement. **The authorization control in this module.**

    Two predicates, and both are part of the query rather than a filter applied afterwards:

    1. ``WorkspaceMembership.user_id == user.id``, via an **inner join** on the note's workspace.
       This is the tenant boundary. The join is what makes a note in another workspace produce no
       row - not a row that is then discarded - so no intermediate value ever holds one.
    2. ``visibility = 'workspace' OR owner_user_id = user.id``. This is the object-level half: a
       shared note is visible to any member, a private note only to its author.

    The two together are the reason a private note belonging to a colleague is a 404 and not a
    403: it fails the *second* predicate, and a failed predicate produces an absence that looks
    exactly like the absence of a nonexistent id.

    ``WorkspaceMembership.role`` is selected alongside the note, which is not a convenience. It
    is what lets :class:`NoteAccess` carry the caller's role **in that note's own workspace**
    without a second query - and a second query is a second place to get the workspace wrong.
    One row of the result is therefore everything needed to decide every note action.

    Returning a statement rather than rows is what makes this reusable by the list endpoint (which
    adds ordering, a keyset predicate and a limit) and by the single-note fetch (which adds
    ``Note.id ==``) **without either of them restating the predicates**. One definition, four
    endpoints. A function that returned rows would have forced the single fetch to filter a list,
    or - far more likely - to write its own query.

    ``workspace_id`` narrows to one workspace for the list endpoint. It is applied *in addition*
    to the predicates above and can only ever remove rows; there is no argument to this function
    that widens what it returns, which is a property worth keeping as it grows.
    """
    statement = (
        select(Note, WorkspaceMembership.role)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Note.workspace_id)
        .where(
            # The tenant boundary.
            WorkspaceMembership.user_id == user.id,
            # The object-level boundary. `or_` of exactly two branches, written out rather than
            # built up conditionally: a predicate assembled from flags is a predicate that can be
            # assembled empty, and an empty `or_()` is SQL `false` in SQLAlchemy - which would
            # fail closed, but by accident rather than by design.
            or_(
                Note.visibility == Visibility.WORKSPACE.value,
                Note.owner_user_id == user.id,
            ),
        )
    )
    if workspace_id is not None:
        statement = statement.where(Note.workspace_id == workspace_id)
    return statement


def get_visible_note_or_404(db: Session, user: User, note_id: uuid.UUID) -> NoteAccess:
    """Resolve this caller's access to this note, or raise :class:`NoteNotFoundError`.

    The whole function is the scoped statement plus ``WHERE Note.id = :id``. There is deliberately
    no variant that loads a note without the predicates - not even "for internal use" - because
    the existence of such a function is what a future handler would call.
    """
    row = db.execute(visible_notes_statement(user).where(Note.id == note_id)).first()

    if row is None:
        # Logged, because the server needs to know: one miss is a stale link, and a hundred from
        # one account in a minute is somebody walking the id space. The response says nothing
        # (D6 - the response is for the caller, the log is for us).
        logger.info(
            "note_access_denied",
            extra={
                "user_id": str(user.id),
                "note_id": str(note_id),
                # Deliberately NOT "does the note exist?" or "is it private?". Answering either
                # would mean a second, unscoped query for the sole purpose of writing down the
                # fact this endpoint refuses to disclose - and a log is a file that gets copied.
                "reason": "not_visible_to_caller",
            },
        )
        raise NoteNotFoundError

    note, role = row
    return NoteAccess(
        note=note,
        role=Role(role),
        # Computed here, once, next to the query that loaded both sides of the comparison.
        # `authorize_note` takes a bool rather than two ids so that it cannot compare the wrong
        # pair - the comparison exists in exactly one place in the codebase.
        is_author=note.owner_user_id == user.id,
    )


def authorize_note_action(
    db: Session, user: User, note_id: uuid.UUID, action: NoteAction
) -> NoteAccess:
    """Resolve the note **and** require that the caller may perform ``action`` on it.

    The order is the control and is not interchangeable, for the same reason
    `authorize_action` gives for workspaces:

    1. :func:`get_visible_note_or_404` first, so a caller who may not see the note is refused
       with a 404 before any question about permission is asked. Checking the permission first
       would mean a non-viewer could receive a 403 - the existence oracle this module is built to
       avoid.
    2. :func:`~app.core.permissions.authorize_note` second, on the visibility of the row that was
       just loaded and the caller's role **in that row's workspace**.
    """
    access = get_visible_note_or_404(db, user, note_id)
    if not authorize_note(
        action, access.visibility, is_author=access.is_author, role=access.role
    ):
        logger.info(
            "note_action_denied",
            extra={
                "user_id": str(user.id),
                "note_id": str(note_id),
                "workspace_id": str(access.note.workspace_id),
                "role": access.role.value,
                "action": action.value,
                "visibility": access.visibility.value,
                "is_author": access.is_author,
            },
        )
        raise NotePermissionDeniedError(
            action, access.visibility, is_author=access.is_author
        )
    return access


# ------------------------------------------------------------------ keyset cursor
#
# A third copy of this codec, after `security_events_service` and `workspace_service`.
#
# That is recorded rather than hidden, and it is the one piece of debt this phase knowingly adds.
# The case for extracting it is real - a decoder whose failure mode is "an unexpected exception
# type escapes as a 500" should exist once and be tested once. The case against doing it *here*
# is that it would rewrite two already-tested services during the phase whose subject is object
# authorization, and a refactor of working pagination is not what this phase should be reviewed
# for. Flagged for the owner as a follow-up; see the report and the development log.


@dataclass(frozen=True)
class Cursor:
    """A decoded keyset position: the note's ``created_at`` and ``id``."""

    created_at: datetime
    note_id: uuid.UUID


class InvalidCursorError(Exception):
    """The cursor could not be decoded. Carries no detail; see the route."""


def encode_cursor(created_at: datetime, note_id: uuid.UUID) -> str:
    """Opaque continuation token: base64 of ``<iso8601>|<uuid>``.

    Opaque **by contract, not by obscurity** - anybody can decode it and nothing is protected by
    their not doing so. Deliberately **not signed**: the query is scoped to the authenticated
    caller whatever the cursor says, so the worst a forged cursor can do is move the caller's own
    window within the notes they may already see. Signing it would add key management to protect
    nothing, and would imply the value is trusted.
    """
    raw = f"{created_at.isoformat()}{_CURSOR_SEPARATOR}{note_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str) -> Cursor:
    """Parse a cursor, or raise :class:`InvalidCursorError`.

    Every failure mode becomes one exception, because the caller answers the same way for all of
    them and a decoder that raised three types would eventually let one escape as a 500 - which
    is both an availability bug and, since a 500 is distinguishable from a 422, an oracle.
    """
    try:
        padding = "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(cursor + padding).decode("utf-8")
        timestamp, _, note_id = raw.partition(_CURSOR_SEPARATOR)
        parsed_time = datetime.fromisoformat(timestamp)
        parsed_id = uuid.UUID(note_id)
    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise InvalidCursorError from exc

    if parsed_time.tzinfo is None:
        parsed_time = parsed_time.replace(tzinfo=UTC)
    return Cursor(created_at=parsed_time, note_id=parsed_id)


# ------------------------------------------------------------------ the four operations


def create_note(
    db: Session,
    author: User,
    workspace_id: uuid.UUID,
    *,
    title: str,
    content: str,
    visibility: Visibility,
) -> Note:
    """Create a note in a workspace the caller belongs to.

    **The author is not an input.** ``owner_user_id`` is ``author.id``, resolved from a verified
    token, and :class:`~app.schemas.note.NoteCreate` has no field for it - so there is no way to
    ask for a note owned by somebody else (OWASP API3 / T3.1). That is stronger than validating a
    submitted ``owner_user_id`` against the caller's own, because there is no input to get the
    comparison wrong about.

    Authorization is :attr:`Action.NOTE_CREATE`, checked through `authorize_action`, so a
    non-member gets a 404 for the workspace before anything about the note is evaluated - and a
    caller cannot discover whether a workspace exists by trying to write to it.

    **Not audited**, deliberately; the reasoning is in `audit_service` and the exemption is
    declared in the audit-coverage inventory test rather than left as a gap.
    """
    # The membership check first, which is also what resolves the 404. Nothing about the note is
    # touched before the caller is proved to be a member of the workspace they named.
    authorize_action(db, author, workspace_id, Action.NOTE_CREATE)

    note = Note(
        workspace_id=workspace_id,
        owner_user_id=author.id,
        title=title,
        content=content,
        visibility=visibility.value,
    )
    db.add(note)
    db.commit()
    logger.info(
        "note_created",
        extra={
            "user_id": str(author.id),
            "workspace_id": str(workspace_id),
            "note_id": str(note.id),
            "visibility": visibility.value,
        },
    )
    return note


def list_notes(
    db: Session,
    user: User,
    workspace_id: uuid.UUID,
    *,
    limit: int,
    cursor: Cursor | None = None,
) -> tuple[list[Note], str | None]:
    """The notes in one workspace that this caller may see, newest first, plus the next cursor.

    Two gates, and they answer different questions:

    - :attr:`Action.NOTE_LIST` through `authorize_action` - may this caller ask about this
      workspace at all? A non-member gets 404 for the workspace, so the endpoint cannot be used
      to probe which workspace ids exist.
    - :func:`visible_notes_statement` - **which rows come back**, decided per row inside the
      query. This is why "the list cannot show you a note you could not fetch" is true by
      construction: the list and the single-note endpoint are the same predicate.

    Keyset pagination, ordered by ``(created_at DESC, id DESC)`` to match
    ``ix_notes_workspace_created``. ``id`` is in the ordering as a tiebreak and is **not**
    optional: two notes created in one transaction share a ``created_at``, and without a second
    key the order of tied rows is undefined between queries - which reintroduces the
    duplicate-or-skip bug keyset pagination exists to remove. ``OFFSET`` is not used for the
    reasons `list_workspaces_for_user` sets out: it makes page *k* cost more than page 1, and it
    serves or skips rows when the collection changes under a paging client.
    """
    authorize_action(db, user, workspace_id, Action.NOTE_LIST)

    statement = (
        visible_notes_statement(user, workspace_id=workspace_id)
        .order_by(Note.created_at.desc(), Note.id.desc())
        # One more than asked for, which answers "is there a next page?" without a second COUNT
        # over the same rows. The extra row is dropped before returning.
        .limit(limit + 1)
    )
    if cursor is not None:
        statement = statement.where(
            tuple_(Note.created_at, Note.id) < tuple_(cursor.created_at, cursor.note_id)
        )

    rows = db.execute(statement).all()
    has_more = len(rows) > limit
    page = [note for note, _ in rows[:limit]]
    next_cursor = (
        encode_cursor(page[-1].created_at, page[-1].id) if has_more and page else None
    )
    return page, next_cursor


def read_note(db: Session, user: User, note_id: uuid.UUID) -> NoteAccess:
    """One note, for a caller permitted to read it.

    A thin wrapper, kept for the reason `read_workspace` is kept: the route layer gets a verb and
    never names a :class:`NoteAction` itself, so a route cannot check the wrong one and the
    mapping from endpoint to action is reviewable in one file.
    """
    return authorize_note_action(db, user, note_id, NoteAction.READ)


def update_note(
    db: Session,
    user: User,
    note_id: uuid.UUID,
    *,
    title: str | None = None,
    content: str | None = None,
    visibility: Visibility | None = None,
) -> Note:
    """Edit a note's title, content or visibility. **Author only**, at either visibility.

    Three fields and nothing else. ``workspace_id`` and ``owner_user_id`` are not parameters
    here and are not fields on :class:`~app.schemas.note.NoteUpdate`, which is what makes
    "move this note into another workspace" and "give this note to somebody else"
    unexpressible rather than refused. The distinction matters: a refusal is a check that can be
    got wrong, and an absent parameter cannot be.

    ``None`` means "not supplied" and leaves the field alone - PATCH semantics. The schema
    distinguishes an omitted field from an explicit ``null`` (it forbids ``null`` for all three),
    so this function never has to guess which one it was given.

    A **visibility change is audited** (`note_visibility_changed`) and an ordinary title or
    content edit is not. That split is the whole of the audit decision for this endpoint: the
    former changes *who can see the content*, which is a security-relevant state change and rare;
    the latter is ordinary application activity and would be as frequent as typing. Both
    directions of the visibility change are recorded - ``workspace -> private`` as well as
    ``private -> workspace`` - because an asymmetric trail is one somebody has to reason about
    before they can read it.
    """
    access = authorize_note_action(db, user, note_id, NoteAction.EDIT)
    note = access.note
    previous_visibility = access.visibility

    if title is not None:
        note.title = title
    if content is not None:
        note.content = content

    visibility_changed = visibility is not None and visibility != previous_visibility
    if visibility is not None:
        note.visibility = visibility.value

    if visibility_changed:
        # Flushed before the audit write so the UPDATE is issued inside this transaction and any
        # constraint violation surfaces here rather than from inside the audit path, where it
        # would look like an audit failure. The same ordering `add_member` uses.
        db.flush()
        record_event(
            db,
            AuditEventType.NOTE_VISIBILITY_CHANGED,
            actor_user_id=user.id,
            metadata=NoteVisibilityChangedMetadata(
                from_visibility=previous_visibility.value,
                # `visibility` is not None here - `visibility_changed` requires it - but the
                # type checker cannot see that through the boolean, so the enum is re-read from
                # the row that was just assigned. One source of truth, and it is the row.
                to_visibility=note.visibility,
            ),
            resource_type="note",
            resource_id=note.id,
            workspace_id=note.workspace_id,
        )

    db.commit()
    logger.info(
        "note_updated",
        extra={
            "user_id": str(user.id),
            "note_id": str(note.id),
            "workspace_id": str(note.workspace_id),
            "visibility_changed": visibility_changed,
        },
    )
    return note


def delete_note(db: Session, user: User, note_id: uuid.UUID) -> None:
    """Delete a note. The author always; a workspace owner or admin **only if it is shared**.

    The moderation case is the only place in this project where one user acts on another's
    object, so it is the place where the audit row has to carry more than "who and when":
    :class:`~app.services.audit_service.NoteDeletedMetadata` records the **author's id**, whether
    the actor was a **moderator** rather than the author, and the note's **visibility at the
    moment of deletion**. That last field is what makes the decision checkable after the fact -
    the policy permits a moderator delete only for a workspace-visible note, and the row is gone
    afterwards, so without it the trail could not show that the rule was honoured.

    The audit row is written **before** the delete and in the same transaction. Order matters
    both ways: the metadata is read off a row that is about to stop existing, and the two writes
    share a fate, so there is no state in which a note is gone and nothing records it. If the
    audit insert fails, the delete rolls back and the caller gets a 500 - the fail-closed
    trade-off `record_event` documents, which is the right way round for a destructive action.

    The audit row's ``resource_id`` then points at a note that no longer exists. That is intended,
    not debris: `resource_id` is a recorded value and not a foreign key, for the reason migration
    0009 sets out about ``workspace_id`` - an audit row has to outlive its subject, and a foreign
    key exists to prevent exactly that.
    """
    access = authorize_note_action(db, user, note_id, NoteAction.DELETE)
    note = access.note
    by_moderator = not access.is_author

    record_event(
        db,
        AuditEventType.NOTE_DELETED,
        actor_user_id=user.id,
        metadata=NoteDeletedMetadata(
            author_user_id=str(note.owner_user_id),
            by_moderator=by_moderator,
            visibility=access.visibility.value,
        ),
        resource_type="note",
        resource_id=note.id,
        workspace_id=note.workspace_id,
    )
    db.delete(note)
    db.commit()

    # WARNING when somebody else's note is removed, INFO when an author removes their own. A
    # moderator delete is a legitimate action AND the shape of an abuse of moderation privilege,
    # and it should be findable as one without reading every note_deleted line. The level is the
    # only thing that differs - the fields are identical, so a query over them is uniform.
    logger.log(
        logging.WARNING if by_moderator else logging.INFO,
        "note_deleted",
        extra={
            "user_id": str(user.id),
            "note_id": str(note_id),
            "workspace_id": str(note.workspace_id),
            "by_moderator": by_moderator,
            "role": access.role.value,
        },
    )
