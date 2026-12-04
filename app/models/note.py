"""The note model: the first object in this API with an **author** rather than a membership.

Phase 3b, and the distinction in that first line is the whole phase. A `Workspace` is reached
through a `WorkspaceMembership` - a row that exists or does not, so the authorization question is
binary and the same for every workspace. A `Note` is reached through *two* facts that live on the
object itself: **who wrote it** (`owner_user_id`) and **how widely it is shared**
(`visibility`). Two notes in the same workspace, both visible to the caller's membership, can
have different answers.

That is why OWASP **API1 (BOLA)** is the risk of this phase and API5 was the risk of the last
one. API5 is "this endpoint forgot to check the role" - one missing check, discoverable by
listing endpoints. API1 is "this endpoint checked the role and then loaded object 7" - the check
is *present*, the role is *correct*, and the object belongs to somebody else. No list of
endpoints finds it; only a scoped query prevents it.

Why `owner_user_id` and not `created_by`
----------------------------------------
Named for what it *means to authorization*, not for what happened. `created_by` is history: it
records an event and nothing stops the note's ownership from being somewhere else. `owner_user_id`
is a live claim - it is read on every request to decide `is_author`, and
:data:`~app.core.permissions.NOTE_PERMISSIONS` keys the author's rights off it. A column that
authorization depends on should be named so that a future "let the author transfer a note" feature
has to confront the name rather than add a second, competing column.

What is deliberately NOT on this table
--------------------------------------
- **No `is_deleted` / soft-delete flag.** `DELETE /api/v1/notes/{id}` really deletes the row. A
  soft-delete column means every read path in the application must remember `WHERE is_deleted =
  false`, and the one that forgets serves deleted content - the identical shape of bug to a
  forgotten tenant predicate, with the identical cause. The *record* that a deletion happened
  lives in `audit_events` (`note_deleted`, with the author and whether a moderator did it), which
  is the table built to outlive its subjects. Content the user asked to be gone is gone; the fact
  of the removal is kept.
- **No `shared_with` list.** Per-user sharing is a second authorization model beside the two that
  already exist (membership, visibility), and three models that can each grant access is how a
  system ends up unable to answer "who can see this?". If it is ever needed it should replace
  `visibility`, not join it.
- **No full-text index and no `tags`.** Nothing in Phase 3b searches notes, and an index whose
  query does not exist is a cost with no reader - the same rule the three indexes below are
  justified against.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.permissions import Visibility
from app.db.base import Base

#: Long enough for a real heading, short enough to stay a heading. Bounded in three places for
#: three different reasons, the same way `WORKSPACE_NAME_MAX_LENGTH` is: the Pydantic schema
#: refuses an over-long title with a 422 before any work happens (T4.2), `String(...)` makes the
#: database the final arbiter for anything writing outside the schema, and the CHECK below
#: refuses a title that is only whitespace, which no length bound can see.
NOTE_TITLE_MAX_LENGTH = 200

#: 20 000 characters - a long document, not a file store.
#:
#: The bound exists because **Argon2 is not the only unbounded-input cost in this API**. A body
#: this size is parsed, validated, bound as a query parameter, written, and read back on every
#: fetch; multiplied by a caller who can POST freely it is the cheapest way to turn a notes API
#: into a storage-and-bandwidth amplifier (T4.2, OWASP API4). The schema's `max_length` is what
#: makes an oversized body a 422 rather than a write, and `Text` with a CHECK is what makes the
#: database refuse one that arrives by any other path.
NOTE_CONTENT_MAX_LENGTH = 20_000

#: Every visibility value the database will accept, as the CHECK constraint sees them.
#:
#: Derived from the enum rather than written out again, so this module cannot disagree with
#: `app/core/permissions.py`. Migration 0010 **does** write the values a second time, because a
#: migration may not import application code - and
#: `test_the_visibility_check_constraint_matches_the_enum` is what keeps the two in step. Exactly
#: the arrangement `ROLE_VALUES` already has, for exactly the same reason.
VISIBILITY_VALUES: tuple[str, ...] = tuple(visibility.value for visibility in Visibility)


class Note(Base):
    """One note: content owned by a user, inside a workspace, at one visibility level."""

    __tablename__ = "notes"
    __table_args__ = (
        # A title that is empty or only whitespace passes `String(200)` and `min_length=1` on a
        # schema that does not strip. `btrim`, because " " has length 1. Same rule as
        # `workspaces.name`, and stated at the same two layers.
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        # The content bound, at the database. `Text` rather than `String(20000)` for the column
        # type - PostgreSQL stores both identically and `text` avoids a `varchar(n)` whose length
        # can only be changed by an `ALTER TABLE` that rewrites nothing but still takes a lock -
        # so the limit is asserted here instead, where it is visible and alterable in a migration.
        #
        # `char_length`, not `length` or `octet_length`: the schema's `max_length` counts
        # characters, and a byte-based database check would refuse content the schema accepted the
        # moment somebody writes a note in Cyrillic or with an emoji. Two layers that disagree
        # about what they are counting is a 500 waiting for a non-ASCII user.
        CheckConstraint(
            f"char_length(content) <= {NOTE_CONTENT_MAX_LENGTH}", name="content_within_limit"
        ),
        # Only the declared visibility values, refused by the database.
        #
        # A CHECK rather than a PostgreSQL ENUM, the same choice `role` and `event_type` made.
        # Why have it when the schema already types the field as the enum: this catches the
        # *write* path. A row storing `visibility='Private'` or `'public'` would match no key in
        # NOTE_PERMISSIONS, so `authorize_note` would raise `UndeclaredActionError` on every
        # request touching that note - a 500 per read, for one bad row. Worse, `'public'` is the
        # value somebody would add to the enum later without adding the policy cell; the
        # constraint makes the database the thing that refuses an undesigned visibility, which is
        # the only layer that cannot be bypassed by a service that forgot to validate.
        CheckConstraint(
            "visibility IN (" + ", ".join(f"'{value}'" for value in VISIBILITY_VALUES) + ")",
            name="visibility_allowed",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        primary_key=True,
        # Random, not sequential, for the reason `Workspace.id` sets out and which applies more
        # strongly here: a note id travels in a URL path, and sequential ids would let an
        # attacker who sees `/notes/41` ask for 40 and 42. A UUID means a missing authorization
        # check is not *also* instant enumeration of every note in the system. It is defence in
        # depth and not the control - the control is the scoped query in `note_service`, because
        # an attacker who legitimately learns an id must still be refused.
        default=uuid.uuid4,
    )

    # ON DELETE CASCADE, and the two sides are right for the same reason the membership's are:
    # a note is content inside a tenant, and a note whose workspace is gone is reachable by
    # nobody (every query joins through a membership of that workspace) while still holding its
    # author's text. Keeping it would be keeping data that no endpoint can show and no user can
    # delete.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )

    # ON DELETE CASCADE on the author too, which is a **data-protection decision and not a
    # schema convenience**, so it is written down: deleting a user deletes the notes they wrote,
    # including workspace-visible ones their colleagues could read. The alternative - `SET NULL`,
    # leaving authorless notes - was rejected because `owner_user_id` is an authorization input,
    # not a label: a note with `owner_user_id IS NULL` has no author, so `is_author` is false for
    # everybody, and a *private* one becomes a row that literally nobody in the system may ever
    # read or delete. That is not retention, it is a leak with no handle on it.
    #
    # The cost is real and belongs in a deletion policy rather than being hidden here: a user
    # leaving takes shared content with them. `audit_events` keeps the record that the notes
    # existed and were deleted; the text does not survive.
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )

    title: Mapped[str] = mapped_column(String(NOTE_TITLE_MAX_LENGTH), nullable=False)

    # `Text`, with the length bound as a CHECK above rather than in the type. Not nullable, and
    # an empty string is allowed: a note that is a heading with nothing under it yet is a normal
    # thing for a user to create, while NULL would add a third state ("no content" vs "empty
    # content") that every reader would have to handle and no caller can distinguish.
    content: Mapped[str] = mapped_column(Text, nullable=False)

    # Stored as the plain string the StrEnum carries, not as a SQLAlchemy `Enum` type - which
    # would create the PostgreSQL ENUM the CHECK constraint exists to avoid. The service converts
    # to `Visibility` at one boundary, the way `WorkspaceAccess.role` does for `Role`.
    #
    # There is no default here, and that is deliberate: the schema requires the field explicitly,
    # so creating a note is always a *stated* choice about who may see it. A column default of
    # `'private'` would be the safe value and would also mean a caller who omitted the field got
    # a visibility they never chose - and the day somebody changes the default to `'workspace'`,
    # every such caller silently starts publishing. A required field cannot be changed out from
    # under its callers.
    visibility: Mapped[str] = mapped_column(String(20), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    # `onupdate=func.now()` so an edit cannot forget to touch it - the same arrangement `users`
    # has. It matters more here than on a user row: `updated_at` is the only thing in the
    # database that says a note was changed at all, because note edits are deliberately **not**
    # audited (volume; see `audit_service`). A visibility change *is* audited, so the pair gives
    # an investigation the shape it needs - "when was this last touched" from the row, "when did
    # it become shared" from the trail.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


# Declared at module level so the mapped columns can be referenced directly, and present in the
# metadata as well as in the migration - `alembic check` compares the database against the
# models, so an index in one and not the other makes the next autogenerate want to DROP it.

#: The list endpoint's exact query:
#: ``WHERE workspace_id = :w AND (visibility = 'workspace' OR owner_user_id = :me)``
#: ``ORDER BY created_at DESC, id DESC``, with the keyset comparison ``(created_at, id) < (...)``.
#:
#: The leading column is `workspace_id` because that is the equality predicate, and the ordering
#: columns follow it so one index seek serves both the filter and the sort. Without the trailing
#: `created_at DESC, id DESC` the endpoint sorts every note in the workspace on every page, which
#: is the claim keyset pagination makes and cannot keep without a matching index.
#:
#: This index is also what makes the `workspaces` foreign key's cascade a seek rather than a
#: sequential scan of `notes` - PostgreSQL indexes the *referenced* column, never the referencing
#: one - so the index required by the schema and the index required by the endpoint are the same
#: object here. Worth noting rather than leaving as a coincidence: if the endpoint's ordering ever
#: changes, the cascade's need for a `workspace_id`-leading index does not go away with it.
Index(
    "ix_notes_workspace_created",
    Note.workspace_id,
    Note.created_at.desc(),
    Note.id.desc(),
)

#: The `users` -> `notes` foreign key's referencing side.
#:
#: Purely structural: no endpoint queries notes by author alone (the list endpoint always has a
#: workspace, and a single note is fetched by primary key). What needs it is
#: ``DELETE FROM users``, which without this scans every note in the database to find the rows to
#: cascade - and user deletion is a path that must stay cheap, because it is how a data-subject
#: erasure request is honoured.
#:
#: The visibility predicate deliberately gets **no index of its own**. A partial index on
#: ``visibility = 'workspace'`` would serve the OR's first branch, and at this scale the planner
#: can satisfy the whole predicate from the workspace index above and filter - so a second index
#: would be write cost for a read that is already a seek. Recorded as a decision rather than left
#: unmentioned, because "why is there no index on the column the policy keys off?" is the obvious
#: question to ask of this file.
Index("ix_notes_owner_user_id", Note.owner_user_id)
