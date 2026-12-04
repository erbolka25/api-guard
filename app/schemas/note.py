"""Note schemas: one model per direction, and two fields that are deliberately absent.

The general rules are the ones `app/schemas/workspace.py` sets out: never share a model between
input and output, `extra="forbid"` on every request model, allow-lists on every response model,
and no service in this project does `model_dump()` into an ORM constructor. What follows is what
is specific to notes, which is where OWASP **API3 (Broken Object Property Level Authorization)**
and **API1** meet.

The two fields that do not exist on `NoteUpdate`, and why absence beats refusal
-------------------------------------------------------------------------------
`NoteUpdate` has exactly three fields - `title`, `content`, `visibility`. It has **no
`workspace_id`** and **no `owner_user_id`**, and that is the control for two attacks that a
reviewer should look for by name:

- **Moving an object across the tenant boundary.** `PATCH /notes/{id}` with
  `{"workspace_id": "<workspace B>"}` is the cross-tenant write that an attacker reaches for
  once reading is locked down: it does not read anything, so a read-side predicate cannot stop
  it, and if it succeeded the note would appear in another tenant's workspace - carrying its
  content - without any read ever having been authorized.
- **Giving an object to somebody else, or taking it.** `{"owner_user_id": "<me>"}` on a
  workspace-visible note written by a colleague would make the attacker its author, and
  authorship is what `NOTE_PERMISSIONS` grants edit and delete on. One PATCH and a shared note
  is theirs.

Both are **422 with no change**, and the reason they are 422 rather than 403 is the thing worth
understanding: there is no check in this codebase that refuses them. The fields are not part of
the model, so `extra="forbid"` rejects the request during validation, before a handler runs and
before a transaction opens. A *refusal* is a check, and a check is a line of code that can be
deleted, inverted, or forgotten on the fifth endpoint. An absent field cannot be any of those.

That is also why the service signature matches: `update_note` takes `title`, `content` and
`visibility` as keyword arguments and has no parameter for a workspace or an owner. Even a field
that somehow got past the schema would have nowhere to go.

Why `visibility` is required on create and optional on update
-------------------------------------------------------------
On `NoteCreate` it is **required, with no default**. A default would mean a caller who omitted
the field got a visibility they never chose - safe today at `private`, and silently publishing
every such note the day somebody "improves the default". Making it required means every note in
the database has a visibility its author stated. (The database column has no default either, for
the same reason.)

On `NoteUpdate` it is optional, because PATCH means "change what I name". Omitting it leaves the
note's current visibility alone; the three fields are independent.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.permissions import Visibility
from app.models.note import NOTE_CONTENT_MAX_LENGTH, NOTE_TITLE_MAX_LENGTH


def _strip_title(value: str) -> str:
    """Trim a title and refuse one that is only whitespace.

    `min_length=1` is checked against the raw string, so `"   "` passes it. Stripping and
    re-checking is what makes the schema agree with the database's `CHECK (btrim(title) <> '')` -
    two layers, same rule, and the 422 happens before a transaction opens rather than arriving as
    an `IntegrityError` that would have to be translated into one.

    A module-level function shared by both request models rather than a validator written twice:
    two copies of a normalisation rule are two rules free to drift, and the consequence of drift
    here is a title that creation accepts and editing refuses.
    """
    stripped = value.strip()
    if not stripped:
        raise ValueError("title must not be blank")
    return stripped


class NoteCreate(BaseModel):
    """What a caller may send to `POST /api/v1/notes`. **Four fields.**

    `workspace_id` **is** here, unlike on `NoteUpdate`, and the asymmetry is deliberate rather
    than an oversight: a note has to be created *somewhere*, so the caller must name a workspace,
    and that name is then authorized (`Action.NOTE_CREATE` -> a non-member gets 404). Choosing
    where to put a new note is a legitimate input; choosing to move an existing one is not an
    operation this API has.

    There is no `owner_user_id`, no `id`, no `created_at` and no `updated_at`:

    - **`owner_user_id` does not exist**, so a note owned by somebody else cannot be asked for.
      The author is the authenticated caller, resolved from a verified token.
    - **`id` does not exist**, so a caller cannot choose a note's identifier - which would let
      them propose one, have it rejected as a duplicate, and learn that it already exists.
    - **the timestamps do not exist**, so they cannot be back-dated. `created_at` is the database
      clock, which is the only clock an audit trail can rely on.
    """

    model_config = ConfigDict(extra="forbid")

    workspace_id: uuid.UUID
    title: str = Field(min_length=1, max_length=NOTE_TITLE_MAX_LENGTH)
    # An empty body is allowed - a heading with nothing under it yet is a normal thing to create -
    # so there is no `min_length`. The maximum is the bound that matters (T4.2): it is checked
    # here, before the string is stored or queried, and again by a CHECK constraint on the column.
    content: str = Field(max_length=NOTE_CONTENT_MAX_LENGTH)
    visibility: Visibility

    _strip = field_validator("title")(_strip_title)


class NoteUpdate(BaseModel):
    """What a caller may send to `PATCH /api/v1/notes/{id}`. **Three fields, all optional.**

    See the module docstring for why `workspace_id` and `owner_user_id` are absent rather than
    refused - it is the most important thing about this class.

    Every field defaults to `None` meaning "not supplied", and **`None` may not be sent
    explicitly**: the annotations are `str | None` only so that omission has a representation, and
    each validator below refuses an explicit `null`. Without that, `{"title": null}` would be
    indistinguishable from an omitted title inside the service - and the two mean completely
    different things to a caller ("leave it alone" versus "clear it"). Clearing a title is not an
    operation (the database forbids a blank one), so the honest answer to `null` is 422.
    """

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=NOTE_TITLE_MAX_LENGTH)
    content: str | None = Field(default=None, max_length=NOTE_CONTENT_MAX_LENGTH)
    visibility: Visibility | None = None

    @field_validator("title", "content", "visibility", mode="before")
    @classmethod
    def reject_explicit_null(cls, value: object) -> object:
        """`{"field": null}` is a 422, while omitting the field is not.

        `mode="before"` so this sees the raw input: by the time a normal validator runs, an
        explicit `null` and an absent key have both become `None` and are no longer
        distinguishable. Pydantic only calls a `before` validator for keys that are **present**,
        which is exactly the distinction needed - so an omitted field never reaches this at all.
        """
        if value is None:
            raise ValueError("null is not a valid value; omit the field to leave it unchanged")
        return value

    _strip = field_validator("title")(_strip_title)


class NoteRead(BaseModel):
    """One note as a permitted reader sees it. An allow-list of seven fields.

    `owner_user_id` **is** exposed, and that is a decision with a cost. On a workspace-visible
    note it tells every member of the workspace who wrote it, which is the point - a shared note
    with no visible author is not useful, and the identifier is already implied by the content in
    most real cases. It is a UUID rather than an email address, so the response does not hand out
    other people's contact details (the narrowing `MembershipRead` makes for the same reason).

    What is deliberately not here:

    - **no workspace name.** It would be a second place a workspace's name is served, from an
      endpoint whose authorization is about the note. A client that needs it has
      `GET /api/v1/workspaces/{id}`.
    - **no author email or display name.** Resolving it would be a join that puts another user's
      personal data into every note read, for no caller that needs it (T3.3).
    - **no permission flags** (`can_edit`, `can_delete`). Tempting, because a client has to guess
      otherwise - and rejected for now because it would be a *second* rendering of the policy,
      served per row, free to disagree with `NOTE_PERMISSIONS` the day somebody computes it with
      one conjunct missing. The matrix is published in `docs/SECURITY_ARCHITECTURE.md`; a client
      that wants certainty gets it from a 403, which is the authoritative answer. Recorded as a
      deliberate omission rather than a gap, and a reasonable thing for a later phase to add
      *generated from the same table*.
    """

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    owner_user_id: uuid.UUID
    title: str
    content: str
    visibility: Visibility
    created_at: datetime
    updated_at: datetime


class NotePage(BaseModel):
    """One page of visible notes, newest first.

    `next_cursor` is `None` on the last page. Opaque **by contract** - the client passes it back
    unchanged - which is what lets the keyset encoding change without a breaking API change. It is
    **not** a security boundary: it encodes a timestamp and a note id, and the query is scoped to
    the caller regardless of what the cursor says, so a tampered cursor can only move the caller's
    own window within the notes they may already see, or be rejected as malformed.
    """

    model_config = ConfigDict(extra="forbid")

    notes: list[NoteRead]
    next_cursor: str | None = None
