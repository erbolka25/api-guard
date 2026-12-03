"""Workspace and membership schemas: one model per direction.

Sharing a model between input and output is the single most common cause of OWASP **API3**
findings, so every model here is either a request model or a response model and never both. The
request models forbid unknown fields; the response models are allow-lists.

Why `extra="forbid"` rather than ignoring unknown fields (OWASP API3 / T3.1, T3.2)
----------------------------------------------------------------------------------
Pydantic's default is to **drop** a field it does not know. That is the dangerous option, and it
is dangerous in a way that looks safe: a caller sending
``{"name": "Research", "role": "owner"}`` to the creation endpoint would get a 201, the extra
field silently discarded, and would reasonably believe it had been honoured. The server is safe
and the client has been lied to - and the day somebody adds a `role` field to this model for an
unrelated reason, every one of those old requests starts working.

Forbidding instead turns the same request into a 422 that names the field. The caller learns
their request was wrong, and the test asserting the 422 is a test that keeps meaning something
as the model grows. This is the same decision `UserCreate` made for `is_platform_admin` (D2).

The second control is independent of this one and worth naming, because a reviewer should be
able to find two: **no service in this project does `model_dump()` into an ORM constructor.**
`create_workspace` takes a `name: str`, and `add_member` takes `email` and `role` as separate
arguments. So even a field that got past the schema would have nowhere to go.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.permissions import Role
from app.models.user import normalize_email
from app.models.workspace import WORKSPACE_NAME_MAX_LENGTH


class WorkspaceCreate(BaseModel):
    """What a caller may send to `POST /api/v1/workspaces`. **Exactly one field.**

    There is no `owner_id`, no `role`, no `id` and no `created_at`, and the absence is the
    control:

    - **`owner_id` does not exist**, so there is no way to ask for a workspace owned by somebody
      else. The owner is the authenticated caller, resolved from a verified token in
      `create_workspace`, which is a value the request cannot influence.
    - **`role` does not exist**, so there is no way to ask to be created as anything but the
      owner.
    - **`id` does not exist**, so a caller cannot choose a workspace's identifier - which would
      let them pick one, have it rejected as a duplicate, and learn that it already exists.

    With `extra="forbid"`, sending any of them is a 422 and **no row is created**. The tests
    assert both halves, because "returns 422" and "wrote nothing" are different claims and only
    the second one is about the database.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        min_length=1,
        max_length=WORKSPACE_NAME_MAX_LENGTH,
        description="Display name for the workspace. Not unique.",
    )

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        """Trim surrounding whitespace, and refuse a name that is only whitespace.

        `min_length=1` is checked against the raw string, so `"   "` passes it. Stripping here
        and re-checking is what makes the schema agree with the database's
        `CHECK (btrim(name) <> '')` - two layers, same rule, and the 422 happens before a
        transaction is opened rather than as an `IntegrityError` that would have to be
        translated.
        """
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped


class MemberAdd(BaseModel):
    """What a caller may send to `POST /api/v1/workspaces/{id}/members`.

    `role` is typed as the `Role` enum, so an undeclared value is a 422 from the framework
    before any code runs - the caller cannot reach the service with `role="superuser"` or
    `role="Owner"`. That the *caller's own* role permits granting this one is a separate
    question, answered by `may_assign` in the service, and the two must not be confused: this
    validation says the value is a role, not that the caller may hand it out.

    There is no `user_id` field, only `email`. That is a deliberate narrowing: a `user_id` would
    let a caller add an account they had learned the id of without knowing anything else about
    it, and ids leak (logs, links, screenshots) in a way addresses do not. An address is
    something the inviter has to actually know. The cost is accepted risk **R9** - the endpoint
    reveals to an owner or admin whether an address is registered - which is recorded in
    `docs/THREAT_MODEL.md` together with why the alternatives are worse.
    """

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    role: Role

    @field_validator("email")
    @classmethod
    def normalize(cls, value: str) -> str:
        """Canonicalise the address through the one function that defines canonical form.

        `app.models.user.normalize_email` and nowhere else: a second `.strip().lower()` in this
        module would be a second definition free to drift from the first, and the consequence of
        drift here is that `Erbol@Example.COM` would not find the user stored as
        `erbol@example.com`.
        """
        return normalize_email(value)


class WorkspaceRead(BaseModel):
    """One workspace as a member sees it, **plus that member's own role in it**.

    An allow-list of four fields. What is deliberately not here:

    - **no member list and no member count.** Who else is in a workspace is a separate endpoint
      with its own authorization decision (Phase 3c); folding it in would mean every read of a
      workspace discloses a list of email addresses, which is OWASP API3 / threat T3.3 by
      convenience.
    - **no `created_by`.** It would be an identifier for another user in a response, for no
      caller that needs it.

    `role` is the **caller's** role, not a property of the workspace - two members reading the
    same workspace correctly get different values. It is here because "which of your workspaces
    can you administer?" is otherwise an N+1 of extra requests, and because the field being the
    reader's own role (rather than anybody else's) is what keeps it free of other people's data.
    """

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    name: str
    created_at: datetime
    role: Role


class WorkspacePage(BaseModel):
    """One page of the caller's workspaces, newest membership first.

    `next_cursor` is `None` on the last page. Opaque **by contract** - the client passes it back
    unchanged and must not parse it - which is what lets the keyset encoding change without a
    breaking API change. It is **not** a security boundary: it encodes a timestamp and a
    membership id that both belong to the caller's own rows, and the query is scoped to the
    caller regardless of what the cursor says, so a tampered cursor can only move the caller's
    own window or be rejected as malformed.
    """

    model_config = ConfigDict(extra="forbid")

    workspaces: list[WorkspaceRead]
    next_cursor: str | None = None


class MembershipRead(BaseModel):
    """A membership that was just created, as the caller who created it sees it.

    Three fields, and `email` is **not** among them. The caller sent the address, so echoing it
    tells them nothing - and a response model that carries another user's address is a model
    that will eventually be reused on an endpoint where the reader did not supply it. The
    `user_id` is the identifier the caller needs to refer to this membership later.
    """

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    role: Role
