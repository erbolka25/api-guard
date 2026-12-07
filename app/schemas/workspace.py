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
      with its own authorization decision, and it still does not exist - 3c-1 added the
      endpoints that *change* a membership, not one that lists them, so an owner can change a
      role only for a user id they already know. Folding a member list in here would mean every
      read of a workspace discloses a list of email addresses, which is OWASP API3 / threat T3.3
      by convenience.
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


class MemberRoleUpdate(BaseModel):
    """What a caller may send to `PATCH /api/v1/workspaces/{id}/members/{user_id}`.

    **One field: the new role.** What is deliberately not here is the whole of this model's
    security value:

    - **no `user_id`.** The member being changed is named in the **path**, never in the body.
      One identifier for one thing: a body field as well would create two sources for the same
      answer, and the only question then is which one the service reads - a bug that is invisible
      until the two disagree, at which point the authorization check ran against one id and the
      write against the other. That exact mismatch is a known class of IDOR.
    - **no `from_role` / `previous_role`.** A caller-supplied "current" role would be an
      unverified claim deciding an authorization question (`may_manage` is keyed on the target's
      current role) and would then be written into an append-only audit row. The service reads it
      off the membership row inside the transaction instead.
    - **no `workspace_id`.** Same rule as the path/body split above, and the same rule
      `NoteUpdate` follows by having no `workspace_id`: "move this membership to another
      workspace" is not refused, it is **unexpressible**. A refusal is a check that can be got
      wrong; an absent field cannot be.

    `role` is typed as the `Role` enum, so `"superuser"` or `"Owner"` is a 422 from the framework
    before any handler code runs. That the *caller* may grant this particular role is a separate
    question answered by `may_assign` in the service, and that the caller may touch this
    particular *member* is a third answered by `may_manage`. This validation says only that the
    value is a role.
    """

    model_config = ConfigDict(extra="forbid")

    role: Role


class WorkspaceDeleteConfirmation(BaseModel):
    """What a caller must send to `DELETE /api/v1/workspaces/{id}`: the workspace's exact name.

    This is the project's answer to OWASP **API6 (Unrestricted Access to Sensitive Business
    Flows)**, and the category is worth stating precisely because it is the one most often
    misread as a rate-limiting problem. API6 is about a flow that is **correctly authorised** and
    harmful when it is executed *without deliberation* - by a mis-click, a retried script, a
    copied cURL line, or a request an attacker persuaded a logged-in owner's browser to make.
    Every authorization check in this project would pass all four of those, because in each case
    the owner really did make the request.

    Requiring the name means the request cannot be **assembled** without naming what it destroys.
    A script that deletes "the workspace at this id" has to be a script that knows which
    workspace that is.

    **It is not a second credential, and must never be described as one.** Any member of the
    workspace can read its name from `GET /api/v1/workspaces/{id}`, so an attacker who has got
    this far can supply it. What it stops is the *accidental* and the *blind* request; what stops
    the thief is the freshness gate, and what stops the unauthorised is the permission matrix.
    Three independent controls, each honest about which failure it closes - the confirmation
    pretending to be an authorization factor would be the dangerous version, because it would
    look like a reason not to have the other two.

    **Why a body and not a `?confirm=` query parameter.** A query string lands in access logs,
    browser history, referrer headers and proxy logs; a deletion confirmation sitting in a log
    line is a deletion confirmation an attacker can copy. The body is also what makes the
    `extra="forbid"` + `min_length=1` validation meaningful - an omitted field is a 422 naming it,
    where a missing query parameter would default to empty and have to be special-cased.

    The cost, recorded because it is a real interoperability risk: **some proxies and HTTP client
    libraries drop a body on `DELETE`.** RFC 9110 permits one and defines no semantics for it. A
    `POST /workspaces/{id}/deletion` would avoid that entirely at the price of an endpoint whose
    method lies about what it does. The method was kept; the caveat is in `README.md` and in the
    report's "what was not checked".
    """

    model_config = ConfigDict(extra="forbid")

    confirm_name: str = Field(
        min_length=1,
        max_length=WORKSPACE_NAME_MAX_LENGTH,
        description=(
            "The workspace's exact name, as a deliberate confirmation. Case-sensitive. "
            "Surrounding whitespace is trimmed, matching how the name was stored."
        ),
    )

    @field_validator("confirm_name")
    @classmethod
    def strip_confirmation(cls, value: str) -> str:
        """Trim surrounding whitespace, and refuse a confirmation that is only whitespace.

        The same normalisation `WorkspaceCreate.strip_name` applies, because the stored name has
        already been through it - so without this, a name typed with a trailing space could never
        match anything and the endpoint would be unusable in exactly the way that looks like a
        server bug.

        Whitespace is normalised and **case is not**. The two are different kinds of mistake:
        trailing whitespace is invisible, so refusing it teaches the caller nothing and only
        produces a confirmation nobody can satisfy, whereas case is visible on the screen and
        typing it correctly is the deliberation this field exists to require.
        """
        stripped = value.strip()
        if not stripped:
            raise ValueError("confirm_name must not be blank")
        return stripped
