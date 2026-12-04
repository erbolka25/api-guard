"""Constants, helpers and the scenario object for the note / BOLA tests.

A plain module rather than a conftest, for the reason `workspace_helpers.py` records: pytest
collects *fixtures* from conftest files, and importing a fixture by name across test modules looks
like it works and then fails lint as a redefinition. Fixtures live in `conftest.py`; helpers live
here.

Everything is built on `workspace_helpers`' `two_tenants` vocabulary rather than reinventing it,
which is what that fixture was built in Phase 3a to allow. The one thing added is a **second
plain member of workspace A** - see :class:`NoteScenario` for why that actor is load-bearing
rather than scenery.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi.testclient import TestClient

from app.core.permissions import Visibility
from tests.integration.workspace_helpers import Actor, TwoTenants

NOTES_PATH = "/api/v1/notes"

#: Response bodies as constants, so a test asserts against the same string the route sends and a
#: reworded message is a failing test rather than a test that silently stops checking anything.
NOTE_NOT_FOUND_DETAIL = "Note not found"
NOTE_PERMISSION_DENIED_DETAIL = "Insufficient permissions for this note"
WORKSPACE_NOT_FOUND_DETAIL = "Workspace not found"


@dataclass(frozen=True)
class NoteScenario:
    """Two disjoint tenants, four actors in A, and two notes written by one of them.

    The notes are both authored by ``tenants.a.member`` - the **least** privileged actor in
    workspace A - deliberately. If they were written by the owner, then "can somebody else reach
    this note?" would always be asked downhill, and a policy bug that let a *higher* role reach a
    *lower* role's note would be invisible. Authored by the member, every other actor in A is
    asking uphill, which is the direction the privacy promise actually has to hold in.

    ``other_member`` is a second plain ``member`` of workspace A, and it exists for one case that
    nothing else in the fixture can express: **a caller who can see a shared note and may not
    delete it**. The owner and the admin may delete a shared note (moderation), and the author may
    delete their own, so without a second member there is no actor for whom
    ``DELETE /notes/{shared}`` is a 403 rather than a 204 or a 404 - and 403-versus-404 on that
    endpoint is exactly the distinction this phase is about.
    """

    tenants: TwoTenants
    other_member: Actor
    private_note_id: uuid.UUID
    shared_note_id: uuid.UUID

    @property
    def author(self) -> Actor:
        """The author of both notes: workspace A's plain member."""
        return self.tenants.a.member

    def note_id(self, kind: str) -> uuid.UUID:
        """``"private"`` or ``"workspace"`` -> the matching note's id.

        Keyed by the *visibility value* rather than by an attribute name, so a parametrised test
        can be driven straight from :class:`Visibility` and cannot drift out of step with it.
        """
        return {
            Visibility.PRIVATE.value: self.private_note_id,
            Visibility.WORKSPACE.value: self.shared_note_id,
        }[kind]

    def actor(self, name: str) -> Actor | None:
        """One of the seven callers the cross-tenant tests use, or ``None`` for anonymous.

        ``None`` rather than a separate code path for the unauthenticated case: a caller with no
        credential is one more row in the same table, and keeping it in the table is what makes
        ``401`` an asserted expectation instead of a case somebody forgot to write.
        """
        return {
            "author": self.author,
            "a_owner": self.tenants.a.owner,
            "a_admin": self.tenants.a.admin,
            "a_other_member": self.other_member,
            "b_owner": self.tenants.b.owner,
            "b_admin": self.tenants.b.admin,
            "b_member": self.tenants.b.member,
            "anonymous": None,
        }[name]


def headers_of(actor: Actor | None) -> dict[str, str]:
    """An actor's auth headers, or none at all for the anonymous caller."""
    return actor.headers if actor is not None else {}


def create_note(
    client: TestClient,
    actor: Actor | None,
    workspace_id: uuid.UUID | str,
    *,
    title: str = "A note",
    content: str = "body",
    visibility: str = Visibility.PRIVATE.value,
    **kwargs: object,
):
    """POST a note. Returns the response; **the caller asserts the status.**

    Not asserting 201 here on purpose: most of the tests using this helper are about a refusal,
    and a helper that asserted success would be unusable for exactly the cases that matter. The
    same reasoning `workspace_helpers.add_member` records.

    ``json`` may be overridden entirely via ``kwargs`` for the mass-assignment tests, which need
    to send fields this signature has no parameters for - and must be able to, since the point of
    those tests is that the *schema* refuses them.
    """
    body = kwargs.pop(
        "json",
        {
            "workspace_id": str(workspace_id),
            "title": title,
            "content": content,
            "visibility": visibility,
        },
    )
    merged = {**headers_of(actor), **(kwargs.pop("headers", None) or {})}
    return client.post(NOTES_PATH, json=body, headers=merged, **kwargs)


def read_note(client: TestClient, actor: Actor | None, note_id: uuid.UUID | str, **kwargs):
    """GET one note. Extra ``headers`` are MERGED with the actor's, not passed alongside.

    Passing them alongside is a ``TypeError`` rather than a silent override - the trap
    `workspace_helpers.read_workspace` documents, hit while writing the byte-identity test, which
    needs to add a shared header to a request that already carries an ``Authorization`` one.
    """
    merged = {**headers_of(actor), **(kwargs.pop("headers", None) or {})}
    return client.get(f"{NOTES_PATH}/{note_id}", headers=merged, **kwargs)


def update_note(
    client: TestClient, actor: Actor | None, note_id: uuid.UUID | str, **kwargs
):
    """PATCH one note. ``json`` defaults to a harmless title change.

    A title change is the right default for an authorization test: it is the *least* privileged
    edit, so a 403 cannot be explained away as "well, they were trying to change the visibility".
    """
    body = kwargs.pop("json", {"title": "edited"})
    merged = {**headers_of(actor), **(kwargs.pop("headers", None) or {})}
    return client.patch(f"{NOTES_PATH}/{note_id}", json=body, headers=merged, **kwargs)


def delete_note(client: TestClient, actor: Actor | None, note_id: uuid.UUID | str, **kwargs):
    merged = {**headers_of(actor), **(kwargs.pop("headers", None) or {})}
    return client.delete(f"{NOTES_PATH}/{note_id}", headers=merged, **kwargs)


def list_notes(
    client: TestClient, actor: Actor | None, workspace_id: uuid.UUID | str, **params: object
):
    return client.get(
        NOTES_PATH,
        headers=headers_of(actor),
        params={"workspace_id": str(workspace_id), **params},
    )


def created_note_id(response) -> uuid.UUID:
    """The id out of a 201 body, asserting the status first so a setup failure reads as one."""
    assert response.status_code == 201, response.text
    return uuid.UUID(response.json()["id"])
