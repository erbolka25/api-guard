"""Notes and object-level authorization: the OWASP API1 (BOLA) suite.

Organised in six parts, and the order is the order of the argument:

1. **The happy paths** - the endpoints work, so that every refusal below is a refusal of
   something that would otherwise succeed. A 404 test against a broken endpoint passes for the
   wrong reason.
2. **The exhaustive cross-identity matrix** - every note operation x every caller x both
   visibilities, against a declared table of expected statuses, with the **database asserted
   unchanged** after every denied write.
3. **The BOLA inventory** - every published operation that takes an object id in its path must
   appear in that matrix, so a new id-bearing route cannot ship without a cross-tenant test.
4. **Mass assignment** - the fields that do not exist, and the 422-with-no-change they produce.
5. **Audit coverage** - the inventory promised for 3b: every state-changing route either writes
   an audit event or is exempt with a stated reason.
6. **Structural tests** - no route queries the tables, the visibility predicate is not vacuous,
   the 404s are byte-identical.

Why "the database is unchanged" is asserted and not assumed
-----------------------------------------------------------
Every denied write below checks the status code **and** reads the row back. Those are different
claims, and only the second one is about the database. A handler that refused the *response*
while the service had already committed would pass a status-code test and have modified another
tenant's data - which is the failure mode that makes a test suite worse than useless, because it
reports a control that is not there.

The rows are read back through the same session the application used, so a write that was
committed (to the test's savepoint) is visible, and `expire_all()` is called first so SQLAlchemy
re-reads rather than serving the identity map's copy of the row it already loaded.
"""

from __future__ import annotations

import ast
import itertools
import pathlib
import sys
import uuid
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import NoteAction, Role, Visibility
from app.models.audit import AuditEvent, AuditEventType
from app.models.note import NOTE_CONTENT_MAX_LENGTH, NOTE_TITLE_MAX_LENGTH, Note
from tests.integration.note_helpers import (
    NOTE_NOT_FOUND_DETAIL,
    NOTE_PERMISSION_DENIED_DETAIL,
    NOTES_PATH,
    WORKSPACE_NOT_FOUND_DETAIL,
    NoteScenario,
    create_note,
    created_note_id,
    delete_note,
    list_notes,
    read_note,
    update_note,
)
from tests.integration.test_workspaces import _published_operations
from tests.integration.workspace_helpers import TwoTenants, make_actor

pytestmark = pytest.mark.integration


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def _note_row(db: Session, note_id: uuid.UUID) -> Note | None:
    """Read a note straight from the database, with no authorization scoping at all.

    Deliberately unscoped - this is a *test* asserting what is in the table, which is the one
    place an unscoped read is correct. `expire_all()` first, so SQLAlchemy issues a SELECT rather
    than serving the copy it already has in the identity map; without it, a test could assert that
    a row was unchanged while looking at a stale in-memory version of it.
    """
    db.expire_all()
    return db.get(Note, note_id)


# =========================================================== 1. the happy paths


def test_an_author_can_create_read_edit_and_delete_their_own_note(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """The full lifecycle, so every refusal below refuses something that otherwise works."""
    member = two_tenants.a.member
    note_id = created_note_id(
        create_note(
            workspace_client,
            member,
            two_tenants.a.workspace_id,
            title="Draft",
            content="first",
            visibility=Visibility.PRIVATE.value,
        )
    )

    read = read_note(workspace_client, member, note_id)
    assert read.status_code == 200, read.text
    body = read.json()
    assert body["title"] == "Draft"
    assert body["content"] == "first"
    assert body["visibility"] == "private"
    # The author is the token's subject, never an input.
    assert body["owner_user_id"] == str(member.user_id)
    assert body["workspace_id"] == str(two_tenants.a.workspace_id)

    edited = update_note(
        workspace_client, member, note_id, json={"title": "Final", "content": "second"}
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["title"] == "Final"
    assert edited.json()["content"] == "second"

    deleted = delete_note(workspace_client, member, note_id)
    assert deleted.status_code == 204, deleted.text
    assert deleted.content == b"", "204 must carry no body"
    assert _note_row(db_session, note_id) is None

    # And it is gone from the API too, with the same 404 a nonexistent id gets.
    gone = read_note(workspace_client, member, note_id)
    assert gone.status_code == 404
    assert gone.json()["detail"] == NOTE_NOT_FOUND_DETAIL


def test_the_list_shows_shared_notes_and_the_callers_own_private_ones(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """**The list and the single-note endpoint are the same predicate**, from both sides.

    The author sees both of their notes. Another member sees only the shared one - and the
    private note is absent rather than redacted, because a redacted entry would disclose that it
    exists, which is the whole point of the 404 on the single-note endpoint.
    """
    workspace_id = note_scenario.tenants.a.workspace_id

    as_author = list_notes(workspace_client, note_scenario.author, workspace_id)
    assert as_author.status_code == 200, as_author.text
    assert {note["id"] for note in as_author.json()["notes"]} == {
        str(note_scenario.private_note_id),
        str(note_scenario.shared_note_id),
    }

    as_other = list_notes(workspace_client, note_scenario.other_member, workspace_id)
    assert as_other.status_code == 200, as_other.text
    assert {note["id"] for note in as_other.json()["notes"]} == {
        str(note_scenario.shared_note_id)
    }, "a non-author's list must not contain, mention or redact somebody else's private note"


def test_an_owner_sees_no_more_of_the_list_than_a_member_does(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """Privilege does not widen the list. The owner's view equals the other member's.

    Asserted as an equality between two callers rather than against a literal, because the thing
    being claimed is a *relationship*: whatever the shared notes of this workspace are, the owner
    sees exactly those and no more. A literal would still pass if both lists were wrong.
    """
    workspace_id = note_scenario.tenants.a.workspace_id
    owner_view = list_notes(workspace_client, note_scenario.tenants.a.owner, workspace_id)
    member_view = list_notes(workspace_client, note_scenario.other_member, workspace_id)
    assert owner_view.status_code == member_view.status_code == 200
    assert {n["id"] for n in owner_view.json()["notes"]} == {
        n["id"] for n in member_view.json()["notes"]
    }


def test_the_list_is_keyset_paginated_and_pages_do_not_overlap(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """Three notes, two pages, no duplicates and no gaps."""
    member = two_tenants.a.member
    workspace_id = two_tenants.a.workspace_id
    created = [
        created_note_id(
            create_note(
                workspace_client,
                member,
                workspace_id,
                title=f"note {index}",
                visibility=Visibility.WORKSPACE.value,
            )
        )
        for index in range(3)
    ]

    first = list_notes(workspace_client, member, workspace_id, limit=2)
    assert first.status_code == 200, first.text
    page_one = [note["id"] for note in first.json()["notes"]]
    cursor = first.json()["next_cursor"]
    assert len(page_one) == 2
    assert cursor is not None

    second = list_notes(workspace_client, member, workspace_id, limit=2, cursor=cursor)
    assert second.status_code == 200, second.text
    page_two = [note["id"] for note in second.json()["notes"]]
    assert second.json()["next_cursor"] is None

    assert set(page_one).isdisjoint(page_two), "keyset pages must not overlap"
    assert set(page_one) | set(page_two) == {str(note_id) for note_id in created}


def test_a_malformed_cursor_is_422_and_not_a_500(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """Every decode failure is one exception type, so none of them escapes as a 500.

    A 500 would be both an availability bug and an oracle, because it is distinguishable from the
    422 a well-formed-but-exhausted cursor produces.
    """
    response = list_notes(
        workspace_client,
        note_scenario.author,
        note_scenario.tenants.a.workspace_id,
        cursor="not-base64-at-all!!",
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "Invalid cursor"


# =========================================================== 2. the cross-identity matrix

#: **The BOLA matrix.** (caller, note visibility, operation) -> the status that caller must get.
#:
#: Written out as a literal table rather than computed from `NOTE_PERMISSIONS`, for the reason
#: `tests/unit/test_permissions.py` gives about the role matrix: a test that derived its
#: expectation from the policy module would be asserting that a lookup is a lookup, and would pass
#: for *any* policy - including one where a workspace admin reads every private note. The
#: expectation has to be stated independently for the test to be able to disagree with the code.
#:
#: It also encodes something the policy table cannot: the **distinction between 404 and 403**,
#: which is not a permission decision at all but a decision about what a refusal may disclose.
#: `NOTE_PERMISSIONS` says "no"; this table says whether the caller is allowed to know there was
#: something to say no to.
#:
#: Read the two blocks against each other. For a PRIVATE note every non-author gets **404** -
#: including workspace A's own owner and admin, who are not told the note exists. For a SHARED
#: note the same callers get **200 / 403 / 204**, because they can already see it.
EXPECTED: dict[tuple[str, str, str], int] = {
    # ---- the author: everything succeeds, at both visibilities --------------------------
    ("author", "private", "read"): 200,
    ("author", "private", "edit"): 200,
    ("author", "private", "delete"): 204,
    ("author", "workspace", "read"): 200,
    ("author", "workspace", "edit"): 200,
    ("author", "workspace", "delete"): 204,
    # ---- workspace A's owner: a moderator, and NOT a reader of private notes -----------
    # The private row is the privacy promise. The owner of the workspace the note lives in is
    # told it does not exist, so they cannot learn how many private notes a colleague keeps or
    # when they were written. The shared row is moderation: read yes, edit NO (attribution),
    # delete yes.
    ("a_owner", "private", "read"): 404,
    ("a_owner", "private", "edit"): 404,
    ("a_owner", "private", "delete"): 404,
    ("a_owner", "workspace", "read"): 200,
    ("a_owner", "workspace", "edit"): 403,
    ("a_owner", "workspace", "delete"): 204,
    # ---- workspace A's admin: identical to the owner --------------------------------------
    # Identical by design, and asserted separately rather than by a loop over both roles: if a
    # future change gave owners something admins lack, this table is where it must be stated.
    ("a_admin", "private", "read"): 404,
    ("a_admin", "private", "edit"): 404,
    ("a_admin", "private", "delete"): 404,
    ("a_admin", "workspace", "read"): 200,
    ("a_admin", "workspace", "edit"): 403,
    ("a_admin", "workspace", "delete"): 204,
    # ---- a second plain member of A: the 403-on-delete case ------------------------------
    # The only actor for whom deleting the shared note is **403 rather than 204 or 404**. They
    # can see the note (so 404 would be a lie about something in their own list) and they have no
    # moderation privilege (so 204 would be the policy being wrong). This row is why the fixture
    # registers a fourth actor.
    ("a_other_member", "private", "read"): 404,
    ("a_other_member", "private", "edit"): 404,
    ("a_other_member", "private", "delete"): 404,
    ("a_other_member", "workspace", "read"): 200,
    ("a_other_member", "workspace", "edit"): 403,
    ("a_other_member", "workspace", "delete"): 403,
    # ---- workspace B: 404 for everything, at every role ----------------------------------
    # The tenant boundary. B's owner is the most privileged actor in the system outside A, and
    # against A's notes they are indistinguishable from a stranger - which is the property that
    # makes "admin in B confers nothing in A" (D1) true of objects and not only of workspaces.
    **{
        (caller, visibility, operation): 404
        for caller in ("b_owner", "b_admin", "b_member")
        for visibility in ("private", "workspace")
        for operation in ("read", "edit", "delete")
    },
    # ---- no credential: 401 before anything else -----------------------------------------
    # 401 and not 404: authentication is checked before the object is resolved, so an anonymous
    # caller cannot use these endpoints to probe which note ids exist. If any of these came back
    # 404 it would mean the scoped query had run for a caller with no identity.
    **{
        ("anonymous", visibility, operation): 401
        for visibility in ("private", "workspace")
        for operation in ("read", "edit", "delete")
    },
}

#: Every caller in the table, and every operation. Driven from the table itself so the
#: parametrisations below cannot fall out of step with it.
CALLERS = sorted({caller for caller, _, _ in EXPECTED})
OPERATIONS = ("read", "edit", "delete")
VISIBILITIES = (Visibility.PRIVATE.value, Visibility.WORKSPACE.value)


def test_the_expected_matrix_covers_every_combination() -> None:
    """The table must be complete, or a combination goes unasserted.

    Without this, a missing row would make its test fail on a `KeyError` - which *is* a failure,
    but one that reads as a broken test rather than as "you have not said what this caller should
    get". This one fails with the combinations named.
    """
    assert set(EXPECTED) == set(itertools.product(CALLERS, VISIBILITIES, OPERATIONS))


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("visibility", VISIBILITIES)
def test_reading_a_note_as_every_identity(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    caller: str,
    visibility: str,
) -> None:
    """GET /notes/{id} for every caller against both visibilities.

    The body is asserted as well as the status: a 404 must carry the *note* not-found detail, so a
    test cannot pass against a 404 that came from a mistyped URL, and a 403 must carry the note
    permission detail.
    """
    actor = note_scenario.actor(caller)
    note_id = note_scenario.note_id(visibility)
    expected = EXPECTED[(caller, visibility, "read")]

    response = read_note(workspace_client, actor, note_id)
    assert response.status_code == expected, response.text

    if expected == 404:
        assert response.json()["detail"] == NOTE_NOT_FOUND_DETAIL
    elif expected == 403:
        assert response.json()["detail"] == NOTE_PERMISSION_DENIED_DETAIL
    elif expected == 200:
        # A permitted read returns the real note, not an empty shell.
        assert response.json()["id"] == str(note_id)


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("visibility", VISIBILITIES)
def test_editing_a_note_as_every_identity_and_the_row_is_unchanged_when_refused(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    db_session: Session,
    caller: str,
    visibility: str,
) -> None:
    """PATCH /notes/{id} for every caller, **and the database is checked afterwards**.

    The status code is half the claim. The other half is that a refused edit wrote nothing - a
    handler that returned 403 after the service had already committed would pass a status-only
    test while having modified another user's note.
    """
    actor = note_scenario.actor(caller)
    note_id = note_scenario.note_id(visibility)
    expected = EXPECTED[(caller, visibility, "edit")]

    before = _note_row(db_session, note_id)
    assert before is not None
    original_title, original_content = before.title, before.content

    response = update_note(
        workspace_client, actor, note_id, json={"title": "EDITED BY AN INTRUDER"}
    )
    assert response.status_code == expected, response.text

    after = _note_row(db_session, note_id)
    assert after is not None, "no edit test may delete the row"
    if expected == 200:
        assert after.title == "EDITED BY AN INTRUDER"
    else:
        assert (after.title, after.content) == (original_title, original_content), (
            f"{caller} was refused with {expected} and the note changed anyway"
        )


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("visibility", VISIBILITIES)
def test_deleting_a_note_as_every_identity_and_the_row_survives_when_refused(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    db_session: Session,
    caller: str,
    visibility: str,
) -> None:
    """DELETE /notes/{id} for every caller, **and the row is checked afterwards**.

    The most consequential cell in the table is `("a_owner", "private", "delete") -> 404`: a
    workspace owner may not delete a member's private note, and is not even told it exists. A
    status-only test would pass if the row were deleted and then reported missing.
    """
    actor = note_scenario.actor(caller)
    note_id = note_scenario.note_id(visibility)
    expected = EXPECTED[(caller, visibility, "delete")]

    assert _note_row(db_session, note_id) is not None, "setup: the note must exist first"

    response = delete_note(workspace_client, actor, note_id)
    assert response.status_code == expected, response.text

    row = _note_row(db_session, note_id)
    if expected == 204:
        assert row is None, "a permitted delete must actually remove the row"
    else:
        assert row is not None, (
            f"{caller} was refused with {expected} and the note was deleted anyway"
        )


def test_a_cross_tenant_create_writes_no_note(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """POST /notes naming another tenant's workspace: 404, and nothing written.

    The workspace 404 rather than the note 404, because the refusal happens at the workspace gate
    before anything about a note is evaluated - which is also why this endpoint cannot be used to
    discover which workspace ids exist.
    """
    before = _count(db_session, Note)
    response = create_note(
        workspace_client,
        note_scenario.tenants.b.owner,
        note_scenario.tenants.a.workspace_id,
        title="planted",
    )
    assert response.status_code == 404
    assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL
    db_session.expire_all()
    assert _count(db_session, Note) == before


def test_a_cross_tenant_list_is_refused_and_leaks_no_titles(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """GET /notes?workspace_id=<other tenant>: 404, with no note data in the body."""
    response = list_notes(
        workspace_client, note_scenario.tenants.b.owner, note_scenario.tenants.a.workspace_id
    )
    assert response.status_code == 404
    assert response.json()["detail"] == WORKSPACE_NOT_FOUND_DETAIL
    assert "A shared note" not in response.text
    assert "A private note" not in response.text


def test_a_nonexistent_note_and_a_forbidden_one_are_byte_identical(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """**The existence oracle test.** Two 404s that must be indistinguishable.

    A workspace admin asking for a colleague's private note, and the same admin asking for a
    random UUID. If these differed in status, body, or any header that is not inherently
    per-request, the status code would be an existence oracle - and the whole reason the scoped
    query is shaped as one inner join is that it *cannot* tell the two cases apart.

    Compared byte-for-byte including headers, with a shared `X-Request-ID` holding constant the
    one field that is designed to differ. The same technique 3a's workspace test and the auth
    suites use, and it is stronger than excluding the field from the comparison: the error body
    *contains* `request_id`, so pinning it proves the two bodies are identical rather than
    identical-apart-from-the-bits-we-chose-not-to-look-at.

    Found by running it: without the shared header the bodies differ at index 41, which is the
    request id - a real difference that is not an oracle, and exactly the kind of thing that makes
    a byte-identity assertion look wrong when it is right.
    """
    admin = note_scenario.tenants.a.admin
    shared = {"X-Request-ID": "identical-request-id"}

    forbidden = read_note(
        workspace_client, admin, note_scenario.private_note_id, headers=shared
    )
    nonexistent = read_note(workspace_client, admin, uuid.uuid4(), headers=shared)

    assert forbidden.status_code == nonexistent.status_code == 404
    assert forbidden.content == nonexistent.content
    assert dict(forbidden.headers) == dict(nonexistent.headers)
    assert forbidden.json()["detail"] == NOTE_NOT_FOUND_DETAIL


def test_moving_a_note_to_another_workspace_is_refused_and_changes_nothing(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """**PATCH with `workspace_id` is a 422, and the note stays where it was.**

    The cross-tenant *write* an attacker reaches for once reading is locked down: it reads
    nothing, so a read-side predicate cannot stop it, and if it succeeded the note would appear
    in another tenant's workspace carrying its content, with no read ever authorized.

    It is a **422 rather than a 403**, and the distinction is the point: there is no check in this
    codebase that refuses it. `workspace_id` is not a field on `NoteUpdate`, so `extra="forbid"`
    rejects the request during validation, before a handler runs. A refusal is a line of code that
    can be deleted or inverted; an absent field cannot be.
    """
    note_id = note_scenario.shared_note_id
    original = _note_row(db_session, note_id)
    assert original is not None
    original_workspace = original.workspace_id

    response = update_note(
        workspace_client,
        note_scenario.author,
        note_id,
        json={"workspace_id": str(note_scenario.tenants.b.workspace_id)},
    )
    assert response.status_code == 422, response.text

    after = _note_row(db_session, note_id)
    assert after is not None
    assert after.workspace_id == original_workspace


# =========================================================== 3. the BOLA inventory

#: Every published operation that takes an **object id in its path**, mapped to the test that
#: proves a foreign identity cannot use it.
#:
#: This is the inventory that makes the matrix above a *control* rather than a set of tests
#: somebody remembered to write. OWASP API1 is a bug of omission: the risk is not that these
#: endpoints are wrong, it is that the *next* id-bearing endpoint ships with no cross-tenant test
#: at all. A new route then fails `test_every_operation_with_an_object_id_has_a_cross_tenant_test`
#: by name, in development, at the moment it is added.
#:
#: The workspace entries point into `test_workspaces.py` rather than being re-tested here: 3a
#: already covers them exhaustively, and a second set of cross-tenant workspace tests would be a
#: second thing to keep in step. The names are **verified to exist** by the test below, so this
#: mapping cannot rot into a list of tests that were renamed or deleted.
BOLA_COVERAGE: dict[tuple[str, str], tuple[str, str]] = {
    ("GET", "/api/v1/notes/{note_id}"): (
        __name__,
        "test_reading_a_note_as_every_identity",
    ),
    ("PATCH", "/api/v1/notes/{note_id}"): (
        __name__,
        "test_editing_a_note_as_every_identity_and_the_row_is_unchanged_when_refused",
    ),
    ("DELETE", "/api/v1/notes/{note_id}"): (
        __name__,
        "test_deleting_a_note_as_every_identity_and_the_row_survives_when_refused",
    ),
    ("GET", "/api/v1/workspaces/{workspace_id}"): (
        "tests.integration.test_workspaces",
        "test_no_role_in_one_tenant_can_read_the_other_tenant",
    ),
    ("POST", "/api/v1/workspaces/{workspace_id}/members"): (
        "tests.integration.test_workspaces",
        "test_a_cross_tenant_add_attempt_writes_no_membership",
    ),
    # Phase 3c-1. All three point into `test_membership_actions.py`, where the destructive
    # actions are tested, rather than being re-tested here - the same arrangement the two
    # workspace entries above already use, and for the same reason: a second set of cross-tenant
    # tests for one route would be a second thing to keep in step. The names are verified to
    # exist by the test below, so this cannot rot into a list of tests somebody renamed.
    #
    # These three are the first id-bearing routes in the project with **two** path ids, and the
    # cross-tenant test for each asserts both directions: A's owner may not touch a member of B,
    # and B's owner may not touch a member of A. One direction passing is how a scoping bug that
    # happens to be correct one way round survives.
    ("PATCH", "/api/v1/workspaces/{workspace_id}/members/{user_id}"): (
        "tests.integration.test_membership_actions",
        "test_a_cross_tenant_role_change_is_404_and_changes_no_row",
    ),
    ("DELETE", "/api/v1/workspaces/{workspace_id}/members/{user_id}"): (
        "tests.integration.test_membership_actions",
        "test_a_cross_tenant_removal_is_404_and_removes_no_row",
    ),
    ("DELETE", "/api/v1/workspaces/{workspace_id}"): (
        "tests.integration.test_membership_actions",
        "test_a_cross_tenant_deletion_is_404_and_deletes_nothing",
    ),
}


def test_every_operation_with_an_object_id_has_a_cross_tenant_test(app: FastAPI) -> None:
    """**The BOLA inventory.** An id in the path means a cross-tenant test exists for it.

    Enumerated from `app.openapi()` - the published interface, not a framework internal - for the
    reason the route-inventory test records: `app.routes` holds lazy placeholders on FastAPI
    0.165 and an enumeration built on it passed vacuously.

    The set is compared as an **equality**, so this fails in both directions: a new id-bearing
    route with no entry, and a stale entry for a route that no longer exists. One-directional
    checks are how an inventory becomes a list of things that used to be true.
    """
    id_operations = {
        (method, path) for method, path in _published_operations(app) if "{" in path
    }
    assert id_operations, (
        "no operation with a path parameter was discovered, which means the enumeration is "
        "broken rather than that the API has none"
    )
    assert id_operations == set(BOLA_COVERAGE), (
        "every operation taking an object id must have a cross-tenant test. Missing: "
        f"{sorted(id_operations - set(BOLA_COVERAGE))}; stale: "
        f"{sorted(set(BOLA_COVERAGE) - id_operations)}"
    )


@pytest.mark.parametrize(
    ("module_name", "test_name"), sorted(set(BOLA_COVERAGE.values())), ids=lambda value: value
)
def test_the_named_cross_tenant_tests_actually_exist(module_name: str, test_name: str) -> None:
    """The inventory's mapping must point at real tests.

    Without this, `BOLA_COVERAGE` would be prose: a route could be "covered" by a test somebody
    renamed or deleted, and the inventory above would still pass. This is what makes the mapping
    an assertion instead of a comment.
    """
    module = sys.modules[module_name] if module_name in sys.modules else None
    if module is None:
        import importlib

        module = importlib.import_module(module_name)
    assert hasattr(module, test_name), (
        f"BOLA_COVERAGE names {module_name}::{test_name}, which does not exist"
    )


# =========================================================== 4. mass assignment

#: Fields a caller must not be able to set, with the endpoint each is aimed at.
#:
#: Each is a 422 **and** writes nothing, and the tests assert both halves because they are
#: different claims - "returns 422" is about the response and "wrote nothing" is about the
#: database.
FORBIDDEN_CREATE_FIELDS: dict[str, str] = {
    "owner_user_id": "would create a note owned by somebody else",
    "id": "would let a caller choose an id, and learn from a conflict that it exists",
    "created_at": "would back-date a note, which an audit trail must not permit",
    "updated_at": "same, for the only column that records that an edit happened",
}

FORBIDDEN_UPDATE_FIELDS: dict[str, str] = {
    "workspace_id": "would move a note across the tenant boundary with no read authorized",
    "owner_user_id": "would transfer authorship, which is what edit and delete are granted on",
    "id": "would re-identify a note",
    "created_at": "would rewrite history",
}


@pytest.mark.parametrize("field", sorted(FORBIDDEN_CREATE_FIELDS))
def test_an_extra_field_on_create_is_422_and_writes_nothing(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session, field: str
) -> None:
    """`extra="forbid"` on `NoteCreate`, per field, with the database checked."""
    before = _count(db_session, Note)
    response = create_note(
        workspace_client,
        two_tenants.a.member,
        two_tenants.a.workspace_id,
        json={
            "workspace_id": str(two_tenants.a.workspace_id),
            "title": "attempt",
            "content": "",
            "visibility": "private",
            field: str(uuid.uuid4()),
        },
    )
    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, Note) == before, (
        f"{field} was refused with 422 and a note was created anyway"
    )


@pytest.mark.parametrize("field", sorted(FORBIDDEN_UPDATE_FIELDS))
def test_an_extra_field_on_update_is_422_and_changes_nothing(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session, field: str
) -> None:
    """`extra="forbid"` on `NoteUpdate`, per field, with the row compared before and after."""
    note_id = note_scenario.private_note_id
    before = _note_row(db_session, note_id)
    assert before is not None
    snapshot = (before.title, before.content, before.visibility, before.workspace_id,
                before.owner_user_id)

    response = update_note(
        workspace_client,
        note_scenario.author,
        note_id,
        json={"title": "legitimate", field: str(uuid.uuid4())},
    )
    assert response.status_code == 422, response.text

    after = _note_row(db_session, note_id)
    assert after is not None
    assert (
        after.title, after.content, after.visibility, after.workspace_id, after.owner_user_id
    ) == snapshot, f"{field} was refused with 422 and the note changed anyway"


def test_an_explicit_null_is_refused_while_an_omitted_field_is_not(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """`{"title": null}` is a 422; `{}` is a successful no-op.

    The two mean completely different things to a caller - "clear it" versus "leave it alone" -
    and by the time a normal validator runs they are both `None`. Clearing a title is not an
    operation (the database forbids a blank one), so the honest answer to an explicit null is 422.
    """
    note_id = note_scenario.private_note_id
    refused = update_note(workspace_client, note_scenario.author, note_id, json={"title": None})
    assert refused.status_code == 422, refused.text

    empty = update_note(workspace_client, note_scenario.author, note_id, json={})
    assert empty.status_code == 200, empty.text
    assert empty.json()["title"] == "A private note", "an empty PATCH must change nothing"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("title", "x" * (NOTE_TITLE_MAX_LENGTH + 1)),
        ("content", "x" * (NOTE_CONTENT_MAX_LENGTH + 1)),
    ],
    ids=["title", "content"],
)
def test_an_oversized_field_is_422_on_create_and_writes_nothing(
    workspace_client: TestClient,
    two_tenants: TwoTenants,
    db_session: Session,
    field: str,
    value: str,
) -> None:
    """The size bounds (T4.2 / OWASP API4), refused before anything is stored.

    One character over the limit, not ten thousand: an off-by-one boundary is what a `<` instead
    of a `<=` produces, and a test that sends a wildly oversized body would pass against a bound
    that was wrong by one.
    """
    before = _count(db_session, Note)
    body = {
        "workspace_id": str(two_tenants.a.workspace_id),
        "title": "fine",
        "content": "fine",
        "visibility": "private",
    }
    body[field] = value
    response = create_note(workspace_client, two_tenants.a.member, None, json=body)
    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, Note) == before


def test_a_field_at_exactly_the_limit_is_accepted(
    workspace_client: TestClient, two_tenants: TwoTenants
) -> None:
    """The other side of the boundary, so the limit is proved to be the limit.

    Without this, a bound that refused everything would pass every test above. The pair is what
    makes "the maximum is 200" an assertion rather than "something over 200 is refused".
    """
    response = create_note(
        workspace_client,
        two_tenants.a.member,
        two_tenants.a.workspace_id,
        title="x" * NOTE_TITLE_MAX_LENGTH,
        content="x" * NOTE_CONTENT_MAX_LENGTH,
    )
    assert response.status_code == 201, response.text


def test_an_undeclared_visibility_is_refused(
    workspace_client: TestClient, two_tenants: TwoTenants, db_session: Session
) -> None:
    """`visibility="public"` is a 422 from the enum, before any policy lookup.

    `public` specifically, because it is the value somebody would add to the enum later without
    adding the policy cells - and a note stored with a visibility that has no cell would raise
    `UndeclaredActionError` on every read, which is a 500 per request for one bad row.
    """
    before = _count(db_session, Note)
    response = create_note(
        workspace_client,
        two_tenants.a.member,
        two_tenants.a.workspace_id,
        visibility="public",
    )
    assert response.status_code == 422, response.text
    db_session.expire_all()
    assert _count(db_session, Note) == before


# =========================================================== 5. audit coverage


def _audit_count(db: Session) -> int:
    db.expire_all()
    return _count(db, AuditEvent)


def _latest_event(db: Session) -> AuditEvent:
    db.expire_all()
    event = db.scalars(
        select(AuditEvent).order_by(AuditEvent.event_time.desc(), AuditEvent.id.desc()).limit(1)
    ).first()
    assert event is not None, "no audit event was written"
    return event


def test_deleting_your_own_note_is_audited_as_a_non_moderator_action(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """`note_deleted` with `by_moderator=False` and the author's own id."""
    before = _audit_count(db_session)
    response = delete_note(workspace_client, note_scenario.author, note_scenario.private_note_id)
    assert response.status_code == 204, response.text

    assert _audit_count(db_session) == before + 1
    event = _latest_event(db_session)
    assert event.event_type == AuditEventType.NOTE_DELETED
    assert event.actor_user_id == note_scenario.author.user_id
    assert event.workspace_id == note_scenario.tenants.a.workspace_id
    assert event.resource_type == "note"
    assert event.resource_id == note_scenario.private_note_id
    assert event.event_metadata == {
        "author_user_id": str(note_scenario.author.user_id),
        "by_moderator": False,
        "visibility": "private",
    }


@pytest.mark.parametrize("moderator", ["a_owner", "a_admin"])
def test_a_moderator_deleting_a_shared_note_is_audited_as_one(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    db_session: Session,
    moderator: str,
) -> None:
    """**The moderation audit.** `by_moderator=True`, the *author's* id, and the visibility.

    The visibility is the field that makes the decision checkable afterwards: the policy permits a
    moderator delete only for a workspace-visible note, and the note is gone, so without it a
    `by_moderator=True` row would be indistinguishable from the one case the policy forbids.

    The actor is the moderator and `author_user_id` is somebody else - which is the whole reason
    this metadata schema carries two different people.
    """
    actor = note_scenario.actor(moderator)
    assert actor is not None
    before = _audit_count(db_session)

    response = delete_note(workspace_client, actor, note_scenario.shared_note_id)
    assert response.status_code == 204, response.text

    assert _audit_count(db_session) == before + 1
    event = _latest_event(db_session)
    assert event.event_type == AuditEventType.NOTE_DELETED
    assert event.actor_user_id == actor.user_id
    assert event.event_metadata == {
        "author_user_id": str(note_scenario.author.user_id),
        "by_moderator": True,
        "visibility": "workspace",
    }
    assert event.actor_user_id != note_scenario.author.user_id


@pytest.mark.parametrize(
    ("note_kind", "new_visibility", "expected_from", "expected_to"),
    [
        ("private", "workspace", "private", "workspace"),
        ("workspace", "private", "workspace", "private"),
    ],
    ids=["private-to-workspace", "workspace-to-private"],
)
def test_a_visibility_change_is_audited_in_both_directions(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    db_session: Session,
    note_kind: str,
    new_visibility: str,
    expected_from: str,
    expected_to: str,
) -> None:
    """`note_visibility_changed`, both ways.

    `private -> workspace` is the disclosure. `workspace -> private` is kept too, because a trail
    holding one direction cannot answer "what is this note's visibility history?" - a reader
    seeing an exposure could not tell whether it was the first or the fourth.
    """
    note_id = note_scenario.note_id(note_kind)
    before = _audit_count(db_session)

    response = update_note(
        workspace_client,
        note_scenario.author,
        note_id,
        json={"visibility": new_visibility},
    )
    assert response.status_code == 200, response.text
    assert response.json()["visibility"] == new_visibility

    assert _audit_count(db_session) == before + 1
    event = _latest_event(db_session)
    assert event.event_type == AuditEventType.NOTE_VISIBILITY_CHANGED
    assert event.event_metadata == {
        "from_visibility": expected_from,
        "to_visibility": expected_to,
    }


def test_a_title_only_edit_writes_no_audit_event(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """**The exemption, asserted deliberately rather than left to omission.**

    Ordinary edits are not audited - volume against security value, argued in `audit_service` -
    and the audit-coverage inventory below cannot express that, because it asserts the *route* has
    an audited path. So the other half is stated here: a title change writes nothing, and
    `notes.updated_at` is what records that it happened.
    """
    before = _audit_count(db_session)
    response = update_note(
        workspace_client, note_scenario.author, note_scenario.private_note_id,
        json={"title": "a new title", "content": "new body"},
    )
    assert response.status_code == 200, response.text
    assert _audit_count(db_session) == before, (
        "an ordinary edit wrote an audit event; if that is intended, the exemption in "
        "audit_service and the AUDIT_EXEMPT entry must change too"
    )


def test_re_setting_the_same_visibility_writes_no_audit_event(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """A PATCH that sets `visibility` to what it already is is not a change.

    Worth asserting because the obvious implementation - "audit whenever the field is present" -
    would write a row for every edit that happened to include the current visibility, which is
    what a client sending the whole object back would do on every save. The trail would then fill
    with changes that did not happen.
    """
    before = _audit_count(db_session)
    response = update_note(
        workspace_client,
        note_scenario.author,
        note_scenario.private_note_id,
        json={"visibility": "private"},
    )
    assert response.status_code == 200, response.text
    assert _audit_count(db_session) == before


def test_a_refused_delete_writes_no_audit_event(
    workspace_client: TestClient, note_scenario: NoteScenario, db_session: Session
) -> None:
    """A denied moderation attempt on a private note records nothing in the audit table.

    The refusal is logged (the server needs to know) and **not** audited: an audit row for every
    refused attempt would let any member of a workspace grow an append-only table at will, which
    is the write-amplifier argument `audit_service` makes about `rate_limited`.
    """
    before = _audit_count(db_session)
    response = delete_note(
        workspace_client, note_scenario.tenants.a.owner, note_scenario.private_note_id
    )
    assert response.status_code == 404
    assert _audit_count(db_session) == before


#: **The audit-coverage inventory**, promised by the phase-wide DoD and landing here because 3b
#: is where the route count makes it pay.
#:
#: Every state-changing operation must appear in exactly one of these two maps:
#:   - AUDIT_EXEMPT, with a reason, or
#:   - AUDITED_INVOCATIONS, with a callable that performs it **successfully**, after which an
#:     audit row must exist.
#:
#: Behavioural, not declarative: the invocation really calls the endpoint and the row is really
#: counted. A declarative version - "this route's service calls record_event" - would be
#: satisfied by a call that was unreachable, inside a branch, or rolled back.
AUDIT_EXEMPT: dict[tuple[str, str], str] = {
    ("POST", "/api/v1/auth/refresh"): (
        "token rotation is legitimate and extremely frequent - every live client, every fifteen "
        "minutes, forever - so a row per refresh would be the overwhelming majority of the table "
        "and would bury the handful of events that mean something. Reconstructable from the "
        "refresh_tokens replaced_by_id chain. Decided in 2c-3; see audit_service."
    ),
    ("POST", "/api/v1/notes"): (
        "creation is the most frequent write in a notes product, and the note row IS the record: "
        "created_at, owner_user_id and workspace_id are all on it. An audit event would be a "
        "less durable duplicate of a row that already exists. Decided in 3b; see audit_service."
    ),
}


def _invoke_register(client: TestClient, scenario: NoteScenario) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": f"audit-{uuid.uuid4().hex[:10]}@example.com", "password": "x" * 24},
    )
    assert response.status_code == 201, response.text


def _invoke_login(client: TestClient, scenario: NoteScenario) -> None:
    email = f"audit-{uuid.uuid4().hex[:10]}@example.com"
    password = "x" * 24
    assert (
        client.post("/api/v1/auth/register", json={"email": email, "password": password})
    ).status_code == 201
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text


def _invoke_logout(client: TestClient, scenario: NoteScenario) -> None:
    email = f"audit-{uuid.uuid4().hex[:10]}@example.com"
    password = "x" * 24
    assert (
        client.post("/api/v1/auth/register", json={"email": email, "password": password})
    ).status_code == 201
    tokens = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert tokens.status_code == 200, tokens.text
    body = tokens.json()
    response = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": body["refresh_token"]},
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert response.status_code == 200, response.text


def _invoke_workspace_create(client: TestClient, scenario: NoteScenario) -> None:
    response = client.post(
        "/api/v1/workspaces",
        json={"name": "audited"},
        headers=scenario.tenants.a.owner.headers,
    )
    assert response.status_code == 201, response.text


def _invoke_member_add(client: TestClient, scenario: NoteScenario) -> None:
    newcomer = make_actor(client, f"audit-{uuid.uuid4().hex[:10]}@example.com")
    response = client.post(
        f"/api/v1/workspaces/{scenario.tenants.a.workspace_id}/members",
        json={"email": newcomer.email, "role": Role.MEMBER.value},
        headers=scenario.tenants.a.owner.headers,
    )
    assert response.status_code == 201, response.text


def _invoke_note_patch(client: TestClient, scenario: NoteScenario) -> None:
    """A **visibility change**, which is the audited path through this route.

    A title-only edit writes nothing by design, so invoking that here would make the inventory
    report this route as unaudited. The limitation this creates is stated in the test's docstring
    and covered by `test_a_title_only_edit_writes_no_audit_event`.
    """
    response = client.patch(
        f"{NOTES_PATH}/{scenario.private_note_id}",
        json={"visibility": "workspace"},
        headers=scenario.author.headers,
    )
    assert response.status_code == 200, response.text


def _invoke_note_delete(client: TestClient, scenario: NoteScenario) -> None:
    response = client.delete(
        f"{NOTES_PATH}/{scenario.shared_note_id}", headers=scenario.author.headers
    )
    assert response.status_code == 204, response.text


def _invoke_member_role_change(client: TestClient, scenario: NoteScenario) -> None:
    """A real role change, so the audit row is really written.

    `member -> admin`, deliberately the change that does **not** involve `owner`: it needs no
    freshness, so this invocation measures the audit write and nothing else. A promotion to
    `owner` would also pass (every actor here logged in moments ago) and would make a failure
    ambiguous between "no audit row" and "the freshness gate refused".
    """
    response = client.patch(
        f"/api/v1/workspaces/{scenario.tenants.a.workspace_id}/members/"
        f"{scenario.tenants.a.member.user_id}",
        json={"role": Role.ADMIN.value},
        headers=scenario.tenants.a.owner.headers,
    )
    assert response.status_code == 200, response.text


def _invoke_member_removal(client: TestClient, scenario: NoteScenario) -> None:
    """A fresh member, added and then removed, so this invocation is repeatable.

    Removing `scenario.other_member` would work once and break every later use of the fixture in
    the same test; a newcomer leaves the scenario as it was found.
    """
    newcomer = make_actor(client, f"audit-{uuid.uuid4().hex[:10]}@example.com")
    added = client.post(
        f"/api/v1/workspaces/{scenario.tenants.a.workspace_id}/members",
        json={"email": newcomer.email, "role": Role.MEMBER.value},
        headers=scenario.tenants.a.owner.headers,
    )
    assert added.status_code == 201, added.text
    response = client.delete(
        f"/api/v1/workspaces/{scenario.tenants.a.workspace_id}/members/{newcomer.user_id}",
        headers=scenario.tenants.a.owner.headers,
    )
    assert response.status_code == 204, response.text


def _invoke_workspace_deletion(client: TestClient, scenario: NoteScenario) -> None:
    """Delete tenant **B**, not A, so the notes and members of A survive for other assertions.

    B is a fully populated workspace with three members and no notes, which is the state this
    event's metadata is about: the row records how many memberships and notes the cascade
    destroyed, and a workspace with nothing in it would make a zeroed count look correct.
    """
    response = client.request(
        "DELETE",
        f"/api/v1/workspaces/{scenario.tenants.b.workspace_id}",
        json={"confirm_name": scenario.tenants.b.name},
        headers=scenario.tenants.b.owner.headers,
    )
    assert response.status_code == 204, response.text


AUDITED_INVOCATIONS: dict[tuple[str, str], Callable[[TestClient, NoteScenario], None]] = {
    ("POST", "/api/v1/auth/register"): _invoke_register,
    ("POST", "/api/v1/auth/login"): _invoke_login,
    ("POST", "/api/v1/auth/logout"): _invoke_logout,
    ("POST", "/api/v1/workspaces"): _invoke_workspace_create,
    ("POST", "/api/v1/workspaces/{workspace_id}/members"): _invoke_member_add,
    ("PATCH", "/api/v1/notes/{note_id}"): _invoke_note_patch,
    ("DELETE", "/api/v1/notes/{note_id}"): _invoke_note_delete,
    # Phase 3c-1. All three destructive actions are audited and **none is exempt** - the volume
    # argument that bought the two exemptions above has nothing to weigh here, because nobody
    # changes a colleague's role all day. The reasoning is in `audit_service`.
    ("PATCH", "/api/v1/workspaces/{workspace_id}/members/{user_id}"): (
        _invoke_member_role_change
    ),
    ("DELETE", "/api/v1/workspaces/{workspace_id}/members/{user_id}"): _invoke_member_removal,
    ("DELETE", "/api/v1/workspaces/{workspace_id}"): _invoke_workspace_deletion,
}

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def test_every_state_changing_route_is_audited_or_explicitly_exempt(app: FastAPI) -> None:
    """**The audit-coverage inventory.** Every write is accounted for, by name.

    Enumerated from `app.openapi()` and compared as an **equality** against the union of the two
    maps, so it fails in both directions: a new state-changing route that is neither audited nor
    exempt, and a stale entry for a route that no longer exists.

    Why mechanically rather than by review: an audit trail with a hole is worse than no trail,
    because it is *read* as complete. The hole arrives as a route somebody added in a phase that
    was about something else - which is exactly what this test refuses to let happen quietly.
    """
    state_changing = {
        (method, path)
        for method, path in _published_operations(app)
        if method in STATE_CHANGING_METHODS
    }
    assert state_changing, "no state-changing operation was discovered; the enumeration is broken"

    accounted_for = set(AUDIT_EXEMPT) | set(AUDITED_INVOCATIONS)
    assert state_changing == accounted_for, (
        "every state-changing route must either write an audit event or be in AUDIT_EXEMPT with "
        f"a reason. Unaccounted for: {sorted(state_changing - accounted_for)}; stale entries: "
        f"{sorted(accounted_for - state_changing)}"
    )


def test_no_route_is_both_audited_and_exempt() -> None:
    """The two maps must be disjoint, or a route's status is whichever one a reader finds first."""
    overlap = set(AUDIT_EXEMPT) & set(AUDITED_INVOCATIONS)
    assert overlap == set(), f"these routes are both audited and exempt: {sorted(overlap)}"


@pytest.mark.parametrize("reason", AUDIT_EXEMPT.values(), ids=list(map(str, AUDIT_EXEMPT)))
def test_every_exemption_carries_a_real_reason(reason: str) -> None:
    """An exemption needs an argument, not a word.

    A length floor is a crude proxy and it is the right one here: the failure this guards against
    is somebody silencing the inventory with `"n/a"` or `"TODO"`, which is how an explicit
    exemption list becomes a way to opt out of the control it exists to enforce.
    """
    assert len(reason) > 80, f"this exemption is not an argument: {reason!r}"
    assert "audit_service" in reason, (
        "an exemption must point at where the decision is written up, so the reason can be "
        "reviewed rather than taken on trust"
    )


@pytest.mark.parametrize(
    ("method", "path"), sorted(AUDITED_INVOCATIONS), ids=lambda value: str(value)
)
def test_each_audited_route_really_writes_an_audit_event(
    workspace_client: TestClient,
    note_scenario: NoteScenario,
    db_session: Session,
    method: str,
    path: str,
) -> None:
    """Behavioural: call the route successfully, and require the audit table to grow.

    One case per route so a failure names the route in the summary line. The assertion is a
    **count delta**, not "some row of this type exists", because an endpoint that wrote the wrong
    event type would still be writing *something* - and a test looking for a specific type would
    pass on a row left behind by the fixture's own setup.
    """
    before = _audit_count(db_session)
    AUDITED_INVOCATIONS[(method, path)](workspace_client, note_scenario)
    after = _audit_count(db_session)
    assert after > before, (
        f"{method} {path} completed successfully and wrote no audit event. If that is "
        "intentional, it belongs in AUDIT_EXEMPT with a reason."
    )


# =========================================================== 6. structural tests


def test_note_routes_cannot_reach_the_database_directly() -> None:
    """The route module may not touch the session or name an ORM model. **Checked by AST.**

    The same control `test_routes_do_not_query_workspace_tables_directly` applies to the workspace
    routes, and it matters more here: a note handler that could load a note could load it
    *unscoped*, which is the one bug this phase is built against. A handler that cannot name
    `Note` and cannot call a method on `db` cannot write `db.get(Note, note_id)`.

    **Parsed rather than grepped**, which is how this test was first written and immediately
    failed - on its own module docstring, which explains at length that `db.get(Note, ...)` does
    not appear in the file. A substring scan cannot tell code from prose, so it forces the
    documentation to avoid naming the thing it is documenting. The AST only sees code:

    1. **`db` is passed on, never used.** Any attribute access on the session - `db.get`,
       `db.execute`, `db.query`, `db.add`, `db.commit` - fails this, so the route's only legal use
       of its session is to hand it to a service function.
    2. **No ORM model or query builder is named**, so there is nothing to build a query from.
    3. **Nothing is imported from `app.models`**, which is the step that would have to come first.

    Three checks rather than one because they fail at different moments: (3) when somebody adds
    the import, (2) when they use it, (1) when they reach for the session without either.
    """
    source = pathlib.Path("app/api/v1/notes.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    session_uses = sorted(
        {
            node.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "db"
        }
    )
    assert session_uses == [], (
        f"app/api/v1/notes.py calls {session_uses} on the session. A route may only pass `db` to "
        "a service function - using it here is what makes an unscoped load writable."
    )

    forbidden_names = {"Note", "Workspace", "WorkspaceMembership", "select", "text"}
    named = sorted(
        {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} & forbidden_names
    )
    assert named == [], f"app/api/v1/notes.py names {named}, which only a query needs"

    model_imports = sorted(
        node.module or ""
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("app.models")
    )
    assert model_imports == [], (
        f"app/api/v1/notes.py imports from {model_imports}; the route layer has no business "
        "knowing the ORM models exist"
    )


def test_the_visibility_predicate_is_not_vacuous(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """**Non-vacuity, as a test rather than as a note in a report.**

    Every refusal above would also pass if the fixture had somehow produced no notes, or if both
    notes were private, or if the author could not read their own. This asserts the arrangement
    the matrix depends on: the two notes exist, they differ in visibility, the author can read
    both, and a non-author can read exactly one.

    Without it, a broken fixture turns the whole of part 2 into a suite that proves nothing while
    reporting that the tenant boundary holds - the vacuity trap the route inventory fell into in
    3a, which is why this is written down as its own test.
    """
    author = note_scenario.author
    other = note_scenario.other_member

    assert read_note(workspace_client, author, note_scenario.private_note_id).status_code == 200
    assert read_note(workspace_client, author, note_scenario.shared_note_id).status_code == 200
    assert read_note(workspace_client, other, note_scenario.private_note_id).status_code == 404
    assert read_note(workspace_client, other, note_scenario.shared_note_id).status_code == 200

    private = read_note(workspace_client, author, note_scenario.private_note_id).json()
    shared = read_note(workspace_client, author, note_scenario.shared_note_id).json()
    assert private["visibility"] == "private"
    assert shared["visibility"] == "workspace"
    assert private["id"] != shared["id"]


def test_every_note_action_is_exercised_over_http() -> None:
    """Every `NoteAction` appears in the cross-identity matrix.

    The mirror of `test_every_action_has_an_http_probe` for the object-level policy: that one
    catches an endpoint whose policy was never declared, this catches a policy whose enforcement
    is never exercised through HTTP. Both directions have to be closed, or the policy and the API
    drift apart while every test stays green.
    """
    exercised = {operation for _, _, operation in EXPECTED}
    declared = {action.value.removeprefix("note:") for action in NoteAction}
    assert declared == exercised, (
        f"these note actions have no HTTP case in the matrix: {sorted(declared - exercised)}"
    )


def test_a_path_that_is_not_a_uuid_is_refused_without_reaching_the_database(
    workspace_client: TestClient, note_scenario: NoteScenario
) -> None:
    """A non-UUID note id is a 422 from the framework, and traversal is a 404 after normalisation.

    The second half is the 3a finding applied to this route: `../../etc/passwd` never reaches the
    UUID validator because the path is normalised first, so it is a 404 rather than a 422. Worth
    an assertion so that a future change which *did* route it somewhere is visible.
    """
    not_a_uuid = read_note(workspace_client, note_scenario.author, "definitely-not-a-uuid")
    assert not_a_uuid.status_code == 422

    traversal = read_note(workspace_client, note_scenario.author, "../../etc/passwd")
    assert traversal.status_code == 404


def test_the_note_write_rate_limit_is_enforced_per_caller(
    app_factory: Callable[..., FastAPI],
) -> None:
    """The configured per-caller note-write limit fires, and a second caller is unaffected.

    Built with the limit set to 2 so the test asserts that **the configured number** is what
    fires, rather than that some constant in the application does. The per-caller dimension is the
    point: the second actor shares the first's IP address entirely (same test transport) and must
    still be allowed, which is what distinguishes a per-user rule from a per-IP one.
    """
    from tests.integration.workspace_helpers import GENEROUS_AUTH_LIMITS, create_workspace

    with TestClient(
        app_factory(
            **GENEROUS_AUTH_LIMITS,
            note_write_rate_limit_per_user=2,
            note_write_rate_limit_per_user_window_seconds=3600,
        )
    ) as client:
        first = make_actor(client, "limit-one@example.com")
        workspace_id = create_workspace(client, first, "Limits")
        second = make_actor(client, "limit-two@example.com")
        added = client.post(
            f"/api/v1/workspaces/{workspace_id}/members",
            json={"email": second.email, "role": Role.MEMBER.value},
            headers=first.headers,
        )
        assert added.status_code == 201, added.text

        assert create_note(client, first, workspace_id).status_code == 201
        assert create_note(client, first, workspace_id).status_code == 201
        refused = create_note(client, first, workspace_id)
        assert refused.status_code == 429, refused.text
        assert refused.headers.get("Retry-After") is not None

        # A different account, the same address: unaffected.
        assert create_note(client, second, workspace_id).status_code == 201
