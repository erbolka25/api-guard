"""The object-level note policy, enumerated exhaustively as a pure function.

`authorize_note` takes two enums and two further inputs, so the whole policy is
**3 actions x 2 visibilities x 3 roles x 2 authorship states = 36 cases**, and a pure function is
the only kind you can enumerate completely. Every one of them is a test case here, generated from
the enums with `itertools.product` - so a third visibility or a fourth action grows this file by
itself rather than waiting for somebody to remember.

Why the expectation is written out again
----------------------------------------
:data:`EXPECTED_NOTE_POLICY` below restates every decision **independently of
`NOTE_PERMISSIONS`**. That duplication is the point, for the reason `test_permissions.py` gives
about the role matrix: a test asserting
``authorize_note(...) == (grant in NOTE_PERMISSIONS[(action, visibility)])`` would be asserting
that a dict lookup is a dict lookup. It would pass for *any* policy, including one where a
workspace admin may read every private note in their workspace - which is precisely the change
this file has to be able to disagree with.

The three property tests are the other half
-------------------------------------------
Cell-by-cell equality catches a change to a cell. It cannot say *why* a cell is wrong, and it
cannot catch a change that is consistent across several cells. So three properties are asserted
separately, each one a rule the cells were derived from:

- a private note is reachable by nobody but its author, for any action, at any role;
- nobody but the author may ever edit;
- a non-author may only ever **delete**, never read or edit, and only when the note is shared.

A widened cell therefore fails twice: once as "this is not the decision we recorded", once as
"this breaks the rule the decision came from". The second message is the one that explains the
first, which is why both exist.
"""

from __future__ import annotations

import itertools

import pytest

from app.core.permissions import (
    NOTE_PERMISSIONS,
    ROLE_GRANTS,
    NoteAction,
    NoteGrant,
    Role,
    UndeclaredActionError,
    Visibility,
    authorize_note,
)

#: Every case: (action, visibility, role, is_author).
ALL_CASES = list(itertools.product(NoteAction, Visibility, Role, [True, False]))


#: The decisions, written out INDEPENDENTLY of `NOTE_PERMISSIONS`.
#:
#: Keyed by (action, visibility, is_author) and holding the set of ROLES permitted in that
#: situation - a shape deliberately different from the policy table's (which is keyed by
#: (action, visibility) and holds grants). Restating the policy in a different shape is what
#: stops this from being a transcription: a copy-paste of the real table would agree with it even
#: if both were wrong, whereas this had to be re-derived from the rules.
EXPECTED_NOTE_POLICY: dict[tuple[NoteAction, Visibility, bool], set[Role]] = {
    # --- read ------------------------------------------------------------------------------
    # A private note: the author, whatever role they hold. Nobody else, whatever role THEY hold.
    (NoteAction.READ, Visibility.PRIVATE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.READ, Visibility.PRIVATE, False): set(),
    # A workspace note: everybody in the workspace, author or not.
    (NoteAction.READ, Visibility.WORKSPACE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.READ, Visibility.WORKSPACE, False): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    # --- edit ------------------------------------------------------------------------------
    # The author alone, at both visibilities. An owner editing a member's shared note would be
    # altering what that person is recorded as having written.
    (NoteAction.EDIT, Visibility.PRIVATE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.EDIT, Visibility.PRIVATE, False): set(),
    (NoteAction.EDIT, Visibility.WORKSPACE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.EDIT, Visibility.WORKSPACE, False): set(),
    # --- delete ----------------------------------------------------------------------------
    # The author always. For a SHARED note, also the workspace's owner and admins - moderation.
    # For a PRIVATE note, nobody else: this is the cell that a "let admins moderate" change would
    # widen, and the one the privacy promise rests on.
    (NoteAction.DELETE, Visibility.PRIVATE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.DELETE, Visibility.PRIVATE, False): set(),
    (NoteAction.DELETE, Visibility.WORKSPACE, True): {Role.OWNER, Role.ADMIN, Role.MEMBER},
    (NoteAction.DELETE, Visibility.WORKSPACE, False): {Role.OWNER, Role.ADMIN},
}


def test_the_expected_policy_covers_every_situation() -> None:
    """The independent expectation must itself be complete, or a case goes unasserted.

    Without this, a new action or visibility would add cases to the parametrisation below, each
    failing on a `KeyError` - which *is* a failure, but one that reads as a broken test rather
    than as "you added a visibility and did not say who may do what to it".
    """
    assert set(EXPECTED_NOTE_POLICY) == set(
        itertools.product(NoteAction, Visibility, [True, False])
    )


def test_every_note_action_and_visibility_has_a_declared_policy() -> None:
    """Completeness of the real table, over the full product of both enums.

    This is the mirror of the test above, against the code rather than the expectation. A
    `NoteAction` added without a cell for each visibility would otherwise reach `authorize_note`
    and raise `UndeclaredActionError` inside a request - a 500 on an endpoint, discovered by a
    user - instead of here, by name, the moment the enum grows.
    """
    missing = [
        (action.value, visibility.value)
        for action, visibility in itertools.product(NoteAction, Visibility)
        if (action, visibility) not in NOTE_PERMISSIONS
    ]
    assert missing == [], f"these (action, visibility) pairs declare no policy: {missing}"


def test_every_role_maps_to_a_grant() -> None:
    """`ROLE_GRANTS` must be total over `Role`.

    A role missing from it raises `UndeclaredActionError` rather than silently granting nothing -
    but only if somebody is looking. This is the test that looks, so a fourth role cannot arrive
    and quietly be denied everything in a way that reads as a deliberate policy.
    """
    assert set(ROLE_GRANTS) == set(Role)
    # And the mapping must be injective: two roles sharing a grant would make them
    # indistinguishable to every cell in the table, so a policy that meant to separate them
    # could not.
    assert len(set(ROLE_GRANTS.values())) == len(Role)


@pytest.mark.parametrize(
    ("action", "visibility", "role", "is_author"),
    ALL_CASES,
    ids=lambda value: str(value.value if hasattr(value, "value") else value),
)
def test_every_case_matches_the_decision(
    action: NoteAction, visibility: Visibility, role: Role, is_author: bool
) -> None:
    """All 36 cases, allow and deny alike, each as its own test case.

    One case per combination rather than one test looping over them, so a failure names the
    situation in the summary line - `[note:delete-private-admin-False]` - instead of reporting
    that a dict did not match a dict.
    """
    expected = role in EXPECTED_NOTE_POLICY[(action, visibility, is_author)]
    assert (
        authorize_note(action, visibility, is_author=is_author, role=role) is expected
    )


# ------------------------------------------------------------------ the three properties


@pytest.mark.parametrize("action", list(NoteAction), ids=lambda a: a.value)
@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
def test_a_private_note_is_reachable_by_nobody_but_its_author(
    action: NoteAction, role: Role
) -> None:
    """**The privacy invariant.** No non-author, at any role, may do anything to a private note.

    Stated as a property over the whole table rather than as three cells, because it is the
    promise the product makes about the word "private". A change that widened any private cell -
    "let owners read private notes for compliance", the most plausible such change - fails here
    with a message saying it is a change to the privacy promise, not a permission tweak.

    Note what this test does NOT say: it does not say a private note is secret from the database
    administrator, from the schema owner, or from anybody who can read the disk. It is a statement
    about the API's authorization decisions, which is the only thing `authorize_note` can promise.
    """
    assert not authorize_note(action, Visibility.PRIVATE, is_author=False, role=role)


@pytest.mark.parametrize("visibility", list(Visibility), ids=lambda v: v.value)
@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
def test_nobody_but_the_author_may_ever_edit(visibility: Visibility, role: Role) -> None:
    """Editing is author-only at every visibility, for every role.

    The threat is attribution forgery: an admin who may edit a colleague's note can change what
    that person is recorded as having written, under their name, leaving only `updated_at` to
    suggest it happened. The moderation need is served by deletion, and this property is what
    keeps a future "admins can fix typos" change from quietly becoming that.
    """
    assert not authorize_note(NoteAction.EDIT, visibility, is_author=False, role=role)


def test_a_non_author_may_only_ever_delete_and_only_a_shared_note() -> None:
    """The complete set of things a non-author may do, asserted as a set.

    An equality rather than a series of denials, which is what makes it able to catch an
    *addition*. Every other test in this file would still pass if somebody added a fourth action
    that non-authors were allowed to perform; this one fails, because the set grew.
    """
    allowed_for_non_authors = {
        (action.value, visibility.value, role.value)
        for action, visibility, role in itertools.product(NoteAction, Visibility, Role)
        if authorize_note(action, visibility, is_author=False, role=role)
    }
    assert allowed_for_non_authors == {
        ("note:read", "workspace", "owner"),
        ("note:read", "workspace", "admin"),
        ("note:read", "workspace", "member"),
        ("note:delete", "workspace", "owner"),
        ("note:delete", "workspace", "admin"),
    }, (
        "the set of things somebody can do to a note they did not write has changed. That is a "
        "change to the object-level authorization model, not a refactor."
    )


# ------------------------------------------------------------------ failure modes


def test_an_undeclared_cell_raises_rather_than_denying() -> None:
    """A missing cell is a programming error, raised, not a permission decision returned.

    The alternative - return `False` on a miss - is also fail-closed, and that is exactly why it
    is the worse of the two: a silent deny makes a misconfigured endpoint refuse every caller
    including the author, which looks like a policy somebody chose. It would be investigated as
    "why can't I read my own note?" rather than as "this cell was never declared". Both options
    deny; only one is diagnosable.

    The cell is removed from a COPY of the table via monkeypatching rather than by mutating the
    real one, so a failure here cannot leave the policy broken for every test after it.
    """
    policy_without_a_cell = {
        key: value
        for key, value in NOTE_PERMISSIONS.items()
        if key != (NoteAction.READ, Visibility.PRIVATE)
    }
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("app.core.permissions.NOTE_PERMISSIONS", policy_without_a_cell)
        with pytest.raises(UndeclaredActionError, match="NOTE_PERMISSIONS"):
            authorize_note(
                NoteAction.READ, Visibility.PRIVATE, is_author=True, role=Role.OWNER
            )


def test_an_unmapped_role_raises_rather_than_denying() -> None:
    """Same discipline for `ROLE_GRANTS`: a role with no grant is a bug, not a denial.

    Reached only for a non-author - an author with the AUTHOR grant short-circuits before the role
    is consulted - which is itself worth asserting, because it means the author path is
    independent of the role table and cannot be broken by a change to it.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("app.core.permissions.ROLE_GRANTS", {Role.OWNER: NoteGrant.WORKSPACE_OWNER})
        # The author path still works with an incomplete role table.
        assert authorize_note(
            NoteAction.READ, Visibility.PRIVATE, is_author=True, role=Role.MEMBER
        )
        # The non-author path raises, naming the table.
        with pytest.raises(UndeclaredActionError, match="ROLE_GRANTS"):
            authorize_note(
                NoteAction.READ, Visibility.WORKSPACE, is_author=False, role=Role.MEMBER
            )
