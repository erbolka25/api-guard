"""The permission tables in `docs/SECURITY_ARCHITECTURE.md` must match the code.

**This is a control, not a documentation chore.** A security document that drifts from the code is
worse than no document, because people act on it: a reviewer answers "can an admin grant admin?"
from the table, and if the table is six weeks stale the answer is confidently wrong. The usual
outcome of "remember to update the docs" is a table that was right once.

So the document is parsed - genuinely parsed, out of the Markdown - and compared against
`app/core/permissions.py`. The matrix edited in code and not in the document is a failing test,
and so is the reverse. `app/scripts/render_permissions.py --write` is how you satisfy it.

A unit test, deliberately: it needs no database and no application, so it runs in the
`-m "not integration"` pass and a developer who has not started Docker still cannot edit the
matrix without noticing the document.
"""

from __future__ import annotations

import pathlib
import re

import pytest

from app.core.permissions import (
    Action,
    NoteAction,
    Role,
    Visibility,
    authorize,
    authorize_note,
    may_assign,
    may_manage,
)
from app.scripts.render_permissions import (
    ALLOW,
    BEGIN_MARKER,
    BEGIN_NOTE_MARKER,
    DENY,
    DOCUMENT,
    END_MARKER,
    END_NOTE_MARKER,
    render,
    render_notes,
)


@pytest.fixture(scope="module")
def document() -> str:
    path = pathlib.Path(DOCUMENT)
    assert path.exists(), (
        f"{DOCUMENT} is missing. It is referenced by CLAUDE.md, the roadmap and the permission "
        "module's docstring; a missing security document is a finding, not a non-event."
    )
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def generated_region(document: str) -> str:
    """The text between the generated markers.

    The markers are asserted to exist rather than searched for optionally. A document whose
    markers somebody deleted would otherwise make every test below pass against an empty string -
    the table would stop being checked and nothing would say so, which is the same vacuity trap
    the route inventory fell into.
    """
    assert BEGIN_MARKER in document, f"{DOCUMENT} has lost its generated-region begin marker"
    assert END_MARKER in document, f"{DOCUMENT} has lost its generated-region end marker"
    begin = document.index(BEGIN_MARKER) + len(BEGIN_MARKER)
    end = document.index(END_MARKER)
    region = document[begin:end].strip()
    assert region, "the generated region is empty"
    return region


@pytest.fixture(scope="module")
def note_region(document: str) -> str:
    """The text between the **note** generated markers (Phase 3b).

    Its own fixture with its own marker assertions, for the reason the first one gives: a document
    whose markers somebody deleted would make every test below pass against an empty string, so
    the table would stop being checked and nothing would say so.
    """
    assert BEGIN_NOTE_MARKER in document, f"{DOCUMENT} has lost its note-region begin marker"
    assert END_NOTE_MARKER in document, f"{DOCUMENT} has lost its note-region end marker"
    begin = document.index(BEGIN_NOTE_MARKER) + len(BEGIN_NOTE_MARKER)
    end = document.index(END_NOTE_MARKER)
    region = document[begin:end].strip()
    assert region, "the note-permissions generated region is empty"
    return region


def _parse_note_grid(region: str) -> dict[tuple[str, str, str], bool]:
    """Parse the note table into {(action, visibility, column label): allowed}.

    A separate parser from :func:`_parse_grid` because the note table has **two** label columns
    (action and visibility) rather than one - which is the table's whole point: a rule for an
    action is meaningless without the visibility it applies to, so the document cannot show one
    without the other.

    Column labels are reduced to a bare grant name: ``workspace `admin``` becomes ``admin`` and
    ``author`` stays ``author``, so the keys read the way the policy does.

    **The two label functions are not interchangeable**, which is how this parser was first
    written wrongly: stripping the word "workspace" is right for a *column heading* and destroys a
    *data cell*, because ``workspace`` is itself one of the two visibility values. The first
    version used one function for both and every row came back with an empty visibility, so all
    six `private` rows and all six `workspace` rows collapsed onto the same keys.
    """
    rows = [line.strip() for line in region.splitlines() if line.strip().startswith("|")]
    assert len(rows) >= 3, "the note table has no data rows"

    def cells(line: str) -> list[str]:
        return [cell.strip() for cell in line.strip().strip("|").split("|")]

    def value_label(raw: str) -> str:
        """A data cell's label: backticks off, nothing else touched."""
        return raw.replace("`", "").strip()

    def header_label(raw: str) -> str:
        """A column heading: drop the "workspace " qualifier so `admin` keys as `admin`."""
        return value_label(raw).replace("workspace", "").strip()

    header = [header_label(cell) for cell in cells(rows[0])][2:]
    grid: dict[tuple[str, str, str], bool] = {}
    for line in rows[2:]:  # rows[1] is the |---| separator
        values = cells(line)
        action = value_label(values[0])
        visibility = value_label(values[1])
        for column_label, value in zip(header, values[2:], strict=True):
            assert value in {ALLOW, DENY}, (
                f"unexpected cell {value!r} in the note table; "
                f"only {ALLOW} and {DENY} are meaningful"
            )
            grid[(action, visibility, column_label)] = value == ALLOW
    return grid


def _parse_grid(region: str, heading: str) -> dict[tuple[str, str], bool]:
    """Parse one Markdown table under ``heading`` into {(row label, column label): allowed}.

    Written out rather than using a Markdown library, because the point is to read the document a
    *human* reads: if the table is malformed enough that this cannot parse it, a reader cannot
    trust it either, and a dependency that silently normalised a broken table would hide exactly
    that.

    Labels are un-backticked and the "may grant " / "may act on " prefixes in the second and
    third tables' headers are stripped, so all three grids reduce to the same shape.
    """
    section = region.split(heading, 1)
    assert len(section) == 2, f"{DOCUMENT} has no section headed {heading!r}"
    body = section[1]
    # Stop at the next heading, so table 2.1 cannot accidentally absorb table 2.2.
    body = body.split("###", 1)[0]

    rows = [line.strip() for line in body.splitlines() if line.strip().startswith("|")]
    assert len(rows) >= 3, f"the table under {heading!r} has no data rows"

    def cells(line: str) -> list[str]:
        return [cell.strip() for cell in line.strip().strip("|").split("|")]

    def label(raw: str) -> str:
        return (
            raw.replace("may grant", "").replace("may act on", "").replace("`", "").strip()
        )

    header = [label(cell) for cell in cells(rows[0])][1:]
    grid: dict[tuple[str, str], bool] = {}
    for line in rows[2:]:  # rows[1] is the |---| separator
        values = cells(line)
        row_label = label(values[0])
        for column_label, value in zip(header, values[1:], strict=True):
            assert value in {ALLOW, DENY}, (
                f"unexpected cell {value!r} in the table under {heading!r}; "
                f"only {ALLOW} and {DENY} are meaningful"
            )
            grid[(row_label, column_label)] = value == ALLOW
    return grid


def test_the_action_table_matches_the_code(generated_region: str) -> None:
    """Every cell of §2.1, parsed from the document, against `authorize`.

    Equality over the whole grid, so a row for an action that no longer exists fails as loudly as
    a missing row for one that does. A stale row is the more dangerous of the two: it reads as a
    live rule.
    """
    grid = _parse_grid(generated_region, "### 2.1")
    expected = {
        (action.value, role.value): authorize(role, action)
        for action in Action
        for role in Role
    }
    assert grid == expected, (
        "docs/SECURITY_ARCHITECTURE.md §2.1 disagrees with app/core/permissions.py. "
        "Regenerate: python -m app.scripts.render_permissions --write"
    )


def test_the_role_assignment_table_matches_the_code(generated_region: str) -> None:
    """Every cell of §2.2, against `may_assign`.

    The two `❌` cells on the `admin` row are the privilege-escalation control of this phase, so
    a document that showed them as `✅` would be telling a reviewer the system permits something
    it refuses - and, far worse the other way round, could tell them it refuses something it
    permits.
    """
    grid = _parse_grid(generated_region, "### 2.2")
    expected = {
        (actor.value, target.value): may_assign(actor, target)
        for actor in Role
        for target in Role
    }
    assert grid == expected, (
        "docs/SECURITY_ARCHITECTURE.md §2.2 disagrees with app/core/permissions.py. "
        "Regenerate: python -m app.scripts.render_permissions --write"
    )


def test_the_member_management_table_matches_the_code(generated_region: str) -> None:
    """Every cell of §2.3, against `may_manage` (Phase 3c-1).

    The third table, and the one whose cells a reader is most likely to assume rather than check:
    "an admin manages members" sounds like it covers admins too. The three `❌` cells on the
    `admin` row are the eviction-and-demotion half of this phase's escalation control, so a
    document that showed `admin` / `owner` as `✅` would be telling a reviewer that an admin can
    evict an owner - and the other way round would tell them the system refuses something it
    permits, which is how a reviewer approves a change that reopens the hole.
    """
    grid = _parse_grid(generated_region, "### 2.3")
    expected = {
        (actor.value, target.value): may_manage(actor, target)
        for actor in Role
        for target in Role
    }
    assert grid == expected, (
        "docs/SECURITY_ARCHITECTURE.md §2.3 disagrees with app/core/permissions.py. "
        "Regenerate: python -m app.scripts.render_permissions --write"
    )


def test_the_three_workspace_tables_are_distinguishable_in_the_document(
    generated_region: str,
) -> None:
    """§2.2 and §2.3 have identical cells today, and must still be two readable tables.

    `ASSIGNABLE_ROLES` and `MANAGEABLE_ROLES` happen to hold the same nine booleans: owner → all,
    admin → member only, member → nothing. That coincidence is the reason this test exists. A
    reader who notices it may reasonably conclude the two tables are one table rendered twice,
    and "simplify" them into one - at which point "an admin may not act on an admin" and "an
    admin may not grant admin" become one rule, and the next policy change moves both.

    They are different questions with different keys (§3 of the document explains the first pair;
    the permission module explains all three), and the headings and column prefixes are what let
    a reader see that. So this asserts the two tables are *present and differently labelled*,
    rather than asserting their cells differ - which they do not, and may never.
    """
    assert "### 2.2 Role assignment" in generated_region
    assert "### 2.3 Member management" in generated_region
    assert "may grant `owner`" in generated_region
    assert "may act on `owner`" in generated_region


def test_the_document_is_byte_identical_to_what_the_renderer_produces(
    generated_region: str,
) -> None:
    """Stricter than the two tests above, and it catches a different failure.

    The grid comparisons would pass if somebody hand-edited the document into a *different but
    equivalent* table - reordered columns, a renamed heading, an extra note inside the region.
    That is not wrong, but it means the next `--write` produces a large confusing diff, and the
    person reviewing it cannot tell the formatting churn from the policy change.

    Byte identity keeps the diff of a real policy change down to the cells that changed, which is
    the property that makes a generated security document reviewable.
    """
    assert generated_region == render().strip(), (
        "the generated region has been hand-edited. Regenerate it: "
        "python -m app.scripts.render_permissions --write"
    )


def test_the_renderer_is_not_vacuous() -> None:
    """Non-vacuity: the renderer must actually emit both verdicts and every label.

    A renderer that printed `✅` for every cell would satisfy nothing above except by coincidence
    - the tests compare against `authorize`, so they would fail - but a renderer that emitted an
    *empty* grid would make `_parse_grid` assert on "no data rows" with a message about the
    document rather than about the renderer. This points the finger in the right place.
    """
    output = render()
    assert ALLOW in output and DENY in output, "a grid with only one verdict is not a matrix"
    for role in Role:
        assert f"`{role.value}`" in output
    for action in Action:
        assert f"`{action.value}`" in output


def test_the_note_table_matches_the_code(note_region: str) -> None:
    """Every cell of §2.4, parsed from the document, against `authorize_note`.

    The expectation is computed the same way the renderer computes it - ``is_author=True`` with
    the weakest role for the author column, ``is_author=False`` for the role columns - because
    that is what the column headings *claim*. A test that computed the author column with an
    owner's role would agree with a renderer that did the same and both would be wrong about what
    the document says.
    """
    grid = _parse_note_grid(note_region)
    expected: dict[tuple[str, str, str], bool] = {}
    for action in NoteAction:
        for visibility in Visibility:
            expected[(action.value, visibility.value, "author")] = authorize_note(
                action, visibility, is_author=True, role=Role.MEMBER
            )
            for role in Role:
                expected[(action.value, visibility.value, role.value)] = authorize_note(
                    action, visibility, is_author=False, role=role
                )

    assert grid == expected, (
        "§2.4 of the document disagrees with NOTE_PERMISSIONS. Regenerate it: "
        "python -m app.scripts.render_permissions --write"
    )


def test_the_note_region_is_byte_identical_to_what_the_renderer_produces(
    note_region: str,
) -> None:
    """Byte identity for the second region, for the reason the first one has it.

    Needed as its own assertion rather than folded into the test above: the grid comparison would
    pass for a hand-edited table that happened to be equivalent, and the next `--write` would
    then produce a diff of formatting churn mixed with the policy change.
    """
    assert note_region == render_notes().strip(), (
        "the note-permissions region has been hand-edited. Regenerate it: "
        "python -m app.scripts.render_permissions --write"
    )


def test_the_note_renderer_is_not_vacuous() -> None:
    """The note renderer must emit both verdicts, every action, every visibility, every grant.

    The specific vacuity this guards against: a renderer that silently dropped the visibility loop
    would emit three rows instead of six, and every cell it *did* emit would still match the code,
    so `test_the_note_table_matches_the_code` would pass on a table missing half the policy.
    """
    output = render_notes()
    assert ALLOW in output and DENY in output, "a grid with only one verdict is not a matrix"
    for action in NoteAction:
        assert f"`{action.value}`" in output
    for visibility in Visibility:
        assert f"`{visibility.value}`" in output
    for role in Role:
        assert f"`{role.value}`" in output
    assert "`author`" in output
    # Six data rows: one per (action, visibility). Asserted as a count because the loop above
    # proves each label appears SOMEWHERE, not that every combination does.
    data_rows = [line for line in output.splitlines() if line.startswith("| `note:")]
    assert len(data_rows) == len(NoteAction) * len(Visibility), data_rows


def test_the_private_note_rows_grant_nothing_to_any_role(note_region: str) -> None:
    """**The privacy invariant, asserted against the document a human reads.**

    For every action, the `private` row must deny all three workspace roles. This is the property
    behind the three cells, stated independently of them: a private note is not reachable by
    anybody but its author, whatever role they hold.

    It is asserted here as well as in `tests/unit/test_note_permissions.py` deliberately. The
    unit test would catch a widened cell in the code; this catches a document that *claims* a
    workspace owner may read private notes, which is the version a reviewer would act on.
    """
    grid = _parse_note_grid(note_region)
    leaks = [
        (action, role)
        for action in NoteAction
        for role in Role
        if grid[(action.value, Visibility.PRIVATE.value, role.value)]
    ]
    assert leaks == [], (
        f"the document says a non-author may act on a PRIVATE note: {leaks}. If this is "
        "intentional it is a change to the product's privacy promise, not a documentation fix."
    )


def test_the_document_states_what_is_not_enforced(document: str) -> None:
    """The honesty section has to exist, naming the gaps a reader would most reasonably assume shut.

    A security document that lists only what works is a marketing document.

    **The list this asserts changed in Phase 3c-1**, and the change is the point rather than
    maintenance. 3a required this section to declare "Owner invariants", "Demotion and removal"
    and "Freshness" as *unenforced*; 3c-1 enforces all three, so requiring the old words would
    now require the document to be wrong. What the test holds onto instead is the harder property:
    the section must still name the gaps that are open **now**. Each item below is one a reader
    would otherwise assume closed, and each has a cost somebody could be surprised by.

    Deliberately not asserted: the total length of the section, or that it only shrinks. A phase
    that closes a gap should be able to delete a line here. What it must not do is delete a line
    without closing anything, and a named item is what makes that visible in the diff.
    """
    not_enforced = document.split("## 7. What is NOT enforced yet", 1)
    assert len(not_enforced) == 2, "the 'what is NOT enforced yet' section has been removed"
    section = not_enforced[1].split("\n## ", 1)[0]
    for expected in (
        # 3c-1's own accepted costs.
        "transfer-of-ownership",
        "notes are kept",
        "one audit event",
        "No undo",
        # Still open from 3b.
        "per-note sharing",
        "revisions are not kept",
    ):
        assert expected in section, f"{expected!r} is no longer declared as unenforced"
    assert "Still not enforced:" in section, (
        "the section no longer separates what 3c-1 closed from what is still open, so a reader "
        "cannot tell a pointer from a gap"
    )


def test_no_generated_table_claims_a_platform_admin_bypass(
    generated_region: str, note_region: str
) -> None:
    """Decision D2 restated as a property of the document.

    The prose discusses `is_platform_admin` on purpose - §1 explains why it is absent. What must
    never appear is a *row or column* for it in a permission table, which is what a reader would
    take as the model having one.

    **Scope corrected in Phase 3c-2 (D12: visible, not a silent rewrite).** This test used to scan
    every table row in the **whole document** for the word "platform", and §10's table of the four
    controls on the admin surface failed it - as would any future table that merely *describes*
    the flag. That was the test being wrong about its own subject: its docstring says "a permission
    table", and the permission tables are exactly the two **generated** regions, which is where a
    row for the flag would be a claim about the model rather than a description of a guard. The
    control it exists to enforce is unchanged and is now checked where it applies; the structural
    claim that `app/core/permissions.py` contains no such branch is a separate test
    (`test_the_matrix_has_no_platform_admin_escape_hatch`) and is the stronger of the two.
    """
    for name, scanned in (
        ("the permission matrix", generated_region),
        ("the note policy", note_region),
    ):
        rows = [
            line
            for line in scanned.splitlines()
            if line.strip().startswith("|") and "platform" in line.lower()
        ]
        assert rows == [], (
            f"{name} mentions platform admin, which the model has no concept of: {rows}"
        )


def test_the_renderer_leaves_the_document_unchanged_when_run_again(
    tmp_path: pathlib.Path, document: str
) -> None:
    """The renderer must be idempotent, asserted on a COPY.

    Idempotence matters because the workflow is "edit the matrix, run --write, commit": a
    renderer that moved whitespace on every run would put noise in every diff and train people to
    skim the one file that must not be skimmed.

    Run against a temporary copy rather than the real file. A test that rewrote a checked-in
    document would turn a drift failure into an invisible commit - which is exactly the reason
    `--write` is not part of the test suite.
    """
    copy = tmp_path / "SECURITY_ARCHITECTURE.md"
    copy.write_text(document, encoding="utf-8", newline="\n")

    from app.scripts.render_permissions import _replace_region

    def render_both(text: str) -> str:
        text = _replace_region(text, render(), BEGIN_MARKER, END_MARKER)
        return _replace_region(text, render_notes(), BEGIN_NOTE_MARKER, END_NOTE_MARKER)

    once = render_both(document)
    twice = render_both(once)
    assert once == twice
    assert re.search(r"\n\n\n", once) is None, "the renderer introduced a blank-line run"
