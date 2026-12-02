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

from app.core.permissions import Action, Role, authorize, may_assign
from app.scripts.render_permissions import (
    ALLOW,
    BEGIN_MARKER,
    DENY,
    DOCUMENT,
    END_MARKER,
    render,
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


def _parse_grid(region: str, heading: str) -> dict[tuple[str, str], bool]:
    """Parse one Markdown table under ``heading`` into {(row label, column label): allowed}.

    Written out rather than using a Markdown library, because the point is to read the document a
    *human* reads: if the table is malformed enough that this cannot parse it, a reader cannot
    trust it either, and a dependency that silently normalised a broken table would hide exactly
    that.

    Labels are un-backticked and the "may grant " prefix in the second table's headers is
    stripped, so both grids reduce to the same shape.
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
        return raw.replace("may grant", "").replace("`", "").strip()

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


def test_the_document_states_what_is_not_enforced(document: str) -> None:
    """The honesty section has to exist, with the items this phase deliberately left out.

    A security document that lists only what works is a marketing document. These four are the
    ones a reader would most reasonably assume are present - "exactly one owner" especially,
    because every other multi-tenant system they have used enforces it.
    """
    not_enforced = document.split("## 7. What is NOT enforced yet", 1)
    assert len(not_enforced) == 2, "the 'what is NOT enforced yet' section has been removed"
    section = not_enforced[1].split("\n## ", 1)[0]
    for expected in ("Owner invariants", "Demotion and removal", "Note-level", "Freshness"):
        assert expected in section, f"{expected!r} is no longer declared as unenforced"


def test_no_generated_table_claims_a_platform_admin_bypass(document: str) -> None:
    """Decision D2 restated as a property of the document.

    The prose discusses `is_platform_admin` on purpose - §1 explains why it is absent. What must
    never appear is a *row or column* for it in a permission table, which is what a reader would
    take as the model having one.
    """
    region_rows = [
        line
        for line in document.splitlines()
        if line.strip().startswith("|") and "platform" in line.lower()
    ]
    assert region_rows == [], (
        f"a permission table mentions platform admin, which the model has no concept of: "
        f"{region_rows}"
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

    once = _replace_region(document, render())
    twice = _replace_region(once, render())
    assert once == twice
    assert re.search(r"\n\n\n", once) is None, "the renderer introduced a blank-line run"
