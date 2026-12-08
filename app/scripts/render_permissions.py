"""Render the permission matrix as the Markdown tables in `docs/SECURITY_ARCHITECTURE.md`.

    .venv\\Scripts\\python.exe -m app.scripts.render_permissions           # print
    .venv\\Scripts\\python.exe -m app.scripts.render_permissions --write   # update the document

Why this exists rather than a hand-maintained table
---------------------------------------------------
A security document that drifts from the code is **worse than no document**, because people act on
it: a reviewer answers "can an admin do this?" from the table, and if the table is six weeks stale
the answer is confidently wrong. The usual outcome of "remember to update the docs" is a table
that was right once.

So the tables are generated from `app/core/permissions.py`, and
`tests/unit/test_security_architecture_doc.py` parses them back out of the Markdown and asserts
they match. The test is the control; this script is the convenience that makes satisfying it a
one-liner instead of hand-editing a grid.

Writing a *document* from code is the right direction here, and the opposite direction - a
document the code reads - would be wrong. The matrix has to be a Python literal that a reviewer
can see being used, not a value parsed at start-up from a file that could be edited without a
code review.

Why a script under `app/scripts/` and not a test fixture
--------------------------------------------------------
Same place as `purge_tokens.py`: something an operator or a developer runs by hand. It imports
application code, writes no database and takes no credential, so it is safe to run anywhere. It is
deliberately **not** run automatically as part of the test suite - a suite that silently rewrote a
checked-in document would turn a drift failure into an invisible commit.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

from app.core.permissions import (
    ASSIGNABLE_ROLES,
    MANAGEABLE_ROLES,
    NOTE_PERMISSIONS,
    PERMISSIONS,
    ROLE_ORDER,
    Action,
    NoteAction,
    Role,
    Visibility,
    authorize,
    authorize_note,
    may_assign,
    may_manage,
)

#: The markers delimiting the generated region. Comments, so they render as nothing, and matched
#: exactly by the test - a document whose markers were removed must fail rather than quietly stop
#: being checked.
BEGIN_MARKER = "<!-- BEGIN GENERATED: permissions -->"
END_MARKER = "<!-- END GENERATED: permissions -->"

#: The second generated region: the object-level note policy (Phase 3b).
#:
#: A separate region rather than more rows in the first one, because the two tables answer
#: different questions and have different shapes - the workspace matrix is keyed by *(role,
#: action)* and the note policy by *(action, visibility)* resolved against a grant. Rendering them
#: into one grid would mean inventing a cell for "what may an owner do to a note?" with no
#: visibility named, which is the fiction the two-table split exists to avoid.
BEGIN_NOTE_MARKER = "<!-- BEGIN GENERATED: note-permissions -->"
END_NOTE_MARKER = "<!-- END GENERATED: note-permissions -->"

DOCUMENT = pathlib.Path("docs/SECURITY_ARCHITECTURE.md")

ALLOW = "✅"
DENY = "❌"


def _cell(allowed: bool) -> str:
    return ALLOW if allowed else DENY


def render() -> str:
    """The generated region's contents, between the markers (markers not included)."""
    roles = list(ROLE_ORDER)[::-1]  # owner first: most privileged column on the left

    lines: list[str] = ["### 2.1 Action → allowed roles", ""]
    lines.append("| Action | " + " | ".join(f"`{role.value}`" for role in roles) + " |")
    lines.append("|---|" + "|".join([":---:"] * len(roles)) + "|")
    for action in Action:
        cells = " | ".join(_cell(authorize(role, action)) for role in roles)
        lines.append(f"| `{action.value}` | {cells} |")

    lines += [
        "",
        "### 2.2 Role assignment: who may grant which role",
        "",
        'Read as *"a caller holding the row\'s role may grant the column\'s role"*.',
        "",
    ]
    lines.append(
        "| Actor's role | " + " | ".join(f"may grant `{role.value}`" for role in roles) + " |"
    )
    lines.append("|---|" + "|".join([":---:"] * len(roles)) + "|")
    for actor_role in roles:
        cells = " | ".join(_cell(may_assign(actor_role, target)) for target in roles)
        lines.append(f"| `{actor_role.value}` | {cells} |")

    lines += [
        "",
        "### 2.3 Member management: whose membership may be acted on",
        "",
        'Read as *"a caller holding the row\'s role may change or remove a member who currently '
        'holds the column\'s role"*.',
        "",
        "This table is about **somebody else's** membership. Leaving is `member:leave` in §2.1 "
        "and is not filtered through here, so the empty `admin` / `admin` cell does not trap an "
        "admin in a workspace they would rather leave.",
        "",
    ]
    lines.append(
        "| Actor's role | " + " | ".join(f"may act on `{role.value}`" for role in roles) + " |"
    )
    lines.append("|---|" + "|".join([":---:"] * len(roles)) + "|")
    for actor_role in roles:
        cells = " | ".join(_cell(may_manage(actor_role, target)) for target in roles)
        lines.append(f"| `{actor_role.value}` | {cells} |")

    return "\n".join(lines)


def render_notes() -> str:
    """The note-policy region's contents, between the note markers (markers not included).

    One row per ``(NoteAction, Visibility)`` pair, which is the policy's actual key - so the
    document cannot show a rule for an action without saying which visibility it applies to, and
    a reader cannot accidentally generalise one row to the other visibility. That is the same
    mistake the two-key table exists to prevent in the code.

    The ``author`` column is computed with ``is_author=True`` **and the weakest role**
    (``member``), so a tick there means "the author may, *by virtue of authorship alone*" rather
    than "the author may, because they happen to be an owner". Computing it with a privileged
    role would make the column unable to tell those apart - and that distinction is the whole
    content of five of these six rows.

    Every role column is computed with ``is_author=False``, because the only question a reader has
    about those columns is "can somebody **else** do this?".
    """
    roles = list(ROLE_ORDER)[::-1]  # owner first: most privileged column on the left

    lines: list[str] = [
        "| Action | Visibility | `author` | "
        + " | ".join(f"workspace `{role.value}`" for role in roles)
        + " |",
        "|---|---|" + "|".join([":---:"] * (len(roles) + 1)) + "|",
    ]
    for action in NoteAction:
        for visibility in Visibility:
            author_cell = _cell(
                authorize_note(action, visibility, is_author=True, role=Role.MEMBER)
            )
            role_cells = " | ".join(
                _cell(authorize_note(action, visibility, is_author=False, role=role))
                for role in roles
            )
            lines.append(
                f"| `{action.value}` | `{visibility.value}` | {author_cell} | {role_cells} |"
            )

    return "\n".join(lines)


def _replace_region(
    document: str, generated: str, begin_marker: str, end_marker: str
) -> str:
    """Swap one marked region's contents. Takes its markers, so both regions use one function.

    Parameterised rather than duplicated when the second region arrived: two copies of this would
    be two places that could disagree about whether the newline goes inside or outside the
    marker, and the byte-for-byte test would then fail for one region with no explanation.
    """
    begin = document.index(begin_marker)
    end = document.index(end_marker)
    return (
        document[: begin + len(begin_marker)] + "\n" + generated + "\n" + document[end:]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write",
        action="store_true",
        help=f"rewrite the generated region of {DOCUMENT} in place",
    )
    arguments = parser.parse_args(argv)

    generated = render()
    generated_notes = render_notes()
    if not arguments.write:
        # The tables contain U+2192 and the tick/cross glyphs, and a Windows console is often on
        # a legacy code page (cp1251 on this machine), where `print` raises UnicodeEncodeError
        # and the script fails at the last line having done all its work. Reconfigured rather
        # than stripped to ASCII, because the glyphs are what the document contains - the file is
        # UTF-8 and the terminal is the only thing that cannot cope.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(generated)
        print()
        print(generated_notes)
        return 0

    if not DOCUMENT.exists():
        print(f"{DOCUMENT} not found; run from the repository root", file=sys.stderr)
        return 1

    original = DOCUMENT.read_text(encoding="utf-8")
    updated = _replace_region(original, generated, BEGIN_MARKER, END_MARKER)
    updated = _replace_region(updated, generated_notes, BEGIN_NOTE_MARKER, END_NOTE_MARKER)
    if updated == original:
        print(f"{DOCUMENT} is already up to date")
        return 0
    DOCUMENT.write_text(updated, encoding="utf-8", newline="\n")
    print(
        f"{DOCUMENT} updated ({len(PERMISSIONS)} actions, {len(ASSIGNABLE_ROLES)} assignment "
        f"rows, {len(MANAGEABLE_ROLES)} management rows, {len(NOTE_PERMISSIONS)} note cells)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
