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
    PERMISSIONS,
    ROLE_ORDER,
    Action,
    authorize,
    may_assign,
)

#: The markers delimiting the generated region. Comments, so they render as nothing, and matched
#: exactly by the test - a document whose markers were removed must fail rather than quietly stop
#: being checked.
BEGIN_MARKER = "<!-- BEGIN GENERATED: permissions -->"
END_MARKER = "<!-- END GENERATED: permissions -->"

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

    return "\n".join(lines)


def _replace_region(document: str, generated: str) -> str:
    begin = document.index(BEGIN_MARKER)
    end = document.index(END_MARKER)
    return (
        document[: begin + len(BEGIN_MARKER)] + "\n" + generated + "\n" + document[end:]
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
    if not arguments.write:
        # The tables contain U+2192 and the tick/cross glyphs, and a Windows console is often on
        # a legacy code page (cp1251 on this machine), where `print` raises UnicodeEncodeError
        # and the script fails at the last line having done all its work. Reconfigured rather
        # than stripped to ASCII, because the glyphs are what the document contains - the file is
        # UTF-8 and the terminal is the only thing that cannot cope.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(generated)
        return 0

    if not DOCUMENT.exists():
        print(f"{DOCUMENT} not found; run from the repository root", file=sys.stderr)
        return 1

    original = DOCUMENT.read_text(encoding="utf-8")
    updated = _replace_region(original, generated)
    if updated == original:
        print(f"{DOCUMENT} is already up to date")
        return 0
    DOCUMENT.write_text(updated, encoding="utf-8", newline="\n")
    print(f"{DOCUMENT} updated ({len(PERMISSIONS)} actions, {len(ASSIGNABLE_ROLES)} roles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
