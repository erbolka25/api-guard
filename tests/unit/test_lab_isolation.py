"""The lab shares **nothing** with the reference API, enforced by reading its own source.

**The defect that produced this test.** The first lab called `app.main.create_app()` and weakened
three things in it. That made it depend on `app.core.config.Settings`, which reads `.env` - so the
lab's own documented run command pointed a knowingly vulnerable application at `DATABASE_URL`,
the **development** database. Measured rather than theorised: the command printed in
`lab/vulnerable_app/README.md` resolved to the database named `apiguard`.

The first fix attempted was a better instruction - one more line in the command, setting
`DATABASE_URL` to the test database. That is a fix only for as long as everybody copies the whole
command, and the person you are protecting against is the one who copies three lines out of four.
The owner's call on 2026-12-11 was to fix it **by construction**: the lab gets no database, no
`Settings`, no `.env` and no import from `app` at all, so there is no configuration for it to
reach the wrong instance of.

An instruction cannot be tested; an import can. This module parses every file under `lab/` and
fails if any of them so much as names the application's configuration - which is the same shape
as the route-isolation tests in `tests/unit/`, and for the same reason: a property that is only
true because somebody remembered it is a property with no owner.

**What this does NOT assert.** That the lab is harmless. It is deliberately vulnerable, and three
of its behaviours are bugs on purpose. This asserts only that it cannot reach the real
application's code, configuration or database - see accepted risk R17 for what remains.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

LAB_ROOT = Path(__file__).resolve().parents[2] / "lab"

#: Import roots the lab may not use. `app` is the reference application; the two drivers are
#: there because "no database" has to mean no way to open one, not merely no URL to open.
FORBIDDEN_IMPORT_ROOTS = frozenset({"app", "sqlalchemy", "psycopg", "alembic"})

#: Identifiers and literals that would mean the lab had found its way back to real configuration.
#: `Settings` is the application's config class; the two URLs are the names in `.env`.
FORBIDDEN_NAMES = frozenset({"Settings", "get_db", "SessionLocal"})
FORBIDDEN_LITERAL_FRAGMENTS = ("DATABASE_URL", ".env", "postgresql")


def lab_sources() -> list[Path]:
    return sorted(path for path in LAB_ROOT.rglob("*.py") if "__pycache__" not in path.parts)


def _docstring_nodes(tree: ast.AST) -> set[ast.Constant]:
    """Every string node that is a module, class or function docstring."""
    nodes: set[ast.Constant] = set()
    for node in ast.walk(tree):
        if not isinstance(
            node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
        ):
            continue
        body = getattr(node, "body", [])
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            nodes.add(body[0].value)
    return nodes


def offences(source: str) -> list[str]:
    """Every forbidden import, name or literal in one module's source.

    Returns strings rather than raising, so the same function can be pointed at a deliberately
    bad module in the non-vacuity test below. A checker that can only fail on real input is a
    checker nobody has tested - which is the argument the whole lab exists to make.
    """
    found: list[str] = []
    tree = ast.parse(source)
    prose = _docstring_nodes(tree)
    for node in ast.walk(tree):
        if node in prose:
            # A docstring that *explains* why the lab has no `DATABASE_URL` is not a lab with
            # one. The check reads code; the header of `main.py` is where the reasoning lives and
            # it names what it refuses to use, which is the opposite of a violation.
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_IMPORT_ROOTS:
                    found.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            # `node.level > 0` is a relative import, which can only reach inside `lab/`.
            if node.level == 0 and node.module:
                root = node.module.split(".")[0]
                if root in FORBIDDEN_IMPORT_ROOTS:
                    found.append(f"from {node.module} import ...")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            found.append(f"name {node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_NAMES:
            found.append(f"attribute .{node.attr}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for fragment in FORBIDDEN_LITERAL_FRAGMENTS:
                if fragment in node.value:
                    found.append(f"literal containing {fragment!r}")
    return found


def test_the_lab_inspects_more_than_nothing() -> None:
    """The guard against a path typo making every test below vacuously true."""
    sources = lab_sources()
    names = {path.name for path in sources}
    assert len(sources) >= 4, sources
    assert {"main.py", "__main__.py", "__init__.py"} <= names, names


@pytest.mark.parametrize("path", lab_sources(), ids=lambda path: path.name)
def test_no_module_under_lab_imports_the_application_or_a_database_driver(path: Path) -> None:
    """One parametrised case per file, so a failure names the file rather than the directory."""
    found = offences(path.read_text(encoding="utf-8"))
    assert found == [], (
        f"{path.relative_to(LAB_ROOT.parent).as_posix()} reaches back into the real application "
        f"or its configuration: {found}. The lab is stand-alone by construction - see "
        "lab/vulnerable_app/main.py's header and accepted risk R17."
    )


def test_this_check_would_catch_a_lab_that_reached_back(tmp_path: Path) -> None:
    """Non-vacuity, one offence at a time, because a checker that cannot fail proves nothing.

    Each line below is the real shape of the regression this test exists for: the previous lab
    did the first two, and the third is how the `.env` read came back in through a URL literal.
    """
    cases = {
        "from app.main import create_app\n": "from app.main import ...",
        "import sqlalchemy\n": "import sqlalchemy",
        "settings = Settings()\n": "name Settings",
        'URL = "postgresql+psycopg://x"\n': "literal containing 'postgresql'",
        'KEY = "DATABASE_URL"\n': "literal containing 'DATABASE_URL'",
    }
    for source, expected in cases.items():
        assert expected in offences(source), source

    # And a module that does none of it is clean, so the check is not simply always-fail.
    assert offences("import json\nimport uuid\nX = 1\n") == []
