"""The structural half of the freshness control: ``auth_time`` has exactly one writer.

The behavioural tests live in ``tests/integration/test_auth_freshness.py`` and prove that ten
rotations leave the value unchanged. They prove it about **today's** rotation path. This file
proves something a behavioural test cannot: that there is no *other* path - no helper, no
service, no "touch the session" convenience added next month - that writes ``auth_time`` at all.

Why that deserves a test of its own. The freshness gate is only as strong as the rule "this
value records a password verification and nothing else". Break the rule and the gate does not
fail loudly; it keeps answering 200, for exactly the attacker it was built to refuse. A
regression like that is invisible in a diff that looks like a feature ("remember the last time
this session was used"), and the integration tests would still pass unless the new write
happened to sit in the refresh path.

This is a source-level test, which has an obvious limitation worth naming: it reads the
application's own modules with ``ast``, so it cannot see a write performed through raw SQL, a
dynamic ``setattr``, or a migration. Raw SQL is already refused by Ruff's S608 and by this
project's rule against string-built SQL, and a migration is reviewed as DDL. What this catches
is the ordinary way the rule would be broken: somebody assigning the attribute, or passing the
keyword, in Python.
"""

from __future__ import annotations

import ast
import pathlib

APP = pathlib.Path(__file__).resolve().parents[2] / "app"

#: The one function allowed to write it, and the one module allowed to declare it.
WRITER = ("services/token_service.py", "start_session")
DECLARATION = "models/token.py"


def _modules() -> list[pathlib.Path]:
    return sorted(APP.rglob("*.py"))


def _enclosing_functions(tree: ast.Module) -> list[tuple[str, int, int]]:
    """Every function in the module as ``(name, first_line, last_line)``."""
    return [
        (node.name, node.lineno, node.end_lineno or node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ]


def _writes(path: pathlib.Path) -> list[tuple[str, int, str]]:
    """Every place this module *writes* ``auth_time``, as ``(relative path, line, kind)``.

    Two shapes count as a write, and between them they cover every way SQLAlchemy is used in
    this codebase:

    - a **keyword argument** named ``auth_time``: the model constructor
      (``RefreshTokenFamily(auth_time=...)``) and any ``update(...).values(auth_time=...)``;
    - an **attribute assignment** ``<anything>.auth_time = ...``, which is how an ORM instance
      already loaded in a session would be modified.

    The column *declaration* in the model is deliberately not a write: it is an annotated
    assignment at class level, and it is asserted separately below so that moving the column
    cannot go unnoticed either.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    relative = path.relative_to(APP).as_posix()
    found: list[tuple[str, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "auth_time":
            found.append((relative, node.value.lineno, "keyword"))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == "auth_time":
                    found.append((relative, target.lineno, "attribute"))
    return found


def test_auth_time_is_written_in_exactly_one_place() -> None:
    """One writer, named, in the one function that runs after a password verification.

    If this fails, read the new write site before changing the test: either it is a bug that
    would silently open the step-up gate, or the design has changed and
    ``docs/THREAT_MODEL.md`` needs the change recorded next to R7.
    """
    writes = [write for module in _modules() for write in _writes(module)]

    assert len(writes) == 1, f"auth_time must have exactly one writer, found: {writes}"
    relative, line, _kind = writes[0]
    assert relative == WRITER[0], f"auth_time written in {relative}, expected {WRITER[0]}"

    tree = ast.parse((APP / relative).read_text(encoding="utf-8"))
    containing = [
        name for name, start, end in _enclosing_functions(tree) if start <= line <= end
    ]
    assert WRITER[1] in containing, (
        f"auth_time is written at {relative}:{line}, inside {containing or 'module scope'}, "
        f"but only {WRITER[1]}() may write it - it is the only function that runs after a "
        "password has been verified."
    )


def test_no_update_statement_touches_the_family_row_s_auth_time() -> None:
    """A second, narrower check aimed at the statement a "refresh the session" change would use.

    ``update(RefreshTokenFamily).values(...)`` is how revocation is written, so the statement
    itself is legitimate and will keep appearing. What must never appear is ``auth_time`` among
    its values - a bulk UPDATE would bypass the ORM entirely and is the one write that could
    renew freshness for every session at once.
    """
    offenders: list[str] = []
    for module in _modules():
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            target = node.func
            if not (isinstance(target, ast.Attribute) and target.attr == "values"):
                continue
            source = ast.dump(node)
            if "RefreshTokenFamily" in source and "auth_time" in source:
                offenders.append(f"{module.relative_to(APP).as_posix()}:{node.lineno}")
    assert not offenders, f"these statements must not set auth_time: {offenders}"


def test_the_column_is_declared_exactly_once_and_in_the_model() -> None:
    """The anchor for the two tests above: they are about a column that must still exist here.

    Without this, deleting the column would make both checks above pass vacuously - zero writes
    is one way to satisfy "exactly one writer" only if nobody checks that there is anything to
    write to.
    """
    declarations = [
        (module.relative_to(APP).as_posix(), node.lineno)
        for module in _modules()
        for node in ast.walk(ast.parse(module.read_text(encoding="utf-8")))
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "auth_time"
    ]

    assert len(declarations) == 1, f"expected one auth_time column, found: {declarations}"
    assert declarations[0][0] == DECLARATION
