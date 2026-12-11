"""Render the application's OpenAPI document to `docs/openapi.json`.

    .venv\\Scripts\\python.exe -m app.scripts.render_openapi           # print to stdout
    .venv\\Scripts\\python.exe -m app.scripts.render_openapi --write   # update the file

Why a committed snapshot at all
-------------------------------
The Phase 6b CLI's module A reads an OpenAPI document **from disk** and never fetches one: a
fetch would be a request, and a request in that tool needs a resolved target, a budget and a rate
cap. So the tool needs a file, and the file has to come from somewhere a reviewer can trust.

A committed snapshot also lets a reader answer "what does this API expose?" without running it,
which is the question every other document in `docs/` dances around by describing endpoints in
prose.

Why it is checked rather than merely written
--------------------------------------------
**A committed snapshot that nothing compares is strictly worse than no snapshot.** It reads as the
current shape of the API, it is the thing somebody opens, and it is wrong the moment a route
changes. That is exactly the failure Phase 5 found in `docs/OWASP_MAPPING.md`, where the evidence
table cited a test that had not existed since Phase 4b and nothing had gone red - because a
document is not executed.

So `tests/unit/test_openapi_snapshot.py` regenerates the document from the application and
asserts the committed bytes match. Adding a route without re-running this script is a red test,
not a stale file nobody noticed.

This script is deliberately **not** run by the test suite. A suite that silently rewrote a
checked-in document would turn a drift failure into an invisible commit - the same reasoning as
`render_permissions.py`, and the same place on disk for the same reason: something a developer
runs by hand. It imports application code, touches no database and takes no credential.

Why the bytes are stabilised
----------------------------
`sort_keys=True`, `indent=2`, one trailing newline, and `ensure_ascii=False`. A snapshot whose
diff churns on dictionary ordering is a snapshot people stop reading, and a byte comparison is
only a useful control if the bytes are a function of the API rather than of the Python that
happened to build them.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from app.core.config import Settings
from app.main import create_app

SNAPSHOT = pathlib.Path("docs/openapi.json")


def build_document() -> dict[str, Any]:
    """The document, built from a `Settings` that needs no `.env` and no database.

    A fixed `SECRET_KEY` is supplied because `Settings` refuses to build without one (it signs
    access tokens), and a *fixed* one rather than a random one because this function is called by
    the currency test as well as by the script: a random value would be fine here and would make
    the test's two builds differ if the key ever reached the schema. It does not reach the schema,
    and the test asserts that by comparing against the committed file - but the cheap guarantee is
    better than the argument.

    The value authorises nothing: no process ever signs a token with it, and it is not a secret.
    """
    settings = Settings(
        SECRET_KEY="render-openapi-not-a-live-key-and-signs-nothing",  # noqa: S106
        ENVIRONMENT="development",
    )
    return create_app(settings).openapi()


def render() -> str:
    return json.dumps(build_document(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="render_openapi",
        description=(
            "Render the application's OpenAPI document. With --write, update "
            f"{SNAPSHOT.as_posix()}, which tests/unit/test_openapi_snapshot.py asserts is current."
        ),
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help=f"write {SNAPSHOT.as_posix()} instead of printing to stdout",
    )
    args = parser.parse_args(argv)

    rendered = render()
    if not args.write:
        sys.stdout.write(rendered)
        return 0

    # BYTES, not text. `read_text` opens in universal-newlines mode and turns `\r\n` into `\n`,
    # so comparing text makes this script blind to exactly the difference the currency test
    # rejects: a CRLF copy of the right content read back as identical, reported "already
    # current", and left on disk with a red test and no way to fix it but to delete the file.
    # That happened once, which is why the comparison is spelled out rather than tidy.
    expected = rendered.encode("utf-8")
    previous = SNAPSHOT.read_bytes() if SNAPSHOT.exists() else None
    if previous == expected:
        sys.stdout.write(f"{SNAPSHOT.as_posix()} is already current; nothing written\n")
        return 0
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT.write_bytes(expected)
    verb = "created" if previous is None else "updated"
    # Bytes, not `len(rendered)`. With ensure_ascii=False a non-ASCII character in a docstring
    # is several bytes, so the character count and the file size differ - and this line's whole
    # job is to say what landed on disk. The first version printed 100185 for a 100189-byte file.
    sys.stdout.write(f"{verb} {SNAPSHOT.as_posix()} ({len(expected)} bytes)\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
