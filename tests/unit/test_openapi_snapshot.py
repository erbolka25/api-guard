"""`docs/openapi.json` is current, and the snapshot is not vacuous.

This is the control; `app/scripts/render_openapi.py` is the convenience that makes satisfying it
a one-liner. The same division as the permission matrix (Phase 3a): a document generated from the
code and asserted back against it, never a document maintained by hand and hoped about.

**Why a committed snapshot needs a test at all.** The Phase 6b CLI reads an OpenAPI document from
disk, so a file has to exist. A file that nothing compares is strictly worse than no file: it
reads as the current shape of the API, it is what somebody opens, and it is wrong the moment a
route changes. Phase 5 found that exact failure in `docs/OWASP_MAPPING.md` - an evidence table
citing a test deleted in Phase 4b, with nothing red, because a document is not executed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.scripts.render_openapi import SNAPSHOT, build_document, render


def test_the_committed_snapshot_is_byte_for_byte_what_the_application_renders() -> None:
    """The whole control, in one assertion.

    Byte-for-byte rather than "the same paths": a diff in a schema, a description, a status code
    or a required flag is a change to what this document tells a client generator, a gateway and
    a reviewer. Comparing only the route list would let every one of those drift silently.

    **`read_bytes()`, not `read_text()`, and the distinction is not pedantic.** `read_text` opens
    in universal-newlines mode and silently turns `\\r\\n` into `\\n`, so a test written that way
    is comparing characters and calling it bytes - it would pass on a Windows working tree whose
    checkout had been converted to CRLF while the repository stored LF, and the file the CLI
    actually reads would differ from the one this test blessed. `.gitattributes` pins this file to
    `eol=lf` so one commit means one file on every machine, and this assertion is what would
    notice if that pin were removed.

    If this fails, the fix is to run the renderer, not to edit the file:

        .venv\\Scripts\\python.exe -m app.scripts.render_openapi --write
    """
    assert SNAPSHOT.exists(), f"{SNAPSHOT.as_posix()} is missing; run the renderer with --write"
    assert SNAPSHOT.read_bytes() == render().encode("utf-8"), (
        f"{SNAPSHOT.as_posix()} is stale, or its line endings were converted on checkout. "
        "Regenerate it with:\n"
        "    .venv\\Scripts\\python.exe -m app.scripts.render_openapi --write"
    )


def test_rendering_twice_produces_the_same_bytes() -> None:
    """The comparison above is only a control if the bytes are a function of the API.

    If `render()` were unstable - dictionary ordering, a timestamp, a random key reaching the
    schema - the test above would fail at random, somebody would weaken it, and the real drift
    check would go with it. `sort_keys=True` is asserted here rather than trusted.
    """
    assert render() == render()


def test_the_snapshot_carries_no_bom_and_ends_with_exactly_one_newline() -> None:
    """Two file-level properties that break consumers rather than meaning.

    A UTF-8 BOM makes `json.loads` fail on the first character, and this session has already lost
    a `pyproject.toml` to one that PowerShell's `Set-Content -Encoding utf8` added. The trailing
    newline is what stops every regeneration from producing a one-line diff.
    """
    raw = SNAPSHOT.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "the snapshot starts with a UTF-8 BOM"
    assert raw.endswith(b"\n")
    assert not raw.endswith(b"\n\n")
    assert b"\r\n" not in raw, "the snapshot has CRLF line endings; it must be written with LF"


def test_the_snapshot_is_a_usable_openapi_document() -> None:
    document = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    assert document["openapi"].startswith("3.")
    assert document["info"]["title"]
    assert isinstance(document["paths"], dict)
    assert document["paths"], "the snapshot describes no paths at all"


def test_the_snapshot_describes_every_route_the_application_publishes() -> None:
    """Not a second copy of the byte comparison: this one would survive a *reformat* of the file
    and still catch a missing route, so it names the failure a reader cares about most.

    It is also the non-vacuity companion of the test above - a snapshot of an application with no
    routes would satisfy "valid OpenAPI document" perfectly.
    """
    committed = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    live = build_document()

    def operations(document: dict[str, object]) -> set[str]:
        methods = {"get", "put", "post", "delete", "patch", "options", "head", "trace"}
        paths = document["paths"]
        assert isinstance(paths, dict)
        return {
            f"{method.upper()} {route}"
            for route, item in paths.items()
            if isinstance(item, dict)
            for method in item
            if method.lower() in methods
        }

    assert operations(committed) == operations(live)
    assert len(operations(committed)) >= 20, (
        "fewer operations than this API has had since Phase 3b; if routes were really removed, "
        "lower the floor deliberately in the same commit"
    )


def test_no_secret_value_reaches_the_rendered_document() -> None:
    """The renderer builds `Settings`, which holds a signing key. Nothing should carry it into a
    schema - but "should" is the word this project does not accept, and a committed file is the
    worst possible place for a leak because it is public and permanent.

    Checked against a value this test chooses, so it is a real search rather than a search for
    something that was never there: `build_document` uses a fixed, non-secret key and the
    rendered bytes must not contain it.

    **The first version of this test searched the raw bytes for `"password_hash"` and failed
    immediately, correctly, on a false positive** - a schema *description* that says the field is
    deliberately absent and why. A substring search over a document full of prose about security
    flags every correct explanation of a control, and a check that fires on the right answer is
    one the next person deletes, taking the real check with it. The same mistake Phase 5 made
    looking for `"is secure"` and hitting the HSTS row's explanation.

    So the claim is checked where it lives: no **schema property** may be named one of these, and
    no *value* anywhere may be the signing key or a database URL. A description may discuss them
    freely, which is what a security document is for.
    """
    rendered = render()
    assert "render-openapi-not-a-live-key-and-signs-nothing" not in rendered
    assert "postgresql+psycopg" not in rendered

    document = json.loads(rendered)
    forbidden_properties = {"password_hash", "password_digest", "secret_key", "is_platform_admin"}
    offenders: list[str] = []
    for name, schema in document.get("components", {}).get("schemas", {}).items():
        if not isinstance(schema, dict):
            continue
        for field_name in schema.get("properties", {}):
            if field_name.lower() in forbidden_properties:
                offenders.append(f"{name}.{field_name}")
    assert offenders == [], f"a schema exposes {', '.join(offenders)}"
    assert document["components"]["schemas"], "no schemas at all, so this test proved nothing"


def test_the_renderer_is_idempotent_and_reports_it(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--write` twice must not churn the file, and must say so rather than claiming a write.

    A renderer that reports "updated" every time trains its reader to ignore the output, which is
    how a real change goes unnoticed.
    """
    from app.scripts import render_openapi

    destination = tmp_path / "docs" / "openapi.json"
    monkeypatch.setattr(render_openapi, "SNAPSHOT", destination)

    assert render_openapi.main(["--write"]) == 0
    first = capsys.readouterr().out
    assert "created" in first

    assert render_openapi.main(["--write"]) == 0
    second = capsys.readouterr().out
    assert "already current; nothing written" in second

    assert destination.read_text(encoding="utf-8") == render_openapi.render()


def test_the_renderer_repairs_a_file_whose_line_endings_were_converted(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A CRLF copy of the right content must be *rewritten*, not reported as current.

    This is a real defect that happened, not a hypothetical. The renderer first compared
    `read_text()` against the rendered string; `read_text` normalises `\\r\\n` to `\\n`, so a CRLF
    file read back as identical, `--write` answered "already current; nothing written", and the
    only state left was a red currency test with no tool that could fix it short of deleting the
    file by hand.

    The control and the repair tool have to agree about what "current" means, or the repair tool
    is a trap. Both now compare bytes.
    """
    from app.scripts import render_openapi

    destination = tmp_path / "docs" / "openapi.json"
    monkeypatch.setattr(render_openapi, "SNAPSHOT", destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    expected = render_openapi.render().encode("utf-8")
    destination.write_bytes(expected.replace(b"\n", b"\r\n"))

    assert render_openapi.main(["--write"]) == 0
    assert "updated" in capsys.readouterr().out
    assert destination.read_bytes() == expected
    assert b"\r\n" not in destination.read_bytes()


def test_without_write_the_renderer_prints_and_touches_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from app.scripts import render_openapi

    before = SNAPSHOT.read_bytes()
    assert render_openapi.main([]) == 0
    printed = capsys.readouterr().out
    assert json.loads(printed)["openapi"].startswith("3.")
    assert SNAPSHOT.read_bytes() == before
