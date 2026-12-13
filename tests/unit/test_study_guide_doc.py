"""`docs/STUDY_GUIDE.md` cannot cite code that does not exist.

A study guide's entire value is that its pointers are real. A guide that names
`app/core/security.py:build_password_hasher` after somebody renamed that function is worse than
no guide: it teaches a reader to distrust the document, and it is indistinguishable - to anybody
reading it later - from a document that was never true. This project has already been bitten
once, in Phase 5, when `docs/OWASP_MAPPING.md` was found citing a test that had not existed since
Phase 4b.

So every `path/to/file.py:name` in the guide is resolved against the tree, and every bare file or
directory path it names is required to exist. What these tests do **not** check is whether the
prose beside a reference is still accurate - no test can - which is why the guide is written to
explain *why* a control exists rather than to restate what the code does.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "STUDY_GUIDE.md"

#: `app/core/security.py:hash_password` inside backticks.
_QUALIFIED = re.compile(r"`([A-Za-z_0-9/]+\.py):([A-Za-z_][A-Za-z_0-9]*)`")

#: A bare path in backticks: `app/core/body_limit.py`, `lab/vulnerable_app/`, `app/schemas/`.
_PATH = re.compile(r"`([A-Za-z_0-9][A-Za-z_0-9/]*(?:\.py|\.md|\.json|\.yml|/))`")

#: Definitions a reference may point at.
_DEFINITION = "^(?:async def|def|class) {name}\\b"


def _guide() -> str:
    return GUIDE.read_text(encoding="utf-8")


def _qualified_references() -> list[tuple[str, str]]:
    return sorted(set(_QUALIFIED.findall(_guide())))


def test_the_guide_cites_a_substantial_number_of_references() -> None:
    """A guard on the guard: if the regex stops matching, every other test here goes vacuous.

    The guide is specified as 20-30 entries each naming a `file:function`, so a collapse to a
    handful means the document or this parser changed shape, and "all references resolve" would
    then be true of almost nothing.
    """
    references = _qualified_references()
    assert len(references) >= 25, (
        f"only {len(references)} file:function references parsed from docs/STUDY_GUIDE.md. "
        "Either the document shrank or _QUALIFIED no longer matches how it writes them - and "
        "every other test in this file would then be checking almost nothing."
    )


def test_the_guide_has_between_twenty_and_thirty_entries() -> None:
    """The Phase 8 DoD says 20-30 entries. Asserted rather than counted by hand."""
    entries = re.findall(r"^### \d+\. ", _guide(), re.M)
    assert 20 <= len(entries) <= 30, (
        f"docs/STUDY_GUIDE.md has {len(entries)} numbered entries; the definition of done asks "
        "for 20-30"
    )


def test_the_entries_are_numbered_consecutively_from_one() -> None:
    """A duplicated or skipped number breaks the cross-references in the closing section."""
    numbers = [int(n) for n in re.findall(r"^### (\d+)\. ", _guide(), re.M)]
    assert numbers == list(range(1, len(numbers) + 1)), (
        f"docs/STUDY_GUIDE.md entry numbers are not 1..n consecutively: {numbers}"
    )


@pytest.mark.parametrize("reference", _qualified_references(), ids=lambda r: f"{r[0]}:{r[1]}")
def test_every_cited_function_exists(reference: tuple[str, str]) -> None:
    """Each `file.py:name` resolves to a real definition in that file.

    Parametrised so a stale reference is reported as its own failure, naming the file and the
    symbol, rather than as one failure about a list.
    """
    relative, name = reference
    path = ROOT / relative
    assert path.is_file(), f"docs/STUDY_GUIDE.md cites {relative}, which does not exist"
    source = path.read_text(encoding="utf-8")
    assert re.search(_DEFINITION.format(name=re.escape(name)), source, re.M), (
        f"docs/STUDY_GUIDE.md cites {relative}:{name}, but {relative} defines no `def`, "
        f"`async def` or `class` with that name. It was probably renamed."
    )


def test_every_bare_path_the_guide_names_exists() -> None:
    """Directories and documents too, not only functions.

    `lab/vulnerable_app/`, `app/schemas/` and `docs/FINDINGS.md` are load-bearing pointers; a
    moved directory should fail here rather than in a reader's editor.
    """
    missing = sorted(
        {
            candidate
            for candidate in _PATH.findall(_guide())
            if not (ROOT / candidate).exists()
        }
    )
    assert not missing, f"docs/STUDY_GUIDE.md names paths that do not exist: {missing}"


def test_the_guide_links_to_the_findings_document() -> None:
    """The one editorial property worth enforcing.

    A study guide that lists only what works teaches the wrong lesson, and this project's most
    useful document is the one saying what is missing. The link is asserted so a future tidy-up
    cannot quietly remove the uncomfortable half.
    """
    text = _guide()
    assert "FINDINGS.md" in text, (
        "docs/STUDY_GUIDE.md must link to docs/FINDINGS.md: a guide to the controls that exist, "
        "with no pointer to the ones that do not, is the misleading half of the picture"
    )
    assert re.search(r"not met|never built|Level 1", text), (
        "docs/STUDY_GUIDE.md must state that the ASVS review did not pass, somewhere in its own "
        "words, rather than leaving a reader to find out from another document"
    )
