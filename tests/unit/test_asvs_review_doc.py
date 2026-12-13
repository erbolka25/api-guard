"""`docs/ASVS_REVIEW.md` cannot drift from its scope, its own counts, or the test suite.

WHY THIS FILE EXISTS
--------------------
A requirement-by-requirement review is a document whose whole value is that its rows correspond
to something real. Three ways it can quietly stop doing that, and one guard each:

1. **An invented or dropped requirement id.** The scope is `docs/asvs_scope.json`, extracted from
   the standard's own machine-readable export (provenance in the document's header). The row set
   is asserted **equal** to it in both directions, so neither a requirement nobody reviewed nor a
   `V6.2.13` that does not exist can survive.
2. **Counts that no longer describe the rows.** The "Counts" block is **generated** from the rows
   and asserted byte-for-byte, the same arrangement `docs/SECURITY_ARCHITECTURE.md` §2 and
   `docs/report.schema.json` already use. Editing a status without regenerating is a red test.
3. **A citation to a test that does not exist.** This is not hypothetical: in Phase 5
   `docs/OWASP_MAPPING.md` was found citing `test_the_three_failure_responses_are_byte_identical`,
   which had not existed since Phase 4b, and the fix was a committed test. The same guard is
   applied here, to a document that cites far more test names.

To regenerate the counts block after changing any row:

    .venv\\Scripts\\python.exe tests\\unit\\test_asvs_review_doc.py --write

The generator lives in this file rather than in `scripts/` on purpose: the thing being generated
is derived from the document's own rows, so generator and checker *should* be the same code. Two
copies of this arithmetic would be two things that can disagree.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REVIEW = ROOT / "docs" / "ASVS_REVIEW.md"
SCOPE = ROOT / "docs" / "asvs_scope.json"
TESTS = ROOT / "tests"

#: The five statuses the document's own vocabulary table defines. Asserted as a closed set: a
#: sixth status invented in a hurry ("Mostly met") is exactly the drift this document must not
#: have, because it is how a gap becomes a pass.
STATUSES = ("Met", "Partial", "Not met", "N/A", "Deployment")

#: Level 2 requirements in these chapters are BEYOND the project's stated target and must be
#: marked with a dagger in the table. The rule is duplicated from the document's own prose on
#: purpose - if the two disagree, one of them is wrong and this test says so.
BEYOND_TARGET_L2_CHAPTERS = ("V7", "V13", "V16")

COUNTS_BEGIN = "<!-- COUNTS:BEGIN - generated; see tests/unit/test_asvs_review_doc.py -->"
COUNTS_END = "<!-- COUNTS:END -->"

#: `| V6.2.2 | 1 | **Not met** | evidence... |` with an optional dagger after the id.
_ROW = re.compile(
    r"^\|\s*(?P<req>V\d+\.\d+\.\d+)\s*(?P<dagger>†)?\s*\|"
    r"\s*(?P<level>[12])\s*\|"
    r"\s*\*\*(?P<status>[^*]+)\*\*\s*\|"
    r"(?P<evidence>.*)\|\s*$"
)


def _rows() -> list[dict[str, object]]:
    """Every requirement row in the review, in document order."""
    rows: list[dict[str, object]] = []
    for number, line in enumerate(REVIEW.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.startswith("| V"):
            continue
        match = _ROW.match(line)
        assert match is not None, f"ASVS_REVIEW.md:{number}: malformed requirement row: {line!r}"
        rows.append(
            {
                "req_id": match["req"],
                "level": int(match["level"]),
                "status": match["status"].strip(),
                "beyond_target": match["dagger"] is not None,
                "evidence": match["evidence"],
                "line": number,
            }
        )
    assert rows, "ASVS_REVIEW.md: no requirement rows parsed at all"
    return rows


def _scope() -> list[dict[str, object]]:
    return json.loads(SCOPE.read_text(encoding="utf-8"))["requirements"]


def render_counts(rows: list[dict[str, object]]) -> str:
    """The Counts block, derived from the rows. The single source of these numbers."""
    total = len(rows)
    by_status = {s: sum(1 for r in rows if r["status"] == s) for s in STATUSES}
    l1 = [r for r in rows if r["level"] == 1]
    beyond = [r for r in rows if r["beyond_target"]]
    not_met_l1 = sorted(r["req_id"] for r in l1 if r["status"] == "Not met")

    lines = [
        COUNTS_BEGIN,
        "",
        f"**{total} requirements reviewed** "
        f"({len(l1)} at Level 1, {total - len(l1)} at Level 2; "
        f"{total - len(beyond)} within the project's stated target, {len(beyond)} beyond it).",
        "",
        "| Status | Count | Share |",
        "|---|---|---|",
    ]
    for status in STATUSES:
        count = by_status[status]
        lines.append(f"| {status} | {count} | {round(100 * count / total)}% |")
    lines += [
        f"| **Total** | **{total}** | |",
        "",
        f"**Level 1 requirements not met: {len(not_met_l1)}** "
        + (f"({', '.join(not_met_l1)}).".replace("(", "— ").replace(")", "")
           if not_met_l1 else "— none.")
        + " The project aims at Level 1 across the"
        " board, so this number is the one that matters most, and it is not zero.",
        "",
        COUNTS_END,
    ]
    return "\n".join(lines)


def _counts_block(text: str) -> str:
    start = text.index(COUNTS_BEGIN)
    end = text.index(COUNTS_END) + len(COUNTS_END)
    return text[start:end]


# --------------------------------------------------------------------------- the scope


def test_the_reviewed_requirements_are_exactly_the_requirements_in_scope() -> None:
    """Equality in both directions, which is the only form that catches both mistakes.

    A subset check would pass a review that silently dropped 40 rows; a superset check would pass
    one that invented a requirement id. Only equality catches both, and the two directions are
    reported separately because they mean different things.
    """
    reviewed = {r["req_id"] for r in _rows()}
    in_scope = {r["req_id"] for r in _scope()}

    missing = sorted(in_scope - reviewed)
    invented = sorted(reviewed - in_scope)
    assert not missing, (
        f"{len(missing)} requirement(s) are in docs/asvs_scope.json but have no row in "
        f"docs/ASVS_REVIEW.md, so the review is silently incomplete: {missing}"
    )
    assert not invented, (
        f"{len(invented)} row(s) in docs/ASVS_REVIEW.md cite a requirement id that is NOT in "
        f"docs/asvs_scope.json. Either the id is wrong or the scope file is stale: {invented}"
    )


def test_no_requirement_is_reviewed_twice() -> None:
    """One row per requirement, so a status cannot be stated twice and differently."""
    seen = [r["req_id"] for r in _rows()]
    duplicates = sorted({r for r in seen if seen.count(r) > 1})
    assert not duplicates, f"docs/ASVS_REVIEW.md reviews these requirements twice: {duplicates}"


def test_every_row_states_the_level_the_standard_gives_it() -> None:
    """A row claiming L1 for an L2 requirement would misreport how much of the target is met."""
    levels = {r["req_id"]: r["level"] for r in _scope()}
    wrong = [
        f"{r['req_id']} says L{r['level']}, the standard says L{levels[r['req_id']]}"
        for r in _rows()
        if levels.get(r["req_id"]) not in (None, r["level"])
    ]
    assert not wrong, "docs/ASVS_REVIEW.md misstates a requirement's level: " + "; ".join(wrong)


# --------------------------------------------------------------------------- the statuses


def test_every_status_is_from_the_documents_own_vocabulary() -> None:
    """A closed set. A sixth status is how a gap quietly becomes a pass."""
    unknown = sorted({str(r["status"]) for r in _rows() if r["status"] not in STATUSES})
    assert not unknown, (
        f"docs/ASVS_REVIEW.md uses status(es) outside its own vocabulary table: {unknown}. "
        f"Permitted: {list(STATUSES)}"
    )


def test_every_row_carries_evidence() -> None:
    """No bare verdicts. A status with nothing beside it is an assertion, not a review."""
    thin = [
        f"{r['req_id']} (line {r['line']}, {len(str(r['evidence']).strip())} chars)"
        for r in _rows()
        if len(str(r["evidence"]).strip()) < 40
    ]
    assert not thin, (
        "these rows state a status with little or no evidence, which is the one thing this "
        "document must never do: " + "; ".join(thin)
    )


def test_the_dagger_marks_exactly_the_rows_beyond_the_stated_target() -> None:
    """The † is load-bearing: it keeps a `Not met` beyond scope from reading as a broken promise."""
    chapter_of = {r["req_id"]: r["chapter_id"] for r in _scope()}
    wrong: list[str] = []
    for row in _rows():
        expected = row["level"] == 2 and chapter_of[row["req_id"]] in BEYOND_TARGET_L2_CHAPTERS
        if bool(row["beyond_target"]) != expected:
            wrong.append(
                f"{row['req_id']} (line {row['line']}): dagger={row['beyond_target']}, "
                f"expected {expected}"
            )
    assert not wrong, "docs/ASVS_REVIEW.md marks the wrong rows as beyond target: " + "; ".join(
        wrong
    )


# --------------------------------------------------------------------------- the counts


def test_the_counts_block_is_what_the_rows_produce() -> None:
    """Byte-for-byte, so editing a status without regenerating is a red test.

    Regenerate with:
        .venv\\Scripts\\python.exe tests\\unit\\test_asvs_review_doc.py --write
    """
    committed = _counts_block(REVIEW.read_text(encoding="utf-8"))
    expected = render_counts(_rows())
    assert committed == expected, (
        "the Counts block in docs/ASVS_REVIEW.md is not what its rows produce. Regenerate it:\n"
        "  .venv\\Scripts\\python.exe tests\\unit\\test_asvs_review_doc.py --write"
    )


# --------------------------------------------------------------------------- the citations


def _defined_test_names() -> tuple[set[str], set[str]]:
    """Every `def test_...` in the suite, and every test module's name.

    One function rather than two copies, because the guard below and its non-vacuity probe must
    agree on what "exists" means; two copies of this walk would be two things that can disagree.
    """
    functions: set[str] = set()
    modules: set[str] = set()
    pattern = re.compile(r"^def (test_[a-z0-9_]+)", re.M)
    for path in TESTS.rglob("test_*.py"):
        modules.add(path.stem)
        functions.update(pattern.findall(path.read_text(encoding="utf-8")))
    return functions, modules


def test_every_test_this_document_cites_really_exists() -> None:
    """The Phase 5 lesson, applied to the document that cites the most tests.

    `docs/OWASP_MAPPING.md` was found in Phase 5 citing a test that had not existed since Phase
    4b. A review's evidence column is worthless if the evidence cannot be run, and a stale name
    is indistinguishable from a fabricated one to anybody reading it later.

    Names are matched against `def <name>` across the suite, and module-style citations
    (`test_rate_limit.py`) against file names, because the document legitimately cites both.
    """
    text = REVIEW.read_text(encoding="utf-8")
    cited = set(re.findall(r"\btest_[a-z0-9_]+", text))
    # This module's own name appears in its regeneration instructions.
    cited.discard("test_asvs_review_doc")

    defined, modules = _defined_test_names()

    unknown = sorted(name for name in cited if name not in defined and name not in modules)
    assert not unknown, (
        f"docs/ASVS_REVIEW.md cites {len(unknown)} test name(s) that exist nowhere in tests/. "
        f"Either the name is stale or it was never written: {unknown}"
    )


def test_the_citation_check_is_not_vacuous() -> None:
    """The guard above must be able to fail, or it proves nothing.

    Its own non-vacuity probe, in the project's idiom: a name of the right shape that certainly
    does not exist must be reported as unknown by the same logic the real test uses.
    """
    defined, modules = _defined_test_names()

    invented = "test_a_name_that_is_deliberately_not_defined_anywhere"
    assert invented not in defined and invented not in modules
    # And the collection really did find the suite, so "unknown" does not mean "found nothing".
    assert len(defined) > 500, f"only {len(defined)} test functions collected; the walk is broken"
    assert "test_asvs_review_doc" in modules


# --------------------------------------------------------------------------- the findings


@pytest.mark.parametrize("finding", [f"F{n}" for n in range(1, 12)])
def test_every_finding_the_review_names_appears_in_the_findings_document(finding: str) -> None:
    """A gap named here must be carried in `docs/FINDINGS.md`, which is the list people act on.

    Parametrised so a missing finding is reported by its own number rather than as one failure
    about eleven things.
    """
    review = REVIEW.read_text(encoding="utf-8")
    findings = (ROOT / "docs" / "FINDINGS.md").read_text(encoding="utf-8")
    assert f"**{finding}**" in review, f"{finding} is not named in docs/ASVS_REVIEW.md"
    assert finding in findings, (
        f"docs/ASVS_REVIEW.md names {finding} but docs/FINDINGS.md does not carry it, so a gap "
        "this review found is missing from the list that is meant to be acted on"
    )


if __name__ == "__main__":
    if "--write" not in sys.argv:
        print(__doc__)
        raise SystemExit("pass --write to regenerate the Counts block")
    original = REVIEW.read_text(encoding="utf-8")
    updated = original.replace(_counts_block(original), render_counts(_rows()))
    if updated == original:
        print("docs/ASVS_REVIEW.md: Counts block already current.")
    else:
        REVIEW.write_text(updated, encoding="utf-8", newline="\n")
        print("docs/ASVS_REVIEW.md: Counts block regenerated.")


# --------------------------------------------------------------- the operation count

# Added 2026-12-13, after the review and FINDINGS both claimed the API exposes "15
# operations" when it exposes 21. The substantive claim around it was never in doubt -
# none of them changes a credential, so F1/V6.2.2 stands either way - but a reader who
# checks the number and finds it wrong has no way to tell which of the other numbers to
# trust, and every one of them is doing load-bearing work in a security review.
#
# The count comes from docs/openapi.json, which tests/unit/test_openapi_snapshot.py
# already asserts is byte-for-byte what the application renders. So this test chains onto
# a fact that is already guarded rather than counting routes a second way.

_OPERATION_CLAIM = re.compile(r"exposes (\d+) operations")
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete"})


def _operation_count() -> int:
    document = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
    return sum(
        1
        for operations in document["paths"].values()
        for method in operations
        if method in _HTTP_METHODS
    )


@pytest.mark.parametrize("document", ["ASVS_REVIEW.md", "FINDINGS.md"])
def test_every_claim_about_the_number_of_operations_is_the_real_number(document: str) -> None:
    """A document may say how many operations the API exposes, but not a wrong number."""
    text = (ROOT / "docs" / document).read_text(encoding="utf-8")
    claims = _OPERATION_CLAIM.findall(text)
    expected = _operation_count()
    for claim in claims:
        assert int(claim) == expected, (
            f"{document} says the API exposes {claim} operations; docs/openapi.json has "
            f"{expected}. Correct the document, or the snapshot is stale."
        )
