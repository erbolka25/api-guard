"""`docs/OWASP_MAPPING.md` cites real tests, and the citation stays true as tests are renamed.

**Why this test exists, and the bug that produced it.** The Phase 5 definition of done asks that
every in-scope row of the mapping link to a passing test. Checking that by hand found a row
citing `test_the_three_failure_responses_are_byte_identical`, which had not existed since Phase
4b: the test moved to `tests/integration/test_deactivated_subject.py` and was renamed on the way.
Nothing went red, because a document is not executed.

That is the specific failure mode of an evidence table: it is **most trusted exactly when it is
stale**, because a reader checks the row and not the tree. A stale citation is worse than a
missing one - a row naming a test that does not exist reads as proof, and the reader has no reason
to go looking.

So the check is mechanical from here on, in the same spirit as
`test_security_architecture_doc.py`, which parses the permission matrices out of
`SECURITY_ARCHITECTURE.md` and asserts they match the code cell-by-cell.

**What this does NOT assert, said plainly.** It does not assert that every ✅ row cites a test. It
cannot: 69 of the 122 rows marked done describe their evidence in prose instead - "6 parametrised
mass-assignment tests", "27 tests", a module name, a mechanism - and rewriting all of them is a
larger job than Phase 5 was scoped for. That shortfall is recorded as a *measurement* in
`ROADMAP.md` rather than ticked, with the number in it. What this test asserts is narrower and
fully true: **every test name the document does cite is a test that exists.**
"""

from __future__ import annotations

import pathlib
import re

DOCS = pathlib.Path(__file__).resolve().parents[2] / "docs"
TESTS = pathlib.Path(__file__).resolve().parents[1]

MAPPING = DOCS / "OWASP_MAPPING.md"

#: Any `test_…` identifier, wherever it appears in the document. Deliberately not restricted to
#: backticked spans: a citation written without backticks is still a citation, and a check that
#: only looked inside code spans would be silent about exactly the sloppier half.
_CITATION = re.compile(r"\btest_[A-Za-z0-9_]+")

_DEFINITION = re.compile(r"^\s*def (test_[A-Za-z0-9_]+)", re.MULTILINE)


def _cited_names() -> set[str]:
    return set(_CITATION.findall(MAPPING.read_text(encoding="utf-8")))


def _defined_names() -> set[str]:
    names: set[str] = set()
    for path in TESTS.rglob("*.py"):
        names.update(_DEFINITION.findall(path.read_text(encoding="utf-8")))
    return names


def _module_names() -> set[str]:
    """Module stems count as valid citations: a row may point at a whole file."""
    return {path.stem for path in TESTS.rglob("test_*.py")}


def test_every_test_named_in_the_owasp_mapping_exists() -> None:
    cited = _cited_names()
    known = _defined_names() | _module_names()
    missing = sorted(name for name in cited if name not in known)
    assert missing == [], (
        "docs/OWASP_MAPPING.md names these as evidence, and they are neither a test function nor "
        f"a test module in tests/: {missing}. A renamed or deleted test leaves the row reading "
        "as proof of something that is not there."
    )


def test_the_citation_scan_is_not_vacuous() -> None:
    """The guard against the check above passing because it found nothing to check.

    An empty `cited` set makes `missing` empty too, so the assertion would hold on a mapping
    document that had been truncated to its title - which is the one state it most needs to
    notice. Same reason `test_workspaces.py` has its own "the inventory is not empty" test.
    """
    cited = _cited_names()
    assert len(cited) >= 50, (
        f"only {len(cited)} test names were found in docs/OWASP_MAPPING.md, which means the "
        "scan is broken or the document lost most of its evidence column"
    )
    assert len(_defined_names()) >= 500, "the test-definition scan found implausibly few tests"


#: A claim that *this system* is secure. Not the bare word "secure", and not the bare phrase
#: "is secure" either - which is what the first version of this test looked for, and it failed
#: immediately on a legitimate sentence in the HSTS row: *"send it when the request is secure"
#: would key a control on attacker-controlled input*. A pattern that flags a correct explanation
#: of why a control is built the way it is would be deleted by the next person to hit it, taking
#: the real check with it. So the subject has to be the system.
_CLAIMS_SECURITY = re.compile(
    r"\b(?:the\s+)?(?:api|app|application|project|system|service|code|it)\s+is\s+"
    r"(?:\w+\s+){0,2}secure\b|\b(?:fully|provably|proven|completely|entirely)\s+secure\b",
    re.IGNORECASE,
)


def test_the_mapping_never_claims_the_api_is_secure() -> None:
    """The project's standing rule, applied to the one document a reader skims for a verdict.

    The claim this project supports is narrower than a word: *the specific checks we ran did not
    find the specific issues they look for.* "Secure" is not a status an evidence table can
    confer, and a reader skimming a column of green ticks will take it as one if the prose offers
    it.
    """
    hits = _CLAIMS_SECURITY.findall(MAPPING.read_text(encoding="utf-8"))
    assert hits == [], (
        f"docs/OWASP_MAPPING.md claims the system is secure: {hits}. The only supportable claim "
        "is that the specific checks we ran did not find the specific issues they look for."
    )


def test_the_security_claim_check_catches_the_claim_it_is_for() -> None:
    """Non-vacuity for the pattern above, and the record of its first false positive.

    The negative cases are the ones worth keeping: the last two are real sentences from this
    repository that an over-broad pattern flagged, and they are what the pattern was narrowed
    against.
    """
    for claim in (
        "The API is secure.",
        "this application is secure against BOLA",
        "the project is now fully secure",
        "provably secure",
        "the code is secure",
    ):
        assert _CLAIMS_SECURITY.search(claim), f"the pattern missed a real claim: {claim!r}"

    for innocent in (
        "send it when the request is secure",
        "a secure default",
        "secure-by-design",
        "the connection is secured by TLS at the proxy",
    ):
        assert not _CLAIMS_SECURITY.search(innocent), (
            f"the pattern flagged a legitimate sentence: {innocent!r}"
        )
