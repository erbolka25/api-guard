"""The two committed sample reports are real output, and this keeps them honest.

A sample report in a repository is a document everybody reads and nobody checks. These two are
the output of real runs against the two targets - `docs/samples/README.md` records the commands
and the date - and the risk is that they quietly stop being what the tool produces: a model
change, a renderer change, or a well-meant hand edit to make a line read better.

So three properties are asserted, all offline and with no Docker:

1. each sample **validates against the document model**, so a sample cannot outlive the shape;
2. each Markdown sample is **byte-for-byte what the renderer produces from its own JSON**, which
   is what makes "this is real output" checkable rather than asserted - a hand edit fails here;
3. the pair still shows the thing it was committed to show - findings against the lab, none
   against the reference API.

What they are NOT is a currency check against a live target: nothing here re-runs the tool, so a
sample is evidence about the day it was produced. That is why the date is in its README and in
`docs/DEVELOPMENT_LOG.md`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from api_guard.report_generator import load_document, redact_document, render_markdown

SAMPLES = Path(__file__).resolve().parents[2] / "docs" / "samples"
PAIRS = (("lab", 6), ("reference-api", 0))


def read_sample(stem: str) -> dict[str, Any]:
    return json.loads((SAMPLES / f"{stem}-results.json").read_text(encoding="utf-8"))


def test_both_samples_are_present() -> None:
    """The guard against a renamed directory making every test below vacuously true."""
    found = sorted(path.name for path in SAMPLES.glob("*"))
    assert found == [
        "README.md",
        "lab-report.md",
        "lab-results.json",
        "reference-api-report.md",
        "reference-api-results.json",
    ], found


@pytest.mark.parametrize(("stem", "findings"), PAIRS)
def test_each_sample_validates_against_the_published_document_model(
    stem: str, findings: int
) -> None:
    document = load_document(read_sample(stem))
    assert document.run_kind == "target run"
    assert len(document.findings) == findings
    assert document.redaction.applied is True


@pytest.mark.parametrize(("stem", "findings"), PAIRS)
def test_each_markdown_sample_is_exactly_what_the_renderer_produces_from_its_json(
    stem: str, findings: int
) -> None:
    """What makes "real output" checkable. A hand-polished sample fails this test."""
    rendered = render_markdown(read_sample(stem))
    committed = (SAMPLES / f"{stem}-report.md").read_text(encoding="utf-8")
    assert committed == (rendered if rendered.endswith("\n") else rendered + "\n")


def test_the_pair_still_shows_what_it_was_committed_to_show() -> None:
    """Three Confirmed against the lab, none against the reference API, in committed evidence.

    The same claim `tests/integration/test_cli_checks_against_the_lab.py` proves against live
    applications - here as an artifact a reader can open without running anything.
    """
    lab = load_document(read_sample("lab"))
    reference = load_document(read_sample("reference-api"))
    confirmed_in_lab = {check.check for check in lab.checks if check.status == "Confirmed"}
    assert confirmed_in_lab == {
        "cross-tenant-authorization",
        "mass-assignment",
        "security-headers",
    }
    assert not [check for check in reference.checks if check.status == "Confirmed"]
    # And the four checks with no planted bug Pass against BOTH, which is the control group.
    for name in ("cors-preflight", "error-disclosure", "page-caps", "body-ceiling"):
        assert [c.status for c in lab.checks if c.check == name] == ["Passed"], name
        assert [c.status for c in reference.checks if c.check == name] == ["Passed"], name


@pytest.mark.parametrize(("stem", "findings"), PAIRS)
def test_sweeping_a_committed_sample_again_finds_nothing_left_to_remove(
    stem: str, findings: int
) -> None:
    """A spot-check on the artifacts a reader will open, not on the function that built them.

    The modest claim, stated so it is not over-read: the committed documents hold nothing the
    redaction pass recognises. It cannot prove they hold no secret of a shape no rule knows -
    that is what the field-by-field coverage proof in `test_report_generator.py` is for. What it
    does catch is the realistic accident: somebody pasting a real excerpt into a sample by hand.
    """
    document = read_sample(stem)
    document.pop("redaction")
    assert redact_document(document).replacements == 0


#: An unbroken run of 32+ alphanumerics. A UUID has dashes, so the ids these samples are full of
#: do not match; an opaque token, a hash or a base64 blob does.
TOKEN_SHAPED = re.compile(r"[A-Za-z0-9]{32,}")


@pytest.mark.parametrize(("stem", "findings"), PAIRS)
def test_no_sample_carries_anything_token_shaped(stem: str, findings: int) -> None:
    """Independent of the redaction rules, so it can fail where they are silent.

    The probe tokens this tool mints are exactly this shape. A rule-based check cannot catch a
    credential whose shape no rule describes; a shape-based one cannot say what a string is for.
    Having both is the point - they fail for different reasons.
    """
    for path in (f"{stem}-results.json", f"{stem}-report.md"):
        text = (SAMPLES / path).read_text(encoding="utf-8")
        assert TOKEN_SHAPED.findall(text) == [], path


@pytest.mark.parametrize(("stem", "findings"), PAIRS)
def test_no_sample_claims_the_target_is_secure(stem: str, findings: int) -> None:
    """The standing honesty rule, asserted on the documents most likely to be quoted."""
    report = (SAMPLES / f"{stem}-report.md").read_text(encoding="utf-8").lower()
    for forbidden in ("is secure", "fully secure", "no vulnerabilities", "passed the security"):
        assert forbidden not in report, forbidden
    assert "not a security assessment" in report
