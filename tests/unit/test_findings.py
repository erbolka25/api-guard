"""The finding model's invariants, which are the report's honesty rules in executable form.

Three statuses and no fourth; a Confirmed status that must carry evidence; a Not tested status
that must carry a reason. Each of these is a rule this project states in prose elsewhere, and a
rule nothing enforces is a rule somebody breaks in a hurry.
"""

from __future__ import annotations

import json
from dataclasses import asdict

import pytest

from api_guard.findings import (
    CheckResult,
    Evidence,
    Finding,
    Status,
    Subject,
    confirmed,
    not_tested,
    passed,
)


def an_evidence() -> Evidence:
    return Evidence(
        what_was_examined="GET /api/v1/notes/1 as user B",
        excerpt="HTTP/1.1 200 OK\n{\"id\": 1, \"title\": \"A's private note\"}",
        how_to_reproduce="api-guard test-local --target http://127.0.0.1:8001",
    )


def a_finding(check: str = "cross-tenant-authorization") -> Finding:
    return Finding(
        check=check,
        title="A note belonging to another tenant was returned",
        subject=Subject.LIVE_TARGET,
        detail="User B read user A's private note.",
        evidence=an_evidence(),
        does_not_establish="That every note is exposed; one object was tested.",
    )


# ------------------------------------------------------------------- the three statuses


def test_there_are_exactly_three_statuses() -> None:
    """Asserted as an equality, because the failure that matters is a status being ADDED.

    A "possible", "likely", "warning" or "informational" status is how a security report becomes a
    list of maybes nobody can act on: the reader learns to skim and misses the one that mattered.
    A check that cannot produce evidence has a suspicion, not a finding, and the honest place for
    a suspicion is `Not tested` with the reason.
    """
    assert {status.value for status in Status} == {"Confirmed", "Passed", "Not tested"}


def test_a_status_serialises_as_its_own_word() -> None:
    assert json.dumps({"status": Status.CONFIRMED}) == '{"status": "Confirmed"}'
    assert json.dumps({"subject": Subject.DOCUMENT}) == '{"subject": "the OpenAPI document"}'


def test_the_subject_distinguishes_a_document_from_a_running_target() -> None:
    """A reader deciding how much to trust a finding needs to know which was examined, and no
    severity field can carry that. An offline check reads a *description* of an API."""
    assert {subject.name for subject in Subject} == {"DOCUMENT", "LIVE_TARGET", "ENVIRONMENT"}


# ----------------------------------------------------------------- the invariants, each refused


def test_confirmed_without_evidence_is_refused() -> None:
    """A Confirmed status IS a finding with evidence. Without one there is nothing to confirm,
    and the project's rule is that a finding without evidence is an opinion with a severity."""
    with pytest.raises(ValueError, match="Confirmed with no findings"):
        CheckResult(check="c", description="d", status=Status.CONFIRMED)


def test_passed_while_carrying_a_finding_is_refused() -> None:
    with pytest.raises(ValueError, match="Passed with 1 finding"):
        CheckResult(
            check="c", description="d", status=Status.PASSED, findings=[a_finding()]
        )


def test_not_tested_without_a_reason_is_refused() -> None:
    """The single most common way a scanner's output lies: an empty findings list reads as a
    clean bill of health whether twelve checks passed or twelve crashed."""
    with pytest.raises(ValueError, match="Not tested without a reason"):
        CheckResult(check="c", description="d", status=Status.NOT_TESTED)


def test_a_reason_attached_to_a_check_that_did_run_is_refused() -> None:
    """Both directions, because the contradictory state is as misleading as the missing one."""
    with pytest.raises(ValueError, match="carries a not-tested reason"):
        CheckResult(
            check="c",
            description="d",
            status=Status.PASSED,
            not_tested_because="but it did run",
        )


# ------------------------------------------------------------------------ the constructors


def test_the_constructors_build_each_valid_shape() -> None:
    c = confirmed("c", "d", [a_finding()], requests_spent=4)
    assert c.status is Status.CONFIRMED and c.requests_spent == 4 and len(c.findings) == 1

    p = passed("c", "d", requests_spent=2)
    assert p.status is Status.PASSED and p.findings == [] and p.not_tested_because is None

    n = not_tested("c", "d", "the lab was not running")
    assert n.status is Status.NOT_TESTED and n.not_tested_because == "the lab was not running"
    assert n.requests_spent == 0


def test_an_offline_check_spends_no_requests_by_default() -> None:
    assert passed("openapi-security-declared", "d").requests_spent == 0


# ------------------------------------------------- the two fields that cannot be forgotten


def test_a_finding_cannot_be_built_without_saying_what_it_does_not_establish() -> None:
    """Required, with no default, because a reader's instinct is to over-read a security finding
    and the author is the only person who knows the limit."""
    with pytest.raises(TypeError, match="does_not_establish"):
        Finding(  # type: ignore[call-arg]
            check="c",
            title="t",
            subject=Subject.DOCUMENT,
            detail="d",
            evidence=an_evidence(),
        )


def test_evidence_cannot_be_built_without_saying_how_to_reproduce_it() -> None:
    with pytest.raises(TypeError, match="how_to_reproduce"):
        Evidence(what_was_examined="w", excerpt="e")  # type: ignore[call-arg]


def test_a_finding_round_trips_through_json_with_every_field_present() -> None:
    """The report is JSON before it is Markdown, so the model has to survive the trip with no
    field quietly dropped - including the two that exist to stop a reader over-reading."""
    payload = json.loads(json.dumps(asdict(a_finding()), default=str))
    assert set(payload) == {
        "check",
        "title",
        "subject",
        "detail",
        "evidence",
        "does_not_establish",
    }
    assert set(payload["evidence"]) == {"what_was_examined", "excerpt", "how_to_reproduce"}
    assert payload["does_not_establish"]
    assert payload["evidence"]["how_to_reproduce"]
