"""What a check is allowed to say, and what it must show for saying it.

One model, shared by every check module, defined before the second module exists. Three modules
each inventing a finding shape is three vocabularies in one report, and the report is the whole
product.

THE THREE STATUSES, AND WHY THERE IS NO FOURTH
----------------------------------------------
    CONFIRMED   the check ran, and it has a real request/response excerpt showing the issue
    PASSED      the check ran, and the issue it looks for was not present
    NOT_TESTED  the check did not run, and the reason is recorded

There is deliberately **no "possible", "likely", "warning" or "informational"** status, and the
absence is the design. A security report's failure mode is a long list of maybes: the reader
cannot act on any of them, learns to skim, and misses the one that mattered. A check that cannot
produce evidence has not found anything - it has a suspicion, and this tool's rule is that a
finding without evidence is not a finding but an opinion with a severity attached.

So a check with an inconclusive result reports `NOT_TESTED` with the reason. That is the honest
shape: *we looked and could not establish it*, not *we think so*.

`NOT_TESTED` is not a decoration either. A check that did not run **must never look like a check
that passed**, which is the single most common way a scanner's output lies: an empty findings list
reads as a clean bill of health whether twelve checks passed or twelve crashed.

WHY `does_not_establish` IS A REQUIRED FIELD
--------------------------------------------
Every finding carries one sentence saying what it does **not** prove, and it has no default. A
reader's instinct is to over-read a security finding, and the author is the only person who knows
the limit. Making the field required means nobody can forget it; making it a field rather than a
convention means the report renderer can print it next to the claim rather than in a footnote
nobody reaches.

The offline module A is where this earns its place fastest: an operation that declares no security
scheme may still be authenticated. The document would be wrong, not the code. That is worth
reporting - a client generator, an API gateway and a reviewer all believe that file - but calling
it "an unauthenticated endpoint" would be inventing a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Status(StrEnum):
    """`StrEnum`, as every enum in this project is: the value IS the word a report prints.

    So a status serialises to JSON as itself with no encoder, `str()` gives "Confirmed" rather
    than "Status.CONFIRMED", and the same reasoning `app/core/permissions.py` gives for `Role`
    applies - one spelling, used everywhere, that cannot drift from its serialised form.
    """

    CONFIRMED = "Confirmed"
    PASSED = "Passed"
    NOT_TESTED = "Not tested"


class Subject(StrEnum):
    """What a finding is *about*, which the report must never blur.

    `DOCUMENT` findings come from module A and are statements about an OpenAPI file.
    `LIVE_TARGET` findings come from a real request to a real target. A reader deciding how much
    to trust a finding needs to know which, and a single "severity" field cannot carry it.
    """

    DOCUMENT = "the OpenAPI document"
    LIVE_TARGET = "the running target"
    ENVIRONMENT = "the operator's environment"


@dataclass(frozen=True)
class Evidence:
    """What was looked at, in a form somebody else can re-derive.

    `how_to_reproduce` is a required field for the same reason `does_not_establish` is: a finding
    that cannot be reproduced cannot be argued with, fixed, or shown to be wrong, and this
    project's rule is that every finding is reproducible. A command somebody can paste is the
    cheapest possible form of that promise.

    **Nothing here may contain a credential.** For a live check the excerpt is a request/response
    pair, which is exactly where an `Authorization` header lives, so the redaction that keeps it
    out is a property of this type's construction rather than of the renderer - see
    `redact_evidence`.
    """

    what_was_examined: str
    excerpt: str
    how_to_reproduce: str


@dataclass(frozen=True)
class Finding:
    check: str
    title: str
    subject: Subject
    detail: str
    evidence: Evidence
    does_not_establish: str


@dataclass
class CheckResult:
    """One check's outcome. Exactly one of `findings` or `not_tested_because` is meaningful."""

    check: str
    description: str
    status: Status
    findings: list[Finding] = field(default_factory=list)
    not_tested_because: str | None = None
    #: How many requests this check spent. Zero for an offline check, and the report prints the
    #: total against the budget so a reader can see how much of the allowance bought this result.
    requests_spent: int = 0

    def __post_init__(self) -> None:
        if self.status is Status.CONFIRMED and not self.findings:
            raise ValueError(
                f"{self.check}: Confirmed with no findings. A Confirmed status IS a finding with "
                "evidence; without one there is nothing to confirm."
            )
        if self.status is Status.PASSED and self.findings:
            raise ValueError(
                f"{self.check}: Passed with {len(self.findings)} finding(s). Passed means the "
                "issue was not present, so a finding contradicts it."
            )
        if self.status is Status.NOT_TESTED and not self.not_tested_because:
            raise ValueError(
                f"{self.check}: Not tested without a reason. A check that did not run must say "
                "why, or it reads as a check that passed."
            )
        if self.status is not Status.NOT_TESTED and self.not_tested_because:
            raise ValueError(
                f"{self.check}: carries a not-tested reason while reporting {self.status.value}."
            )


def confirmed(
    check: str, description: str, findings: list[Finding], *, requests_spent: int = 0
) -> CheckResult:
    return CheckResult(
        check=check,
        description=description,
        status=Status.CONFIRMED,
        findings=findings,
        requests_spent=requests_spent,
    )


def passed(check: str, description: str, *, requests_spent: int = 0) -> CheckResult:
    return CheckResult(
        check=check,
        description=description,
        status=Status.PASSED,
        requests_spent=requests_spent,
    )


def not_tested(
    check: str, description: str, because: str, *, requests_spent: int = 0
) -> CheckResult:
    return CheckResult(
        check=check,
        description=description,
        status=Status.NOT_TESTED,
        not_tested_because=because,
        requests_spent=requests_spent,
    )
