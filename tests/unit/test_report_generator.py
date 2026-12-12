"""The document model, the redaction pass over the whole document, and the renderer.

THE CENTRAL TEST IN THIS FILE
-----------------------------
`test_a_credential_is_redacted_from_every_string_in_the_document` is the non-vacuity proof the
finish plan asked for, and it is parametrised over **every string leaf the model can produce**
rather than over the handful of places a test author would think of. The leak this pass exists
for is the one nobody predicted - a token pasted into a `detail`, a reason, or a scope file's
`purpose` - so a test that checks three known fields would prove exactly the thing that was
already true before the pass existed.

The paths are enumerated from a built document at run time. A field added to the model next year
therefore arrives in this test as a new parametrised case with no edit here, and if the sweep
misses it, that case is red.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from api_guard.findings import CheckResult, Evidence, Finding, Status, Subject, confirmed
from api_guard.report_generator import (
    MIN_LITERAL_LENGTH,
    SCHEMA_VERSION,
    BudgetInfo,
    ReachabilityInfo,
    RedactionInfo,
    RunKind,
    ScopeEntryInfo,
    ToolInfo,
    WroteToTarget,
    build_document,
    load_document,
    redact_document,
    render_markdown,
    results_json_schema,
)

TOKEN = "AbCdEf0123456789-token-value"
PASSWORD = "correct-horse-battery-staple"
LIMITATION = "This is NOT a security assessment. It checked a short list of specific things."


def a_finding(check: str = "cross-tenant-authorization") -> Finding:
    return Finding(
        check=check,
        title="tenant-b read tenant-a's private note by id",
        subject=Subject.LIVE_TARGET,
        detail="Two unrelated accounts were registered. One read the other's private note.",
        evidence=Evidence(
            what_was_examined="GET /api/v1/notes/abc as tenant-b",
            excerpt="> GET /api/v1/notes/abc\n< HTTP 200\n< {}",
            how_to_reproduce="api-guard test-local --check cross-tenant-authorization",
        ),
        does_not_establish="That every note is exposed. One object was requested on one build.",
    )


def check_results() -> list[CheckResult]:
    return [
        confirmed(
            "cross-tenant-authorization",
            "a tenant cannot read another tenant's private note by id",
            [a_finding()],
            requests_spent=2,
        ),
        CheckResult(
            check="transport",
            description="the target's transport security",
            status=Status.NOT_TESTED,
            not_tested_because="the target is plain HTTP on a loopback address",
        ),
    ]


def target_document(**overrides: Any) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "run_kind": RunKind.TARGET,
        "tool": ToolInfo(name="api-guard", version="0.1.0"),
        "started_at": "2026-12-12T17:00:00+00:00",
        "finished_at": "2026-12-12T17:00:05+00:00",
        "limitation": LIMITATION,
        "results": check_results(),
        "profile": "local-lab",
        "target": "http://127.0.0.1:8001",
        "scope_entry": ScopeEntryInfo(
            base_url="http://127.0.0.1:8001",
            authorized_by="built-in (loopback)",
            purpose="the local reference API or the local lab",
            expires=None,
            source="built-in",
        ),
        "budget": BudgetInfo(
            max_requests=300, max_requests_per_second=5.0, timeout_seconds=5.0
        ),
        "requests_made": 23,
        "seconds_waiting": 0.5,
        "reachability": ReachabilityInfo(path="/api/v1/health", reachable=True, status_code=200),
        "wrote_to_target": WroteToTarget(
            seeding_attempted=True,
            seeding_succeeded=True,
            probe_email_domain="api-guard-probe.example.com",
            note="The live checks WRITE to the target.",
        ),
    }
    arguments.update(overrides)
    return build_document(**arguments)


def dependency_document(**overrides: Any) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "run_kind": RunKind.DEPENDENCY,
        "tool": ToolInfo(name="api-guard", version="0.1.0"),
        "started_at": "2026-12-12T17:00:00+00:00",
        "finished_at": "2026-12-12T17:00:01+00:00",
        "limitation": LIMITATION,
        "results": [
            confirmed(
                "dependencies",
                "the locks carry no dependency with a known advisory",
                [a_finding("dependencies")],
            )
        ],
    }
    arguments.update(overrides)
    return build_document(**arguments)


# ----------------------------------------------------------------------------------- the model


def test_a_target_document_validates_against_its_own_model() -> None:
    document = target_document()
    assert load_document(document).schema_version == SCHEMA_VERSION
    assert document["run_kind"] == "target run"
    assert document["requests_made"] == 23


def test_a_dependency_document_omits_the_target_fields_rather_than_zeroing_them() -> None:
    """A zero request count on a run that never had a target is a true number read as a lie."""
    document = dependency_document()
    load_document(document)
    for field in ("target", "scope_entry", "budget", "requests_made", "wrote_to_target"):
        assert document[field] is None, field
    assert document["run_kind"] == "dependency audit"


def test_a_document_carrying_an_undeclared_field_is_refused() -> None:
    """`extra="forbid"` is what makes the schema a contract rather than a suggestion."""
    document = target_document()
    document["severity"] = "high"
    with pytest.raises(ValidationError) as refusal:
        load_document(document)
    assert "severity" in str(refusal.value)


def test_a_document_missing_a_required_field_is_refused() -> None:
    document = target_document()
    del document["limitation"]
    with pytest.raises(ValidationError):
        load_document(document)


def test_the_limitation_sentence_is_a_required_field() -> None:
    """The sentence this tool exists to not overstate cannot be omitted by a caller."""
    assert "limitation" in results_json_schema()["required"]


# -------------------------------------------------------------------------------- redaction


def string_paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Every path in the document whose value is a string. The parametrisation below is this."""
    if isinstance(value, str):
        return [prefix]
    if isinstance(value, dict):
        return [path for key, item in value.items() for path in string_paths(item, (*prefix, key))]
    if isinstance(value, list):
        return [
            path
            for index, item in enumerate(value)
            for path in string_paths(item, (*prefix, index))
        ]
    return []


def set_at(document: Any, path: tuple[Any, ...], value: str) -> None:
    target = document
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value


#: Enumerated once, at import, from a real document - so a new string field in the model becomes
#: a new case here with no edit to this file.
STRING_PATHS = [path for path in string_paths(target_document()) if path[0] != "redaction"]


def test_the_document_has_strings_worth_sweeping() -> None:
    """The guard against the parametrisation below being empty and every case vacuous."""
    assert len(STRING_PATHS) >= 20, STRING_PATHS


@pytest.mark.parametrize("path", STRING_PATHS, ids=lambda path: ".".join(str(p) for p in path))
def test_a_credential_is_redacted_from_every_string_in_the_document(path: tuple[Any, ...]) -> None:
    """The non-vacuity proof: one case per string the document can hold, a token planted in each.

    This is the requirement the finish plan states as "redaction over the WHOLE document": the
    excerpt builder in `probes` already keeps credentials out of the strings IT writes, and this
    covers every other string a document can carry.
    """
    document = target_document()
    set_at(document, path, f"a line that leaked Bearer {TOKEN} into the report")
    swept = redact_document(document, secrets=[TOKEN, PASSWORD])
    rendered = str(swept.document)
    assert TOKEN not in rendered, path
    assert swept.replacements >= 1
    assert "[redacted:" in rendered


def test_a_non_bearer_authorization_header_is_redacted_by_the_header_rule_alone() -> None:
    """Found by probing: deleting the header rule changed nothing, because `Bearer` matched first.

    A rule whose removal breaks no test is a rule nobody has tested, and this one is not
    redundant: `Basic` carries a base64 of `user:password`, which the bearer pattern cannot see.
    So this case exists to make the header rule load-bearing - and the probe that produced it is
    the reason the suite has two rules here instead of one with a false sense of coverage.
    """
    document = target_document()
    document["findings"][0]["evidence"]["excerpt"] = (
        "> GET /api/v1/notes\n> Authorization: Basic dXNlcjpwYXNzd29yZA==\n< HTTP 200"
    )
    swept = redact_document(document, secrets=())
    excerpt = swept.document["findings"][0]["evidence"]["excerpt"]
    assert "dXNlcjpwYXNzd29yZA==" not in excerpt
    assert "[redacted: authorization header]" in excerpt
    assert swept.rules == ["authorization header"]


def test_an_authorization_header_is_redacted_without_the_value_being_known() -> None:
    """The half that matters: the leak nobody could have listed as a secret in advance."""
    document = target_document()
    document["findings"][0]["evidence"]["excerpt"] = (
        "> GET /api/v1/notes/abc\n"
        "> Authorization: Bearer some.token.nobody.told.the.tool.about\n"
        "< HTTP 200"
    )
    swept = redact_document(document, secrets=())
    excerpt = swept.document["findings"][0]["evidence"]["excerpt"]
    assert "some.token.nobody.told.the.tool.about" not in excerpt
    assert "[redacted: authorization header]" in excerpt or "[redacted: bearer token]" in excerpt
    assert "> GET /api/v1/notes/abc" in excerpt, "the surrounding evidence must survive"


@pytest.mark.parametrize(
    ("leak", "gone"),
    [
        ('{"password": "hunter2-hunter2-hunter2"}', "hunter2-hunter2-hunter2"),
        ('{"access_token": "eyJhbGciOi.payload.signature"}', "eyJhbGciOi.payload.signature"),
        ('{"refresh_token": "opaque-refresh-value-here"}', "opaque-refresh-value-here"),
        ("set-cookie: session=abcdefghijklmnop; HttpOnly", "session=abcdefghijklmnop"),
    ],
)
def test_each_pattern_rule_removes_what_it_is_for(leak: str, gone: str) -> None:
    document = target_document()
    document["findings"][0]["detail"] = leak
    swept = redact_document(document, secrets=())
    assert gone not in swept.document["findings"][0]["detail"]
    assert swept.replacements == 1


def test_a_literal_secret_is_redacted_even_when_no_pattern_matches() -> None:
    """A token this tool minted is the one credential it can name exactly."""
    document = target_document()
    document["findings"][0]["detail"] = f"the note was created by {TOKEN} earlier"
    swept = redact_document(document, secrets=[TOKEN])
    assert TOKEN not in str(swept.document)
    assert swept.rules == ["a secret this run held"]


def test_a_literal_shorter_than_the_floor_is_left_alone() -> None:
    """A redactor that rewrites prose because a short password was a substring of it has
    damaged the evidence it was protecting."""
    short = "a" * (MIN_LITERAL_LENGTH - 1)
    document = target_document()
    document["findings"][0]["detail"] = f"the word {short} appears in ordinary prose"
    swept = redact_document(document, secrets=[short])
    assert short in swept.document["findings"][0]["detail"]
    assert swept.replacements == 0


def test_a_clean_document_is_unchanged_and_says_a_sweep_still_ran() -> None:
    """0 replacements means nothing matched. It does not mean nothing was at risk."""
    document = target_document()
    assert document["redaction"]["applied"] is True
    assert document["redaction"]["replacements"] == 0
    assert document["redaction"]["rules_that_fired"] == []
    swept = redact_document({key: value for key, value in document.items() if key != "redaction"})
    assert swept.replacements == 0


def test_the_redaction_note_is_not_swept_by_its_own_rules() -> None:
    """The note names the rules. Sweeping it would report rules that fired on prose."""
    document = target_document()
    assert "bearer tokens" in document["redaction"]["note"]
    assert "[redacted:" not in document["redaction"]["note"]


def test_the_sweep_reaches_a_nested_shape_the_model_does_not_have_yet() -> None:
    """Recursive and type-driven, so a field added later is covered without an edit here."""
    swept = redact_document(
        {"future": {"nested": [{"deeper": f"Authorization: Bearer {TOKEN}"}]}}, secrets=[TOKEN]
    )
    assert TOKEN not in str(swept.document)
    assert swept.replacements >= 1


def test_the_built_document_is_swept_on_the_way_out_with_no_caller_opting_in() -> None:
    """A redaction step a caller must remember is a step that will be forgotten once."""
    leaky = confirmed(
        "cross-tenant-authorization",
        "a tenant cannot read another tenant's note",
        [
            Finding(
                check="cross-tenant-authorization",
                title="a leak in the title",
                subject=Subject.LIVE_TARGET,
                detail=f"Authorization: Bearer {TOKEN}",
                evidence=Evidence(
                    what_was_examined="x",
                    excerpt=f"> GET /x\n> Authorization: Bearer {TOKEN}",
                    how_to_reproduce="y",
                ),
                does_not_establish="z",
            )
        ],
    )
    document = target_document(results=[leaky], secrets=[TOKEN])
    assert TOKEN not in str(document)
    assert document["redaction"]["replacements"] >= 2
    assert document["redaction"]["rules_that_fired"]


# -------------------------------------------------------------------------------- rendering


def test_the_header_carries_every_fact_a_reader_needs_before_weighing_a_finding() -> None:
    rendered = render_markdown(target_document())
    for required in (
        "api-guard 0.1.0",
        f"document schema {SCHEMA_VERSION}",
        "local-lab",
        "http://127.0.0.1:8001",
        "built-in (loopback)",
        "the local reference API or the local lab",
        "2026-12-12T17:00:00+00:00",
        "2026-12-12T17:00:05+00:00",
        "23 of 300",
        "cap 5.0/s",
        "Wrote to the target:** YES",
        "Redaction:** applied",
        LIMITATION,
    ):
        assert required in rendered, required


def test_a_dependency_report_omits_the_lines_that_would_have_no_answer() -> None:
    rendered = render_markdown(dependency_document())
    assert "dependency audit" in rendered
    assert "Requests made" not in rendered
    assert "Target:" not in rendered
    assert LIMITATION in rendered


def test_a_finding_renders_its_evidence_its_reproduction_and_its_limit() -> None:
    rendered = render_markdown(target_document())
    assert "### 1. tenant-b read tenant-a's private note by id" in rendered
    assert "> GET /api/v1/notes/abc" in rendered
    assert "**Reproduce:**" in rendered
    assert "**This does not establish:** That every note is exposed." in rendered


def test_a_report_with_no_findings_does_not_read_as_a_clean_bill_of_health() -> None:
    document = target_document(
        results=[
            CheckResult(
                check="transport",
                description="the target's transport security",
                status=Status.NOT_TESTED,
                not_tested_because="the target is plain HTTP on a loopback address",
            )
        ]
    )
    rendered = render_markdown(document)
    assert "## Findings (0)" in rendered
    assert "not a clean bill of health" in rendered
    assert "| `transport` | the target is plain HTTP on a loopback address |" in rendered


def test_a_not_tested_reason_containing_newlines_stays_inside_its_table_row() -> None:
    """A real reason is a paragraph; a newline inside a Markdown table breaks the table."""
    document = target_document(
        results=[
            CheckResult(
                check="transport",
                description="the target's transport security",
                status=Status.NOT_TESTED,
                not_tested_because="first line\nsecond line",
            )
        ]
    )
    rendered = render_markdown(document)
    assert "| `transport` | first line second line |" in rendered
    # And the paragraph did not break the table by arriving as two lines.
    assert "| second line" not in rendered


def test_the_renderer_contributes_no_non_ascii_of_its_own() -> None:
    """Windows consoles here are cp1252. The target's own bytes are the target's; ours are ours.

    This asserts the renderer's templates, not the output in general: a note title in Japanese
    must render as itself.
    """
    rendered = render_markdown(target_document())
    offenders = sorted({character for character in rendered if ord(character) > 127})
    assert offenders == [], offenders


def test_a_document_missing_the_redaction_block_renders_as_NOT_APPLIED() -> None:
    """A document with no redaction block and one with an empty one are different claims."""
    document = target_document()
    del document["redaction"]
    assert "Redaction:** NOT APPLIED" in render_markdown(document)


def test_the_renderer_prints_the_documents_own_status_and_does_not_recompute_it() -> None:
    """It reads the document rather than the run, so there is one place claims are decided.

    A renderer that derived a status from the findings would be a second authority on the
    report's claims, and the two would disagree the first time one of them changed. Validation
    is a separate step, in `load_document`, which the `report` command runs first.
    """
    document = target_document()
    assert "| `cross-tenant-authorization` | Confirmed | 2 |" in render_markdown(document)
    document["checks"][0]["status"] = Status.PASSED.value
    assert "| `cross-tenant-authorization` | Passed | 2 |" in render_markdown(document)


def test_the_redaction_info_block_requires_its_note() -> None:
    with pytest.raises(ValidationError):
        RedactionInfo(applied=True, replacements=0)  # type: ignore[call-arg]
