"""`docs/report.schema.json` is generated, committed, and asserted current here.

WHY A COMMITTED FILE AND A TEST, RATHER THAN A SCHEMA WRITTEN BY HAND
--------------------------------------------------------------------
A consumer needs the document's shape without reading our code, so the schema is committed. But a
hand-written schema beside a hand-written model is two descriptions of one thing, and they drift
the first time somebody is in a hurry. So the file is **generated** from
`ResultsDocument.model_json_schema()` and this module asserts the committed bytes are what the
model produces today - the same arrangement as `tests/unit/test_openapi_snapshot.py` for the API's
own document and `tests/unit/test_security_architecture_doc.py` for the permission matrix.

**What this does not prove.** That a document on disk was validated against *this file*. The tool
validates against the model; the file is true of the model because of the test below. That is
stated in `report_generator`'s header too, because it is the kind of claim that gets rounded up to
"schema-validated" by a reader in a hurry - including us.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from api_guard.report_generator import SCHEMA_PATH, render_schema, results_json_schema

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
COMMITTED = REPOSITORY_ROOT / SCHEMA_PATH

REGENERATE = "api-guard report --schema --out docs/report.schema.json"


def test_the_committed_schema_exists_where_the_code_says_it_does() -> None:
    """The guard against every assertion below reading an empty string from a moved file."""
    assert COMMITTED.is_file(), f"{SCHEMA_PATH} is missing. Regenerate it: {REGENERATE}"
    assert COMMITTED.stat().st_size > 1000, "a schema this small is not describing the document"


def test_the_committed_schema_is_byte_for_byte_what_the_model_produces() -> None:
    """Editing the model without regenerating the file is a red test, not a silent divergence."""
    assert COMMITTED.read_text(encoding="utf-8") == render_schema(), (
        f"{SCHEMA_PATH} no longer matches ResultsDocument. Regenerate it: {REGENERATE}"
    )


def test_the_currency_check_above_would_notice_a_single_changed_character() -> None:
    """Non-vacuity: the comparison is on bytes, so prove a byte matters."""
    mutated = render_schema().replace('"title": "api-guard results document"', '"title": "x"', 1)
    assert mutated != render_schema()
    assert COMMITTED.read_text(encoding="utf-8") != mutated


def _subschemas(schema: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [("(root)", schema)] + [
        (name, definition) for name, definition in schema.get("$defs", {}).items()
    ]


def test_every_object_in_the_schema_forbids_properties_nobody_declared() -> None:
    """`extra="forbid"` on every part, asserted through the published schema rather than trusted.

    A document is a contract. A part of it that accepted unknown keys would let a field arrive
    that no renderer prints and no test covers - which is how a report comes to carry something
    its reader never sees.
    """
    for name, definition in _subschemas(results_json_schema()):
        if definition.get("type") != "object":
            continue
        assert definition.get("additionalProperties") is False, name


def test_the_schema_names_the_fields_a_report_cannot_be_honest_without() -> None:
    """Required means a caller cannot build a document that omits it."""
    required = set(results_json_schema()["required"])
    for field in (
        "schema_version",
        "run_kind",
        "tool",
        "started_at",
        "finished_at",
        "limitation",
        "checks",
        "findings",
        "not_tested",
        "redaction",
    ):
        assert field in required, field


def test_a_finding_in_the_schema_cannot_omit_its_evidence_or_its_limit() -> None:
    """The two fields this project refuses to let a finding exist without."""
    finding = results_json_schema()["$defs"]["FindingOut"]
    assert set(finding["required"]) >= {"evidence", "does_not_establish", "check", "title"}
    evidence = results_json_schema()["$defs"]["EvidenceOut"]
    assert set(evidence["required"]) == {"what_was_examined", "excerpt", "how_to_reproduce"}


def test_the_committed_schema_parses_as_json_and_declares_its_dialect() -> None:
    document = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert document["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert document["$id"].endswith("docs/report.schema.json")
    assert "regenerate" in document["description"].lower()
