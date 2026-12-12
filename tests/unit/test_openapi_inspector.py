"""Module A: the offline checks, and the limits they must state.

**No test in this file opens a socket**, because the module cannot: it takes a path. That is the
one thing about module A that needs no defending, so these tests spend their effort on the two
things that do — whether a finding says the right thing about the *document* rather than about the
API, and whether the public allow-list behaves as a curation tool rather than as a mute button.

Most of the file runs against documents the tests build, so a shape can be constructed on demand.
Four tests run against **this project's own committed `docs/openapi.json`**, because a checker
tested only on documents the test wrote is a checker tested against the test's idea of OpenAPI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from api_guard.findings import Status, Subject
from api_guard.openapi_inspector import (
    CHECK_DEPRECATED,
    CHECK_SECURITY_DECLARED,
    CHECK_SECURITY_DISABLED,
    OPERATION_METHODS,
    DocumentUnusable,
    check_deprecated_operations,
    check_security_declared,
    check_security_explicitly_disabled,
    describe_inventory,
    inspect,
    load_document,
    shape_document,
)

SNAPSHOT = Path("docs/openapi.json")

#: The five operations this project's reference API publishes without a credential on purpose.
#: Written out here rather than imported from `app`, deliberately: `api_guard` must not import
#: the application, and a test that shared a constant with the thing under test would prove the
#: two agree with themselves.
REFERENCE_API_PUBLIC = (
    "POST /api/v1/auth/login",
    "POST /api/v1/auth/refresh",
    "POST /api/v1/auth/register",
    "GET /api/v1/health",
    "GET /api/v1/health/ready",
)


def document(
    paths: dict[str, Any],
    *,
    security: list[Any] | None = None,
    schemes: dict[str, Any] | None = None,
):
    payload: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "Built by a test", "version": "9.9.9"},
        "paths": paths,
    }
    if security is not None:
        payload["security"] = security
    if schemes is not None:
        payload["components"] = {"securitySchemes": schemes}
    return shape_document(payload, source="built-by-a-test.json")


# ------------------------------------------------------------------------------ shaping


def test_a_path_items_non_method_keys_are_not_counted_as_operations() -> None:
    """`parameters`, `summary` and `$ref` are not operations. Counting one is the obvious way to
    produce a number that looks precise and is wrong."""
    doc = document(
        {
            "/a": {
                "get": {},
                "post": {},
                "parameters": [{"name": "x", "in": "query"}],
                "summary": "not an operation",
                "$ref": "#/components/pathItems/Thing",
            }
        }
    )
    assert {op.name for op in doc.operations} == {"GET /a", "POST /a"}
    assert doc.paths == ("/a",)


def test_every_http_method_openapi_allows_is_recognised() -> None:
    doc = document({"/a": dict.fromkeys(OPERATION_METHODS, {})})
    assert len(doc.operations) == len(OPERATION_METHODS) == 8


def test_absent_security_and_an_empty_security_list_are_not_collapsed() -> None:
    """The distinction the whole module turns on. Absent means "inherit the default", which is
    usually an oversight; `[]` means "override the default with nothing", which somebody typed."""
    doc = document({"/absent": {"get": {}}, "/empty": {"get": {"security": []}}})
    by_name = {op.name: op for op in doc.operations}
    assert by_name["GET /absent"].security is None
    assert by_name["GET /empty"].security == []


def test_a_malformed_security_value_is_treated_as_absent_not_as_present() -> None:
    """A `security` that is a string says nothing a client can use. Reading it as "declared"
    would be the one interpretation that hides the problem."""
    doc = document({"/a": {"get": {"security": "Bearer"}}})
    assert doc.operations[0].security is None
    assert check_security_declared(doc).status is Status.CONFIRMED


def test_an_operation_inherits_the_document_level_default() -> None:
    doc = document({"/a": {"get": {}}}, security=[{"Bearer": []}])
    assert doc.effective_security(doc.operations[0]) == [{"Bearer": []}]
    assert check_security_declared(doc).status is Status.PASSED


def test_an_empty_security_list_overrides_the_document_default() -> None:
    doc = document({"/a": {"get": {"security": []}}}, security=[{"Bearer": []}])
    assert doc.effective_security(doc.operations[0]) == []


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("[1, 2]", "does not hold an object"),
        ('{"info": {}}', "no 'paths' object"),
        ('{"paths": []}', "no 'paths' object"),
        ('{"paths": {}, "security": "Bearer"}', "top-level 'security' is not a list"),
        ("not json", "not valid JSON"),
    ],
)
def test_a_document_this_module_cannot_read_is_not_a_finding(
    tmp_path: Path, payload: str, expected: str
) -> None:
    """`DocumentUnusable`, not a finding. "This is not an OpenAPI document" is a fact about the
    input, and reporting it as a weakness in the API it was meant to describe would be inventing
    one - the same line `ServiceUnavailable` draws in the HTTP client."""
    path = tmp_path / "doc.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(DocumentUnusable, match=expected):
        load_document(path)


def test_a_missing_file_is_unusable_rather_than_a_crash(tmp_path: Path) -> None:
    with pytest.raises(DocumentUnusable, match="cannot read"):
        load_document(tmp_path / "absent.json")


# -------------------------------------------------------------- the undeclared-security check


def test_an_operation_with_no_security_anywhere_is_confirmed() -> None:
    doc = document({"/a": {"get": {"operationId": "a_get"}}})
    result = check_security_declared(doc)
    assert result.status is Status.CONFIRMED
    assert result.requests_spent == 0
    (finding,) = result.findings
    assert finding.subject is Subject.DOCUMENT
    assert "GET /a" in finding.title
    assert json.loads(finding.evidence.excerpt)["security"] is None
    assert finding.evidence.how_to_reproduce.startswith("api-guard inspect-openapi")


def test_the_finding_says_a_public_endpoint_may_be_intentional() -> None:
    """The load-bearing sentence of the whole module. Without it this check reads as
    "unauthenticated endpoint found", which is a claim the document cannot support."""
    (finding,) = check_security_declared(document({"/a": {"get": {}}})).findings
    limit = finding.does_not_establish
    assert "That the operation is actually unauthenticated" in limit
    assert "A public endpoint is a legitimate design" in limit
    assert "cannot know which of yours are intended to be public" in limit
    assert "declares a scheme and does not enforce it" in limit, (
        "the finding must also name the opposite error this check cannot see"
    )


def test_the_public_allow_list_silences_exactly_the_named_operations() -> None:
    doc = document({"/health": {"get": {}}, "/secret": {"get": {}}})
    result = check_security_declared(doc, public_allow_list=["GET /health"])
    assert result.status is Status.CONFIRMED
    assert [f.title.split(" declares")[0] for f in result.findings] == ["GET /secret"]


def test_an_allow_list_naming_an_operation_that_does_not_exist_changes_nothing() -> None:
    """A stale entry must not make the check weaker *or* throw. It is a curation list somebody
    maintains by hand, so the common state is slightly out of date."""
    doc = document({"/secret": {"get": {}}})
    result = check_security_declared(doc, public_allow_list=["GET /gone", "POST /never"])
    assert result.status is Status.CONFIRMED
    assert len(result.findings) == 1


def test_no_built_in_public_allow_list_exists() -> None:
    """The default must be "report everything", not a guess about somebody else's API.

    A built-in list would be silently right for this project's reference API and silently wrong
    for every other document - the worst available failure mode, because nothing would say so.
    """
    doc = document({"/health": {"get": {}}, "/metrics": {"get": {}}, "/login": {"post": {}}})
    assert len(check_security_declared(doc).findings) == 3


# ---------------------------------------------------------------- the explicit-override check


def test_an_explicit_empty_security_list_is_its_own_finding() -> None:
    doc = document({"/a": {"get": {"security": []}}}, security=[{"Bearer": []}])
    result = check_security_explicitly_disabled(doc)
    assert result.status is Status.CONFIRMED
    (finding,) = result.findings
    assert "disabling authentication" in finding.title
    assert "not something a generator produces by accident" in finding.detail


def test_the_public_allow_list_cannot_silence_an_explicit_override() -> None:
    """The reason the two checks are separate rather than one with a flag.

    `--public` exists to silence omissions. An operation that overrides the document's default
    with nothing is not an omission - somebody typed it, and it survives the document gaining a
    default later, so it is the one still wrong after the obvious fix. If one check reported
    both, the deliberate case would hide inside a list of accidents and the allow-list that
    silences the accidents would silence it too.
    """
    doc = document({"/a": {"get": {"security": []}}}, security=[{"Bearer": []}])
    results = {r.check: r for r in inspect(doc, public_allow_list=["GET /a"])}
    assert results[CHECK_SECURITY_DECLARED].status is Status.PASSED
    assert results[CHECK_SECURITY_DISABLED].status is Status.CONFIRMED


def test_an_operation_merely_missing_security_is_not_reported_as_an_override() -> None:
    doc = document({"/a": {"get": {}}})
    assert check_security_explicitly_disabled(doc).status is Status.PASSED


# -------------------------------------------------------------------- the deprecation check


def test_a_deprecated_operation_is_confirmed_and_not_called_a_vulnerability() -> None:
    doc = document({"/old": {"get": {"deprecated": True, "summary": "superseded"}}})
    result = check_deprecated_operations(doc)
    assert result.status is Status.CONFIRMED
    (finding,) = result.findings
    assert finding.does_not_establish.startswith("That the operation is vulnerable")
    assert "attack-surface observation" in finding.does_not_establish


def test_deprecated_false_and_absent_are_both_fine() -> None:
    doc = document({"/a": {"get": {}}, "/b": {"get": {"deprecated": False}}})
    assert check_deprecated_operations(doc).status is Status.PASSED


# ------------------------------------------------------- against this project's own document


def test_the_committed_document_passes_every_check_with_its_real_public_list() -> None:
    """The true-negative half, and it is the half that decides whether this tool is usable.

    A checker that reports findings on a correctly built API is one somebody stops running, and
    then it reports nothing about anything. The five operations named are the five this API
    publishes without a credential on purpose.
    """
    doc = load_document(SNAPSHOT)
    results = inspect(doc, public_allow_list=REFERENCE_API_PUBLIC)
    assert [r.status for r in results] == [Status.PASSED] * 3, [
        (r.check, [f.title for f in r.findings]) for r in results
    ]


def test_the_committed_document_reports_exactly_the_public_five_with_no_allow_list() -> None:
    """The true-positive half. With nothing named public, the check must find precisely the
    operations that declare no scheme - no more, which would be noise, and no fewer, which would
    mean the check cannot see what it is for.

    This is also the non-vacuity proof for the test above: that one passes trivially if the check
    never reports anything at all.
    """
    doc = load_document(SNAPSHOT)
    result = check_security_declared(doc)
    assert result.status is Status.CONFIRMED
    reported = {f.title.split(" declares")[0] for f in result.findings}
    assert reported == set(REFERENCE_API_PUBLIC)


def test_the_committed_document_declares_a_bearer_scheme_and_uses_it_widely() -> None:
    """A guard against the whole check becoming vacuous.

    If the application ever stopped emitting `security` on *any* operation, every test above
    would still pass with the allow-list extended, and this module would be checking nothing.
    """
    doc = load_document(SNAPSHOT)
    assert doc.security_schemes == ("Bearer",)
    declared = [op for op in doc.operations if doc.effective_security(op)]
    assert len(declared) >= 16
    assert len(declared) == len(doc.operations) - len(REFERENCE_API_PUBLIC)


def test_the_inventory_marks_each_operation_open_or_authenticated() -> None:
    rendered = describe_inventory(load_document(SNAPSHOT))
    assert "security schemes: Bearer" in rendered
    assert "[OPEN] GET     /api/v1/health" in rendered
    assert "[auth] GET     /api/v1/users/me" in rendered
    assert rendered.count("[OPEN]") == len(REFERENCE_API_PUBLIC)


def test_the_inventory_is_not_dressed_up_as_a_passing_check() -> None:
    """It returns a string, not a `CheckResult`. An inventory has no pass or fail, and a check
    that always passes puts a reassuring green line in a report for having counted something."""
    assert isinstance(describe_inventory(load_document(SNAPSHOT)), str)
    assert {r.check for r in inspect(load_document(SNAPSHOT))} == {
        CHECK_SECURITY_DECLARED,
        CHECK_SECURITY_DISABLED,
        CHECK_DEPRECATED,
    }


def test_no_module_a_check_spends_a_request() -> None:
    """Offline is a design rule, not a coincidence, so it is asserted rather than assumed."""
    results = inspect(load_document(SNAPSHOT), public_allow_list=REFERENCE_API_PUBLIC)
    assert [r.requests_spent for r in results] == [0, 0, 0]
