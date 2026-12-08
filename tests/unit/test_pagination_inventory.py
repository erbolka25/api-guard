"""Every list endpoint caps its page size, enumerated from the app's own OpenAPI schema (API4).

The threat is **T4.1**: `GET /notes?limit=1000000` is one request that asks the database for a
million rows and the serialiser for a million objects. The defence is a declared maximum on the
`limit` query parameter, which FastAPI turns into a 422 before the handler runs - so the cost of
an absurd page is a validation error rather than a query.

Why this is an *inventory* test rather than four assertions
-----------------------------------------------------------
Four assertions, one per endpoint that exists today, would all pass on the day somebody adds a
fifth list endpoint without a cap. That is the failure mode this project keeps designing against:
the audit-coverage inventory in 3b, the admin-route guard inventory in 3c-2, the permission
matrix in 3a. Each one enumerates from the application's **own** OpenAPI schema and asserts a
property of every member, so a new route is *in scope automatically* and a gap is a red test
instead of something found during an incident.

What "list endpoint" means here, and the second net under the heuristic
-----------------------------------------------------------------------
A GET is treated as a list endpoint if its 200 response is an array, or an object with an array
property (every page model in this API is `{<items>: [...], next_cursor: ...}`). That is a
*shape* heuristic and a heuristic can be fooled, so the check also covers **any GET that declares
a `limit` parameter at all**, whatever its response looks like. A new endpoint therefore has to
evade both nets to go uncapped: it must neither return a collection nor call its parameter
`limit`, at which point it is not the thing this test is about.

Non-vacuity is `test_an_uncapped_limit_is_caught`: the same checker, run against a throwaway app
whose `limit` has no maximum, asserting it is reported. Without it this file would pass against a
checker that always returned "no problems".
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import FastAPI, Query
from pydantic import BaseModel

from app.main import create_app
from tests.conftest import make_settings

#: The largest page any endpoint in this API may serve. Not a per-endpoint number: this is the
#: ceiling the *inventory* enforces, and each service is free to be stricter. 50 is what all four
#: of today's endpoints use (`MAX_LIMIT` in each service module), and the inventory asserts
#: `<= 50` rather than `== 50` so tightening one endpoint is not a test failure while loosening
#: any of them is.
MAX_PAGE_SIZE = 50


class _ProbePage(BaseModel):
    """A collection-shaped response for the non-vacuity app below.

    Module level, not nested inside the test: FastAPI builds a response model from the
    annotation, and a model defined inside a function is an unresolvable forward reference by
    the time `openapi()` runs.
    """

    items: list[str]

#: The list endpoints that exist today. Asserted as an equality, not a subset, for the reason
#: every other inventory in this project gives: a subset check cannot notice a route that
#: *disappeared*, and a route disappearing from an inventory is how a control stops being tested
#: without anybody deciding that it should.
EXPECTED_LIST_ENDPOINTS = {
    ("get", "/api/v1/users/me/security-events"),
    ("get", "/api/v1/workspaces"),
    ("get", "/api/v1/notes"),
    ("get", "/api/v1/admin/audit-events"),
}


def _resolve(schema: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    """Follow a single ``$ref`` into ``components.schemas``.

    One level is enough and deliberately not recursive: every page model in this API is a
    top-level `$ref` to an object whose item property is inline. A general resolver would be more
    code with more ways to be wrong, and the shape it would handle does not exist here.
    """
    ref = schema.get("$ref")
    if not ref:
        return schema
    name = ref.rsplit("/", 1)[-1]
    resolved = spec.get("components", {}).get("schemas", {}).get(name, {})
    return resolved if isinstance(resolved, dict) else {}


def _returns_a_collection(operation: dict[str, Any], spec: dict[str, Any]) -> bool:
    content = (operation.get("responses", {}).get("200", {}).get("content") or {})
    schema = _resolve((content.get("application/json") or {}).get("schema", {}) or {}, spec)
    if schema.get("type") == "array":
        return True
    properties = schema.get("properties") or {}
    return any(
        isinstance(prop, dict) and prop.get("type") == "array" for prop in properties.values()
    )


def _limit_parameter(operation: dict[str, Any]) -> dict[str, Any] | None:
    for parameter in operation.get("parameters") or []:
        if parameter.get("name") == "limit" and parameter.get("in") == "query":
            return parameter
    return None


def list_endpoints(spec: dict[str, Any]) -> set[tuple[str, str]]:
    """Every ``(method, path)`` this inventory holds to the page-cap rule.

    The union of the two nets described in the module docstring: it returns a collection, or it
    declares a `limit`.
    """
    found: set[tuple[str, str]] = set()
    for path, operations in spec.get("paths", {}).items():
        for method, operation in operations.items():
            if method != "get" or not isinstance(operation, dict):
                continue
            if _returns_a_collection(operation, spec) or _limit_parameter(operation):
                found.add((method, path))
    return found


def page_cap_problems(spec: dict[str, Any]) -> list[str]:
    """Every list endpoint whose ``limit`` is missing, unbounded or too generous.

    A function returning problems rather than a function asserting them, so that the same code
    can be pointed at a deliberately broken app and *checked for finding the break* - which is
    what makes the non-vacuity test at the bottom possible at all.
    """
    problems: list[str] = []
    for method, path in sorted(list_endpoints(spec)):
        operation = spec["paths"][path][method]
        where = f"{method.upper()} {path}"
        parameter = _limit_parameter(operation)
        if parameter is None:
            problems.append(f"{where}: returns a collection but declares no `limit` parameter")
            continue
        schema = parameter.get("schema") or {}
        if schema.get("type") != "integer":
            problems.append(f"{where}: `limit` is not declared as an integer")
            continue
        maximum = schema.get("maximum")
        if maximum is None:
            problems.append(f"{where}: `limit` has no declared maximum")
        elif maximum > MAX_PAGE_SIZE:
            problems.append(
                f"{where}: `limit` allows up to {maximum}, above the {MAX_PAGE_SIZE} ceiling"
            )
        minimum = schema.get("minimum")
        if minimum is None or minimum < 1:
            # A `limit` of 0 would be a query that returns nothing and a page whose `next_cursor`
            # never advances - a client looping on it would make unbounded requests that make no
            # progress, which is a resource problem wearing the clothes of a correctness one.
            problems.append(f"{where}: `limit` permits a non-positive page size")
    return problems


def test_every_list_endpoint_caps_its_page_size() -> None:
    """The inventory itself. A new list endpoint without a declared maximum fails here."""
    spec = create_app(make_settings()).openapi()
    assert page_cap_problems(spec) == []


def test_the_set_of_list_endpoints_is_the_expected_one() -> None:
    """Enumeration, asserted as an equality.

    The companion to the test above: that one says "every endpoint found is capped", this one
    says "the endpoints found are the ones we know about". Together they mean a new list endpoint
    cannot be both uncapped and invisible - it either fails the cap check or changes this set.
    """
    spec = create_app(make_settings()).openapi()
    assert list_endpoints(spec) == EXPECTED_LIST_ENDPOINTS


def test_every_cap_is_the_one_the_service_configured() -> None:
    """The declared maximum equals each service's own ``MAX_LIMIT``, read from the code.

    Not a literal 50 four times. The ceiling in `pagination.py`'s docstring is deliberately *per
    endpoint* - a page size is a policy decision about one collection - so this reads each
    service's constant and asserts the route published that number. A route that hardcoded 50
    while its service said 20 would pass the inventory above and serve pages the service never
    agreed to.
    """
    from app.services import (
        admin_service,
        note_service,
        security_events_service,
        workspace_service,
    )

    expected = {
        "/api/v1/users/me/security-events": security_events_service.MAX_LIMIT,
        "/api/v1/workspaces": workspace_service.MAX_LIMIT,
        "/api/v1/notes": note_service.MAX_LIMIT,
        "/api/v1/admin/audit-events": admin_service.MAX_LIMIT,
    }
    spec = create_app(make_settings()).openapi()
    declared = {
        path: (_limit_parameter(spec["paths"][path][method]) or {}).get("schema", {}).get("maximum")
        for method, path in sorted(list_endpoints(spec))
    }
    assert declared == expected


def test_an_uncapped_limit_is_caught() -> None:
    """**Non-vacuity.** The checker, pointed at a list endpoint with no maximum, reports it.

    Three deliberate breaks in one app, because the checker has three branches and a probe that
    exercised one would leave the other two unverified: a `limit` with no maximum at all, a
    `limit` whose maximum is above the ceiling, and a collection endpoint with no `limit`.
    """

    app = FastAPI()

    @app.get("/unbounded")
    def unbounded(limit: int = 20) -> _ProbePage:  # no Query(le=...) at all
        return _ProbePage(items=[])

    @app.get("/too-generous")
    def too_generous(
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE + 1)] = 20,
    ) -> _ProbePage:
        return _ProbePage(items=[])

    @app.get("/no-limit-at-all")
    def no_limit_at_all() -> _ProbePage:
        return _ProbePage(items=[])

    problems = page_cap_problems(app.openapi())

    assert any("no declared maximum" in problem for problem in problems), problems
    assert any(f"above the {MAX_PAGE_SIZE} ceiling" in problem for problem in problems), problems
    assert any("declares no `limit` parameter" in problem for problem in problems), problems
    assert len(problems) >= 3
