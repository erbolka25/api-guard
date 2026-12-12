"""The claim this whole phase rests on: each planted bug is **Confirmed** against the lab and
**Passed** against the reference API.

Both halves are required, and the second is the load-bearing one. A check that fires against the
lab proves it can see *something*; a check that also fires against the hardened API is not
detecting the bug, it is detecting which application it was pointed at. Only the pair isolates
the bug.

HOW THESE TESTS REACH THE APPLICATIONS
--------------------------------------
Through `TestClient`'s own transport, not over a socket. `TestClient` is an `httpx2.Client`, so
its transport is an `httpx2.BaseTransport` that `BoundedClient` accepts - which means the real
check code, the real budget and the real rate cap all run, while every request against the
*reference API* stays inside the test's transaction and is rolled back. A threaded `uvicorn` on a
loopback port was the alternative and was rejected: the live checks create accounts, workspaces
and notes, so a real server with its own engine would **commit** those rows into the test
database, and this suite's isolation strategy is that nothing is ever committed.

What that trades away is the socket, and it is already covered elsewhere: Phase 6a's tests drive
a real `ThreadingHTTPServer` on a loopback port, and the end-to-end runs against both
applications on 127.0.0.1:8000 and :8001 are recorded with their output in
`docs/DEVELOPMENT_LOG.md`.

**Only half of this file needs PostgreSQL.** Since the 2026-12-11 rewrite the lab has no database
at all - its state is a few dictionaries in this process - so the Confirmed half would run
anywhere. The file is still marked `integration` as a whole because the half that matters more,
the control group, *is* the real application and does need the database. Keeping both halves in
one file is deliberate: the claim is the pair, and a pair split across two files is a pair
somebody can half-delete.

**Every client address is explicit.** The lab refuses any request whose peer is not a loopback
address, and `TestClient` presents itself as `testclient` by default. Passing
`client=(TOOL_HOST, ...)` is the test saying which side of that control it is on.
"""

from __future__ import annotations

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api_guard.authorization_checks import (
    CHECK_CROSS_TENANT,
    CHECK_MASS_ASSIGNMENT,
    check_cross_tenant_authorization,
    check_mass_assignment,
)
from api_guard.config_checks import CHECK_SECURITY_HEADERS, check_security_headers
from api_guard.findings import Status, Subject
from api_guard.http_client import MAX_ALLOWED_RATE, BoundedClient, Budget
from api_guard.probes import seed_two_tenants
from api_guard.target_scope import ScopeEntry
from lab.vulnerable_app import (
    LAB_MARKER_HEADER,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    PLANTED_BUGS,
    create_vulnerable_app,
)
from lab.vulnerable_app import main as lab_main

pytestmark = pytest.mark.integration

#: The host the tool really sends, and therefore the host both applications here must allow.
#:
#: `tests/conftest.py` pins `allowed_hosts` to the TestClient's own host on purpose, so that the
#: Host allow-list is enabled for every test in the suite. That decision is kept - the list is
#: still a single named host, never `"*"` - but the name is changed to the one `BoundedClient`
#: sends, because the tool addresses a target as `http://127.0.0.1:<port>` and a test whose app
#: refused that header would be testing the allow-list rather than the checks. The first run of
#: this file failed exactly that way: `host_not_allowed`, HTTP 400, before any check ran.
TOOL_HOST = "127.0.0.1"
TOOL_BASE_URL = f"http://{TOOL_HOST}:8000"

#: Each planted bug, paired with the check that must find it. Built FROM `PLANTED_BUGS` rather
#: than retyped, so a bug added to the lab with no check named here is a `KeyError` in this
#: module rather than a weakness nobody is using to prove anything.
CHECK_FUNCTIONS = {
    CHECK_CROSS_TENANT: check_cross_tenant_authorization,
    CHECK_MASS_ASSIGNMENT: check_mass_assignment,
    CHECK_SECURITY_HEADERS: check_security_headers,
}


def bounded(app: FastAPI) -> tuple[BoundedClient, TestClient]:
    """A `BoundedClient` that reaches `app` in-process, through `TestClient`'s own transport."""
    # The peer address is given, not defaulted: the lab serves loopback clients only, and
    # `TestClient`'s own default peer (`testclient`) is refused with 403 by design.
    test_client = TestClient(app, client=(TOOL_HOST, 50_000))
    transport = test_client._transport  # noqa: SLF001
    # Asserted rather than assumed: a Starlette release that renames or retypes this must fail
    # here, loudly, instead of silently sending these tests somewhere else.
    assert isinstance(transport, httpx2.BaseTransport), (
        "TestClient's transport is no longer an httpx2.BaseTransport; these tests would no "
        "longer be reaching the application under test"
    )

    class Clock:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.now += seconds

    clock = Clock()
    client = BoundedClient(
        ScopeEntry(
            base_url=TOOL_BASE_URL,
            authorized_by="the tool's own integration tests",
            purpose="proving each planted bug is found",
            expires=None,
            source="built-in",
        ),
        Budget(max_requests=200, max_requests_per_second=MAX_ALLOWED_RATE),
        now=clock,
        sleep=clock.sleep,
        transport=transport,
    )
    return client, test_client


@pytest.fixture
def lab_app(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    """The lab. No database, no settings, no fixtures - the opt-in phrase and nothing else.

    This fixture used to take `test_database_url` and `db_session` and wire the lab into the test
    transaction, because the lab was the real application with three things removed. It needs
    neither now, and that shrinkage *is* the 2026-12-11 rewrite: a deliberately vulnerable
    application that cannot reach a database cannot reach the wrong one.
    """
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)
    monkeypatch.delenv(lab_main.ENVIRONMENT_VARIABLE, raising=False)
    return create_vulnerable_app()


# ------------------------------------------------------------- the lab and the tool agree


def test_every_planted_bug_names_a_check_this_module_runs() -> None:
    """The contract between the lab and the tool, asserted in one place.

    A planted bug whose `found_by` no check implements is a weakness nobody is using to prove
    anything; a check with no planted bug has no evidence that it works. Both are red here.
    """
    named = {bug.found_by for bug in PLANTED_BUGS}
    assert named == set(CHECK_FUNCTIONS), (
        "the lab's planted bugs and the checks exercised here have drifted apart"
    )


# --------------------------------------------------------------------- Confirmed, per bug


@pytest.mark.parametrize("bug", PLANTED_BUGS, ids=lambda bug: bug.bug_id)
def test_each_planted_bug_is_confirmed_against_the_lab(bug, lab_app: FastAPI) -> None:
    client, test_client = bounded(lab_app)
    with test_client:
        result = CHECK_FUNCTIONS[bug.found_by](client)

    assert result.status is Status.CONFIRMED, (
        f"{bug.bug_id} is planted in the lab but {bug.found_by} did not find it: "
        f"{result.status.value} / {result.not_tested_because}"
    )
    assert result.findings, "a Confirmed result with no findings cannot happen, but say so"
    for finding in result.findings:
        assert finding.subject is Subject.LIVE_TARGET
        assert finding.evidence.excerpt.strip()
        assert finding.does_not_establish.strip()


@pytest.fixture
def reference_app(app_factory) -> FastAPI:
    """The hardened application, allowing the host the tool sends. The control group."""
    return app_factory(allowed_hosts=[TOOL_HOST])


@pytest.mark.parametrize("bug", PLANTED_BUGS, ids=lambda bug: bug.bug_id)
def test_each_check_passes_against_the_reference_api(bug, reference_app: FastAPI) -> None:
    """The half that makes the half above mean something.

    A check that fires against both targets is detecting the application, not the bug.
    """
    client, test_client = bounded(reference_app)
    with test_client:
        result = CHECK_FUNCTIONS[bug.found_by](client)

    assert result.status is Status.PASSED, (
        f"{bug.found_by} reported {result.status.value} against the hardened reference API, so "
        f"it is not isolating {bug.bug_id}: "
        f"{[f.title for f in result.findings]} / {result.not_tested_because}"
    )


# ------------------------------------------------------- the findings say the right things


def test_the_cross_tenant_finding_shows_a_200_on_another_tenants_private_note(
    lab_app: FastAPI,
) -> None:
    client, test_client = bounded(lab_app)
    with test_client:
        result = check_cross_tenant_authorization(client)

    assert len(result.findings) == 2, "both directions are tried, so both are reported"
    for finding in result.findings:
        assert "PRIVATE note" in finding.title
        assert "< HTTP 200" in finding.evidence.excerpt
        assert '"visibility": "private"' in finding.evidence.excerpt
        assert "That every note is exposed" in finding.does_not_establish


def test_the_mass_assignment_finding_proves_the_side_effect_not_just_the_status(
    lab_app: FastAPI,
) -> None:
    """Both halves, against a real database: accepted **and** applied.

    The read-back is the half that matters. A check satisfied by a 200 would pass against an API
    that accepted the field and ignored it, which is untidy rather than vulnerable.
    """
    client, test_client = bounded(lab_app)
    with test_client:
        result = check_mass_assignment(client)

    (finding,) = result.findings
    assert "> PATCH" in finding.evidence.excerpt
    assert "> GET" in finding.evidence.excerpt, "the read-back must be in the evidence"
    assert "owner_user_id" in finding.title


def test_the_header_finding_covers_the_error_responses_too(lab_app: FastAPI) -> None:
    client, test_client = bounded(lab_app)
    with test_client:
        result = check_security_headers(client)

    statuses = {finding.title.split("HTTP ")[1].split(")")[0] for finding in result.findings}
    assert "200" in statuses
    assert statuses - {"200"}, (
        "the sample must include a non-200, or the claim that EVERY response carries the "
        "headers is untested"
    )


# ------------------------------------------------------------------- the lab is identifiable


def test_every_lab_response_carries_the_marker_so_evidence_names_its_target(
    lab_app: FastAPI,
) -> None:
    """A report's evidence identifies the lab without anyone having to be trusted about it."""
    client, test_client = bounded(lab_app)
    with test_client:
        response = client.request("GET", "/api/v1/health")
    assert response.headers.get(LAB_MARKER_HEADER) == "deliberately-vulnerable"


def test_the_reference_api_carries_no_lab_marker(reference_app: FastAPI) -> None:
    client, test_client = bounded(reference_app)
    with test_client:
        response = client.request("GET", "/api/v1/health")
    assert LAB_MARKER_HEADER not in response.headers


# --------------------------------------------------------------- seeding against a real DB


def test_two_probes_really_are_two_tenants_in_the_database(reference_app: FastAPI) -> None:
    """The seeding is what makes a cross-tenant claim meaningful, so it is checked directly
    against PostgreSQL rather than inferred from a check's verdict."""
    client, test_client = bounded(reference_app)
    with test_client:
        first, second = seed_two_tenants(client)

    assert first.user_id and second.user_id and first.user_id != second.user_id
    assert first.workspace_id != second.workspace_id
    assert first.note_id != second.note_id
    assert first.email != second.email
