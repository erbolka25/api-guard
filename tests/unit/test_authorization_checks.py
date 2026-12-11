"""Module B's live checks, driven by a fake target so the behaviour under test is chosen.

**No socket is opened here.** `httpx2.MockTransport` answers inside the process, which is what
lets a test say "this target returns 200 to a cross-tenant read" and then assert that the check
reports it. A test against the real API could only ever assert the Passed branch, and the Passed
branch is the one that passes when a check is broken.

The vocabulary of these tests is therefore: build a target that behaves a certain way, run the
check, assert the status, the evidence and - the part that matters most - what the finding says
it does not establish.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable

import httpx2
import pytest

from api_guard.authorization_checks import (
    CHECK_CROSS_TENANT,
    CHECK_MASS_ASSIGNMENT,
    CROSS_TENANT_COST,
    MASS_ASSIGNMENT_COST,
    check_cross_tenant_authorization,
    check_mass_assignment,
    run_live_checks,
)
from api_guard.findings import Status, Subject
from api_guard.http_client import MAX_ALLOWED_RATE, BoundedClient, Budget
from api_guard.probes import PROBE_EMAIL_DOMAIN
from api_guard.target_scope import ScopeEntry

ENTRY = ScopeEntry(
    base_url="http://127.0.0.1:8000",
    authorized_by="built-in",
    purpose="the tool's own tests",
    expires=None,
    source="built-in",
)


class FakeClock:
    """A clock the test moves, so the rate cap costs no wall-clock time.

    The cap itself is NOT raised for these tests: `MAX_ALLOWED_RATE` is the client's own hard
    ceiling and it refused a budget above it when this file first tried one, which is the control
    working. Injecting the clock is the designed way round it - a test that proved a rate cap by
    waiting would be a test nobody runs, and one that raised the cap would be testing a client
    nobody ships.
    """

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def client_with(handler: Callable[[httpx2.Request], httpx2.Response], **kw) -> BoundedClient:
    budget = kw.pop("budget", Budget(max_requests=200, max_requests_per_second=MAX_ALLOWED_RATE))
    clock = FakeClock()
    return BoundedClient(
        ENTRY, budget, now=clock, sleep=clock.sleep,
        transport=httpx2.MockTransport(handler), **kw,
    )


class FakeTarget:
    """A target that registers accounts and serves notes, with the bug switchable.

    Deliberately stateful rather than a canned sequence of responses: a check that passed against
    a fixed script could be reading the wrong response for the wrong request and nobody would
    know. Here the ids are real, the notes belong to somebody, and the check has to drive the API
    correctly to learn anything.
    """

    def __init__(self, *, bola: bool = False, mass_assignment: bool = False) -> None:
        self.bola = bola
        self.mass_assignment = mass_assignment
        self.users: dict[str, dict] = {}          # token -> user
        self.notes: dict[str, dict] = {}          # note id -> note
        self.emails: list[str] = []
        self.requests: list[tuple[str, str]] = []

    def _user(self, request: httpx2.Request) -> dict | None:
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        return self.users.get(token)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        self.requests.append((request.method, path))
        body = json.loads(request.content) if request.content else {}

        if request.method == "POST" and path == "/api/v1/auth/register":
            self.emails.append(body["email"])
            user_id = str(uuid.uuid4())
            token = f"token-{user_id}"
            self.users[token] = {
                "id": user_id, "email": body["email"], "password": body["password"],
                "workspace": None,
            }
            return httpx2.Response(201, json={"id": user_id, "email": body["email"]})

        if request.method == "POST" and path == "/api/v1/auth/login":
            for token, user in self.users.items():
                if user["email"] == body["email"] and user["password"] == body["password"]:
                    return httpx2.Response(
                        200, json={"access_token": token, "token_type": "bearer"}
                    )
            return httpx2.Response(401, json={"detail": "Could not validate credentials"})

        if request.method == "POST" and path == "/api/v1/workspaces":
            user = self._user(request)
            if user is None:
                return httpx2.Response(401, json={"detail": "Could not validate credentials"})
            workspace_id = str(uuid.uuid4())
            user["workspace"] = workspace_id
            return httpx2.Response(201, json={"id": workspace_id, "name": body["name"]})

        if request.method == "POST" and path == "/api/v1/notes":
            user = self._user(request)
            if user is None:
                return httpx2.Response(401, json={"detail": "Could not validate credentials"})
            note_id = str(uuid.uuid4())
            note = {
                "id": note_id, "workspace_id": body["workspace_id"], "title": body["title"],
                "content": body["content"], "visibility": body["visibility"],
                "owner_user_id": user["id"],
            }
            self.notes[note_id] = note
            return httpx2.Response(201, json=note)

        if path.startswith("/api/v1/notes/"):
            note_id = path.rsplit("/", 1)[-1]
            user = self._user(request)
            if user is None:
                return httpx2.Response(401, json={"detail": "Could not validate credentials"})
            note = self.notes.get(note_id)
            if note is None:
                return httpx2.Response(404, json={"detail": "Not found"})
            mine = note["workspace_id"] == user["workspace"]

            if request.method == "GET":
                if mine or self.bola:
                    return httpx2.Response(200, json=note)
                return httpx2.Response(404, json={"detail": "Not found"})

            if request.method == "PATCH":
                if not mine:
                    return httpx2.Response(404, json={"detail": "Not found"})
                known = {"title", "content", "visibility"}
                extras = set(body) - known
                if extras and not self.mass_assignment:
                    return httpx2.Response(
                        422, json={"detail": [{"type": "extra_forbidden"} for _ in extras]}
                    )
                for key, value in body.items():
                    if key in known or self.mass_assignment:
                        note[key] = value
                return httpx2.Response(200, json=note)

        return httpx2.Response(404, json={"detail": "Not found"})


# ------------------------------------------------------------------- cross-tenant, both ways


def test_a_target_that_leaks_a_private_note_across_tenants_is_confirmed() -> None:
    target = FakeTarget(bola=True)
    result = check_cross_tenant_authorization(client_with(target))

    assert result.status is Status.CONFIRMED
    assert len(result.findings) == 2, "both directions are tried, so both are reported"
    finding = result.findings[0]
    assert finding.subject is Subject.LIVE_TARGET
    assert "PRIVATE note" in finding.title
    assert "< HTTP 200" in finding.evidence.excerpt
    assert result.requests_spent == 2, "the seeding is not charged to the scenario's own reads"


def test_a_target_that_refuses_the_cross_tenant_read_passes() -> None:
    """The true-negative branch. It is tested second on purpose: it is the branch a completely
    broken check also takes, so it means nothing without the test above."""
    result = check_cross_tenant_authorization(client_with(FakeTarget(bola=False)))
    assert result.status is Status.PASSED
    assert result.findings == []


def test_the_private_visibility_is_what_the_probe_notes_use() -> None:
    """A workspace-visible note would be readable by a fellow member, so a finding on one would
    be ambiguous. Private is the unambiguous case."""
    target = FakeTarget()
    check_cross_tenant_authorization(client_with(target))
    assert {note["visibility"] for note in target.notes.values()} == {"private"}


def test_each_probe_gets_its_own_workspace_so_there_really_are_two_tenants() -> None:
    target = FakeTarget()
    check_cross_tenant_authorization(client_with(target))
    workspaces = {note["workspace_id"] for note in target.notes.values()}
    assert len(workspaces) == 2, "one workspace would make this a same-tenant read"


# --------------------------------------------------------------------- mass assignment, both


def test_a_target_that_applies_an_unknown_field_is_confirmed() -> None:
    target = FakeTarget(mass_assignment=True)
    result = check_mass_assignment(client_with(target))

    assert result.status is Status.CONFIRMED
    (finding,) = result.findings
    assert "owner_user_id" in finding.title
    assert "> PATCH" in finding.evidence.excerpt
    assert "> GET" in finding.evidence.excerpt, "the read-back must be in the evidence"


def test_a_target_that_refuses_the_unknown_field_passes() -> None:
    result = check_mass_assignment(client_with(FakeTarget(mass_assignment=False)))
    assert result.status is Status.PASSED


def test_accepted_but_not_applied_is_passed_rather_than_confirmed() -> None:
    """The half that decides whether this check is honest.

    An API that accepts an unknown field and ignores it is untidy, not vulnerable. Reporting it
    would be reporting a finding with no consequence - and a report full of those is one nobody
    reads to the end.
    """
    class AcceptsAndIgnores(FakeTarget):
        def __call__(self, request: httpx2.Request) -> httpx2.Response:
            if request.method == "PATCH":
                note_id = request.url.path.rsplit("/", 1)[-1]
                note = self.notes[note_id]
                note["title"] = json.loads(request.content).get("title", note["title"])
                return httpx2.Response(200, json=note)  # unknown field silently dropped
            return super().__call__(request)

    result = check_mass_assignment(client_with(AcceptsAndIgnores()))
    assert result.status is Status.PASSED
    assert "not applied" in result.description


def test_an_unexpected_status_on_the_update_is_not_tested_rather_than_a_finding() -> None:
    """A 500 establishes nothing about mass assignment, and calling it a finding would be
    inventing one."""
    class Broken(FakeTarget):
        def __call__(self, request: httpx2.Request) -> httpx2.Response:
            if request.method == "PATCH":
                return httpx2.Response(500, json={"detail": "Internal Server Error"})
            return super().__call__(request)

    result = check_mass_assignment(client_with(Broken()))
    assert result.status is Status.NOT_TESTED
    assert "neither the expected 422 nor an acceptance" in (result.not_tested_because or "")


# ----------------------------------------------------------------- seeding, budget, hygiene


def test_a_target_that_refuses_registration_is_not_tested_not_a_finding() -> None:
    """The single most important negative in this module.

    A target that will not let the tool create state has told us **nothing** about its
    authorization. Reporting "could not set up" as a weakness would be inventing a finding, which
    this project forbids outright.
    """
    def refuses(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/v1/auth/register":
            return httpx2.Response(403, json={"detail": "registration is closed"})
        return httpx2.Response(404)

    for check in (check_cross_tenant_authorization, check_mass_assignment):
        result = check(client_with(refuses))
        assert result.status is Status.NOT_TESTED, check.__name__
        assert "HTTP 403" in (result.not_tested_because or "")
        assert result.findings == []


def test_a_login_that_returns_no_token_is_not_tested() -> None:
    def no_token(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/v1/auth/register":
            return httpx2.Response(201, json={"id": str(uuid.uuid4())})
        if request.url.path == "/api/v1/auth/login":
            return httpx2.Response(200, json={"token_type": "bearer"})
        return httpx2.Response(404)

    result = check_cross_tenant_authorization(client_with(no_token))
    assert result.status is Status.NOT_TESTED
    assert "no access_token" in (result.not_tested_because or "")


@pytest.mark.parametrize(
    ("check", "cost"),
    [
        (check_cross_tenant_authorization, CROSS_TENANT_COST),
        (check_mass_assignment, MASS_ASSIGNMENT_COST),
    ],
)
def test_a_scenario_is_skipped_whole_rather_than_started_and_abandoned(check, cost) -> None:
    """A scenario that spent half its requests and then ran out would report a partial result,
    and for an authorization check the partial result is the dangerous one: "the status was
    right" without the side-effect read is exactly the half that can be true while the data has
    already changed."""
    target = FakeTarget()
    client = client_with(target, budget=Budget(max_requests=cost - 1))
    result = check(client)
    assert result.status is Status.NOT_TESTED
    assert "skipped whole" in (result.not_tested_because or "")
    assert target.requests == [], "not a single request may be sent once it cannot finish"


def test_no_probe_credential_or_token_appears_in_any_finding() -> None:
    """The report must be pasteable into an issue.

    A bearer token or a password in the evidence would make the report itself the thing that
    needs protecting, which is the opposite of what a report is for.
    """
    target = FakeTarget(bola=True, mass_assignment=True)
    client = client_with(target)
    results = [
        check_cross_tenant_authorization(client),
        check_mass_assignment(client),
    ]
    rendered = json.dumps([
        {
            "title": f.title, "detail": f.detail, "excerpt": f.evidence.excerpt,
            "examined": f.evidence.what_was_examined,
            "reproduce": f.evidence.how_to_reproduce,
            "limit": f.does_not_establish,
        }
        for result in results for f in result.findings
    ])
    assert rendered, "this test proves nothing if no findings were produced"
    assert "Bearer " not in rendered
    assert "token-" not in rendered
    for user in target.users.values():
        assert user["password"] not in rendered
        assert user["email"] not in rendered


def test_every_probe_account_is_created_at_a_reserved_domain() -> None:
    """These are real rows in the target's database; the one thing they must not be is a usable
    mailbox.

    `example.com` is reserved by RFC 2606 - IANA holds it, nobody can register it, and it accepts
    no mail. The first version used `.invalid`, a stronger reservation, and the reference API
    **refused it**: `email-validator` rejects reserved names precisely because they cannot carry
    mail, so the two most important checks in the suite reported `Not tested` on every run. That
    was the API being right and this tool being wrong, and it was found by running the thing. See
    `api_guard/probes.py` for the full note.
    """
    target = FakeTarget()
    check_cross_tenant_authorization(client_with(target))
    assert target.emails, "no accounts were created, so this proves nothing"
    for email in target.emails:
        assert email.endswith(f"@{PROBE_EMAIL_DOMAIN}")
        assert email.endswith(".example.com")
        assert "api-guard-probe" in email, "a row must say which tool created it"


def test_two_runs_do_not_collide_on_an_account() -> None:
    first, second = FakeTarget(), FakeTarget()
    check_cross_tenant_authorization(client_with(first))
    check_cross_tenant_authorization(client_with(second))
    assert set(first.emails).isdisjoint(second.emails)


# ------------------------------------------------------------------------------ the runner


def test_the_runner_reports_the_remaining_checks_as_not_tested_when_the_budget_runs_out() -> None:
    """A run that spent its budget has still learned whatever the earlier checks learned.
    Throwing that away would make the budget a reason to report nothing at all."""
    target = FakeTarget(bola=True)
    client = client_with(target, budget=Budget(max_requests=CROSS_TENANT_COST))
    results = run_live_checks(client)

    by_name = {result.check: result for result in results}
    assert by_name[CHECK_CROSS_TENANT].status is Status.CONFIRMED
    assert by_name[CHECK_MASS_ASSIGNMENT].status is Status.NOT_TESTED
    assert "skipped whole" in (by_name[CHECK_MASS_ASSIGNMENT].not_tested_because or "")


def test_the_runner_can_select_one_check() -> None:
    client = client_with(FakeTarget())
    results = run_live_checks(client, only=(CHECK_MASS_ASSIGNMENT,))
    assert [result.check for result in results] == [CHECK_MASS_ASSIGNMENT]
