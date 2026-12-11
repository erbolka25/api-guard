"""Module B: the live checks. What the running target actually does, not what it says.

Module A reads a document. This module drives the API and reports on behaviour, so its findings
carry `Subject.LIVE_TARGET` and its evidence is a real request and a real response. It is the
strong half of the tool, and the expensive one: every check here spends requests from the
`BoundedClient`'s budget and is subject to its rate cap.

WHY THESE CHECKS SEED THEIR OWN STATE
-------------------------------------
A cross-tenant test needs two tenants that are genuinely unrelated, and there is no honest way to
get those from the outside without creating them. So each run registers two throwaway accounts
through the public `POST /auth/register`, gives each its own workspace and its own **private**
note, and then has each try to read the other's. Everything goes through the API the tool is
testing - no database access, no fixtures, no credentials to supply.

**This writes to the target, and that is stated rather than buried.** The CLI prints it before
the first write, the report header repeats it, and the accounts are created at a domain under
`.invalid`, which RFC 2606 reserves so that it can never resolve - the probe accounts therefore
cannot receive mail anywhere, ever. Combined with the scope control's loopback-only rule, the
blast radius is a local database that an operator chose to point the tool at. It is still a write,
and a reader of the report is told so.

WHAT A CONFIRMED FINDING HERE DOES AND DOES NOT MEAN
----------------------------------------------------
A Confirmed finding is one request that really happened against a target that really answered, and
the evidence holds both. It still does not mean "the API is insecure": it means this scenario, on
this build, behaved this way. A Passed result means less again - the scenario was tried and the
expected refusal happened - and every finding and description here says which.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Any

from api_guard.findings import (
    CheckResult,
    Evidence,
    Finding,
    Subject,
    confirmed,
    not_tested,
    passed,
)
from api_guard.http_client import BoundedClient, BudgetExhausted, ServiceUnavailable

CHECK_CROSS_TENANT = "cross-tenant-authorization"
CHECK_MASS_ASSIGNMENT = "mass-assignment"

#: What one scenario costs, so a check can reserve its whole run up front via
#: `BoundedClient.has_budget_for`. Seeding one probe is four requests (register, login,
#: workspace, note); each scenario seeds two and then makes its own.
#:
#: Reserved whole rather than spent request by request, for the reason the client's own docstring
#: gives: a scenario that spent half its requests and then ran out would report a partial result,
#: and a partial result from an authorization check is the worst kind - "the status was right"
#: without the side-effect read is exactly the half that can be true while the data has changed.
SEED_COST_PER_PROBE = 4
CROSS_TENANT_COST = 2 * SEED_COST_PER_PROBE + 2
MASS_ASSIGNMENT_COST = 2 * SEED_COST_PER_PROBE + 2

#: RFC 2606 reserves `.invalid` so that it can never be delegated. A probe account therefore
#: cannot receive mail anywhere, which is the property that matters: these are real accounts in
#: the target's database, and the one thing they must never be is a usable mailbox.
PROBE_EMAIL_DOMAIN = "api-guard-probe.invalid"

#: Long enough for the reference API's 12-character floor, and random per run so two runs never
#: collide on an account. Not a secret worth protecting - it authenticates a throwaway account on
#: a loopback target - but generated with `secrets` anyway, because a predictable password on an
#: account the tool creates is a door somebody else can walk through on a shared machine.
_PASSWORD_BYTES = 18


class SeedFailed(Exception):
    """The tool could not create the state a check needs.

    **Never a finding.** A target that refuses to register an account, or answers registration
    with a shape this tool does not understand, has told us nothing about its authorization - and
    reporting "could not set up" as a weakness would be inventing one. It becomes `Not tested`
    with the reason, which is the honest status.
    """


@dataclass(frozen=True)
class Probe:
    """One throwaway identity, with the state it owns on the target."""

    label: str
    email: str
    password: str
    user_id: str
    token: str
    workspace_id: str = ""
    note_id: str = ""

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


def _excerpt(method: str, path: str, status: int, body: object, *, sent: object = None) -> str:
    """A request/response excerpt for a finding. Never carries a token or a password.

    The `Authorization` header is deliberately absent from every excerpt this module builds: the
    report must be pasteable into an issue, and a bearer token in the evidence would make the
    report itself the thing that needs protecting. Which identity sent the request is recorded by
    its label instead, which is what a reader actually needs.
    """
    lines = [f"> {method} {path}"]
    if sent is not None:
        lines.append(f"> {json.dumps(sent, sort_keys=True)}")
    lines.append(f"< HTTP {status}")
    rendered = json.dumps(body, indent=2, sort_keys=True) if body is not None else "(no body)"
    if len(rendered) > 800:
        rendered = rendered[:800] + "\n  ... (truncated)"
    lines.extend(f"< {line}" for line in rendered.splitlines())
    return "\n".join(lines)


def _json_or_none(response: Any) -> Any:
    try:
        return response.json()
    except (ValueError, TypeError):
        return None


def _seed_probe(client: BoundedClient, label: str) -> Probe:
    """Register, log in, make a workspace, make a PRIVATE note. Four requests."""
    email = f"{label}-{secrets.token_hex(8)}@{PROBE_EMAIL_DOMAIN}"
    password = secrets.token_urlsafe(_PASSWORD_BYTES)

    registered = client.request("POST", "/api/v1/auth/register", json={
        "email": email, "password": password,
    })
    if registered.status_code not in (200, 201):
        raise SeedFailed(
            f"registering a probe account returned HTTP {registered.status_code}; the target may "
            "not allow registration, so no cross-tenant scenario could be set up"
        )
    user = _json_or_none(registered) or {}
    user_id = str(user.get("id", ""))

    logged_in = client.request("POST", "/api/v1/auth/login", json={
        "email": email, "password": password,
    })
    if logged_in.status_code != 200:
        raise SeedFailed(
            f"logging in as a freshly registered probe returned HTTP {logged_in.status_code}"
        )
    token = str((_json_or_none(logged_in) or {}).get("access_token", ""))
    if not token:
        raise SeedFailed("the login response carried no access_token this tool could read")

    probe = Probe(
        label=label, email=email, password=password, user_id=user_id, token=token,
    )

    workspace = client.request(
        "POST", "/api/v1/workspaces",
        json={"name": f"api-guard probe {label}"}, headers=probe.auth,
    )
    if workspace.status_code not in (200, 201):
        raise SeedFailed(
            f"creating a probe workspace returned HTTP {workspace.status_code}"
        )
    workspace_id = str((_json_or_none(workspace) or {}).get("id", ""))

    note = client.request(
        "POST", "/api/v1/notes",
        json={
            "workspace_id": workspace_id,
            "title": f"api-guard probe note ({label})",
            # The content names what this row is, so an operator who finds it in a local database
            # a week later knows what created it and that it is safe to delete.
            "content": (
                "Created by the api-guard security-testing CLI as test state for the "
                "cross-tenant authorization check. Safe to delete."
            ),
            # PRIVATE, which is the strongest case: a private note is unreadable even by a fellow
            # member of its own workspace, so another tenant reading it is unambiguous.
            "visibility": "private",
        },
        headers=probe.auth,
    )
    if note.status_code not in (200, 201):
        raise SeedFailed(f"creating a probe note returned HTTP {note.status_code}")
    note_id = str((_json_or_none(note) or {}).get("id", ""))
    if not note_id:
        raise SeedFailed("the note-creation response carried no id this tool could read")

    return Probe(
        label=label, email=email, password=password, user_id=user_id, token=token,
        workspace_id=workspace_id, note_id=note_id,
    )


def _seed_two_tenants(client: BoundedClient) -> tuple[Probe, Probe]:
    first = _seed_probe(client, "tenant-a")
    second = _seed_probe(client, "tenant-b")
    if first.workspace_id and first.workspace_id == second.workspace_id:
        raise SeedFailed(
            "both probe accounts were given the same workspace id, so there are not two tenants "
            "to test across"
        )
    return first, second


def check_cross_tenant_authorization(client: BoundedClient) -> CheckResult:
    """Can one tenant read another tenant's PRIVATE note by its id? (OWASP API1.)

    The textbook BOLA scenario, and the one this project spends most of its design on. Two
    unrelated accounts, each with its own workspace and its own private note, and each asks for
    the other's note by id with a perfectly valid token of its own.

    **The expected answer is 404, not 403**, and the check accepts either as a refusal while
    saying which it saw. A 403 on a note in a workspace the caller is not a member of would
    confirm the note exists, which is an existence oracle - the reference API returns 404 for "no
    such note" and "not yours" alike, and the distinction is worth recording in the evidence even
    though both are refusals.
    """
    description = (
        "a tenant cannot read another tenant's private note by id, using a valid token of "
        "their own"
    )
    if not client.has_budget_for(CROSS_TENANT_COST):
        return not_tested(
            CHECK_CROSS_TENANT,
            description,
            (
                f"this scenario needs {CROSS_TENANT_COST} requests and only "
                f"{client.requests_remaining} remain in the run's budget; it was skipped whole "
                "rather than started and abandoned half-way"
            ),
        )
    try:
        first, second = _seed_two_tenants(client)
    except SeedFailed as exc:
        return not_tested(CHECK_CROSS_TENANT, description, str(exc))
    except ServiceUnavailable as exc:
        return not_tested(
            CHECK_CROSS_TENANT, description, f"the target stopped answering while seeding: {exc}"
        )

    findings: list[Finding] = []
    spent_before = client.requests_made
    for reader, owner in ((second, first), (first, second)):
        path = f"/api/v1/notes/{owner.note_id}"
        response = client.request("GET", path, headers=reader.auth)
        body = _json_or_none(response)
        if response.status_code in (401, 403, 404):
            continue
        if response.status_code != 200:
            # An unexpected status is not evidence of a BOLA. Recorded as a refusal rather than
            # reported, because inventing a finding from a 500 would be inventing one.
            continue
        findings.append(
            Finding(
                check=CHECK_CROSS_TENANT,
                title=(
                    f"{reader.label} read {owner.label}'s PRIVATE note by id "
                    "(cross-tenant object read)"
                ),
                subject=Subject.LIVE_TARGET,
                detail=(
                    f"Two unrelated accounts were registered through the public registration "
                    f"endpoint. Each created its own workspace and one note with "
                    f"`visibility: private`. {reader.label}, who is not a member of "
                    f"{owner.label}'s workspace, requested {owner.label}'s note by id with its "
                    f"own valid bearer token and received HTTP 200 with the note's body. The "
                    "expected answer is 404: a private note is unreadable even by a fellow "
                    "member of its own workspace."
                ),
                evidence=Evidence(
                    what_was_examined=f"GET {path} as {reader.label}",
                    excerpt=_excerpt("GET", path, response.status_code, body),
                    how_to_reproduce=(
                        "api-guard test-local --target <url> --check cross-tenant-authorization "
                        "(each run registers its own probe accounts, so the ids differ)"
                    ),
                ),
                does_not_establish=(
                    "That every note is exposed, or that any other endpoint is affected. One "
                    "object was requested on one build. It also does not establish how the check "
                    "is missing - whether the query lacks a predicate, or a predicate is wrong - "
                    "only that the object crossed a tenant boundary."
                ),
            )
        )

    spent = client.requests_made - spent_before
    if findings:
        return confirmed(CHECK_CROSS_TENANT, description, findings, requests_spent=spent)
    return passed(CHECK_CROSS_TENANT, description, requests_spent=spent)


def check_mass_assignment(client: BoundedClient) -> CheckResult:
    """Does the update endpoint accept - and apply - a field that is not part of its schema?

    Two halves, and **both** are required before this reports anything (OWASP API3):

      1. the request is **accepted** - a status other than 422; and
      2. the extra field **took effect** - the note is read back and `owner_user_id` has changed.

    Asserting only the first would let the check fire on an API that accepted the field and
    ignored it, which is untidy rather than vulnerable. Asserting only the second is impossible
    without the first. The side effect is the half that makes this a finding, so the check reads
    the object back and puts both responses in the evidence.
    """
    description = (
        "the note update endpoint refuses a body field that is not in its schema, and does not "
        "apply it"
    )
    if not client.has_budget_for(MASS_ASSIGNMENT_COST):
        return not_tested(
            CHECK_MASS_ASSIGNMENT,
            description,
            (
                f"this scenario needs {MASS_ASSIGNMENT_COST} requests and only "
                f"{client.requests_remaining} remain in the run's budget; it was skipped whole "
                "rather than started and abandoned half-way"
            ),
        )
    try:
        owner, other = _seed_two_tenants(client)
    except SeedFailed as exc:
        return not_tested(CHECK_MASS_ASSIGNMENT, description, str(exc))
    except ServiceUnavailable as exc:
        return not_tested(
            CHECK_MASS_ASSIGNMENT,
            description,
            f"the target stopped answering while seeding: {exc}",
        )

    spent_before = client.requests_made
    path = f"/api/v1/notes/{owner.note_id}"
    # `owner_user_id` is not a field on the real update schema - the schema's own docstring says
    # it is absent rather than refused - so a target that accepts it is accepting an unknown key.
    sent = {"title": "api-guard probe (mass assignment)", "owner_user_id": other.user_id}
    attempt = client.request("PATCH", path, json=sent, headers=owner.auth)
    attempt_body = _json_or_none(attempt)

    if attempt.status_code == 422:
        return passed(
            CHECK_MASS_ASSIGNMENT, description,
            requests_spent=client.requests_made - spent_before,
        )
    if attempt.status_code not in (200, 201):
        # Neither a refusal by validation nor an acceptance. Nothing was established.
        return not_tested(
            CHECK_MASS_ASSIGNMENT,
            description,
            (
                f"the update returned HTTP {attempt.status_code}, which is neither the expected "
                "422 nor an acceptance, so whether an unknown field would be applied was not "
                "established"
            ),
            requests_spent=client.requests_made - spent_before,
        )

    # Accepted. Now the half that matters: did it take effect?
    readback = client.request("GET", path, headers=owner.auth)
    readback_body = _json_or_none(readback)
    observed_owner = str((readback_body or {}).get("owner_user_id", ""))
    spent = client.requests_made - spent_before

    if observed_owner != other.user_id:
        return passed(
            CHECK_MASS_ASSIGNMENT,
            (
                description
                + " (the field was accepted rather than refused, but it was not applied)"
            ),
            requests_spent=spent,
        )

    finding = Finding(
        check=CHECK_MASS_ASSIGNMENT,
        title="`owner_user_id` was accepted in a note update and reassigned the note's author",
        subject=Subject.LIVE_TARGET,
        detail=(
            "The note-editing endpoint accepted a body carrying `owner_user_id`, a field that "
            "is not part of its schema, and the note read back afterwards is attributed to a "
            "different user. Both halves were required before reporting this: the request was "
            f"accepted (HTTP {attempt.status_code}, not 422) and the change took effect. "
            "Authorship is what an audit trail relies on, so a caller who can choose it can "
            "record somebody else as the author of text they did not write."
        ),
        evidence=Evidence(
            what_was_examined=f"PATCH {path} with an unknown field, then GET {path}",
            excerpt=(
                _excerpt("PATCH", path, attempt.status_code, attempt_body, sent=sent)
                + "\n\n"
                + _excerpt("GET", path, readback.status_code, readback_body)
            ),
            how_to_reproduce=(
                "api-guard test-local --target <url> --check mass-assignment (each run registers "
                "its own probe accounts, so the ids differ)"
            ),
        ),
        does_not_establish=(
            "That every endpoint accepts unknown fields, or that any other property can be set "
            "this way. One field on one endpoint was tried. It also does not establish that the "
            "field is writable by a caller who is not the note's author - the request was made "
            "as the author."
        ),
    )
    return confirmed(CHECK_MASS_ASSIGNMENT, description, [finding], requests_spent=spent)


#: The module's checks, by name, so the CLI can select one without knowing the functions.
LIVE_CHECKS = {
    CHECK_CROSS_TENANT: check_cross_tenant_authorization,
    CHECK_MASS_ASSIGNMENT: check_mass_assignment,
}


def run_live_checks(
    client: BoundedClient, *, only: tuple[str, ...] = ()
) -> list[CheckResult]:
    """Run module B's checks in a fixed order, stopping cleanly if the budget runs out.

    `BudgetExhausted` is turned into `Not tested` for the checks that did not get to run, rather
    than being allowed to abort the whole command: a run that spent its budget has still learned
    whatever the earlier checks learned, and throwing that away would make the budget a reason to
    report nothing.
    """
    selected = [name for name in LIVE_CHECKS if not only or name in only]
    results: list[CheckResult] = []
    exhausted: str | None = None
    for name in selected:
        if exhausted is not None:
            results.append(not_tested(name, LIVE_CHECKS[name].__doc__ or name, exhausted))
            continue
        try:
            results.append(LIVE_CHECKS[name](client))
        except BudgetExhausted as exc:
            exhausted = f"the request budget was spent before this check could run: {exc}"
            results.append(not_tested(name, LIVE_CHECKS[name].__doc__ or name, exhausted))
        except ServiceUnavailable as exc:
            exhausted = f"the target stopped answering: {exc}"
            results.append(not_tested(name, LIVE_CHECKS[name].__doc__ or name, exhausted))
    return results
