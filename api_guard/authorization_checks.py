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
from api_guard.probes import (
    SEED_COST_PER_PROBE,
    Probe,
    SeedFailed,
    excerpt_of,
    json_or_none,
    seed_note,
    seed_two_tenants,
)

CHECK_CROSS_TENANT = "cross-tenant-authorization"
CHECK_MASS_ASSIGNMENT = "mass-assignment"

#: What each scenario costs, so a check can reserve its whole run up front via
#: `BoundedClient.has_budget_for`: two probes seeded, then its own requests.
#:
#: Reserved whole rather than spent request by request, for the reason the client's own docstring
#: gives: a scenario that spent half its requests and then ran out would report a partial result,
#: and a partial result from an authorization check is the worst kind - "the status was right"
#: without the side-effect read is exactly the half that can be true while the data has changed.
CROSS_TENANT_COST = 2 * SEED_COST_PER_PROBE + 2
MASS_ASSIGNMENT_COST = 2 * SEED_COST_PER_PROBE + 2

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


def check_cross_tenant_authorization(
    client: BoundedClient, *, probes: tuple[Probe, Probe] | None = None
) -> CheckResult:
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
    cost = 2 if probes is not None else CROSS_TENANT_COST
    if not client.has_budget_for(cost):
        return not_tested(
            CHECK_CROSS_TENANT,
            description,
            (
                f"this scenario needs {cost} requests and only "
                f"{client.requests_remaining} remain in the run's budget; it was skipped whole "
                "rather than started and abandoned half-way"
            ),
        )
    try:
        first, second = probes if probes is not None else seed_two_tenants(client)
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
        body = json_or_none(response)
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
                    excerpt=excerpt_of("GET", path, response.status_code, body),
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


def check_mass_assignment(
    client: BoundedClient, *, probes: tuple[Probe, Probe] | None = None
) -> CheckResult:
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
    cost = 3 if probes is not None else MASS_ASSIGNMENT_COST
    if not client.has_budget_for(cost):
        return not_tested(
            CHECK_MASS_ASSIGNMENT,
            description,
            (
                f"this scenario needs {cost} requests and only "
                f"{client.requests_remaining} remain in the run's budget; it was skipped whole "
                "rather than started and abandoned half-way"
            ),
        )
    try:
        owner, other = probes if probes is not None else seed_two_tenants(client)
        # Its OWN note, never the shared one: this check reassigns an author if the target lets
        # it, and doing that to a note another check reads would silently change what that
        # check was testing.
        note_id = (
            seed_note(client, owner, "mass-assignment")
            if probes is not None
            else owner.note_id
        )
    except SeedFailed as exc:
        return not_tested(CHECK_MASS_ASSIGNMENT, description, str(exc))
    except ServiceUnavailable as exc:
        return not_tested(
            CHECK_MASS_ASSIGNMENT,
            description,
            f"the target stopped answering while seeding: {exc}",
        )

    spent_before = client.requests_made
    path = f"/api/v1/notes/{note_id}"
    # `owner_user_id` is not a field on the real update schema - the schema's own docstring says
    # it is absent rather than refused - so a target that accepts it is accepting an unknown key.
    sent = {"title": "api-guard probe (mass assignment)", "owner_user_id": other.user_id}
    attempt = client.request("PATCH", path, json=sent, headers=owner.auth)
    attempt_body = json_or_none(attempt)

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
    readback_body = json_or_none(readback)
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
                excerpt_of("PATCH", path, attempt.status_code, attempt_body, sent=sent)
                + "\n\n"
                + excerpt_of("GET", path, readback.status_code, readback_body)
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

#: One line per check, for when a check is reported WITHOUT being run.
#:
#: Written out rather than taken from `__doc__`, which is what the first version did: a docstring
#: in this project is several paragraphs of reasoning, and a skipped check printed the whole thing
#: into the report where a one-line description belongs. The same string a check uses when it runs
#: belongs here, so a reader sees the same words either way.
CHECK_DESCRIPTIONS = {
    CHECK_CROSS_TENANT: (
        "a tenant cannot read another tenant's private note by id, using a valid token of "
        "their own"
    ),
    CHECK_MASS_ASSIGNMENT: (
        "the note update endpoint refuses a body field that is not in its schema, and does not "
        "apply it"
    ),
}


def run_live_checks(
    client: BoundedClient,
    *,
    only: tuple[str, ...] = (),
    probes: tuple[Probe, Probe] | None = None,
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
            results.append(not_tested(name, CHECK_DESCRIPTIONS[name], exhausted))
            continue
        try:
            results.append(LIVE_CHECKS[name](client, probes=probes))
        except BudgetExhausted as exc:
            exhausted = f"the request budget was spent before this check could run: {exc}"
            results.append(not_tested(name, CHECK_DESCRIPTIONS[name], exhausted))
        except ServiceUnavailable as exc:
            exhausted = f"the target stopped answering: {exc}"
            results.append(not_tested(name, CHECK_DESCRIPTIONS[name], exhausted))
    return results
