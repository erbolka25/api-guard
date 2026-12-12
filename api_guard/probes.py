"""The throwaway identities the live checks need, and the one thing they must never be.

A cross-tenant check needs two tenants that are genuinely unrelated, and a page-size check needs a
token. There is no honest way to get either from outside a running API without creating it, so
this module registers throwaway accounts through the public registration endpoint, gives each its
own workspace and its own private note, and hands back the result. Everything goes through the
API under test - no database access, no fixtures, no credentials for an operator to supply.

It lives apart from any one check module because modules B and C both need it, and because the
decisions in it - which domain, how the password is generated, what a failure to seed *means* -
are decisions about the whole tool rather than about one scenario.

WHY THESE ACCOUNTS CANNOT RECEIVE MAIL, AND WHY THE FIRST ANSWER WAS WRONG
--------------------------------------------------------------------------
These are real rows in somebody's database, so the one property that matters is that the address
can never be a usable mailbox.

The first version used a domain under `.invalid`, which RFC 2606 reserves so it can never be
delegated - the strongest available guarantee. **The reference API refused it**, with
`the part after the @-sign is a special-use or reserved name that cannot be used with email`:
`email-validator` rejects reserved names precisely *because* they cannot carry mail. That is the
API being right and this tool being wrong, and it was found by running the thing rather than by
reading it - with `.invalid`, the two most important checks in the suite silently reported
`Not tested` for every run.

The domain is now under `example.com`, which RFC 2606 **also** reserves: IANA holds it, nobody can
register it, and it accepts no mail. So the property survives; only the reservation that delivers
it has changed. (`FOREIGN_ORIGIN` in `config_checks` still uses `.invalid`, correctly - nothing
validates an `Origin` header, and there the stronger reservation costs nothing.)
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Any

from api_guard.http_client import BoundedClient

#: RFC 2606 reserves `example.com`: IANA holds it, it can never be registered, and it accepts no
#: mail. The label says which tool made the row, so an operator who finds one in a local database
#: next week knows what created it and that it is safe to delete.
PROBE_EMAIL_DOMAIN = "api-guard-probe.example.com"

#: Long enough for the reference API's 12-character floor, and random per run so two runs never
#: collide on an account. Not a secret worth protecting - it authenticates a throwaway account on
#: a loopback target - but generated with `secrets` anyway, because a predictable password on an
#: account *this tool creates* is a door somebody else can walk through on a shared machine.
_PASSWORD_BYTES = 18

#: What seeding one probe costs: register, log in, create a workspace, create a note.
SEED_COST_PER_PROBE = 4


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


def excerpt_of(method: str, path: str, status: int, body: object, *, sent: object = None) -> str:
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


def json_or_none(response: Any) -> Any:
    try:
        return response.json()
    except (ValueError, TypeError):
        return None


def seed_probe(client: BoundedClient, label: str) -> Probe:
    """Register, log in, make a workspace, make a PRIVATE note. Four requests."""
    email = f"{label}-{secrets.token_hex(8)}@{PROBE_EMAIL_DOMAIN}"
    password = secrets.token_urlsafe(_PASSWORD_BYTES)

    registered = client.request("POST", "/api/v1/auth/register", json={
        "email": email, "password": password,
    })
    if registered.status_code == 429:
        # Named specifically, because this is the target's registration rate limit doing its job
        # and the generic message ("the target may not allow registration") reads as a fault.
        # The reference API allows 5 registrations per IP per hour, so a tool that creates two
        # accounts per run can seed twice an hour and no more - a real constraint on this tool,
        # not a defect in the API.
        raise SeedFailed(
            "registering a probe account was rate limited (HTTP 429). That is the target's "
            "registration limit working, not a fault: this tool creates two accounts per run, "
            "and the reference API allows five per IP per hour. Wait for the window to pass, "
            "restart the target (the in-memory limiter resets per process), or raise the limit "
            "in a LAB configuration - never in anything production-shaped"
        )
    if registered.status_code not in (200, 201):
        raise SeedFailed(
            f"registering a probe account returned HTTP {registered.status_code}; the target may "
            "not allow registration, so no cross-tenant scenario could be set up"
        )
    user = json_or_none(registered) or {}
    user_id = str(user.get("id", ""))

    logged_in = client.request("POST", "/api/v1/auth/login", json={
        "email": email, "password": password,
    })
    if logged_in.status_code != 200:
        raise SeedFailed(
            f"logging in as a freshly registered probe returned HTTP {logged_in.status_code}"
        )
    token = str((json_or_none(logged_in) or {}).get("access_token", ""))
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
    workspace_id = str((json_or_none(workspace) or {}).get("id", ""))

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
    note_id = str((json_or_none(note) or {}).get("id", ""))
    if not note_id:
        raise SeedFailed("the note-creation response carried no id this tool could read")

    return Probe(
        label=label, email=email, password=password, user_id=user_id, token=token,
        workspace_id=workspace_id, note_id=note_id,
    )


def seed_two_tenants(client: BoundedClient) -> tuple[Probe, Probe]:
    first = seed_probe(client, "tenant-a")
    second = seed_probe(client, "tenant-b")
    if first.workspace_id and first.workspace_id == second.workspace_id:
        raise SeedFailed(
            "both probe accounts were given the same workspace id, so there are not two tenants "
            "to test across"
        )
    return first, second

def seed_note(client: BoundedClient, probe: Probe, label: str) -> str:
    """One more private note in a probe's own workspace. Returns its id. One request.

    Used by a check that MODIFIES a note, so it never mutates the note another check is relying
    on. The probe pair is seeded once per run and shared (see `SHARED_PAIR_RATIONALE`), which
    makes the shared notes state two checks both read - and a check that reassigned the author of
    a shared note would silently change what a later check was testing.
    """
    created = client.request(
        "POST",
        "/api/v1/notes",
        json={
            "workspace_id": probe.workspace_id,
            "title": f"api-guard probe note ({label})",
            "content": (
                "Created by the api-guard security-testing CLI as test state. Safe to delete."
            ),
            "visibility": "private",
        },
        headers=probe.auth,
    )
    if created.status_code not in (200, 201):
        raise SeedFailed(f"creating a probe note returned HTTP {created.status_code}")
    note_id = str((json_or_none(created) or {}).get("id", ""))
    if not note_id:
        raise SeedFailed("the note-creation response carried no id this tool could read")
    return note_id


#: Why the pair is seeded once per run rather than once per check.
#:
#: The first version had every check seed its own accounts. Against the reference API that meant
#: five registrations in one run, and the fifth got **HTTP 429** - the API's own registration rate
#: limit, working exactly as designed. The result was `page-caps` reporting `Not tested` on every
#: full run while passing when run alone, which is the worst kind of bug in a security tool: it
#: looks like a property of the target.
#:
#: The tool was wrong, not the API. A security checker that trips a rate limit by its own
#: housekeeping is one that cannot be run against anything with a rate limit - and rate limiting
#: is a control this project *tests for*. So the pair is seeded once, shared, and a check that
#: modifies a note creates its own with `seed_note` so it cannot disturb a check that reads one.
SHARED_PAIR_RATIONALE = (
    "the probe pair is seeded once per run because per-check seeding tripped the target's own "
    "registration rate limit (HTTP 429) on the fifth account"
)
