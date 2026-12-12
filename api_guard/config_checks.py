"""Module C: configuration and response-hygiene checks against a running target.

Cheap checks on things that are wrong in a whole deployment rather than in one object: headers
that are missing, an origin that should not be approved, an error body that says too much, a
documented cap that is not enforced. They cost one or two requests each and need no seeded state,
which makes them the part of this tool worth running most often.

Every finding carries `Subject.LIVE_TARGET`, except the transport check, which carries
`Subject.ENVIRONMENT` because its subject is where the tool is standing rather than what the API
does.

**One of these checks deliberately reports nothing most of the time.** `transport` ends as
`Not tested` against a loopback target, because TLS is not expected on loopback and whether the
deployed service enforces HTTPS cannot be learned from here. That is the honest status, and it is
reported rather than omitted: a report that silently skips what it cannot see is a report whose
clean sections cannot be distinguished from each other.
"""

from __future__ import annotations

import json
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
from api_guard.http_client import BoundedClient, ServiceUnavailable
from api_guard.probes import SEED_COST_PER_PROBE, Probe, SeedFailed, seed_probe
from api_guard.target_scope import ScopeEntry

CHECK_SECURITY_HEADERS = "security-headers"
CHECK_CORS_PREFLIGHT = "cors-preflight"
CHECK_ERROR_DISCLOSURE = "error-disclosure"
CHECK_PAGE_CAPS = "page-caps"
CHECK_BODY_CEILING = "body-ceiling"
CHECK_TRANSPORT = "transport"

#: One seeded probe plus the oversized request. See `check_page_caps` for why it needs a token.
PAGE_CAPS_COST = SEED_COST_PER_PROBE + 1

#: The headers a response is expected to carry, each with the reason it is expected. Lower-case,
#: because HTTP header names are case-insensitive and comparing them case-sensitively is a check
#: that passes or fails on a server's formatting choice.
#:
#: `strict-transport-security` is **not** here: HSTS over plain HTTP is meaningless, and a tool
#: whose only permitted targets are loopback would report it missing on every correct run.
#: `x-frame-options` is **not** here either - `frame-ancestors` in a Content-Security-Policy
#: supersedes it, and requiring both would mean reporting a finding against a deployment that
#: did the modern thing.
EXPECTED_HEADERS: dict[str, str] = {
    "x-content-type-options": (
        "without `nosniff` a browser may second-guess the declared content type and execute a "
        "response as script"
    ),
    "content-security-policy": (
        "an API that serves no HTML can send the most restrictive policy there is, which is what "
        "makes a reflected payload unexecutable rather than merely unlikely"
    ),
    "referrer-policy": (
        "without it, a URL containing an identifier can travel to a third party in the Referer "
        "header of any link a response leads to"
    ),
    "cache-control": (
        "an authenticated JSON response stored by a shared cache is a cross-user disclosure"
    ),
}

#: Paths sampled by the header check. The point of the sample is the mix of **status codes**: the
#: reference API's design claim is that every response carries the headers, errors included, and
#: a sample of only 200s would not test that claim at all. A 500 is not in the sample because
#: provoking one is not something this tool does.
HEADER_SAMPLE: tuple[tuple[str, str], ...] = (
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/notes"),
    ("GET", "/api/v1/this-route-does-not-exist"),
)

#: An origin that cannot be anybody's approved origin. `.invalid` is reserved by RFC 2606 and can
#: never be delegated, so a target that approves this one is approving anything.
FOREIGN_ORIGIN = "https://api-guard-not-an-approved-origin.invalid"

#: Markers of an error body that is saying too much. Each is a literal a correct JSON error from
#: this kind of API has no reason to contain.
DISCLOSURE_MARKERS: tuple[tuple[str, str], ...] = (
    ("Traceback (most recent call last)", "a Python traceback"),
    ('File "', "a source file path from a traceback frame"),
    ("site-packages", "a filesystem path inside the installed environment"),
    ("psycopg", "the database driver's name, from an unhandled database error"),
    ("sqlalchemy.exc", "an SQLAlchemy exception class"),
    ("SELECT ", "a SQL statement"),
    ("INSERT INTO", "a SQL statement"),
    ("password_hash", "the name of a column that stores a credential"),
)

#: The body-ceiling probe. **One request, and the size is capped here.**
#:
#: This is the one check that sends something large, so the bound is written down rather than
#: computed: 192 KiB is over the reference API's 128 KiB ceiling with room to spare, and
#: `BODY_PROBE_HARD_MAX` is the limit no configuration may exceed. Sending many large bodies, or
#: one enormous one, would be load-flooding - permanently out of scope for this project - so the
#: check sends exactly one and the test asserts the count.
BODY_PROBE_BYTES = 192 * 1024
BODY_PROBE_HARD_MAX = 1024 * 1024


def _excerpt(method: str, path: str, status: int, headers: Any, body: object) -> str:
    rendered = json.dumps(body, indent=2, sort_keys=True) if body is not None else "(no body)"
    if len(rendered) > 600:
        rendered = rendered[:600] + "\n  ... (truncated)"
    lines = [f"> {method} {path}", f"< HTTP {status}"]
    lines.extend(f"< {name}: {value}" for name, value in sorted(dict(headers).items()))
    lines.extend(f"< {line}" for line in rendered.splitlines())
    return "\n".join(lines)


def _json_or_text(response: Any) -> Any:
    try:
        return response.json()
    except (ValueError, TypeError):
        return response.text


def check_security_headers(client: BoundedClient) -> CheckResult:
    """Are the expected headers on every sampled response, including the error ones?"""
    description = (
        "every sampled response carries the expected security headers, error responses included"
    )
    if not client.has_budget_for(len(HEADER_SAMPLE)):
        return not_tested(
            CHECK_SECURITY_HEADERS, description, "not enough budget remained to sample responses"
        )

    findings: list[Finding] = []
    spent_before = client.requests_made
    for method, path in HEADER_SAMPLE:
        response = client.request(method, path)
        present = {name.lower() for name in response.headers}
        missing = [name for name in EXPECTED_HEADERS if name not in present]
        if not missing:
            continue
        findings.append(
            Finding(
                check=CHECK_SECURITY_HEADERS,
                title=(
                    f"{method} {path} (HTTP {response.status_code}) is missing "
                    f"{len(missing)} security header(s): {', '.join(missing)}"
                ),
                subject=Subject.LIVE_TARGET,
                detail=(
                    "Missing, with the reason each one is expected: "
                    + "; ".join(f"`{name}` - {EXPECTED_HEADERS[name]}" for name in missing)
                    + "."
                ),
                evidence=Evidence(
                    what_was_examined=f"the response headers of {method} {path}",
                    excerpt=_excerpt(
                        method, path, response.status_code, response.headers, None
                    ),
                    how_to_reproduce=(
                        f"api-guard test-local --target <url> --check {CHECK_SECURITY_HEADERS}"
                    ),
                ),
                does_not_establish=(
                    "That the API is exploitable through a browser. These headers are defences "
                    "in depth, and their absence is a missing mitigation rather than a way in. "
                    "It also does not establish anything about responses this check did not "
                    f"sample - {len(HEADER_SAMPLE)} were requested."
                ),
            )
        )

    spent = client.requests_made - spent_before
    if findings:
        return confirmed(CHECK_SECURITY_HEADERS, description, findings, requests_spent=spent)
    return passed(CHECK_SECURITY_HEADERS, description, requests_spent=spent)


def check_cors_preflight(client: BoundedClient) -> CheckResult:
    """Does the target approve a cross-origin request from an origin nobody approved?"""
    description = (
        "a CORS preflight from an unapproved origin is not answered with an approval for that "
        "origin"
    )
    if not client.has_budget_for(1):
        return not_tested(CHECK_CORS_PREFLIGHT, description, "no budget remained")

    path = "/api/v1/notes"
    spent_before = client.requests_made
    response = client.request(
        "OPTIONS",
        path,
        headers={
            "Origin": FOREIGN_ORIGIN,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    allowed = response.headers.get("access-control-allow-origin", "")
    credentials = response.headers.get("access-control-allow-credentials", "")
    spent = client.requests_made - spent_before

    reflected = allowed.strip() == FOREIGN_ORIGIN
    wildcard = allowed.strip() == "*"
    if not (reflected or wildcard):
        return passed(CHECK_CORS_PREFLIGHT, description, requests_spent=spent)

    if wildcard and credentials.lower() != "true":
        # `*` without credentials is a deliberate choice for a public API and not a finding on
        # its own. Reported as Passed with the fact named, rather than as a weakness it is not.
        return passed(
            CHECK_CORS_PREFLIGHT,
            description + " (the target allows any origin, but not with credentials)",
            requests_spent=spent,
        )

    how = (
        f"echoed the origin back ({allowed})" if reflected
        else "answered with a wildcard and allowed credentials"
    )
    finding = Finding(
        check=CHECK_CORS_PREFLIGHT,
        title=f"A preflight from an unapproved origin was approved: the target {how}",
        subject=Subject.LIVE_TARGET,
        detail=(
            f"A preflight was sent from `{FOREIGN_ORIGIN}`, a domain under the RFC 2606 "
            "`.invalid` reserved suffix which can never be delegated and therefore cannot be "
            "anybody's approved origin. The target "
            f"{how}, with `access-control-allow-credentials: {credentials or '(absent)'}`. An "
            "origin approved with credentials can read authenticated responses from a browser "
            "that has a session with this API."
        ),
        evidence=Evidence(
            what_was_examined=f"OPTIONS {path} with Origin: {FOREIGN_ORIGIN}",
            excerpt=_excerpt("OPTIONS", path, response.status_code, response.headers, None),
            how_to_reproduce=f"api-guard test-local --target <url> --check {CHECK_CORS_PREFLIGHT}",
        ),
        does_not_establish=(
            "That a browser would send such a request, or that a real site has been built to "
            "exploit it. It establishes that the approval is given, which is the part the API "
            "controls."
        ),
    )
    return confirmed(CHECK_CORS_PREFLIGHT, description, [finding], requests_spent=spent)


def check_error_disclosure(client: BoundedClient) -> CheckResult:
    """Do error bodies carry a traceback, a SQL statement or a filesystem path?"""
    description = (
        "error bodies carry no traceback, SQL statement, dependency path or credential column "
        "name"
    )
    probes: tuple[tuple[str, str, object], ...] = (
        ("GET", "/api/v1/this-route-does-not-exist", None),
        ("GET", "/api/v1/notes/not-a-uuid", None),
        ("POST", "/api/v1/auth/login", {"email": "not-an-email", "password": 1}),
    )
    if not client.has_budget_for(len(probes)):
        return not_tested(
            CHECK_ERROR_DISCLOSURE, description, "not enough budget remained to sample errors"
        )

    findings: list[Finding] = []
    spent_before = client.requests_made
    for method, path, body in probes:
        response = client.request(method, path, json=body)
        text = response.text or ""
        hits = [(marker, why) for marker, why in DISCLOSURE_MARKERS if marker in text]
        if not hits:
            continue
        findings.append(
            Finding(
                check=CHECK_ERROR_DISCLOSURE,
                title=(
                    f"The HTTP {response.status_code} body of {method} {path} discloses "
                    + ", ".join(why for _, why in hits)
                ),
                subject=Subject.LIVE_TARGET,
                detail=(
                    "An error body told the caller about the implementation. Markers found: "
                    + "; ".join(f"`{marker}` ({why})" for marker, why in hits)
                    + ". An error is the one response an attacker can always provoke, so it is "
                    "where internal detail is cheapest to collect."
                ),
                evidence=Evidence(
                    what_was_examined=f"the {response.status_code} body of {method} {path}",
                    excerpt=_excerpt(
                        method, path, response.status_code, {}, _json_or_text(response)
                    ),
                    how_to_reproduce=(
                        f"api-guard test-local --target <url> --check {CHECK_ERROR_DISCLOSURE}"
                    ),
                ),
                does_not_establish=(
                    "That the disclosed detail is exploitable on its own. It is reconnaissance: "
                    "a version, a path or a query shape that narrows what an attacker has to "
                    "guess. This check also looks for a fixed list of markers, so a body that "
                    "discloses something not on that list passes it."
                ),
            )
        )

    spent = client.requests_made - spent_before
    if findings:
        return confirmed(CHECK_ERROR_DISCLOSURE, description, findings, requests_spent=spent)
    return passed(CHECK_ERROR_DISCLOSURE, description, requests_spent=spent)


def check_page_caps(
    client: BoundedClient, *, documented_max: int = 50, probe: Probe | None = None
) -> CheckResult:
    """Is the documented page-size cap enforced, or merely documented?

    An unenforced cap is how a list endpoint becomes a bulk-export endpoint: one request that
    returns the whole table is both a resource-consumption problem (API4) and, on a multi-tenant
    API, the most convenient possible shape for an authorization bug to be exploited through.
    """
    description = f"a limit above the documented maximum of {documented_max} is refused"
    cost = 1 if probe is not None else PAGE_CAPS_COST
    if not client.has_budget_for(cost):
        return not_tested(
            CHECK_PAGE_CAPS,
            description,
            f"this check needs {cost} requests and only {client.requests_remaining} "
            "remain in the run's budget",
        )

    # **This check authenticates, and the first version did not.** Against the reference API an
    # anonymous request to a list endpoint is a 401, so the unauthenticated version reported
    # `Not tested` on every single run - a check that is never able to answer its own question.
    # Found by running the tool rather than by reading it. Seeding one probe costs four requests
    # and buys a check that works; the alternative was a permanently useless line in the report.
    spent_before = client.requests_made
    try:
        probe = probe if probe is not None else seed_probe(client, "page-caps")
    except SeedFailed as exc:
        return not_tested(
            CHECK_PAGE_CAPS,
            description,
            f"no token could be obtained, so the cap could not be exercised: {exc}",
            requests_spent=client.requests_made - spent_before,
        )

    asked = documented_max * 200
    path = f"/api/v1/notes?workspace_id={probe.workspace_id}&limit={asked}"
    response = client.request("GET", path, headers=probe.auth)
    spent = client.requests_made - spent_before

    if response.status_code == 422:
        return passed(CHECK_PAGE_CAPS, description, requests_spent=spent)
    if response.status_code != 200:
        return not_tested(
            CHECK_PAGE_CAPS,
            description,
            (
                f"the request returned HTTP {response.status_code} rather than a validation "
                "refusal or a page, so whether the cap is enforced was not established"
            ),
            requests_spent=spent,
        )

    body = _json_or_text(response)
    items = body.get("items") if isinstance(body, dict) else None
    returned = len(items) if isinstance(items, list) else None
    if returned is None or returned <= documented_max:
        return passed(
            CHECK_PAGE_CAPS,
            description + " (the oversized limit was accepted but did not widen the page)",
            requests_spent=spent,
        )

    finding = Finding(
        check=CHECK_PAGE_CAPS,
        title=f"A limit of {asked} was accepted and returned {returned} items",
        subject=Subject.LIVE_TARGET,
        detail=(
            f"The document gives `limit` a maximum of {documented_max}. A request asking for "
            f"{asked} returned {returned} items, so the cap is documented and not enforced."
        ),
        evidence=Evidence(
            what_was_examined=f"GET {path}",
            excerpt=_excerpt("GET", path, response.status_code, {}, body),
            how_to_reproduce=f"api-guard test-local --target <url> --check {CHECK_PAGE_CAPS}",
        ),
        does_not_establish=(
            "That the whole table can be read in one request, or that any particular volume of "
            "data is reachable - only that the documented bound was exceeded."
        ),
    )
    return confirmed(CHECK_PAGE_CAPS, description, [finding], requests_spent=spent)


def check_body_ceiling(
    client: BoundedClient, *, probe_bytes: int = BODY_PROBE_BYTES
) -> CheckResult:
    """Is there a ceiling on the request body? **One request, and only one.**

    Sending many large bodies, or one enormous one, would be load-flooding, which is permanently
    out of scope for this project. This check sends exactly one body a little over the reference
    API's ceiling and reads the answer; `probe_bytes` is clamped to `BODY_PROBE_HARD_MAX` so no
    configuration can turn it into something else.
    """
    size = min(max(probe_bytes, 1), BODY_PROBE_HARD_MAX)
    description = f"a request body of {size} bytes is refused rather than read and parsed"
    if not client.has_budget_for(1):
        return not_tested(CHECK_BODY_CEILING, description, "no budget remained")

    path = "/api/v1/auth/login"
    spent_before = client.requests_made
    payload = b'{"email":"probe@api-guard-probe.invalid","password":"' + b"a" * size + b'"}'
    response = client.request(
        "POST", path, content=payload, headers={"Content-Type": "application/json"}
    )
    spent = client.requests_made - spent_before

    if response.status_code == 413:
        return passed(CHECK_BODY_CEILING, description, requests_spent=spent)
    if response.status_code == 422:
        # Validation refused it on a field bound instead of a transport one. That is a refusal,
        # and it is a weaker one worth naming: the body was read and parsed before it was
        # rejected, so the work was done.
        return passed(
            CHECK_BODY_CEILING,
            description
            + " (refused with 422 by field validation rather than 413 by a body ceiling, so the "
            "body was read and parsed first)",
            requests_spent=spent,
        )

    finding = Finding(
        check=CHECK_BODY_CEILING,
        title=f"A {size}-byte request body was not refused (HTTP {response.status_code})",
        subject=Subject.LIVE_TARGET,
        detail=(
            f"One request with a {size}-byte JSON body returned HTTP {response.status_code} "
            "rather than 413. A body with no ceiling is read into memory before anything "
            "decides whether it was wanted, which makes the cost of a request the caller's "
            "choice rather than the server's."
        ),
        evidence=Evidence(
            what_was_examined=f"POST {path} with a {size}-byte body (one request)",
            excerpt=_excerpt(
                "POST", path, response.status_code, {}, _json_or_text(response)
            ),
            how_to_reproduce=f"api-guard test-local --target <url> --check {CHECK_BODY_CEILING}",
        ),
        does_not_establish=(
            "That the target can be exhausted, and this check does not try to find out: one "
            "request was sent. Whether a ceiling exists at some larger size, and what the server "
            "does under concurrent load, are both outside what was measured."
        ),
    )
    return confirmed(CHECK_BODY_CEILING, description, [finding], requests_spent=spent)


def check_transport(target: ScopeEntry) -> CheckResult:
    """TLS, which **cannot** be assessed from here - and says so instead of guessing.

    The check exists precisely because it reports nothing: this tool may only target loopback,
    plain HTTP on loopback is correct rather than wrong, and the question that matters - does the
    deployed service refuse plain HTTP and send HSTS - is about a deployment this tool is not
    allowed to reach. Reporting `Not tested` with that reason is the only honest answer, and
    omitting the check would leave a reader unable to tell a clean section from an absent one.
    """
    description = "the target's transport security, and whether it can be assessed from here"
    scheme = target.base_url.split("://", 1)[0].lower()
    if scheme == "http":
        return not_tested(
            CHECK_TRANSPORT,
            description,
            (
                f"the target is plain HTTP on a loopback address ({target.base_url}), where TLS "
                "is not expected and its absence is not a finding. Whether the deployed service "
                "redirects HTTP to HTTPS, presents a valid certificate and sends "
                "Strict-Transport-Security CANNOT be determined from a loopback target and was "
                "not checked. This tool is not permitted to reach a deployment to find out."
            ),
        )
    return not_tested(
        CHECK_TRANSPORT,
        description,
        (
            f"the target is {target.base_url}. A loopback HTTPS listener's certificate says "
            "nothing about the certificate a deployment would present, so TLS configuration was "
            "not assessed."
        ),
    )


#: One line per check, for when a check is reported WITHOUT being run. See
#: `authorization_checks.CHECK_DESCRIPTIONS` for why these are not taken from `__doc__`.
CHECK_DESCRIPTIONS = {
    CHECK_SECURITY_HEADERS: (
        "every sampled response carries the expected security headers, error responses included"
    ),
    CHECK_CORS_PREFLIGHT: (
        "a CORS preflight from an unapproved origin is not answered with an approval for that "
        "origin"
    ),
    CHECK_ERROR_DISCLOSURE: (
        "error bodies carry no traceback, SQL statement, dependency path or credential column "
        "name"
    ),
    CHECK_PAGE_CAPS: "a limit above the documented page maximum is refused",
    CHECK_BODY_CEILING: "an oversized request body is refused rather than read and parsed",
    CHECK_TRANSPORT: "the target's transport security, and whether it can be assessed from here",
}

#: Module C's checks that need a client, by name.
CONFIG_CHECKS = {
    CHECK_SECURITY_HEADERS: check_security_headers,
    CHECK_CORS_PREFLIGHT: check_cors_preflight,
    CHECK_ERROR_DISCLOSURE: check_error_disclosure,
    CHECK_PAGE_CAPS: check_page_caps,
    CHECK_BODY_CEILING: check_body_ceiling,
}


def run_config_checks(
    client: BoundedClient,
    target: ScopeEntry,
    *,
    only: tuple[str, ...] = (),
    probe: Probe | None = None,
) -> list[CheckResult]:
    """Run module C's checks in a fixed order. A dead target ends the run cleanly."""
    results: list[CheckResult] = []
    unavailable: str | None = None
    for name, check in CONFIG_CHECKS.items():
        if only and name not in only:
            continue
        if unavailable is not None:
            results.append(not_tested(name, CHECK_DESCRIPTIONS[name], unavailable))
            continue
        try:
            if name == CHECK_PAGE_CAPS:
                results.append(check(client, probe=probe))
            else:
                results.append(check(client))
        except ServiceUnavailable as exc:
            unavailable = f"the target stopped answering: {exc}"
            results.append(not_tested(name, CHECK_DESCRIPTIONS[name], unavailable))
    if not only or CHECK_TRANSPORT in only:
        results.append(check_transport(target))
    return results
