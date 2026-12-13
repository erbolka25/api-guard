# API Guard

[![CI](https://github.com/erbolka25/api-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/erbolka25/api-guard/actions/workflows/ci.yml)

A secure-by-design FastAPI reference API (multi-tenant Notes) plus a small, bounded security-testing CLI that checks it for OWASP API Top 10 issues.

## What this project demonstrates

Five things, each with the document or the test that proves it. The badge above is the live
result — test counts are deliberately not written down here, because a number in a README is
wrong the day after it is written.

- **Object-level authorization (BOLA) enforced in the query, not after the fetch.**
  `visible_notes_statement` carries the membership join *and* the visibility predicate, so a note
  the caller may not see is never loaded; there is no `db.get(Note, ...)` anywhere in the
  codebase (asserted by an AST check, not a substring scan). Every operation with an object id in
  its path is **required by a test to have a cross-tenant test**, and the named tests are verified
  to exist so the inventory cannot rot into a list of tests somebody renamed —
  `test_every_operation_with_an_object_id_has_a_cross_tenant_test` and
  `test_the_named_cross_tenant_tests_actually_exist` in
  [`tests/integration/test_notes.py`](tests/integration/test_notes.py). The policy itself is a
  table keyed on `(action, visibility)`, generated into
  [SECURITY_ARCHITECTURE §2.4](docs/SECURITY_ARCHITECTURE.md#24-notes-the-object-level-policy-phase-3b)
  and checked back against the code cell-by-cell.
- **Refresh-token rotation with reuse detection, and access tokens bound to the session family.**
  Refresh tokens are opaque random strings stored only as a SHA-256 hash; rotation is single-use
  and atomic in one conditional `UPDATE` (not in application code), and a replayed token revokes
  the **whole family** — `test_reusing_a_rotated_token_revokes_the_entire_family`,
  [`tests/integration/test_refresh.py`](tests/integration/test_refresh.py). Access tokens carry
  the family id (`fid`), so revoking a family also kills access tokens the logout deny-list never
  saw: [`tests/integration/test_token_family.py`](tests/integration/test_token_family.py).
- **Least-privilege database roles, proven by re-running the attack that used to work.** The
  application connects as a role that owns nothing, can create nothing, and holds `INSERT` +
  `SELECT` only on the audit table. The three statements that used to erase the audit history are
  re-run as that role and asserted *with their real error text* —
  `must be owner of table audit_events`, `permission denied for table audit_events` — in
  [`tests/integration/test_database_privileges.py`](tests/integration/test_database_privileges.py),
  alongside a grant map asserted as an **equality** and a backstop test that fails for any table
  nobody decided about. The whole suite runs as that runtime role, so a missing grant is a red
  test rather than a 500 after deployment.
- **Non-vacuity: a control is removed, the suite is re-run, and the damage is recorded.** Every
  row of the [OWASP API Top 10 / ASVS mapping](docs/OWASP_MAPPING.md) carries the result of
  deleting its control — "removing the predicate fails 14 tests", "dropping the triggers fails 5
  tests" — and each phase's [development log](docs/DEVELOPMENT_LOG.md) entry pastes the real
  output. This is also where the method's **limits** are recorded rather than hidden: in Phase 3b,
  widening one policy cell failed seven unit tests and **no integration test at all**, because the
  scoped query refuses the row before the policy is consulted. The method also finds things
  reasoning missed: Phase 3c-1's concurrency suite turned up an unhandled exception - a 500 - on
  two administrators acting on the same membership at the same moment, and separately proved one
  of my own expectations wrong rather than the code. The method, and its limits, are written up
  in [TESTING_METHODOLOGY.md](docs/TESTING_METHODOLOGY.md); **mutation testing is deferred to
  post-MVP** with its scope recorded, because a hand-run probe proves one control at a time and
  nothing re-runs it.
- **A secret-leak guard, because the Phase 1 leak was caught by a human reading a terminal.**
  A pytest plugin scans every test's captured output *and* its failure report for the current
  value of `SECRET_KEY`, every database password and every database URL. It reports the secret's
  **name** and never its value, and it suppresses the output it found the value in. Its own
  non-vacuity proof runs a real pytest subprocess over a test that prints a throwaway secret and
  asserts the run fails — so the proof re-runs on every commit instead of once.
- **An honest threat model, with accepted risks instead of a clean bill of health.**
  [THREAT_MODEL.md](docs/THREAT_MODEL.md) names every accepted risk, each with its cost
  and its revisit condition, keeps the designs that turned out to be **wrong** next to what
  replaced them, and records corrections visibly rather than rewriting them away. The
  [known limitations](#known-limitations) below are the short version.

> **Nothing here is claimed to be "secure", and that wording is deliberate.** The only claim
> this project supports is narrower: *the specific checks in the test suite did not find the
> specific issues they look for.* Each phase's [development log](docs/DEVELOPMENT_LOG.md) entry
> ends with a "what was not checked" section.

## Demo in 2 minutes

The shortest path to seeing what this project actually is: **a security checker finding real bugs
in a deliberately broken API, and finding nothing in the hardened one.** No database needed, and
nothing leaves your machine.

```powershell
# 1. Install (Python 3.13). ~40 seconds.
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
.venv\Scripts\python.exe -m pip install --no-deps -e .

# 2. Prove the tool refuses to leave localhost - no request is sent, and nothing is resolved.
.venv\Scripts\api-guard.exe scope show --target https://example.com    # exit 3, REFUSED

# 3. Start the deliberately vulnerable lab. No database, no .env; it serves loopback only.
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m lab.vulnerable_app --port 8001

# 4. In a second terminal, point the checker at it.
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8001
```

**What you should see:** `3 Confirmed, 4 Passed, 2 Not tested`, six findings, and **exit code 1**.
Each finding carries a real request/response excerpt, a `reproduce:` line, and a
`DOES NOT ESTABLISH:` line naming what it does *not* prove.

> **Exit 1 is the pass condition here.** A green run of the equivalent CI job is one in which the
> tool *found* the planted bugs. Exit 0 would mean the checker had gone blind — which is the one
> failure a suite full of passing checks cannot see, and the reason the job is a required check
> on `main`.

Then, to see the other half — the control group — start the real API (step 5 of
[Setup](#setup-windows-powershell-from-a-clean-clone), which does need Docker and PostgreSQL) and
run the same command against port 8000. You should get **`7 Passed, 0 findings, exit 0`**. The
four checks with no planted bug pass against **both** targets; a check that fired against both
would be detecting which application it was pointed at rather than any bug.

Both runs are committed as real output in [docs/samples/](docs/samples/), and
`tests/unit/test_sample_reports.py` asserts each Markdown file is byte-for-byte what the renderer
produces from the JSON beside it — so a hand-tidied sample is a red test.

**If you have 2 more minutes,** read [docs/FINDINGS.md](docs/FINDINGS.md): eleven things wrong
with this project, including two Level 1 ASVS failures, written by the person who built it.

## Architecture

```mermaid
flowchart LR
    client["Client"]

    subgraph mw["ASGI middleware — runs before the app is entered"]
        direction TB
        rid["Request id"]
        host["Host allow-list"]
        body["Body ceiling 128 KiB<br/>app/core/body_limit.py"]
        hdrs["Security headers"]
        rid --> host --> body --> hdrs
    end

    subgraph app["FastAPI application (single uvicorn worker)"]
        direction TB
        routes["Routes — app/api/v1<br/>no role checks here"]
        services["Services — app/services"]
        policy["Authorization + object policy<br/>app/core/permissions.py"]
        query["SQLAlchemy — scoped select()"]

        routes --> services
        services --> policy
        policy -- "the predicate, not a check after the fetch" --> query
    end

    db[("PostgreSQL 18 — 127.0.0.1 only<br/>role apiguard_app: owns nothing,<br/>no DDL, audit table INSERT + SELECT")]
    migrations["alembic<br/>role apiguard_owner:<br/>schema and table grants"]

    client -- "bearer access token" --> mw
    hdrs --> routes
    query --> db
    migrations --> db
```

**The checker, and the lab that proves the checker works.** These are separate programs; neither
is part of the API, and the CLI cannot be pointed off this machine.

```mermaid
flowchart LR
    cli["api-guard CLI<br/>api_guard/"]
    scope{"Target scope<br/>api_guard/target_scope.py"}
    refused["exit 3 — REFUSED<br/>no DNS lookup, no request"]

    api["Reference API :8000<br/>the hardened one"]
    lab["Vulnerable lab :8001<br/>lab/ — 3 planted bugs<br/>no database, no .env,<br/>loopback peers only"]

    report["Report — Markdown + JSON<br/>api_guard/report_generator.py<br/>redacted, schema generated"]

    cli --> scope
    scope -- "any other host" --> refused
    scope -- "127.0.0.1 · localhost · ::1" --> api
    scope -- "127.0.0.1 · localhost · ::1" --> lab
    api -- "7 Passed, 0 findings, exit 0" --> report
    lab -- "3 Confirmed, 6 findings, exit 1" --> report
```

```mermaid
flowchart LR
    push["Push or pull request"]
    t["test<br/>py3.13 + postgres 18"]
    a["audit<br/>pip-audit, both locks"]
    s["secrets<br/>gitleaks, full history"]
    sc["api-guard self-check<br/>binary vs the lab<br/>exit 1 is the pass"]
    main["main — all four REQUIRED<br/>enforce_admins, strict"]

    push --> t
    push --> a
    push --> s
    push --> sc
    t --> main
    a --> main
    s --> main
    sc --> main
```

The three database roles, three URLs and three passwords are decision **D7**; the runtime role's
privileges are re-checked against the live catalog **at start-up**, and in production the app
refuses to serve if the answer is wrong.

## Status

**v1.0.0, released 2026-12-13.** All eight phases are done — phases 0–2e, **all of Phase 3**,
**all of Phase 4**, **Phase 5**, **all of Phase 6**, **Phase 7** and **Phase 8**. Phase 9 is a
list of extensions that are deliberately **not** scheduled, each with the reason, in
[docs/ROADMAP.md](docs/ROADMAP.md).

**`v1.0.0` is not a claim that the project passed its own review** — it did not, and the next
paragraph is why. The version number says the work the roadmap planned is finished, not that the
result is secure.

**Phase 7 reviewed this API against ASVS 5.0 requirement by requirement and it did not pass.**
110 requirements: 63 Met, 10 Partial, **9 Not met**, 26 N/A, 2 Deployment — and **two of the
failures are Level 1**, which is the level the project aims at across the board. The headline one
is that **there is no password-change endpoint**, so a user who thinks their credential is
compromised cannot rotate it; it was recorded nowhere before the review. Nine of the eleven
findings are controls that were *never built* rather than controls built wrong — the class of gap
a passing test suite cannot reveal. All of it is in [docs/ASVS_REVIEW.md](docs/ASVS_REVIEW.md)
and gathered, with every accepted risk, in [docs/FINDINGS.md](docs/FINDINGS.md).

Phase 5 was shipped at a **deliberately narrowed scope** — the
secret-leak guard, the testing methodology and two document checks — and the ROADMAP leaves three
of its original definition-of-done items **unticked with their measurements**, which is what an
honest checkbox looks like when the scope changes. Full detail, including every definition-of-done
checkbox and everything each phase deliberately did *not* build, is in
[docs/ROADMAP.md](docs/ROADMAP.md).

Phase 6a built the **safety core** and **no checks at all**, which is the order the risk
demands: a tool that can find something before it can be stopped from pointing somewhere is a
tool whose first version is the dangerous one. Phase 6b then built the checks **and the
deliberately vulnerable lab they are proved against**, in the same commit range, because a
checker nobody has shown to find anything is indistinguishable from a broken one — "it reported
nothing" is exactly what a broken checker reports.

Each planted bug in the lab names the check that must find it, and the test suite asserts both
directions: **Confirmed** against the lab, **Passed** against the hardened reference API. The
second half is the load-bearing one. A check that fires against both is not detecting the bug, it
is detecting which application it was pointed at.

| Phase | | |
|---|---|---|
| 0 | Threat model and OWASP/ASVS mapping | ✅ |
| 1 | FastAPI foundation, config that refuses unsafe production settings, structured logging with redaction | ✅ |
| 2a | `User` model, Argon2id hashing with a start-up floor, registration | ✅ |
| 2b | Login, HS256 access tokens with a pinned algorithm, `get_current_user` | ✅ |
| 2c-1 | Refresh tokens: opaque, hashed, single-use rotation with reuse detection, logout, revocation | ✅ |
| 2c-2 | Sliding-window rate limiting on the auth routes, token cleanup command | ✅ |
| 2c-3 | Append-only audit events, family-bound access tokens (`fid`), `GET /users/me/security-events` | ✅ |
| 2c-4 | A row per login session carrying `auth_time`, and step-up freshness (RFC 9470) on that endpoint | ✅ |
| 2d | Full-history secret scan, first push, CI (test / audit / secrets) | ✅ |
| 2e | Least-privilege database roles: a runtime role that owns nothing, a migration role that owns the schema, and a start-up check | ✅ |
| 3a | Workspaces, memberships, the permission matrix generated from the code | ✅ |
| 3b | Notes and object-level authorization (BOLA), the audit-coverage and BOLA inventories | ✅ |
| 3c-1 | Role changes, member removal and workspace deletion: a third policy table keyed on the target's role, the at-least-one-owner invariant held under real concurrency, and the first use of the freshness gate outside security-events | ✅ |
| 3c-2 | The platform-admin surface (`/api/v1/admin/*`), the local promotion script, and a **column-level** grant that makes `is_platform_admin` unwritable by the application's own database credential | ✅ |
| 4a | Resource consumption: a request-body ceiling enforced before the application is entered, a bounded cap on concurrent Argon2 work, `statement_timeout` / `lock_timeout`, and a page-cap inventory read from the OpenAPI schema | ✅ |
| 4b | HTTP hardening: security headers on **every** response (the 500 included, which bypasses middleware), CORS with credentials off, a `Host` allow-list — and deactivation moved out of the application into an operator script, with the privilege revoked | ✅ |
| 5 | The secret-leak guard, `TESTING_METHODOLOGY.md`, and a mechanical check that the evidence table cites tests that exist — **narrowed scope**, with the dropped items named in the ROADMAP | ✅ |
| 6a | The CLI's safety core and **no checks**: loopback-only resolution of every address a target name answers with, a signed-and-dated scope file that cannot exempt an external host, a request budget and rate cap inside the client, and redirects reported but never followed | ✅ |
| 6b | The checks, and the lab that proves they work: offline OpenAPI checks, live cross-tenant and mass-assignment scenarios asserting the **side effect** as well as the status, configuration and response-hygiene checks, a `pip-audit` wrapper kept deliberately outside a target run, and a **stand-alone** deliberately vulnerable application — no database, no shared configuration, no import from `app` — with **exactly three** planted bugs, each paired with the check that must find it | ✅ |
| 6c | Reporting: one document model for both commands, a **generated** and byte-for-byte asserted [JSON Schema](docs/report.schema.json), redaction over the **whole** document with its coverage proved field by field, two [sample reports](docs/samples/) that are real output, and a CI job that runs the installed binary against the lab and **requires it to find the planted bugs** | ✅ |
| 7–8 | Security review against ASVS 5.0, supply-chain hardening (hash-pinned locks), the study guide and the final documentation pass | ⚪ |

### What works today

**Authentication**

- `POST /api/v1/auth/register` — Argon2id, no mass assignment (input schemas are `extra="forbid"`, so `is_platform_admin` → 422)
- `POST /api/v1/auth/login` — one byte-identical 401 for unknown address, wrong password and deactivated account, with the timing of the unknown-address path equalised
- `POST /api/v1/auth/refresh` — single-use rotation, atomic in one conditional `UPDATE`; a replayed token revokes the whole family
- `POST /api/v1/auth/logout` — revokes the refresh family **and** the access token used to make the request
- `GET /api/v1/users/me` — a three-field allow-list, resolved from the token in exactly one place in the codebase
- `GET /api/v1/users/me/security-events` — the caller's own sign-ins, failed sign-ins, sign-outs and detected token reuse; keyset pagination, no user identifier anywhere in the route, and a **recent password verification** required (step-up, RFC 9470)

**Tenancy and authorization**

- `POST /api/v1/workspaces` — the creator becomes its `owner`
- `GET /api/v1/workspaces` — only the caller's own memberships
- `GET /api/v1/workspaces/{id}` — a non-member gets a **404 that is byte-identical** to a nonexistent workspace, because the membership predicate is in the query's `WHERE` clause
- `POST /api/v1/workspaces/{id}/members` — the role to be granted is checked against a **second** table (`ASSIGNABLE_ROLES`), so an admin legitimately calling this endpoint still cannot grant `admin` or `owner`
- `PATCH /api/v1/workspaces/{id}/members/{user_id}` — a **third** table (`MANAGEABLE_ROLES`) answers "whose membership may this role act on?", because "may I grant `owner`?" and "may I act on an owner?" are different questions and neither implies the other. An admin may act on members only, which also means an admin may not demote a peer admin — without that cell, one admin could demote every other and be the only administrator left
- `DELETE /api/v1/workspaces/{id}/members/{user_id}` — an owner may remove anybody, an admin may remove members, and **any** member may remove themselves (leaving is its own action, or an admin could never leave a workspace). A removed member loses access on their **next request** with a token that is still perfectly valid: nothing is revoked, because the membership row's absence *is* the revocation. Their notes are deliberately **kept** ([accepted risk R10](docs/THREAT_MODEL.md))
- `DELETE /api/v1/workspaces/{id}` — `owner` only, and the body must carry the workspace's exact name. Three independent controls on the one irreversible flow in this product, and a caller who satisfies two of them is still refused
- **A workspace always has at least one owner**, enforced where a Python check cannot be: two owners demoting each other at the same instant each see two owners and conclude somebody will be left. A row lock on the owner memberships makes the second request wait, re-read, and refuse — proved over 20 consecutive runs rather than argued
- **A recent password is required** to grant or revoke `owner`, to remove an owner, or to delete a workspace — reusing the step-up gate from 2c-4, not a second mechanism. Not required for member↔admin changes or for removing a plain member: those are undone with one more request by an owner who still holds the workspace, and that line's cost is [written down](docs/THREAT_MODEL.md) rather than glossed over
- `POST /api/v1/notes`, `GET /api/v1/notes?workspace_id=…`, `GET|PATCH|DELETE /api/v1/notes/{id}` — object-level authorization per row: a private note is invisible to everyone but its author (workspace owners and admins included, **existence included**), editing is author-only at both visibilities, and deletion is the author or a moderator for workspace-visible notes only
- Roles are **workspace-scoped**: `admin` in workspace A has no privileges in workspace B (D1)

**Platform administration**

- `GET /api/v1/admin/audit-events` — the audit trail of **every** tenant, which is the only
  endpoint in this API that is not tenant-scoped. Four controls on it, and the gap none of them
  closes is [written down](docs/THREAT_MODEL.md) as accepted risk R11:
  - the flag it requires is **not settable through the API at all** — not by any request, any ORM
    path, or arbitrary SQL through the application's own connection, because the application's
    database credential holds column-level `UPDATE` on `users` that does not include
    `is_platform_admin`;
  - it is read from the database **per request**, so revoking it takes effect on the very next
    request rather than when a token expires — tested on a token that is still perfectly valid;
  - it needs a **recent password verification** (the same step-up gate as security-events), because
    the audit trail is the most useful thing a thief with a stolen token could read: it tells them
    which of their own steps were recorded;
  - every successful read **writes an audit event of its own** naming the administrator, the
    filters and how many rows were disclosed. Ordinary reads are not audited; this one is, because
    it discloses other people's data to somebody with no relationship to it — *who watches the
    watchers*. A refused read writes nothing, so the append-only table cannot be inflated by
    anybody with a token and a loop.
- A platform administrator is **not a super-role**: the flag appears nowhere in the permission
  matrix, so they get the ordinary non-member **404** from a workspace they are not in while
  reading that same workspace's audit rows (threat T5.5)
- A non-administrator gets a **404** from every `/api/v1/admin/*` route, byte-identical to a path
  that does not exist. Every route under that prefix is checked by a test that really calls it with
  an ordinary credential, so an admin route added without the guard is a red test
- `python -m app.scripts.platform_admin grant|revoke --email <address>` — the **only** thing that
  sets the flag. It runs locally on the schema owner's credential (an operator act, not an
  application one), makes you retype the address to confirm, and writes an audit event whose actor
  is deliberately `NULL`: an operator at a terminal is not an authenticated caller, and inventing
  an id would be a false attribution in a table that can never be corrected

**Resource limits (Phase 4a)**

- **A global request-body ceiling of 128 KiB**, enforced in ASGI middleware **before the
  application is entered** — so an oversized body costs no token decode, no database session and
  no membership check, and the route function is never called. Two checks, and the second is the
  one that cannot be evaded: an oversized `Content-Length` is refused without reading a byte, and
  the bytes are then counted as they arrive, so a request with **no** `Content-Length`
  (`Transfer-Encoding: chunked`, or HTTP/2) and one whose header *lies low* are both refused on
  what was actually sent. The number is derived from the largest legitimate body rather than
  chosen, and a test re-derives it from `NOTE_CONTENT_MAX_LENGTH`
- **A bounded cap on concurrent Argon2 work** — 8 in flight, which is 8 × 19 MiB = **152 MiB**
  resident worst case. This is the gap a rate limit cannot close: ten permitted logins arriving in
  the same millisecond from ten different addresses are ten separate per-IP buckets, each
  perfectly happy, and each one really allocates. Past the cap a request waits 250 ms and then
  gets a **503 with `Retry-After`** — never an unbounded queue. The slot is taken **inside** the
  hashing functions, not at the call sites, because a cap on the real verify alone would let an
  unknown address answer fast while a real one queued: the account-existence oracle rebuilt out of
  the mitigation for one
- **`statement_timeout` (5 s) and `lock_timeout` (2 s)** on the application's connections, with
  `lock_timeout` deliberately the lower of the two so a request blocked on the owner-invariant row
  lock is always reported as a *lock wait* (SQLSTATE 55P03) and never as a slow query. Both become
  a clean 503 — never a raw 500, and never a driver message, which would carry the statement, the
  table and column names, and for a connection failure the host and the username
- **Every list endpoint's page cap is enumerated, not asserted one by one**: a test reads the
  app's own OpenAPI schema and holds every GET that returns a collection to a declared maximum of
  50, so a list endpoint added without one is a red test
- Production should **also** enforce the body ceiling at the reverse proxy. The middleware bounds
  one process; an edge limit refuses before a Python process is involved at all, which is the only
  place metering malformed traffic is cheap

**HTTP hardening (Phase 4b)**

- **Five security headers on every response** — `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, a `default-src 'none'` Content-Security-Policy,
  `Cache-Control: no-store`, and `Strict-Transport-Security` only when an operator configures it.
  `Server` is removed. Four headers are deliberately **not** sent, with a reason each in
  `app/core/headers.py`: `X-Frame-Options` (superseded by `frame-ancestors`), `X-XSS-Protection`
  (removed from browsers, and the value that is not `0` reintroduced vulnerabilities),
  `Permissions-Policy` and COOP/COEP (this API serves no documents). A header sent because a
  scanner wants it is cargo cult; the scanner's opinion is not a threat model
- **The 500 response bypasses every middleware, and that was found by probing rather than by
  reading.** Starlette installs a handler registered for `Exception` on its *outermost*
  middleware, outside everything this application adds, so a raising route produced a response the
  header middleware never saw: headers present on the 200 and the 404, absent on the 500. One
  policy object now serves both call sites, and a test asserts it is the single source
- `Cache-Control: no-store` is on **every** response rather than the authenticated ones. The
  predicate it replaces is already wrong twice — login carries no `Authorization` header and
  returns two tokens, register carries none and returns an email address. *Deployment
  consequence, stated rather than implied: this API cannot be placed behind a cache for
  performance without changing that line*
- **The relaxed CSP that `/docs` needs does not exist in production** — it is *built* only
  outside production, so it is absent rather than merely unreachable. An unreachable branch
  becomes reachable the day somebody changes a path comparison
- **CORS: an explicit allow-list, `allow_credentials` a literal `False`, no wildcard anywhere, and
  the middleware is not installed at all when no origin is configured.** The same-origin policy
  stops another origin from *reading* a response; it never stopped the request being *sent*. So
  what stops a hostile page acting is that it holds no credential to attach — which is exactly
  what `allow_credentials=False` preserves. Production refuses `"*"` and refuses an `http://`
  origin. Every environment refuses an entry that is not a bare origin, because a trailing slash
  silently matches nothing: it fails *safe*, which is what makes it dangerous — the operator
  believes the client is allow-listed and the browser disagrees
- **A `Host` allow-list**, refusing in this API's own error envelope, naming no host this
  deployment serves, not writing the rejected value to the log, refusing before the body is read,
  and issuing **no redirect** (Starlette's own middleware will 307 a bare host to the `www` form,
  which would turn an unrecognised `Host` into a reflected redirect). The famous version of this
  attack — password-reset poisoning — **does not apply**: this API builds no absolute URL, sends
  no email and returns no `Location` header. What is real is cache poisoning, routing confusion
  and reflection into logs and metric labels. *The honest statement: this control closes no hole
  the API has today; it stops a future feature opening one.* Its default switches it **off**, and
  the strength is therefore in the production refusal — see the limitations below

**Operator-only actions**

Two things this API deliberately cannot do to itself. Both run locally on the **schema owner's**
credential, make you retype the address, and write an audit event with a `NULL` actor.

- `python -m app.scripts.platform_admin grant|revoke --email <address>` — the only thing that
  sets `is_platform_admin`
- `python -m app.scripts.user_status deactivate|reactivate --email <address>` — the only thing
  that writes `users.is_active` (Phase 4b, decision D13). Migration `0013` **revoked** the
  application's column-level `UPDATE (is_active)`, so the privilege boundary and the operational
  boundary are one line. **Deactivation also revokes every live refresh-token family, and that is
  not redundant:** the flag alone already refuses every request, but if the families survived,
  switching the account back on — what an operator does after a password reset — would silently
  restore every session that existed at the moment of deactivation, *including the attacker's*,
  and nothing would say so. Reactivation revokes nothing and records `revoked_session_count: 0`,
  which is the trail stating that nothing was revived

**The security-testing CLI (Phase 6a's safety core + Phase 6b's checks)**

`pip install -e .` installs an `api-guard` command. Five subcommands, `argparse` only, no CLI
framework — a security tool whose argument for being safe to own is that its surface is small and
reviewable should not buy coloured help with a dependency tree.

- `api-guard scope show` — the profile, the built-in hosts, the budget, and the scope file's
  entries. `--target <url>` prints the verdict for one target **without contacting it**
- `api-guard inspect-openapi <path>` — three offline checks on what a document says about itself.
  A path only, deliberately: fetching a schema would be a request, and a request needs a resolved
  target and a budget. `--public 'METHOD /path'` names the operations that are public on purpose —
  there is **no built-in list**, because a public endpoint is a legitimate design and a default
  guess would be silently right for one API and silently wrong for every other
- `api-guard test-local` — seven live checks: cross-tenant object reads, mass assignment,
  security headers, CORS preflight, error disclosure, page caps and the body ceiling.
  **These checks WRITE to the target** — see the warning below
- `api-guard audit-dependencies` — `pip-audit` over both committed locks. A command of its own,
  because it is the only check that talks to a host other than the target
- `api-guard report --input <results.json>` — Markdown or JSON, validated against the
  committed [JSON Schema](docs/report.schema.json) before it renders: a document that does not
  validate is a usage error, because a half-understood document renders a half report with the
  missing half invisible. `--schema` prints the schema itself

**The live checks write to the target, and the tool says so before it does.** They register two
throwaway accounts through the public registration endpoint and give each a workspace and one
private note — there is no honest way to test a cross-tenant boundary from outside without two
genuinely unrelated tenants. The accounts are at `api-guard-probe.example.com`, a domain RFC 2606
reserves so that it can never be registered and accepts no mail. Point the tool at the lab or a
dev database, never at anything whose data matters. `--check security-headers` (or any selection
of checks that need no account) performs no seeding at all and writes nothing.

What makes it safe to own, each with the threat it addresses:

- **Every address a target resolves to must be loopback, not merely one of them.** A host check
  that compares the *name* is a check whoever controls the DNS zone writes the answer to, and a
  rebinding-style record that returns one loopback answer and one public one defeats any check
  that looks at the first address and then connects to whichever the client picks. `localhost` is
  on the built-in list **as a name and is still resolved**, so a machine where somebody repointed
  it in `hosts` is refused rather than trusted
- **The built-in allow-list is three names** — `127.0.0.1`, `localhost`, `::1`, on any port — and a
  test asserts it as an **equality**, because the failure that matters is a host being *added*,
  which breaks nothing else. `127.0.0.2` is loopback and is still refused until somebody writes it
  a scope entry: two independent gates, the narrow one first
- **A scope file authorises a target; it does not exempt one.** An entry must carry `base_url`,
  `authorized_by`, `purpose` and `expires` — an authorisation record without its authoriser,
  purpose or expiry date is not one — and an expired entry is *refused*, never renewed, because
  the date exists so that somebody has to look again. There are **no CIDR ranges, no wildcards and
  no lists**: `10.0.0.0/8` is sixteen million targets approved by one line
- **One profile, and it is not a flag.** `local-lab` requires loopback; turning that off means
  asking for a profile that does not exist. There is no `--allow-external`, for the same reason
  decision D16 refused an unused streaming exemption
- **The budget, the rate cap and the timeout live in the client, not in the checks.** 300 requests
  per run, 5 per second, 5 seconds each — a budget enforced by the caller is a budget enforced by
  whoever remembered, and a check here *cannot* exceed it because a check cannot send a request
  except through that object. The ceilings on the flags are low on purpose: the flags exist to
  make a run smaller
- **Redirects are never followed.** A `3xx` is returned to the check and reported with its
  `Location`; following one would let the **target** choose the next target, which is the scope
  control handing its decision to the thing it is checking. The client also refuses an absolute
  URL as a path, which is the same hole opened from the inside
- **Nothing in the package can open a socket without a resolved scope entry**, because the client's
  constructor takes a `ScopeEntry` rather than a URL string — so "I forgot to call the scope check"
  is not a mistake that is available
- **Every report carries one paragraph saying what it is not**, with no flag to suppress it, and a
  test asserts no report can claim the system is secure

**Platform**

- `GET /api/v1/health` and the readiness probe
- The application connects to PostgreSQL as a role that **owns nothing and can create nothing**, holds `INSERT` and `SELECT` only on the audit table, and it **asks the database to confirm that at start-up** rather than trusting the setup script — refusing to serve in production if the answer is wrong
- Every **state-changing** route either writes an audit event or appears in an explicit exemption list with a written reason, enumerated from the app's own OpenAPI schema and asserted as an equality — so a new unaudited route is a red test, not a gap discovered during an incident
- `ruff`, the full `pytest` suite, `alembic check` and `pip-audit` on both locks are re-run by CI on every push, every pull request, and weekly. **The badge at the top is the current result** — see the [CI workflow](.github/workflows/ci.yml) for the four jobs.

Phase 6b added the first thing in this project that tests a control **adversarially** —
Phases 0–6a tested each control with the inputs its author thought of. Measured, both directions,
with the full output in [docs/DEVELOPMENT_LOG.md](docs/DEVELOPMENT_LOG.md):

| | reference API | the lab |
|---|---|---|
| cross-tenant object read, mass assignment, security headers | Passed | **Confirmed** |
| CORS preflight, error disclosure, page caps, body ceiling | Passed | Passed |
| transport, dependencies | Not tested, with reasons | Not tested, with reasons |
| exit code | **0** | **1** |

The four checks with no planted bug Pass against **both** targets, which is the signal that they
detect the bug rather than the application. Both runs are committed as real output in
[docs/samples/](docs/samples/), and a CI job re-runs the lab half on every push with the installed
binary over a real socket — where **exit 1 is the pass condition**, because a green run there is
one in which the tool found the three planted bugs. Exit 0 would mean it had gone blind, which is
the failure a suite full of passing checks cannot see.
Two things are deliberately **not** built
rather than pending: there is **no transfer-of-ownership endpoint** (ownership moves by promoting a
successor and then stepping down, so `owner` is granted in exactly one place), and there is **no
per-workspace audit-events endpoint** — returning audit rows to a *workspace* role needs its own
decision about which event types and which metadata fields a member may see, and "the cross-tenant
page with a predicate added" is how that decision gets made by accident.

### Security design, in one place each

- [Threat model](docs/THREAT_MODEL.md) — threats, trust boundaries, and every accepted risk with its revisit condition. It also keeps the **corrections**: designs that were wrong, why, and what replaced them.
- [Security architecture](docs/SECURITY_ARCHITECTURE.md) — the authorization model, the permission matrices **generated from the code**, the 404-versus-403 rules, and what is explicitly *not* enforced yet.
- [OWASP API Top 10 / ASVS 5.0 mapping](docs/OWASP_MAPPING.md) — each control, its status, and the test that would fail if the control were removed.
- [Testing methodology](docs/TESTING_METHODOLOGY.md) — the seven-step method, non-vacuity probes, the fixture strategy, the inventories that keep working as the API grows, and **what the suite cannot prove**.

## What this project is (and is not)

This is a **defensive learning project**. It exists to practise building an API that resists common API attacks, and to write tests that prove the controls work.

It is **not** a penetration-testing service or a general-purpose scanner:

- The CLI only targets loopback: `127.0.0.1`, `localhost` or `::1`, on any port - the reference API and the deliberately vulnerable application in [`lab/`](lab/README.md). There is one profile and no flag that widens it.
- It has no brute-force, password spraying, DoS, evasion, persistence or exfiltration features, and none will be added.
- Passing its checks does **not** mean an application is "secure". It means the specific checks it runs did not find the specific issues they look for.

## How this was built

I (Erbol) designed the project, made and own the security decisions, and reviewed every change.
The code was implemented with [Claude Code](https://claude.com/claude-code) as the coding agent,
working one phase at a time against a written definition of done. Each phase lands on its own
branch as a pull request I review and merge, with branch protection and three required CI checks
on `main`; the reasoning, the real command output, the mistakes and the things that were *not*
checked are recorded in [docs/DEVELOPMENT_LOG.md](docs/DEVELOPMENT_LOG.md), newest entry first.
Corrections to that log are made visibly rather than silently (decision D12) — it is evidence, and
evidence is append-only.

## Setup (Windows PowerShell, from a clean clone)

Requirements: Python 3.13, Docker Desktop (running), Git.

```powershell
git clone <repo-url> api-guard
cd api-guard

# 1. Virtual environment. Calling the venv's python.exe directly means you don't need
#    Activate.ps1, so there's no need to change your PowerShell execution policy.
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock   # exact versions AND exact bytes
.venv\Scripts\python.exe -m pip install --no-deps -e .            # the project itself

# 2. Local config. Copy the template, then replace EVERY CHANGE_ME value.
Copy-Item .env.example .env
#    FOUR generated values, not one. The database has three roles with three jobs (decision
#    D7): a bootstrap superuser, a schema owner used only by alembic, and the runtime role the
#    application connects as. Separate passwords are the whole point — a leak of the
#    application's credential must not hand over the ability to run DDL.
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> POSTGRES_PASSWORD
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> APIGUARD_OWNER_PASSWORD (and both MIGRATION_*_URL lines)
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> APIGUARD_APP_PASSWORD   (and both *_DATABASE_URL lines)
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(64))"   # -> SECRET_KEY
notepad .env

# 3. Database (PostgreSQL on 127.0.0.1 only). On first volume creation the init scripts run
#    once: they create the separate *_test database, create the two non-superuser roles, and
#    set "grant nothing by default" on new tables. One pass, nothing to re-run.
docker compose up -d
docker compose ps        # wait until the db service shows "healthy"

# 4. Migrations (dev DB, then test DB). These run as the SCHEMA OWNER, via
#    MIGRATION_DATABASE_URL / TEST_MIGRATION_DATABASE_URL. There is deliberately no fallback
#    to DATABASE_URL: a fallback would let a machine that forgot the variable migrate as the
#    runtime role and leave every table owned by it, silently, reporting success.
#    Each migration also GRANTS on the tables it creates (decision D10), so after this the
#    runtime role has exactly the privileges the schema version calls for.
.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\alembic.exe -x db=test upgrade head

# 5. OPTIONAL, and the two things this API cannot do to itself. Both run as the SCHEMA OWNER -
#    an operator act, not an application act - because the application's own credential holds a
#    column-level UPDATE on `users` that excludes both columns. Both ask you to retype the
#    address, because the dangerous mistake is being sure about the WRONG account. Register the
#    account through the API first.
#
# 5a. Platform administrator. The ONLY way to set the flag: no endpoint, no signup field, no UI.
.venv\Scripts\python.exe -m app.scripts.platform_admin grant --email you@example.com
.venv\Scripts\python.exe -m app.scripts.platform_admin revoke --email you@example.com   # takes effect on their next request

# 5b. Deactivate or reactivate an account (Phase 4b, D13). The ONLY thing that writes
#     `users.is_active`; migration 0013 revoked that grant from the runtime role. Deactivating
#     also revokes every live refresh-token family - not redundant, because reactivating would
#     otherwise silently restore every session that existed when the account was switched off,
#     INCLUDING an attacker's. Reactivating revokes nothing, and the audit event says so.
.venv\Scripts\python.exe -m app.scripts.user_status deactivate --email them@example.com
.venv\Scripts\python.exe -m app.scripts.user_status reactivate --email them@example.com

# 6. Run the API -> http://127.0.0.1:8000/api/v1/health  (docs at /docs in development only)
#    --no-server-header is part of the command, not a flourish: uvicorn adds `Server: uvicorn`
#    in its HTTP protocol layer, BELOW ASGI and after the application has returned, so no
#    middleware of ours can remove it. Naming the stack in every response is free
#    reconnaissance (OWASP API8), and this flag is the only thing that stops it.
.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header

# 7. The security-testing CLI (Phase 6a). Step 1 already installed it - `pip install -e .`
#     puts an `api-guard` command in .venv\Scripts. Nothing here needs a scope file: 127.0.0.1,
#     localhost and ::1 are built in on ANY port, and a scope file exists ONLY to authorise a
#     target that is not one of those three names. lab/scope.example.toml is the template.
.venv\Scripts\api-guard.exe scope show                      # the profile, the hosts, the budget
.venv\Scripts\api-guard.exe scope show --target http://127.0.0.1:8000  # a verdict, no request
.venv\Scripts\api-guard.exe scope show --target http://example.com     # refused, exit code 3
.venv\Scripts\api-guard.exe test-local --out reports\results.json      # needs step 6 running
.venv\Scripts\api-guard.exe report --input reports\results.json
#     Exit codes, because a tool in a script is read by its exit code: 0 no Confirmed finding,
#     1 a Confirmed finding, 2 usage, 3 refused by the scope control, 4 the target did not
#     answer. 3 and 4 are deliberately distinct from each other and from 1 - "I will not touch
#     that host", "nothing was listening" and "I found something" are three different facts,
#     and a CI job that treats them alike will eventually read a refusal as a pass.

# 8. Tests and lint
.venv\Scripts\python.exe -m pytest -m "not integration"   # unit tests, no Docker needed
.venv\Scripts\python.exe -m pytest                         # everything (needs steps 3-4)
.venv\Scripts\ruff.exe check .
```

Dependencies:

- **`pyproject.toml`** lists the **direct** dependencies we chose, pinned exactly. It's the intent.
- **`requirements.lock`** lists **every** installed package, transitive ones included, at the exact versions we tested. It's the reproducible install.
- After changing a dependency, run `pip install -e ".[dev]"`, run the full test suite, then regenerate the lock with `.venv\Scripts\python.exe -m pip freeze --exclude-editable > requirements.lock` and keep its header comment.
- **Both locks pin hashes** (Phase 7), and all three CI install sites use
  `pip install --require-hashes`, so a tampered or re-uploaded artifact fails to install
  rather than installing quietly. Regenerate with
  `.venv\Scripts\python.exe scripts\lock_hashes.py requirements.lock` — which asks the index
  for **every** distribution file of each pinned version, not just the ones this machine
  downloaded, because a platform-specific hash set installs here and fails in Linux CI.
  `--check` re-asks the index and reports whether the file is still current.
- **`httpx2` became a runtime dependency in Phase 6a** (decision D17), where before it was a
  test-only extra for Starlette's TestClient. The question recorded in the roadmap was "httpx or
  httpx2"; the answer is that **httpx is not installed here at all**, so choosing it would have
  added a *second* HTTP stack beside the one every environment already has. Promoting httpx2 added
  three packages to the runtime set and **zero** to `requirements.lock`, which already carried all
  three. Rejecting the standard library was the harder call: `urllib.request` follows redirects by
  **default**, and switching that off means hand-rolling the one safety behaviour this tool most
  needs to get right, in a library whose default is the wrong way round.

Notes:

- **Table privileges live in the migrations, not in the setup script** (decision D10). A grant is
  therefore versioned with the schema that needs it and visible in the pull request that adds the
  table, and a fresh volume needs **one** bootstrap pass rather than two. The cost is named: the
  old script could *repair* a role somebody widened by hand, and a migration runs once and cannot.
  Detection replaces repair — `test_the_runtime_role_holds_exactly_the_expected_grants` asserts the
  grant map as an **equality**, so an extra privilege fails just as loudly as a missing one, and
  `test_every_table_in_the_schema_is_accounted_for` catches a table nobody decided about.
- `docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh` is still there and still
  idempotent, but it is now a **repair tool**, not a setup step: run it only to restore a role, an
  ownership change or a schema privilege that was altered by hand.
- The test database is created by `docker/postgres/init/01-create-test-db.sh` **only when the volume is first created**. If you change `POSTGRES_TEST_DB` later, recreate the volume with `docker compose down -v`. That **deletes all dev data**.
- Integration tests refuse to run unless `TEST_DATABASE_URL` points to a database whose name ends in `_test` and differs from the dev database.
- **The test suite runs as the runtime role**, the same one production uses. That is deliberate: a
  grant the code needs and does not have is then a failing test rather than a 500 after
  deployment. A handful of tests carry `@pytest.mark.db_owner` and connect as the schema owner
  instead, and there is exactly **one** acceptable reason, written at the top of
  `tests/integration/conftest.py`: the test's *subject* is a database mechanism that only becomes
  operative for a role that holds the privilege (the append-only trigger, which as the runtime
  role is never reached because a `GRANT` refuses the statement first). "The test fails otherwise"
  is not a reason, and neither is "the *setup* needs a privilege the app lacks" — **escalate the
  setup step, not the test.**
- **Three test modules commit instead of rolling back** (`@pytest.mark.writes_committed`), and the
  newest two are a consequence of the rule above rather than an exception to it: a platform-admin
  test cannot arrange its own flag, because the application's credential may not write that
  column. Escalating the setup step means a second connection, and a second connection cannot see
  an uncommitted row — so those tests commit, which is also exactly how production reaches that
  state. They leave rows behind in the test database on purpose: `audit_events` refuses `DELETE`
  even to the schema owner, so a login during a test is in that table for good.
- `ENVIRONMENT=production` makes the app refuse to start with a weak `SECRET_KEY`, `DEBUG=true`, `CORS_ORIGINS` containing `*`, or `RATE_LIMIT_ENABLED=false`. It also refuses, in **every** environment, if a `TRUSTED_PROXIES` entry is not a valid IP address.
- The auth routes are rate limited per source address, and `/auth/login` additionally per email address (failed attempts only). Note writes are limited per caller. `X-Forwarded-For` is **ignored** unless the direct peer is listed in `TRUSTED_PROXIES`, which is empty by default — so behind a reverse proxy you must set it, or every request will be attributed to the proxy and all your users will share one bucket. The limiter's state is **per process**, so the MVP runs with a single uvicorn worker (accepted risk R4).

## Scheduled maintenance: expired token cleanup

`refresh_tokens`, `revoked_access_tokens` and `refresh_token_families` accumulate rows that can
no longer affect any decision, and `revoked_access_tokens` is read on **every authenticated
request**. One command removes them:

```powershell
.venv\Scripts\python.exe -m app.scripts.purge_tokens
# purge_tokens: OK refresh_tokens_deleted=0 revoked_access_tokens_deleted=0 refresh_token_families_deleted=0
```

It prints three counts and exits `0`, or prints the exception **type** and exits `1`. The third
count is sessions that have fully aged out — a family is deleted once its last token row is gone,
which is also what keeps the family check **fail-closed**: an unknown family id reads as revoked,
so a parent row must never be left behind without its chain. No token,
digest or row content is ever printed: cron mails its output and schedulers ship it to log
aggregators, both of which have weaker access control than the database the rows came from.

**Nothing runs it for you.** Scheduling belongs to the deployment environment, not to this
repository — an in-process timer would start once per uvicorn worker, so "hourly" would
silently become N overlapping purges per hour, and it would stop without telling anyone the
moment the web process restart-looped (reasoning in [THREAT_MODEL.md](docs/THREAT_MODEL.md),
accepted risk R3). Add the line yourself:

```cron
# Hourly, on the box that already has the venv and the .env. Output to a log the
# database's own operators can read, since a cleanup that fails silently is the
# same as no cleanup at all.
17 * * * * cd /srv/api-guard && .venv/bin/python -m app.scripts.purge_tokens >> /var/log/api-guard/purge.log 2>&1
```

On Windows, the equivalent is a Scheduled Task running the same command. Minute 17 rather than
0 for the usual reason: everything in the world runs at the top of the hour.

**R3 remains an accepted risk, not a closed one.** A deployment that never adds this line still
grows both tables forever, and nothing inside the application can detect that.

## Known limitations

Written out rather than left in the threat model, because a reader deciding whether to trust this
code should not have to go looking. Each one links to its full write-up.

**The security-testing CLI writes to its target, cannot assess TLS, and its scope control has
one window it does not close.** The live checks create accounts, workspaces and notes on whatever
they are pointed at; that is stated before the first write and in every report header, and it is
why the target allow-list is loopback-only. The `transport` check reports `Not tested` on every
run by design — plain HTTP on loopback is correct, and whether a *deployment* refuses HTTP,
presents a valid certificate and sends HSTS cannot be learned from a loopback target and is not
checked. The remaining window is a check-then-connect gap — the scope control resolves a target's name and refuses
unless every answer is loopback, and the HTTP client then resolves it again when it opens the
connection, so a name whose DNS answer changes in that instant passes the check and connects
elsewhere. It is not closed because closing it means pinning the approved address in a custom
transport, which is a larger and more delicate mechanism than the gap it closes. What keeps the
gap small: the default target is an **IP literal**, so the ordinary path performs no DNS at all
and has no window; a *name* can only enter through a scope-file entry somebody wrote on their own
machine in a file git never carries; and the profile still requires that name to resolve entirely
to loopback. Full statements in [THREAT_MODEL](docs/THREAT_MODEL.md) as accepted risks
**R15** (the resolution window) and **R16** (the writes, and why cleaning up after itself
would be the worse risk - a checker that deletes its own audit rows is the shape of the thing
the trail exists to catch).

**A deliberately vulnerable application lives in this repository.** `lab/vulnerable_app/` has
three controls deliberately missing, and it exists because it is the only thing that answers
whether the checks can find anything at all. It **shares nothing** with the reference API: no
import from `app`, no `Settings`, no `.env`, no database — its whole state is a few dictionaries
in one process. That was the owner's call on 2026-12-11, and the reason it is worth a paragraph
here is the reasoning rather than the code. The first version *was* the reference API with three
replacements, so it built `Settings`, so it read `.env` — and the run command this repository
documented pointed a knowingly vulnerable application at the **development** database. The first
repair drafted was a better instruction. **An instruction is a control whose enforcement is
somebody remembering it**, and the person it protects against is the one who copies three lines
out of four, so the lab was rewritten to have no configuration to read and no database to reach.
What holds now: it is not packaged, refuses to build without an exactly-typed opt-in phrase,
refuses to build when `ENVIRONMENT` names production, **refuses every request whose peer is not a
loopback address** (so exposing it does not work rather than being discouraged), marks every
response `X-Api-Guard-Lab: deliberately-vulnerable`, and shares no state with anything — seven
properties, every one held by a test, including one that parses every file under `lab/` and fails
on an import of `app`. What that does **not** cover is an operator who means it: a repository
cannot be hardened against its own owner. Full statement as accepted risk **R17** in
[THREAT_MODEL](docs/THREAT_MODEL.md).

**Erasing the audit trail still only requires the migration credential — which the application
never loads.** Phase 2e closed the version of this that mattered: the application connects as
`apiguard_app`, which owns nothing and has `INSERT` and `SELECT` only on `audit_events`, so the
three statements that used to erase the history are now refused by privilege as well as by the
trigger (`must be owner of table audit_events`, `permission denied for table audit_events`).
What remains is that `apiguard_owner` owns the tables and can therefore disable the trigger, and
the bootstrap superuser can do anything. That is what the split is *for* — the power was moved
onto credentials the running process does not hold, and in production the app refuses to start if
the role it *did* load owns any table — but it is not the same as nobody being able to do it.
There is also **no tamper-evidence**: no second copy, no off-host shipping, no hash chain, so an
actor who does hold the owner's credential leaves no trace of the edit. Full statement in
[THREAT_MODEL](docs/THREAT_MODEL.md) under "What remains of T2.10".

**A compromised application process can now delete a tenant.** Until this phase the runtime
role held `SELECT` and `INSERT` only on the membership tables, so the README could say a
compromised process cannot promote anybody, evict anybody or delete a workspace. That is no longer
true: the three new endpoints need `UPDATE` and `DELETE` on `workspace_memberships` and `DELETE`
on `workspaces`, and `ON DELETE CASCADE` needs no privilege on the child tables, so that one grant
is in effect the right to destroy every note in a tenant. The application's own authorization
checks are now the only thing in the way. What the role still cannot do: touch an audit row beyond
inserting one, alter a schema, delete a user, **rename** a workspace - that last absence is
load-bearing, because the name is what the deletion confirmation compares against - or, since
Phase 3c-2, **make anybody a platform administrator**, which is a column the grant deliberately
excludes. The layer that would restore something against tenant destruction by a compromised
process is row-level security, not more application code. **Phase 7 evaluated RLS and did not
adopt it** — it would be a second authorization authority for the same decision, in a different
language, which is the arrangement this project refuses everywhere else; the full reasoning and
the conditions that would change the answer are in [docs/FINDINGS.md](docs/FINDINGS.md) §4.

**A workspace owner cannot see, moderate or even discover a member's private note.** That is the
design, not a gap (and it has no consent or break-glass path): a privacy control with an
administrative exception is not a privacy control, and because roles are grantable, "owners may
read private notes" would make *becoming an owner* the way to read them. The cost is real and
accepted — an organisation with a legal duty to inspect everything in its workspaces cannot meet
it with this design. Argued in
[SECURITY_ARCHITECTURE §2.4](docs/SECURITY_ARCHITECTURE.md#24-notes-the-object-level-policy-phase-3b)
and recorded in [THREAT_MODEL](docs/THREAT_MODEL.md) under T1.6.

**One runtime role reaches both the development and the test database** (accepted risk **R8**):
the split is runtime-versus-migration, not per-database. Both hold fixtures and fake users on a
port published to `127.0.0.1` only, and making it per-database would stop the test suite running
as the role production uses — which is the property the phase was moved earlier to get.

**Removing somebody from a workspace makes their private notes unreachable by anybody** -
accepted risk **R10**. Removal takes away access and destroys no content, which is deliberate:
removal is reversible and content destruction is not, and if a removal deleted the member's notes
then evicting somebody would be a way to destroy the team's shared material in one request that
reads as routine administration. The cost is that while the member is out, their *private* notes
are readable by no one at all - not the owner, not an admin, not the author, who no longer has a
membership. Nothing is deleted and nobody gains access; re-adding them restores everything
exactly. Full write-up in [THREAT_MODEL](docs/THREAT_MODEL.md) under R10.

**Deleting a workspace is irreversible, and the only thing standing between a stray request and a
destroyed tenant is a typed name.** The cascade takes every membership and every note; there is no
undo and no soft delete. `confirm_name` makes the request impossible to send *by accident* and is
explicitly **not** a credential - every member of the workspace knows the name - so what stops an
attacker is `owner`-only authorization plus the step-up password gate, and what stops a mistake is
the confirmation. A thief with a live stolen token can still evict every plain member and demote
every admin without ever proving they know the password; that line was drawn deliberately at
`owner` and is tested rather than assumed.

**The request-body ceiling and the hashing cap bound one process, not a deployment.** Phase 4a
closed the gap this paragraph used to describe - a 50 MB body aimed at `POST /notes` is now a 413
before the route function runs - and what replaces it is narrower but real.

*Production should also enforce the body limit at the reverse proxy.* The middleware refuses
before the application is entered, which is as early as a Python process can refuse, and that is
still after the bytes have crossed the network and been accepted by the server. nginx's
`client_max_body_size`, or the equivalent on an ALB, refuses before any of that. Nothing in this
repository can enforce it, so it is a deployment requirement stated here rather than a control
claimed.

*The hashing cap is global, so sustained saturation can 503 an honest login* (accepted risk
**R13**). The cap converts an unbounded *memory* problem into a bounded *availability* one, which
is the better failure mode - without it the same traffic allocates until the OOM killer takes the
whole process - but some users receiving a 503 is not nobody receiving one. The per-IP login limit
means one address cannot saturate it for long; many addresses can, and nothing here detects that.

*A malformed body is still not counted by the rate limiter* (accepted risk **R12**). Validation
rejects it before the route function runs, and the limit checks live at the top of the route
function on purpose, so that "the limit is checked before the Argon2 verify" is readable rather
than a property of the framework's resolution order. Decided keep rather than carried forward
silently: the body is now size-bounded so that path costs one bounded JSON parse with no hash, no
query and no write, and counting malformed bodies against the shared per-IP login bucket would let
junk requests stop an office from signing in.

*The database timeouts cover one engine, not the role* (hardening item **H4**). A connection made
as `apiguard_app` by anything that is not the application - a `psql` session during an incident,
a future worker - has PostgreSQL's default of `0`, which means *no limit*. `ALTER ROLE` would close
that and was deliberately not used: a setting living only inside the database is invisible in a
code review and absent from a fresh volume, which is the same argument decision D10 makes about
table grants.

**Three of Phase 4b's controls are only as strong as a deployment's configuration, and nothing
here can check it** (accepted risk **R14**). `HSTS_MAX_AGE_SECONDS` ships as `0`, which sends no
header at all, and `ALLOWED_HOSTS` ships as `["*"]`, which switches the Host check off. Neither
default is laziness: the application genuinely cannot tell whether it is being served over TLS -
behind a terminating proxy it sees plain HTTP, and `X-Forwarded-Proto` is a claim by whoever sent
it, which is the same reason `X-Forwarded-For` is ignored without a `TRUSTED_PROXIES` allow-list -
so "send HSTS when the request is secure" would key a control on attacker-controlled input. And no
fixed host list can be right, because the correct one is a fact about a deployment's DNS:
`127.0.0.1` breaks `localhost`, `localhost` breaks a container reached by service name, either
breaks the test suite, and *a default that breaks local development is a control a developer
deletes rather than configures*.

*What the exposure actually is:* without HSTS, a user who types `http://` once is subject to a
downgrade on that first request, and this API's credentials travel in request bodies and headers,
so that one request can carry a password. HSTS is the only control that closes the **first** visit.
*Why enabling it blindly would be worse,* which is the asymmetry that makes opt-in correct: the
header's value is that the browser **remembers** it, so a cached `max-age` means a certificate
error has no "proceed anyway" for a year, with no way to reach the browsers that already cached
it. A `preload` directive is worse still and this project will not generate one at any setting -
joining the preload list is a one-way door whose removal takes months and depends on browser
vendors shipping a new list.

**A refused CORS preflight still discloses which methods and request headers this API accepts.**
Measured, not assumed: Starlette omits `Access-Control-Allow-Origin` - which is what makes the
browser refuse - and still sends `Allow-Methods` and `Allow-Headers`. That is **disclosure, not
access**: no response body becomes readable, and the same two facts are obtainable by sending the
requests directly. Pinned by a test rather than asserted away, so a future Starlette that changes
it is a visible change.

Accepted risks, one line each ([full text and revisit conditions](docs/THREAT_MODEL.md#8-known-residual-risks-accepted-for-mvp)):

- **R1** — `POST /auth/register` answers 409 for an address that already exists, which is account
  enumeration. Bounded to 5 attempts per hour per address, not closed; closing it needs an
  out-of-band email confirmation flow this project does not have.
- **R2** — a legitimate client that refreshes twice with the same token (two tabs, a retry whose
  response did arrive) is indistinguishable from a thief and loses its session. The alternative
  is a grace window in which a replayed token is honoured, which is the window an attacker wants.
- **R3** — expired token cleanup has a command but no schedule. A deployment that never adds the
  cron line grows three tables forever, and nothing inside the application can detect that.
- **R4** — the rate limiter's state is **per process**, so the effective limit is multiplied by
  the worker count. The MVP therefore runs **one** uvicorn worker. A shared store (Redis) is the
  real fix and is not in scope yet.
- **R5** — the per-email login throttle can be used to slow a specific victim's logins down by
  failing on their behalf. The window is 15 minutes rather than an hour as the concession.
- **R6** — audit events have **no retention or deletion policy**: one row per login, failed
  login, logout and reuse detection, forever, with nothing measuring it. Deferred to Phase 7/8,
  because retention is a deployment decision and building the mechanism first would quietly
  become the policy.
- **R7** — a thief holding a stolen access token can read the owner's security-events page until
  detection fires. Narrowed by 2c-4's freshness gate to roughly the first 10 minutes after the
  login that produced the stolen session, and **not closed**: a token stolen inside that window
  is fresh by construction. A thief who stole the *password* passes every gate.
- **R8** — one runtime role has `CONNECT` on both the development and the test database. Per-database
  roles would double the credentials and stop the suite running as production's role; the suite
  refuses to start unless `TEST_DATABASE_URL` names a `*_test` database that differs from the dev one.
- **R9** — `POST /workspaces/{id}/members` answers differently for a registered and an
  unregistered address, so a workspace admin can test whether an email has an account here. The
  alternative is an invitation flow with out-of-band delivery, which this project does not have.

- **R10** - removing a member keeps their notes, so their private notes become reachable by
  nobody until somebody re-adds them. Deleting them instead would make eviction a
  content-destruction tool; handing them to the owner would mean every private note is one
  removal away from being readable by whoever can issue the removal.

- **R11** - a platform administrator reads the audit trail of **every** tenant, and nothing
  constrains *why*. There is no reason field, no second-administrator approval, no notification to
  the tenants whose events were read, and nobody obliged to read the `admin_audit_read` rows that
  record every such read. Those rows make a read reproducible by a reviewer; they are a deterrent
  and an investigative aid, not an access control. Every remaining mitigation is a *process*
  control that needs more than one person to mean anything, and this project has one - who would
  also be the person reviewing their own reads. Saying otherwise would be pretending. The related
  limit: `platform_admin_granted` carries a **NULL actor**, so the trail records what happened and
  to whom but never which operator did it; what identifies them is who holds the owner credential
  and the shell history of the machine.

- **R12** - a malformed request body is rejected by validation before the route function runs, so
  it is never counted by the rate limiter. Decided **keep** in Phase 4a: the body ceiling makes
  that path cost one bounded parse, moving the check into middleware would cost the visible
  call-site ordering that protects the expensive path, and counting junk against the shared per-IP
  login bucket would let malformed requests lock an office out of signing in. A request-rate
  ceiling on garbage belongs at the reverse proxy.

- **R13** - the concurrent-hashing cap is **process-wide**, which is what makes it a memory bound
  and also what makes it shared: sustained saturation from many addresses can give an honest login
  a 503. Unbounded memory becomes bounded availability, which is the better failure mode and not a
  closed gap. The 503 is distinguishable from a 429 on purpose - an operator needs to tell "the
  server is busy" from "this caller is throttled" - and it leaks nothing about any account,
  because the cap sits inside `verify_password` so the unknown-email and known-email paths
  saturate identically.

- **R14** - the transport-layer controls are **deployment requirements this repository cannot
  enforce**. `HSTS_MAX_AGE_SECONDS` is `0` (no header) and `ALLOWED_HOSTS` is `["*"]` (the Host
  check off), because the application cannot tell whether it is served over TLS - behind a
  terminating proxy it sees plain HTTP, and `X-Forwarded-Proto` is a *claim by whoever sent it* -
  and because no fixed host list can be right for every deployment's DNS. Production refuses to
  boot with `ALLOWED_HOSTS` set to `"*"` or empty, and refuses a `"*"` or `http://` CORS origin;
  that is the strongest thing a codebase can do about a fact it cannot observe. It deliberately
  does **not** cover HSTS, because a deployment behind a proxy that sets the header itself would
  then be unable to start, and a start-up refusal that fires on a correct configuration is one
  somebody routes around.

Also true, and smaller:

- There is **no push channel** — no email, no device notification — so a user learns about a
  detected theft only by opening the page.
- ~~The dependency lock does not pin hashes yet.~~ **Closed in Phase 7:** both locks pin a
  hash for every distribution file and CI installs with `--require-hashes`, so the audit now
  protects against a tampered artifact as well as a known-vulnerable version. What it still does
  **not** do: nobody has read any dependency's source. 45 packages are trusted on provenance.
- **There is no way to change a password** (ASVS 5.0 V6.2.2, **Level 1**), and no reset flow, so
  a forgotten password means a permanently inaccessible account and a suspected compromise can
  only be answered by an operator deactivating the whole account. Finding **F1**, the most
  significant thing in [docs/FINDINGS.md](docs/FINDINGS.md).
- No breached-password or common-password check (ASVS 5.0 V6.2.4 **Level 1**, V6.2.12). Open gap,
  finding **F3** — the standard fix is a per-request call to an external breach API, and this
  application deliberately reaches no external host; a bundled top-3000 list needs no network.
- **No inactivity timeout** on a session, and nobody — user or administrator — can list or
  terminate an individual session. Findings **F5** and **F7**.
- Ordinary note edits are **not** audited by decision, so there is no record of what a note used
  to say — only of visibility changes and deletions.
- A workspace deletion writes **one** audit event, not one `member_removed` per evicted member,
  so a member who asks why they lost access finds a count rather than a row about themselves.
- Nothing rate-limits the destructive actions specifically; they are bounded only by the general
  per-caller write limit.
- `Cache-Control: no-store` on **every** response means this API cannot be placed behind a cache
  for performance without changing that line. There is no per-route exemption and the exemption
  list would be empty anyway (the only candidate is `/api/v1/health`, and a cached liveness answer
  is a stale "ok" from a process that may have died) - **decision D16**, the same argument as the
  body ceiling's missing opt-out: an exemption mechanism with no user is attack surface.
- The body ceiling means **no endpoint can stream a request body**. Nothing here does - every
  route parses JSON, which buffers the whole body anyway. **There is no per-route exemption, and
  that is decision D16, not an omission:** an opt-out with no user today would be a tested,
  documented way to turn the ceiling off, so a streaming endpoint has to be added by changing
  this middleware deliberately. Revisited only when such an endpoint actually exists.
- The application's database role **no longer holds `UPDATE (is_active)` on `users`** — the
  grant that existed only for six test arrangements was revoked by migration `0013` in Phase 4b
  (decision **D13**), and the six arrangements moved to the owner's engine as committing tests.
  The full set of writes the runtime role may make to that table is now
  `INSERT (id, email, password_hash)` and `UPDATE (password_hash, updated_at)`, with no exception
  beside them: **the two columns that decide whether an account may act at all, `is_active` and
  `is_platform_admin`, are both outside the application's reach.** The direction that is easy to
  miss is the second one — a compromised process can no longer *reactivate* an account an
  operator switched off, so containment is no longer only as strong as the web process.
- `SELECT` on `users` is still **table-level**, so the runtime role can read `password_hash` for
  every user. Phase 3c-2 narrowed the *write* privileges on that table, not the read ones: the
  blast radius of a **read-only** injection is unchanged (hardening item H3).
- A workspace owner **cannot see their own tenant's audit trail**. The only audit endpoint is the
  cross-tenant administrator one. Deliberately not built, and now dated: decision **D14** makes it
  a Phase 9 extension rather than MVP scope, because deciding which event types and which metadata
  fields a *workspace* role may see is its own decision - a `login_failed` row names an account and
  says why, a `member_added` row names an address that may never have joined - and bolting a
  predicate onto the cross-tenant page is how that decision gets made by accident.
- There is **no mandatory `reason` parameter** on the admin audit read, and decision **D15**
  settles that it is not coming: a self-reported free-text field is unverifiable, would read as
  accountability while adding none, and invites a reader to believe the trail now records *why*.
  Revisit only if a second human ever reviews the trail, which is when a stated reason becomes
  checkable.
- No load or denial-of-service testing, by project rule. The CLI will never gain brute-force,
  spraying, DoS, evasion, persistence or exfiltration features.

## Docs

- [Threat model](docs/THREAT_MODEL.md)
- [Security architecture](docs/SECURITY_ARCHITECTURE.md) — permission matrices generated from the code and checked back against it
- [OWASP API Top 10 / ASVS mapping](docs/OWASP_MAPPING.md)
- **[ASVS 5.0 review](docs/ASVS_REVIEW.md)** — 110 requirements, one row each, with the evidence
  for every verdict and a generated count block. **It does not pass**: two Level 1 requirements
  are not met
- **[Findings](docs/FINDINGS.md)** — the one list of everything known to be wrong, missing or
  deliberately accepted: the 11 review findings, the 17 accepted risks, the recorded-but-unscheduled
  hardening, and what nobody has looked for. **Start here if you are deciding whether to trust
  this code**
- **[Study guide](docs/STUDY_GUIDE.md)** — 28 controls, each with the threat it addresses,
  the trade-off it cost, and the `file:function` to read. Written to be defended out loud
- [Roadmap](docs/ROADMAP.md) — every phase's final status, and the post-MVP list with reasons
- [Development log](docs/DEVELOPMENT_LOG.md)
- [Testing methodology](docs/TESTING_METHODOLOGY.md) — how the suite is built, and what it cannot prove
- [The isolated lab](lab/README.md) — what the CLI is allowed to point at, and `scope.example.toml`, the template for authorising anything else
- [Finish plan](docs/FINISH_PLAN.md) — the execution record for the run from Phase 4b to Phase 8: every milestone, where the work currently stands, and what is blocked
- [CI workflow](.github/workflows/ci.yml) — four jobs (test, audit, self-check, secrets), **all four required on `main`**, every third-party action pinned by commit SHA, and every dependency installed with `--require-hashes`

## License

[MIT](LICENSE).
