# `lab/vulnerable_app/` — a DELIBERATELY VULNERABLE stand-alone application

> **DO NOT DEPLOY THIS. DO NOT EXPOSE IT. DO NOT REUSE ITS DATA.**
> Treating this application as a real service would be a security incident.
> It is not installed by `pip install -e .`, it refuses to build without an opt-in phrase, and it
> refuses to answer a request from anything but a loopback peer — see *Containment* below.

## Why it exists

It answers the one question a security tool cannot answer about itself: **can it find anything
at all?**

Every check in `api_guard/` is otherwise run against an API built specifically to resist it. A
clean result from that pairing proves the absence of false positives and nothing else — and
"it reported nothing" is exactly what a broken checker reports. So each planted bug is paired with
the check that must find it:

- a check with no planted bug is a check with **no evidence that it works**;
- a planted bug that no check finds is a **gap in the tool**, reported as one.

`tests/integration/test_cli_checks_against_the_lab.py` asserts both directions for every entry in
`PLANTED_BUGS`: **Confirmed** against the lab, **Passed** against the reference API. The second
half is not decoration — a check that fires on both is not detecting the bug, it is detecting the
API.

## Why it shares nothing with the reference API

This application imports **nothing** from `app`. It has no database, reads no `.env`, builds no
`Settings`, and keeps its users, tokens, workspaces and notes in plain dictionaries that live on
the application object and die with the process. Its tokens are opaque random strings in a dict —
no JWT, no signing key, nothing that could be mistaken for a credential that matters elsewhere.

**The first version did the opposite, and that was the owner's call to reverse (2026-12-11).** It
called `app.main.create_app()` and made three surgical replacements, on the argument that a
reimplementation would drift from the real API. What the sharing actually bought:

- **It dragged in real configuration.** `Settings()` reads `.env`, so this page's own "Running it"
  command pointed a knowingly vulnerable application at `DATABASE_URL` — the **development**
  database. Measured, not theorised.
- **It needed PostgreSQL to exist**, so the proof that the checks find anything could only run
  where Docker was up. The same proof now runs in 4 seconds with no container.
- **It shared mutable module state with the real application.** The plants had to *shadow* routes
  rather than remove them, because this FastAPI version resolves through module-level `APIRouter`
  objects that every application in the process shares — so removing a route would have weakened
  the control group a comparison test builds moments later.

The drift argument was real and its cost is **accepted, not denied**: a route the reference API
renames is a plant that has to be rewritten here. What makes that a managed cost rather than a
silent one is the pairing — the reference API half of every test would start reporting something
other than `Passed`, and `tests/unit/test_lab_isolation.py` fails if any file under `lab/` so much
as names the application's configuration. An instruction cannot be tested; an import can.

## The three planted bugs

| id | OWASP | What is wrong | Found by |
|----|-------|---------------|----------|
| **LAB-1** | API1:2023 Broken Object Level Authorization | `GET /api/v1/notes/{note_id}` fetches the note by id and then checks nothing — no workspace membership, no visibility rule. Every other route in the file calls `may_read`; this one does not. | `cross-tenant-authorization` |
| **LAB-2** | API3:2023 Broken Object Property Level Authorization | The update schema is `extra="allow"` and the handler copies every unknown body field straight onto the stored note — including `owner_user_id`, which reassigns authorship, and `is_admin`, which is not a property of a note at all. Every other input schema here inherits `_Strict`, which forbids extras. | `mass-assignment` |
| **LAB-3** | API8:2023 Security Misconfiguration | The header middleware sends three of the four headers the checks expect and never sends `Content-Security-Policy`. An omission rather than a wrong value, which is the common real shape: nobody sets a bad policy, they forget the header and nothing fails. | `security-headers` |

**Authentication is still required.** LAB-1 removes *object-level* authorization only: an
anonymous caller still gets 401, and the bug is a legitimate user reading somebody else's note.
That is the actual shape of API1, and a lab that simply turned authentication off would be
testing a different and much easier thing.

**LAB-2 has two observable halves, and a check must assert both:** the request is *accepted*
(200 rather than 422), **and** the extra field *takes effect* (the note is attributed to a
different user afterwards). A lab that only returned 200 would let a check pass by reading a
status code — the weaker half, and the one that can be true while nothing changed. Object-level
authorization **is** enforced on that route, deliberately: without it the route would carry a
second, undeclared bug and "exactly three" would be false.

### What is deliberately correct, and why that matters

The lab enforces its documented page cap (`limit ≤ 50` → 422), refuses a request body over
128 KiB with 413, approves no cross-origin preflight, and returns error bodies with no traceback,
SQL or path in them. Those are not oversights left in — they are **kept correct on purpose**, so
that the `cors-preflight`, `error-disclosure`, `page-caps` and `body-ceiling` checks report
`Passed` here as well as against the reference API. A check that fires against the lab for a
reason nobody planted proves nothing about the check.

### The document says more than the routes do

The lab declares its bearer scheme (`HTTPBearer`), so its OpenAPI document states that
`GET /api/v1/notes/{note_id}` requires a credential — which is true — while the route served does
not enforce **object-level** authorization. Run module A against that document and all three
offline checks report `Passed`:

```
api-guard inspect-openapi <the lab's openapi.json> \
    --public 'GET /api/v1/health' --public 'POST /api/v1/auth/register' --public 'POST /api/v1/auth/login'
  ->  Passed, Passed, Passed; exit 0
```

Three `Passed` on a document belonging to an application with a confirmed BOLA. That is not a flaw
in the lab: it is a live demonstration of the limit module A states about itself — a document can
be right about an API that is wrong, and no offline check can see it.

## What this is NOT

It is not a second implementation of the reference API and must never be read as one. It serves
exactly the endpoints the CLI's checks exercise, in the shapes those checks expect, and nothing
else: no refresh tokens, no memberships, no roles, no audit trail, no rate limiting, no password
hashing worth the name. Those absences are **not** planted bugs — they are the scaffolding the
three planted bugs need in order to be observable at all, and
`test_the_lab_serves_only_the_endpoints_the_checks_need` asserts the endpoint list as an equality
so that it cannot quietly grow into an imitation.

## Containment, and the test that holds each property

| # | Property | Held by |
|---|----------|---------|
| 1 | **Not installed.** `pyproject.toml` packages `app*` and `api_guard*` only, so nothing under `lab/` ships in a wheel or arrives via `pip install -e .`. | `test_the_lab_is_not_an_installed_package` |
| 2 | **Refuses to build without an exactly-typed opt-in phrase.** `API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE` must equal the phrase exactly. A phrase, not a boolean: `LAB=1` is one typo in a shell profile away from being set forever, and nobody reads a `1`. Same reasoning as the retyped confirmation in `app/scripts/platform_admin.py`. | `test_the_lab_refuses_to_build_without_the_opt_in_phrase`, `test_only_the_exact_phrase_opts_in` |
| 3 | **Refuses to build when `ENVIRONMENT` names production**, whatever the opt-in says — the environment is checked **first**, so no value of the variable can make it buildable there. Read from the **process environment**, never from `.env`. | `test_no_opt_in_value_makes_the_lab_buildable_in_production` |
| 4 | **Marks every response** with `X-Api-Guard-Lab: deliberately-vulnerable`, the two refusals that never reach a handler included, so a report's *evidence* identifies its own target rather than relying on the person who ran it. | `test_every_lab_response_is_marked`, `test_the_refusals_are_marked_too` |
| 5 | **Refuses every request whose peer is not a loopback address**, with HTTP 403, before any handler runs. This is what makes exposing it useless rather than merely discouraged: a port forward, a reverse proxy or an `0.0.0.0` bind all present a non-loopback peer. | `test_a_request_from_a_non_loopback_peer_is_refused` |
| 6 | **Holds nothing durable and shares nothing.** No database, no file, no module-level state: two labs built in one process cannot see each other's rows, and stopping the process is the cleanup. | `test_two_labs_in_one_process_share_no_state`, `test_building_the_lab_does_not_weaken_a_real_app_built_afterwards` |
| 7 | **Cannot reach the real application at all.** Every file under `lab/` is parsed and fails the suite if it imports `app`, `sqlalchemy`, `psycopg` or `alembic`, or names `Settings`, `get_db` or a database URL. | `test_no_module_under_lab_imports_the_application_or_a_database_driver` (with its own non-vacuity probe) |

A plant that would do nothing **refuses to build** rather than quietly serving a hardened
application: `_verify_plants` checks that both planted routes are served and that LAB-3's header
really is absent from what the middleware sends, because a silent no-op plant turns "the check
found nothing" into a result nobody can interpret.

## Running it

Loopback only, on a port of its own. **There is no `--host` option** — the address is not an
argument, so there is nothing to type wrongly and nothing to copy out of a tutorial. There is also
no database to point anywhere, which is the point of the rewrite.

```powershell
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m lab.vulnerable_app --port 8001
```

Then, from another shell:

```powershell
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8001 --out reports\lab.json
```

The run writes to the lab — two throwaway accounts at a reserved domain, a workspace and a note
each. Here that costs nothing, because the lab's whole database is a dictionary that disappears
when you stop the process; against anything else, read accepted risk **R16** first.
