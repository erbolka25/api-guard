# `lab/vulnerable_app/` — a DELIBERATELY VULNERABLE build of the reference API

> **DO NOT DEPLOY THIS. DO NOT EXPOSE IT. DO NOT REUSE ITS DATA.**
> Treating this application as a real service would be a security incident.
> It is not installed by `pip install -e .` and it is not in any wheel — see *Containment* below.

## Why it exists

It answers the one question a security tool cannot answer about itself: **can it find anything
at all?**

Every check in `api_guard/` has so far been run against an API built specifically to resist it. A
clean result from that pairing proves the absence of false positives and nothing else — and
"it reported nothing" is exactly what a broken checker reports. So each planted bug is paired with
the check that must find it:

- a check with no planted bug is a check with **no evidence that it works**;
- a planted bug that no check finds is a **gap in the tool**, reported as one.

`tests/integration/` asserts both directions for every entry in `PLANTED_BUGS`: **Confirmed**
against the lab, **Passed** against the reference API. The second half is not decoration — a
check that fires on both is not detecting the bug, it is detecting the API.

## Why it weakens the real application instead of reimplementing it

`create_vulnerable_app()` calls `app.main.create_app()` and then makes three surgical
replacements. A second, hand-written FastAPI application was rejected because:

- **It would drift.** A reimplementation stops resembling the real API the first time a route
  changes, and then a finding against the lab says nothing about whether the check would fire
  against the real thing.
- **The bugs would stop being visible.** "Exactly three planted bugs, clearly labelled" is a
  claim a reader must be able to check. Here they are three short functions in one file, each
  named `_plant_…`, each marked inline with `# LAB-n >>>` / `# <<< LAB-n`, each declaring its own
  `PlantedBug` record. In a reimplementation they would be three *absences* spread over a few
  thousand lines, which is indistinguishable from an ordinary mistake.

Everything the lab does **not** weaken is therefore identical to the hardened application. That is
what makes "Confirmed against the lab, Passed against the reference API" an isolation of the bug
rather than a comparison of two different programs.

## The three planted bugs

| id | OWASP | What was removed | Found by |
|----|-------|------------------|----------|
| **LAB-1** | API1:2023 Broken Object Level Authorization | `GET /api/v1/notes/{note_id}` no longer goes through `read_note`, which resolves a note through one query carrying **both** the workspace-membership join and the visibility predicate. It now does `db.get(Note, note_id)` — a bare primary-key lookup. | `cross-tenant-authorization` |
| **LAB-2** | API3:2023 Broken Object Property Level Authorization | `NoteUpdate` has `extra="forbid"`, so an unknown field is a 422 raised by validation *before any handler runs*. The lab's schema allows extras and the handler applies them, so `owner_user_id` — a field that does not exist on the real API — reassigns authorship. | `mass-assignment` |
| **LAB-3** | API8:2023 Security Misconfiguration | `SecurityHeadersMiddleware`, which the real application adds last so it wraps everything and so every response — the 500 included — carries the headers. | `security-headers` |

**Authentication is still required.** LAB-1 removes *object-level* authorization only: an
anonymous caller still gets 401, and the bug is a legitimate user reading somebody else's note.
That is the actual shape of API1, and a lab that simply turned authentication off would be
testing a different and much easier thing.

**LAB-2 has two observable halves, and a check must assert both:** the request is *accepted*
(200 rather than 422), **and** the extra field *takes effect* (the note is attributed to a
different user afterwards). A lab that only returned 200 would let a check pass by reading a
status code — the weaker half, and the one that can be true while nothing changed.

### A side effect that is kept rather than hidden

The plants **shadow** the real routes instead of removing them (see `_shadow_operation` for why
removal would corrupt the real application in the same process). FastAPI's schema generation
still reaches the real route, so **the lab's OpenAPI document says `GET /api/v1/notes/{note_id}`
requires a Bearer token while the route served does not enforce object-level authorization.**

That is not a flaw in the lab. It is the real-world shape of the bug, and a live demonstration of
the limit module A states about itself: a document can declare a scheme the code does not
enforce, and **no offline check can see it.** Module A reports `Passed` on this document; module B
reports `Confirmed` against the running app. Both are correct.

## Containment, and the test that holds each property

| # | Property | Held by |
|---|----------|---------|
| 1 | **Not installed.** `pyproject.toml` packages `app*` and `api_guard*` only, so nothing under `lab/` ships in a wheel or arrives via `pip install -e .`. | `test_the_lab_is_not_an_installed_package` |
| 2 | **Refuses to build without an explicit opt-in.** `API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE` must equal the phrase exactly. A phrase, not a boolean: `LAB=1` is one typo in a shell profile away from being set forever, and nobody reads a `1`. Same reasoning as the retyped confirmation in `app/scripts/platform_admin.py`. | `test_the_lab_refuses_to_build_without_the_opt_in_phrase` |
| 3 | **Refuses to build in production**, whatever the opt-in says — and the environment is checked **first**, so no value of the variable can make this application buildable in production. | `test_no_opt_in_value_makes_the_lab_buildable_in_production` |
| 4 | **Marks every response** with `X-Api-Guard-Lab: deliberately-vulnerable`, so a report's *evidence* identifies its own target rather than relying on the person who ran it. | `test_every_lab_response_is_marked` |
| 5 | **Never binds anything.** This module builds an application; the only things that serve it are the integration tests, on a loopback port, and the command below. | — |
| 6 | **Cannot damage its own control group.** An application built from `app.main.create_app()` afterwards in the same process is still fully hardened. | `test_building_the_lab_does_not_weaken_a_real_app_built_afterwards` |

A plant that finds nothing to weaken **raises** rather than quietly doing nothing: if the
reference API changes shape, the lab fails loudly, because a silent no-op plant turns "the check
found nothing" into a result nobody can interpret.

## Running it

Loopback only, on a port of its own, against the **test** database — never the dev one.

```powershell
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m uvicorn --factory lab.vulnerable_app.main:create_vulnerable_app `
    --host 127.0.0.1 --port 8001
```

Then, from another shell:

```powershell
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8001 --out reports\lab.json
```

`--host 127.0.0.1` is not a default to rely on: uvicorn's own default is `127.0.0.1`, but it is
written out here because this is the one command in the project where binding `0.0.0.0` would
publish a knowingly vulnerable application.
