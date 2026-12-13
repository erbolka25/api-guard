# Development Log

Newest entries at the top.

---

## 2026-12-13 (latest) - Phase 8: the finish, and a number that was wrong

Milestone 6, and the end of the plan. Phase 7 merged as `dba262f` after four green checks on
`bb0fd10` and `1654 passed in 329.61s` locally on that same commit - **the first PR gated on four
required checks**, which is the proof the gate counts four rather than an assumption that it does.

### What shipped

**`docs/STUDY_GUIDE.md`** - 28 controls, each with a `file:function`, the threat it addresses and
what it cost. The Trade-off line is the one that matters: "what did it cost?" is the question that
separates someone who implemented a control from someone who chose it. Three entries are stories
rather than summaries, because the mistake is the lesson - the `fid` claim whose threat was
**initially missed**, the lab rebuilt stand-alone after the owner refused to fix a dev-database
exposure with one more line in a documented command, and the two Phase 7 probes that did not fire
where the *probe* was wrong and not the test.

It links `FINDINGS.md` in its second paragraph and states that two Level 1 requirements are not
met. A study guide listing only what works teaches the wrong lesson about security work.

`tests/unit/test_study_guide_doc.py` (33 tests) resolves every reference against the tree, so an
entry cannot rot into a pointer at renamed code. Probed four ways - a renamed function, a
misspelled file, the removed `FINDINGS` link, a skipped entry number - each failing exactly the
intended test, then `33 passed` restored.

**README.** A "Demo in 2 minutes" section above Architecture, deliberately the path that needs
**no Docker and no database**: install, prove the scope control refuses an external target
(exit 3), start the lab, point the checker at it, see `3 Confirmed` and exit 1. It says plainly
that **exit 1 is the pass condition** and why - exit 0 would mean the checker had gone blind.

One stale instruction fixed while writing it, and it was the kind that matters: **setup step 1
installed without `--require-hashes`**. So since Phase 7 the README had been telling a new
developer to skip the verification CI performs on every push - a documentation bug that quietly
undoes a control, which is the hardest kind to notice because nothing fails.

**Three diagrams instead of one.** The single diagram was hiding the ASGI middleware that runs
*before* the application is entered, which is the whole argument for the body ceiling bounding
what is **spent** rather than what is stored. The `&` edge shorthand was avoided in favour of
explicit edges: nothing else in this repository uses it, and a diagram that fails to render is
worse than a plain one.

**ROADMAP** gained a final status table at the top and a consolidated post-MVP list with the
reason for each deferral, gathered so that "deferred" does not decay into "forgotten".

**`docs/PROJECT_REPORT.md`** - the one report: what was built, what was measured, **what was not
checked**, the open questions, and a reading order. It points rather than restates, and names the
four documents that win if they disagree with it.

### Two DoD items were DROPPED rather than quietly reinterpreted

Phase 8's deliverable named `docs/ENDPOINTS.md` and `docs/ARCHITECTURE.md`. Neither exists and
neither will. The endpoint inventory is already generated and asserted byte-for-byte current in
`docs/openapi.json`; the architecture is in `README.md` and `SECURITY_ARCHITECTURE.md`, whose
permission matrix is generated from the code and checked back against it. **A hand-written
`ENDPOINTS.md` would be a third description of the routes with nothing asserting it** - the shape
of every stale document this project has had to correct, including one found today.

### The one real defect found today: a wrong number in a security review

While verifying the report's figures I counted the API's operations instead of trusting what I had
written, and **the review said 15 when the answer is 21**. The same number had reached
`docs/ASVS_REVIEW.md`, `docs/FINDINGS.md` and yesterday's log entry.

**The finding itself was never in doubt** - none of the 21 changes a credential, so V6.2.2 is not
met either way. What the error cost is confidence in the surrounding numbers: a reader who checks
one figure in a security review and finds it wrong has no way to tell which of the others to
trust, and in that document **every number is load-bearing**. This is the second time this session
that checking a figure I expected to be fine was worth more than the time it took; the first was
the review's V8.2.3 row, which turned out to be correct precisely because it did *not* enumerate
the grant's columns, one of which left that grant in Phase 4b.

Corrected in place in the two current-state documents; **left visible with a dated correction note
in yesterday's log entry**, because that entry is the record of what the review claimed on the day
(D12). Then guarded rather than re-checked by hand:
`test_every_claim_about_the_number_of_operations_is_the_real_number` parses any "exposes N
operations" claim out of both documents and compares it with the snapshot `openapi.json` that
another test already proves current - so it chains onto a guarded fact instead of counting routes
a second way. Probed: restoring "15" fails with
`FINDINGS.md says the API exposes 15 operations; docs/openapi.json has 21`.

### Version

`pyproject.toml` 0.1.0 -> 1.0.0, with the package reinstalled so the distribution metadata agrees:
`api-guard --version` -> `api-guard 1.0.0`, and `test_the_version_is_the_installed_distributions`
passes against that rather than a stale 0.1.0.

### What was NOT done, and will not be

- **No `ENDPOINTS.md`, no `ARCHITECTURE.md`** - dropped above, with the reason.
- **The two Level 1 ASVS failures are still failures.** F1 (no password change) and F3 (no
  common-password check) ship open and documented. `v1.0.0` is not a claim that the review passed;
  the review's own counts are in the README's Status section, leading with the fact that it did
  not.
- **Still no independent reviewer** (R11), which remains the project's weakest control and applies
  hardest to the documents written today, since they grade the author's own work.
- **The three mermaid diagrams were NOT verified as rendering.** GitHub renders mermaid in the
  browser, so there is no server-side check, and the browser extension was not connected in this
  session. The syntax was reviewed by hand and the one construct nothing else in the repository
  uses (`a --> b & c`) was replaced with explicit edges to reduce the risk - but reviewing syntax
  is not the same as seeing it draw, and this is recorded as **not checked** rather than assumed.
  Anyone opening the PR sees the answer immediately.

---

## 2026-12-13 - Phase 7: the review that found what the tests could not

Milestone 5. Two deliverables: hash-pinned installs, and a requirement-by-requirement ASVS 5.0
review. The second one is why the phase matters.

### The headline: the review did not pass, and the most important finding is an absence

110 requirements reviewed: **63 Met, 10 Partial, 9 Not met, 26 N/A, 2 Deployment**. **Two Level 1
requirements are not met**, and the project's stated aim is Level 1 across the board.

- **V6.2.2 - there is no password-change endpoint.** The API exposes ~~15~~ operations and not one
  changes a credential. No reset flow either. **This was recorded nowhere** - not in the threat
  model, not in the roadmap, not in the README's known-limitations list.

  > **CORRECTION, 2026-12-13 (Phase 8).** This said "15 operations". **The API exposes 21**,
  > counted from `docs/openapi.json`, which `test_openapi_snapshot.py` already asserts is
  > byte-for-byte what the application renders. The same wrong number reached
  > `docs/ASVS_REVIEW.md` and `docs/FINDINGS.md`, and both are corrected in place - this entry
  > keeps the original visible because it is the record of what the review claimed on the day
  > (D12). **The finding itself is unchanged and was never in doubt:** none of the 21 changes a
  > credential, so V6.2.2 is not met either way. What the error cost is confidence in the
  > surrounding numbers - a reader who checks one figure in a security review and finds it wrong
  > has no way to tell which of the others to trust, and in that document every number is
  > load-bearing. Guarded now rather than re-checked by hand:
  > `test_every_claim_about_the_number_of_operations_is_the_real_number` parses any "exposes N
  > operations" claim out of both documents and compares it with the snapshot, so the number
  > cannot drift again. Probed: restoring "15" fails the test with the real counts in the
  > message.
- **V6.2.4 - no common-password check.** Tracked since Phase 2a; what the review added is that it
  is a *Level 1* failure rather than a nice-to-have.

**Nine of the eleven findings are controls that were never built, not controls built wrong.** That
is the class of gap this project had no instrument for. 1625 passing tests, non-vacuity probes on
every control, a CLI that finds its planted bugs and a lab to prove the CLI works - none of it can
report an endpoint nobody wrote. Writing the review felt like a documentation exercise for about
an hour, which is worth recording: the artefact that felt least like engineering produced the
finding with the highest severity on the page.

### Two corrections to earlier claims, both visible (D12)

1. **"Level 1 across the board" was partly vacuous.** V16 Security Logging and Error Handling has
   **no Level 1 requirements at all** - all 17 are L2 or L3 - so honouring the aim literally would
   have reviewed nothing in one of the project's strongest areas. V7 (6 of 19) and V13 (1 of 21)
   are the same problem less starkly. Scope widened to L1 everywhere plus L2 in V6, V7, V8, V9,
   V13, V16, with the 40 rows beyond the original aim daggered so a gap outside the target cannot
   read as a broken promise. `OWASP_MAPPING.md` §2 carries the correction.
2. **Row-level security was listed as a Phase 7 plan in three places.** Evaluated here and **not
   adopted**: it would be a second authorization authority for the same decision, in a different
   language, which is what this project refuses everywhere else - the permission matrix is
   deliberately one table. It also cannot help `audit_events`, where the stronger control already
   exists. The conditions that would change the answer are written down.

### Hash-pinned installs, and the choice that was load-bearing

Both locks carry a `--hash` for every distribution file (45 pins/1036 hashes; 27 pins/376), and
all three CI install sites use `--require-hashes`. This is what makes `pip-audit` mean something:
an advisory scan cannot answer "are these the maintainer's bytes?", so without hashes a malicious
artifact published under an already-audited version number passed both controls.

**`scripts/lock_hashes.py` asks the index for every file of each version rather than hashing a
local download.** A local `pip download` records only what *this* machine selected, so a
Windows-generated lock installs here and fails in Linux CI - a failure indistinguishable from the
attack the control exists to stop, and the shortest route to somebody deleting it.

Evidence: clean-venv installs exit 0 on both locks; CI's `test` job green on Linux; both hashes of
one pin corrupted gives `ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS
FILE`, exit 1; `pip-audit` clean on both.

### Three defects found by checking rather than reasoning

1. **The suite had a 1.5%-flaky test and CI had never caught it.** The closing Phase 6c run was
   `1 failed, 1624 passed` while all four CI checks were green on the same commit:
   `assert '512' not in '{"detail":"...","request_id":"9fe5004f731d44ba9b663377251249f8"}'`. The
   413-disclosure test searches the response for the limit (512) and the body length (568) - both
   three decimal digits - and the error envelope carried a **32-character random hex** request id.
   The control was right; the test was searching a random value. Fixed by pinning `X-Request-ID`
   to a digit-free value, the idiom six other tests already use, with both halves asserted: the
   pin has no digit, **and** it was really accepted (a rejected id is replaced by 32 random hex
   characters and the flake returns).
2. **`lock_hashes.py --check` was not idempotent.** `_header` carried the generated explanation
   through as if a human had written it and `render` appended a second copy, so every `--check`
   reported the file stale. A verifier that always fails is as useless as one that always passes
   and harder to notice. Fixed with an explicit marker the header truncates at.
3. **I cited a test that does not exist.** While drafting the review I wrote
   `test_a_413_is_the_standard_error_envelope`; the real name is
   `test_the_refusal_carries_the_same_error_shape_as_every_other_error`. The guard that caught it
   is the one written for exactly this - `test_every_test_this_document_cites_really_exists`,
   the Phase 5 lesson applied to a document that cites 39 test names.

### A note on probing, because two probes did not fire

Seven non-vacuity probes on the review's test module. Two passed when they should have failed -
and both times the **probe** was wrong, not the test: one `sed` hit the status-vocabulary table
instead of a requirement row, and one regex missed a row's dagger. A probe that fails to fire
looks exactly like a vacuous test, and telling the two apart is the entire value of probing. Worth
recording because the temptation in that moment is to conclude the test is weak and rewrite it.

### Branch protection now requires four checks

`api-guard self-check (the tool against the lab)` became required, bounded as the owner asked:
only after a green run proved the context name resolves (`4b0f755`, `e676cd4`), because a required
context whose name never arrives blocks every merge and presents as a stuck PR. D8 amended.
Enforcement was **not** re-proved by a direct push - `enforce_admins` was proved on 2026-12-03 and
adding a context does not change it - so the configuration was read back from the API instead.

---

## 2026-12-12 - Phase 6c: the report becomes a described thing, and redaction grows a proof

Milestone 4. The checks shipped in 6b; what they produced was a dictionary assembled inline in
`cli.py`, with a second overlapping one in `audit-dependencies` and nothing describing either.

### What was built

| | |
|---|---|
| `api_guard/report_generator.py` | one `ResultsDocument` for both commands, the redaction pass, the renderer, the schema generator |
| `docs/report.schema.json` | generated from the model, committed, asserted byte-for-byte current |
| `docs/samples/` | two real runs - the reference API and the lab - with a README recording the commands and the date |
| `tests/unit/test_report_generator.py` | 59 tests, 46 of them the field-by-field coverage proof |
| `tests/unit/test_report_schema.py` | the currency check and its own non-vacuity case |
| `tests/unit/test_sample_reports.py` | the three properties that keep a committed sample honest |
| CI job `api-guard self-check` | the only job that runs the installed binary over a real socket |

### The two probes, and the gap the second one found

A test that cannot fail proves nothing, so both halves of the redaction requirement were probed
by breaking the thing they test.

```
1. The walker, broken so it no longer descends into lists:
   24 failed, 34 passed   ->  restored: 59 passed
2. The `authorization header` rule, deleted:
   59 passed              <-- the gap. Nothing depended on it.
```

The second result is the useful one. The rule was dead weight as far as the suite could tell,
because every test that exercised it used `Authorization: Bearer ...`, which the *bearer token*
rule matches first. It is not redundant: `Authorization: Basic` carries a base64 of
`user:password`, which no bearer pattern can see. So a case only that rule can satisfy was added,
and the probe repeated:

```
   The `authorization header` rule, deleted, with the new case present:
   1 failed, 58 passed    ->  restored: 59 passed
```

### The claim that was carefully not made

The DoD says "the JSON validated against a committed JSON Schema". What is true: the schema is
generated from the model, committed, and a test asserts the committed bytes are what the model
produces. What is **not** true is that a validator reads that file at runtime - pydantic validates
against the model. Both facts are in `report_generator`'s header, in the test module's header, in
the ROADMAP and in decision **D23**, because "schema-validated" is precisely what a reader in a
hurry rounds that up to. The alternative was a `jsonschema` dependency, rejected for two reasons:
a runtime dependency in a tool whose argument for being safe to own is a small reviewable surface,
and two authorities for one shape. It would also have needed the owner's approval under
`CLAUDE.md`; nothing here did, because pydantic is already a runtime dependency.

### Measured, with the real output

```
api-guard scope show --target https://example.com            -> exit 3, no lookup, no request
api-guard test-local --target http://127.0.0.1:8001 (lab)    -> 3 Confirmed, 6 findings, exit 1
api-guard test-local --target http://127.0.0.1:8000 (ref API) -> 7 Passed,   0 findings, exit 0
api-guard report --input docs/samples/lab-results.json       -> exit 1
diff docs/report.schema.json <(api-guard report --schema)    -> identical
pytest -m "not integration"                                   -> 952 passed in 45.43s
ruff check .                                                  -> All checks passed!
```

Both sample runs are the committed documents in `docs/samples/`, so the numbers above and the
files are the same run rather than two descriptions of one.

### One gap recorded rather than closed

The self-check job **is not a required status check.** Branch protection requires exactly three
(D8), and adding a fourth is the owner's call, so today a red self-check does not block a merge.
It is in the PR description and the ROADMAP as an open question rather than left to be noticed.

---

## 2026-12-12 — Milestone 3: Phase 6b committed, re-measured and opened as a pull request

The previous session left Phase 6b **in the working tree**: seven commits of check modules on the
branch, and fifteen modified or new files - the rewritten lab, its tests and five documents -
committed nowhere. Its last act was a full suite run as closing evidence, and that run **did not
finish**: the log it was writing to ends mid-line at 18% with two `E`s. So nothing was ticked on
trust and the phase's claims were re-measured here before anything was pushed.

### Re-verified, first-hand, on this tree

| | |
|---|---|
| `ruff check .` | `All checks passed!` |
| `pytest -m "not integration"` | `868 passed, 673 deselected in 60.88s` |
| `pytest` (everything) | `1541 passed in 949.26s (0:15:49)`, exit 0 - slower than the usual ~8 min because gitleaks, two local servers and two end-to-end runs shared the machine with it |
| `alembic current` / `check`, both databases | `0013 (head)`, `No new upgrade operations detected.` |
| gitleaks, CI's digest-pinned image and command | `187 commits scanned … no leaks found` (exit 0) |

And the claim the whole phase rests on, re-run over real sockets against both targets rather than
read out of the previous session's notes:

```
api-guard test-local --target http://127.0.0.1:8001          (the lab)
  Confirmed  cross-tenant-authorization · mass-assignment · security-headers
  Passed     cors-preflight · error-disclosure · page-caps · body-ceiling
  Not tested transport · dependencies            (each with its reason printed)
  6 findings · requests_made: 23 · exit 1

api-guard test-local --target http://127.0.0.1:8000          (the reference API)
  Passed     all seven live checks
  Not tested transport · dependencies
  0 findings · requests_made: 22 · exit 0
```

Both match the numbers the previous session recorded, to the request. `wrote_to_target` in the lab
document reads `seeding_attempted: true`, `seeding_succeeded: true`,
`probe_email_domain: api-guard-probe.example.com` - the record R16 exists to leave behind.

### Two defects found while closing, both in documents nobody had committed yet

1. **`docs/OWASP_MAPPING.md` described the first lab, not the one that shipped.** The new
   checks table said `security-headers` was "Confirmed against **LAB-3** (no
   `SecurityHeadersMiddleware`): 3 responses x 4 headers". That was true of the lab built on top of
   the reference API, which had no header middleware at all. The lab that shipped **has** header
   middleware and omits exactly one header, so the real result is three findings - one per sampled
   response - which is what my own run above produced. Corrected in place rather than struck
   through, because it had never been committed: there is no record for a reader to reconcile, and
   D12 is about rewriting evidence, not about fixing a draft.
2. **`docs/FINISH_PLAN.md` ticked `3.8 Docs, CI green, merged`** while there was no pull request
   and the branch had never been pushed. Unticked with the condition written next to it. This is
   the exact failure mode the file's own header warns about - "a session that starts with Resume
   does not trust a tick blindly" - arriving in the file that contains the warning.

### How the phase was committed

Four commits, by subject rather than by file:

| | |
|---|---|
| `a83474a` | `feat`: the results document records the writes (`wrote_to_target`), not only stderr |
| `d36c3fc` | `refactor!`: the lab becomes stand-alone - no database, no `Settings`, no import from `app` |
| `178a9a4` | `docs`: D19→D22, D20, D21, accepted risks R16 and R17, the ROADMAP's ticks and the checks table |
| | `docs`: this entry and the finish plan |

The `refactor!` is marked breaking because the lab's entry point changed: `python -m
lab.vulnerable_app --port 8001`, and there is deliberately no `--host` to pass.

---

## 2026-12-11 — Phase 6b: the checks, and the lab that proves they find anything

Milestone 3. Four check modules, a deliberately vulnerable build of the API with exactly three
planted bugs, and the pair of assertions the whole phase rests on: each planted bug **Confirmed**
against the lab and **Passed** against the hardened reference API.

The second half is the load-bearing one. A check that fires against the lab proves only that it
can see *something*; a check that also fires against the hardened API is not detecting the bug, it
is detecting which application it was pointed at.

### What was built

| | |
|---|---|
| `api_guard/findings.py` | one finding model, written **before** the second check module existed |
| `api_guard/openapi_inspector.py` | module A — three offline checks on what a document says about itself |
| `api_guard/probes.py` | the throwaway identities the live checks seed |
| `api_guard/authorization_checks.py` | module B — cross-tenant object read, mass assignment |
| `api_guard/config_checks.py` | module C — headers, CORS, error disclosure, page caps, body ceiling, transport |
| `api_guard/dependency_checks.py` | module D — `pip-audit`, deliberately outside a target run |
| `lab/vulnerable_app/` | the lab: a **stand-alone** application, three planted bugs, seven containment properties |
| `app/scripts/render_openapi.py` + `docs/openapi.json` | the committed snapshot, generated and asserted current |

### The measured result, both directions

```
api-guard test-local --target http://127.0.0.1:8000        (the reference API)
  Passed      cross-tenant-authorization  a tenant cannot read another tenant's private note by id
  Passed      mass-assignment             the note update endpoint refuses a body field not in its schema
  Passed      security-headers            every sampled response carries the expected security headers
  Passed      cors-preflight              a preflight from an unapproved origin is not approved
  Passed      error-disclosure            error bodies carry no traceback, SQL, path or credential column
  Passed      page-caps                   a limit above the documented maximum of 50 is refused
  Passed      body-ceiling                a request body of 196608 bytes is refused rather than parsed
  Not tested  transport                   (plain HTTP on loopback; a deployment's TLS is unreachable)
  Not tested  dependencies                (asks PyPI, not the target; run audit-dependencies)
  requests_made: 22    exit 0

api-guard test-local --target http://127.0.0.1:8001        (the lab)
  Confirmed   cross-tenant-authorization
  Confirmed   mass-assignment
  Confirmed   security-headers
  Passed      cors-preflight · error-disclosure · page-caps · body-ceiling
  Not tested  transport · dependencies
  6 finding(s):
    [1] tenant-b read tenant-a's PRIVATE note by id (cross-tenant object read)
    [2] tenant-a read tenant-b's PRIVATE note by id (cross-tenant object read)
    [3] `owner_user_id` was accepted in a note update and reassigned the note's author
    [4] GET /api/v1/health (HTTP 200) is missing 1 security header(s): content-security-policy
    [5] GET /api/v1/notes (HTTP 401) is missing 1 security header(s): content-security-policy
    [6] GET /api/v1/this-route-does-not-exist (HTTP 404) is missing 1 security header(s): ...
  requests_made: 23    exit 1
```

> **Correction, same day.** The block above was first written against the *first* lab, which was
> the reference API with three controls replaced, and it said `missing 4 security header(s)` for
> each sampled response and `exit 1` with no request count. Both numbers belonged to that lab: it
> had no header middleware at all, so all four expected headers were absent. The lab was then
> rewritten (owner's call, below), LAB-3 became **one** missing header rather than four, and the
> numbers above are re-measured over real sockets on the final code. The reference-API half of the
> block was re-run on the same code and is unchanged at 22 requests, 0 findings, exit 0.

The four checks with **no** planted bug Pass against both targets. That is the signal that they
detect the bug rather than the application, and it is why the comparison is worth running at all.

### The designed demonstration of module A's own limit

Module A, run on the lab's own OpenAPI document with the same public allow-list:

```
api-guard inspect-openapi <the lab's openapi.json> --public ... (five operations)
  title:      API Guard LAB - DELIBERATELY VULNERABLE
  Passed      openapi-security-declared
  Passed      openapi-security-explicitly-disabled
  Passed      openapi-deprecated-operations
No check produced a finding. That is not a clean bill of health: these checks read a
DOCUMENT, and a document can be right about an API that is wrong.
  exit 0
```

Three Passed, on a document belonging to an application with a confirmed BOLA. The lab declares
its bearer scheme, so the document states that `GET /api/v1/notes/{note_id}` requires a credential
— which is **true** — while the route served does not enforce *object-level* authorization. Module
A is right, module B is right, and the closing sentence is literally demonstrated rather than
asserted.

> **Correction, same day.** In the first lab this demonstration was a side effect of the shadowing
> mechanism: the plants sat in front of the real routes, so FastAPI's schema generation still
> reached the real operation and the document described it. That mechanism no longer exists. When
> the lab was rewritten the first measurement of this command reported **Confirmed with 8
> findings** instead — the new application authenticated through a plain header parameter, so its
> document declared no security scheme anywhere and module A was right to say so. The
> demonstration was then restored deliberately rather than inherited: the lab declares
> `HTTPBearer`, and the three genuinely public operations are named with `--public`. It is a
> better version of the same point, because it now rests on something a reader can see in the
> source rather than on an accident of route resolution.

### pip-audit, run by hand, in both directions

```
.venv-audit\Scripts\pip-audit.exe -r requirements.lock -r requirements-audit.lock
  ->  Passed, 0 findings

(throwaway lock, written to a scratch directory outside the repository and deleted)
jinja2==2.11.3
  ->  8 advisories:
      jinja2==2.11.3 PYSEC-2026-1473 fix=('3.1.3',)
      jinja2==2.11.3 PYSEC-2026-1474 fix=('3.1.4',)
      jinja2==2.11.3 PYSEC-2026-1475 fix=('3.1.5',)
      jinja2==2.11.3 PYSEC-2026-1471 fix=('3.1.6',)
```

The second run is the non-vacuity proof the mocked unit tests cannot give. Dependencies did not
change in this phase, so this is evidence rather than the required post-change audit.

### Six defects, every one found by running the thing rather than reading it

**1. The lab's first plant mechanism would have corrupted its own control group.** The first
version *removed* routes. This FastAPI version keeps an included router as a single lazy entry in
`app.router.routes` and resolves through it at request time, so the reference API's note routes
live on module-level `APIRouter` objects that **every application built in the process shares** —
removing one would have weakened the real application too, including the control group a
comparison test builds moments later. That would have turned "Confirmed against the lab, Passed
against the real API" into a comparison of two weakened programs. Caught by a direct experiment
before any of it was committed: build the lab, then build a real app in the same process and
check it still refuses. The plants now insert at the front of `app.router.routes`, which is
per-instance. Measured: lab `X-Content-Type-Options` absent, real app present.

**2. The probe email domain was refused by the API, and the API was right.** `.invalid` is the
strongest RFC 2606 reservation, which is why it was chosen — and `email-validator` rejects
reserved names *precisely because* they cannot carry mail:

```
{"detail":[{"loc":["body","email"],"msg":"value is not a valid email address: The part after
the @-sign is a special-use or reserved name that cannot be used with email."}]}
```

So registration was a 422 and **the two most important checks in the suite reported `Not tested`
on every run.** Now `api-guard-probe.example.com`: also RFC 2606, also unregistrable, also
accepts no mail. `FOREIGN_ORIGIN` in module C still uses `.invalid`, correctly — nothing
validates an `Origin` header, so there the stronger reservation costs nothing.

**3. `page-caps` could not authenticate, so it could never answer its own question.** An
anonymous list request is a 401. The first version reported `Not tested` on every run — a
permanently useless line in the report, and the exact failure mode this project's honesty rules
are supposed to surface rather than hide. It now seeds a probe and scopes the request to that
probe's own workspace, because the endpoint requires `workspace_id` and a request without one is
a 422 about the missing parameter rather than about the limit, which would have made the check
pass for entirely the wrong reason.

**4. The tool tripped the target's own registration rate limit.** Per-check seeding meant five
registrations in a full run, and the fifth got **HTTP 429** — the reference API allows five per IP
per hour. The symptom was the worst kind: a check reported `Not tested` in a full run and `Passed`
when run alone, which reads as a property of the target. **A security checker whose own
housekeeping trips a rate limit cannot be run against anything that has one — and rate limiting is
a control this project tests for.** The pair is now seeded once per run and shared; a check that
modifies a note creates its own, so it cannot silently change what a later check is testing.
Requests for a full run fell from 30-odd to 22, with two registrations instead of five.

A sub-lesson, worth more than the fix: `pkill -f` on Git Bash did **not** kill the uvicorn process,
the replacement failed to bind silently, and the "restarted" server was the original one with its
rate-limit bucket intact. Two runs were interpreted against a process that had not restarted.
`Get-Process`/`Stop-Process` with the PID from `netstat` is the reliable form on this machine.

**5. A skipped check printed its entire docstring where a one-line description belongs.** Both
runners used `check.__doc__`. In this project a docstring is several paragraphs of reasoning, so a
rate-limited run dumped the body-ceiling essay into the report. Each module now has
`CHECK_DESCRIPTIONS` holding the same one-liner the check uses when it runs.

**6. The write warning carried a stale copy of the probe domain.** It still said `.invalid` after
the domain moved. That sentence is the only warning an operator gets before the tool writes, so it
is now interpolated from `PROBE_EMAIL_DOMAIN` rather than retyped.

One more, found by the test suite rather than by a run: the integration tests' first execution
returned `400 host_not_allowed` for every seeding request. `tests/conftest.py` pins
`allowed_hosts` to the TestClient's own host so the Host allow-list is enabled for every test in
the suite — a good decision, kept — but the tool addresses a target as `http://127.0.0.1:<port>`.
Both applications built in `tests/integration/test_cli_checks_against_the_lab.py` - the lab and
its control group - now override it with `allowed_hosts=["127.0.0.1"]`; `tests/conftest.py` is
unchanged. Still one named host, never `"*"`, so the allow-list is still on, and it now names the
host the tool really sends.

### A seventh defect, found by the documentation rather than by a run

Closing the phase meant writing the limitation down, and the sentence written was: *the live
checks write to the target, and that is stated before the first write and in every report header.*
The first half was true - `test-local` prints the warning on stderr before it opens the client.
**The second half was not.** The results document recorded the target, the budget, the request
count and the limitation paragraph, and said nothing at all about having created accounts.

That is the worse half to get wrong. The terminal warning is seen once, by the person who ran the
command; the document is the only record anybody reading the report a week later has, and a report
that lists no writes reads as a run that performed none. So the document now carries a
`wrote_to_target` block and the Markdown header a line rendered from it, and the sentence the
operator sees is `WRITE_NOTE` - **one string**, used by both, because a warning and a report that
can disagree eventually will. The probe domain is interpolated into it, which is the fix for
defect 6 kept rather than re-earned.

Three things it records rather than one, and the shape is the honesty:

- **`seeding_attempted`** and **`seeding_succeeded`** are separate, because a seed that *failed*
  is not a run that wrote nothing: registration can succeed and the step after it fail. One
  boolean reading `false` would have said "nothing was created" on exactly the run where nobody
  can be sure.
- **An absent record renders as "not recorded by the run that produced this document"**, never as
  "no". A results file written before this field existed must not be rendered into the one
  reassurance its author never gave.

Probed both ways, one assertion at a time: making the absent case render as "no" fails
`test_the_markdown_header_says_whether_the_run_wrote_to_the_target[None-not recorded]`, and
renaming the document's key fails both run tests with `KeyError: 'wrote_to_target'`.

The documentation also produced two accepted risks that were missing rather than wrong:
**R16** (the live checks write to their target, why cleaning up after itself would be the *worse*
risk - a checker that deletes its own audit rows is the shape of the thing an audit trail exists
to catch - and the five things that bound it) and **R17** (a deliberately vulnerable application
lives in this repository, its containment properties, and the plain statement that they contain
an accident and not an operator who means it - rewritten later the same day, for the much smaller
risk the stand-alone lab carries). `docs/OWASP_MAPPING.md` gained a Phase 6b
section mapping each check to its Top 10 item, with a status column that means something narrower
than the rest of that document: ✅ only where a planted bug proves the check can find something,
🟡 for the four checks that have never been shown to fire.

### The owner's call: the lab was rewritten to share nothing, and why an instruction was not a fix

The seventh defect above was found by writing the documentation. The **eighth was found by trying
to fix the documentation**, and it is the most useful thing in this phase.

`lab/vulnerable_app/README.md` said, in its own "Running it" section: *"against the **test**
database — never the dev one"*. The command printed underneath it set the opt-in phrase and
nothing else. `create_vulnerable_app()` built `Settings()`, `Settings` reads `.env`, and `.env`
holds `DATABASE_URL`. So the documented way to run a knowingly vulnerable application pointed it
at the **development** database. Measured rather than argued:

```
DATABASE_URL=...  python -c "print(Settings().database_url ... )"   ->  override_proof
                  python -c "print(Settings().database_url ... )"   ->  apiguard
```

The second line is the documented command's actual target. The first is only there to prove the
mechanism — an environment variable wins over `.env` in `pydantic-settings` — because the repair
drafted first was **one more line in the command**, exporting `DATABASE_URL` from the test entry.

**The owner rejected that repair, and the reasoning is the part worth keeping:** an instruction is
a control whose enforcement is somebody remembering it, and the person it protects against is the
one who copies three lines out of four. Fix by construction instead. The lab now:

- imports **nothing** from `app` — no `create_app`, no `Settings`, no `get_db`, no SQLAlchemy;
- has **no database**: users, tokens, workspaces and notes are dictionaries on the application
  object, and its tokens are opaque random strings in a dict rather than anything JWT-shaped;
- **refuses every request whose peer is not a loopback address** (HTTP 403, before any handler),
  and its runner takes no `--host` argument at all;
- serves **only** the endpoints the checks exercise, asserted as an equality so it cannot grow
  into an imitation of the real API.

**What was given up, stated rather than denied.** D19's drift argument was correct: a route the
reference API renames is now a plant that must be rewritten here. What makes that a managed cost
is the pairing itself — the control-group half of every test would stop reporting `Passed` — and
`tests/unit/test_lab_isolation.py`, which parses every file under `lab/` and fails on an import of
`app`, `sqlalchemy`, `psycopg` or `alembic` or a mention of `Settings`, `get_db` or a database URL.
It has its own non-vacuity probe, one offence at a time, because a checker that cannot fail proves
nothing — which is the argument the whole lab exists to make, now applied to the lab's own guard.

**Three things got better rather than merely safer**, and they are the measurements that say the
rewrite was not just risk-shuffling:

| | before | after |
|---|---|---|
| the pairing proof | needed PostgreSQL and Docker | `13 passed in 2.61s`, no container |
| plant mechanism | had to **shadow** routes, because removing one would have weakened the control group built moments later in the same process | ordinary route definitions; nothing is shared to damage |
| "do not expose it" | a sentence in a README | HTTP 403 for a non-loopback peer, and no `--host` to type |

**Two things found while doing it**, both by running rather than reading:

1. `MutableHeaders` has no `.pop`, so LAB-3's first implementation raised `AttributeError` on
   every response — caught by the first in-process smoke run, before any test existed.
2. FastAPI resolves a parameter's annotation against the function's **module globals**, so the
   dependency alias defined inside the factory raised `NameError` at route registration under
   `from __future__ import annotations`. The dependency is module level now and finds its store
   through `request.app.state`, which is also what keeps two labs in one process from sharing an
   identity (a property a module-level dict would have quietly destroyed — the same class of
   shared mutable state the rewrite was for).

One claim in this entry was checked and is **not** true of the new lab, so it is withdrawn here
rather than left to be noticed: the first lab's three bugs were three *replacements* of real
behaviour, and this one's are three ordinary route handlers. "Exactly three planted bugs, clearly
labelled" survives - each is still marked `# LAB-n >>>` / `# <<< LAB-n` and asserted by
`test_each_planted_bug_is_marked_inline_in_the_source` - but the argument that a reimplementation
would hide them does not apply to a single 730-line file, most of which is docstring and comment,
whose endpoint list is asserted as an equality.

### Decisions

- ~~**D19** — the lab weakens the real application rather than reimplementing it.~~ Superseded
  the same day by **D22** and struck through rather than deleted (D12).
- **D22** — the lab is a **stand-alone** application: no database, no `Settings`, no `.env`, no
  import from `app`, and it refuses any request whose peer is not loopback. See the owner's call
  below for why an instruction was not an acceptable fix.
- **D20** — the live checks seed their own accounts, once per run, and say so before the first
  write. This is a recorded **narrowing** of the ROADMAP's "two supplied test accounts".
- **D21** — module D is a separate command, never part of a target run.

### Two design choices worth defending in an interview

**Three statuses and deliberately no fourth.** `Confirmed`, `Passed`, `Not tested`. No "possible",
"likely", "warning" or "informational", and the absence is the design: a security report's failure
mode is a long list of maybes the reader cannot act on, learns to skim, and then misses the one
that mattered. A check that cannot produce evidence has a *suspicion*, and the honest shape for a
suspicion is `Not tested` with the reason — *we looked and could not establish it*, not *we think
so*. Asserted as a set equality, because the failure that matters is a status being added.

**Two fields with no default, so nobody can forget them.** `Finding.does_not_establish` is one
sentence saying what the finding does **not** prove — a reader's instinct is to over-read a
security finding, and the author is the only person who knows the limit. `Evidence.how_to_reproduce`
is the cheapest possible form of this project's promise that every finding is reproducible. Both
raise `TypeError` when omitted, and a JSON round-trip test asserts neither is quietly dropped on
the way to the report.

### Verification

```
pytest -q                 ->  1515 passed in 317.27s (0:05:17)
pytest tests/unit -q      ->  842 passed
ruff check .              ->  All checks passed!
pip-audit (both locks)    ->  Passed, 0 findings
```

### Next

Milestone 4 / Phase 6c: `report_generator.py`, the committed JSON Schema, redaction with a
non-vacuity proof, two sample reports, and a CI job that runs the tool against the lab.

---

## 2026-12-11 — Phase 6a: the CLI's safety core, and no checks at all

Milestone 1 closed and Milestone 2 shipped. The session began by re-verifying a tick it had
inherited rather than trusting it, which is what `docs/FINISH_PLAN.md` says to do, and ended with
a localhost-only command-line tool that **looks for nothing** — which is the whole point of the
ordering.

### First, the inherited tick was re-run rather than believed

The previous session recorded that PR #7 met every P4 merge condition and had not been merged
only because it was stopped. Everything was re-measured on this session's clock, on the PR's exact
HEAD `290c093`:

```
gh pr checks 7
  audit (pip-audit, both locks)      pass   31s
  secrets (gitleaks, full history)   pass    8s
  test (py3.13 + postgres 18)        pass  3m22s
gh run list --commit 290c093         ->  CI  completed  success

.venv\Scripts\python.exe -m pytest -q --durations=10  ->  1206 passed in 429.52s (0:07:09)
.venv\Scripts\ruff.exe check .                        ->  All checks passed!
.venv\Scripts\alembic.exe current                     ->  0013 (head)
.venv\Scripts\alembic.exe -x db=test current          ->  0013 (head)
.venv\Scripts\alembic.exe check                       ->  No new upgrade operations detected.
```

Same tree, same count, a different number of seconds: `429.52s` against the `762.62s` the Phase 5
PR recorded, which is the ~2× run-to-run spread on this machine that the 4b entry measured.
Squash-merged as `61da9fc`.

### The Phase 6a code was recovered from outside the repository, and that is in the history

The previous session wrote `target_scope.py`, `http_client.py` and `cli.py` **in a scratchpad
directory, not in the repository**, and ended before committing them. They were found, read line
by line, and committed **as found** in `a62b015` — before a single edit — so that what was
recovered is a diff a reviewer can read rather than something folded invisibly into a feature
commit. They did not import or lint at that point: `api_guard/__init__.py` did not exist,
`__version__` was imported from it, three lines were over the line length, and `http_client.py`
imported a package that was still a test-only extra.

The process lesson is not subtle and is worth writing down: **work that lives outside the
repository has no history, no diff and no CI, and the only reason none of it was lost is that a
temp directory happened to survive.** The standing rule — commit after each logical step, never
leave a phase only in the working tree — now has a second clause by example: and never leave one
outside the working tree at all.

### D17 — the HTTP client decision, and why the question was wrong

The ROADMAP had carried an open decision since Phase 0: *choose the HTTP client for the CLI (httpx
vs httpx2)*, with the note that shipping httpx2 would make a dev-only dependency a runtime one.

Measuring it first changed the question. **`httpx` is not installed in this project at all.**
Nothing requires it: the three things that would pull either client transitively —
`dnspython[doh]`, `starlette[full]`, `fastapi[standard]` — are extras we do not install, and
httpx2 is here only because our own `dev` extra named it.

```
.venv\Scripts\python.exe -c "import importlib.metadata as md; md.distribution('httpx')"
  -> PackageNotFoundError
```

So it was never httpx-or-httpx2. It was **one HTTP stack or two**:

| | runtime packages added | advisory feeds |
|---|---|---|
| httpx2 | 3 (`httpx2`, `httpcore2`, `truststore`) — all already installed | 1 |
| httpx | `httpx` + `httpcore`, **and** httpx2 stays for the tests | 2 |

And `requirements.lock` does not change at all, which was checked rather than assumed:

```
.venv\Scripts\python.exe -m pip freeze --exclude-editable > freeze.txt
diff <lock's package lines> freeze.txt   ->  (no output)
```

So the lock was **not** regenerated. Rewriting a file to produce the same bytes is a diff that
teaches a reviewer nothing. (The BOM question the plan raised is real but did not arise: the
current file starts `alembic=`, confirmed with `xxd`, and `pip` reads a leading UTF-8 BOM as part
of the first requirement's name and fails. When the lock does need regenerating it goes through a
redirect that does not prepend one.)

**The standard library was considered and rejected, and that is the load-bearing half of the
decision.** `urllib.request` would have cost zero packages. It also **follows redirects by
default**, and switching that off means installing a custom opener and handler — hand-rolling the
single safety behaviour this tool most needs to get right, in a library whose default is the wrong
way round. `follow_redirects=False` as a constructor argument that a test reads back is worth
three packages.

#### The provenance check found a vacuous probe before it found an answer

A dev-only package becoming a runtime one in a security tool is a new risk decision, so provenance
was re-checked rather than inherited from the 2026-11-24 note. The first probe read the
`provenance` field of `https://pypi.org/pypi/httpx2/2.16.2/json` and got `None` — for httpx2, and
then for **PyJWT and argon2-cffi too**, both of which this project recorded as attested in Phase
2b with the workflow names written down.

A check that reports "no attestation" for every dependency we have is not a finding, it is a
broken check. That field is not the attestation; `/integrity/<project>/<version>/<file>/provenance`
is. The only reason it was caught is that PyJWT was run first **as a control** — the same habit
`docs/TESTING_METHODOLOGY.md` insists on, applied to a one-off shell probe rather than to a test.

Against the right endpoint:

```
pyjwt-2.15.1-py3-none-any.whl      GitHub  jpadilla/pyjwt         pypi-package.yml  release-pypi
httpx2-2.16.2-py3-none-any.whl     GitHub  pydantic/httpx2        publish.yml       pypi
httpx2-2.16.2.tar.gz               GitHub  pydantic/httpx2        publish.yml       pypi
httpcore2-2.16.2-py3-none-any.whl  GitHub  pydantic/httpx2        publish.yml       pypi
truststore-0.10.5-py3-none-any.whl GitHub  sethmlarson/truststore deploy.yml        deploy
```

The attested subject digest for the httpx2 wheel —
`sha256:f05c13aade4c45dbf1c9060647a1058f0acad62398fad96e741269edb33d46f5` — is the digest PyPI
serves for that file. What this does **not** establish is that the bytes in `.venv` are those
bytes; `pip` checked that at install time from the same index, and making the assertion ours
rather than pip's is exactly what Phase 7's hash pinning is for.

### What the three modules actually are

**`target_scope.py` — the safety control of the whole CLI.** Everything else in the package
produces a finding; this decides whether a socket may be opened at all, and if it is wrong then
every rule in `CLAUDE.md` about scope is decoration.

It resolves. A host check that compares the **name** is a check whoever controls the DNS zone
writes the answer to: `evil.test` can have an `A` record of `127.0.0.1` today and something else
tomorrow, and a rebinding-style record that returns one loopback answer and one public one defeats
any check that looks at the first address and connects to whichever the client picks. So **every**
address `getaddrinfo` returns must be loopback. `localhost` is on the built-in list *as a name* and
is still resolved, so a machine where somebody repointed it in `hosts` is refused rather than
trusted — which is the argument for resolving, applied to the one name the list ships with.

**D18 — the built-in list is three names, not "anything loopback".** `127.0.0.2` is loopback, it
satisfies the profile's resolution rule, and it is **still refused** until somebody writes it a
scope entry. Two independent gates with the narrow one first, and the narrow one is asserted as an
**equality**, because the failure that matters is a host being *added*, which breaks nothing else.

The corollary is a DoD narrowing, recorded rather than papered over: the original Phase 6 line said
the allow-list refuses any host other than `localhost`/`127.0.0.1`/`::1`/**the lab's Docker service
names**. Service names are not in the list and cannot usefully be — a compose service name resolves
only inside the compose network, and this tool runs on the host, where the lab is reached at
`127.0.0.1:<published port>`. A name in an allow-list that resolves nowhere is a line nobody can
test.

**`http_client.py` — the budget lives in the pipe, not in the checks.** A budget enforced by the
caller is a budget enforced by whoever remembered: each check would hold its own counter, a new
check would hold none, and a loop with an `except` in the wrong place would keep the counter and
spend the requests anyway. 300 requests a run, 5 a second, 5 seconds each. When the budget runs
out the run **stops** and the remaining checks are reported as *Not tested*, never silently
skipped, because a check that did not run must not look like a check that passed. The constructor
takes a resolved `ScopeEntry` rather than a URL string, so "I forgot to call the scope check" is
not a mistake that is available.

**`cli.py` — four subcommands, `argparse` only.** A click/typer dependency buys coloured help and
shell completion and costs a runtime dependency tree in a tool whose entire argument for being
safe to own is that its surface is small and reviewable. Five exit codes, and 3 (refused by the
scope control) and 4 (the target did not answer) are deliberately distinct from 1 (a Confirmed
finding): *I will not touch that host*, *nothing was listening* and *I found something* are three
different facts, and a CI job that treats them alike will eventually read a refusal as a pass.

### Three defects, all found by checking rather than by reasoning

**1. `render_markdown` printed the word "None" where the honesty paragraph belongs.** It read
`results.get("limitation", LIMITATION)`. A `dict` default only fires when the key is **absent**; a
results document carrying `"limitation": null` — which `json.dumps` writes for a Python `None` —
took the dict's own `None`, and the report rendered `None` in place of the one sentence that says
the tool found nothing rather than that there is nothing to find. Valid Markdown, plausible
header, silent. Proved before it was fixed:

```
test_the_limitation_paragraph_is_printed_even_if_the_results_omit_it
E   assert "This is NOT a security assessment. ..." in '# api-guard report\n\n- **Tool:** ...'
1 failed, 39 passed in 5.21s
(after the one-line fix)  40 passed in 4.83s
```

**2. A CIDR range was refused for the wrong reason.** `urlsplit` puts everything from the slash
onwards in `path`, so a host can never contain `/` — and the loop checking the host for one was
dead code that nobody could notice, because the URL was refused anyway. The visible cost was the
message: `http://10.0.0.0/8` was refused for *having a path*, which is true and says nothing about
the mistake the person made, and a refusal that misnames the problem is one that gets argued with.
There is now a `_looks_like_a_prefix_length` check where the slash really is, and the dead branch
is gone with a comment saying it was there and why it could never fire.

**3. A test of the committed example scope file was vacuous, and it took a red run to see it.**
`test_the_example_scope_file_authorises_no_external_host` handed every entry a resolver that
answers `203.0.113.7` and expected a refusal. But an IP literal never reaches the resolver — there
is nothing to resolve, and calling it would put the common path at the mercy of DNS for no reason —
so for the file's `127.0.0.2:8002` entry the stub was ignored and the assertion proved nothing. It
now splits the two shapes and ends with `assert literals and names`, so an example file that stops
showing both makes the test say so instead of quietly half-working.

The same file also carried a wrong claim in a comment — that a second loopback address needs no
entry — which is how D18 got written down. Corrected in place rather than deleted.

### The tests, and the probe that made them worth having

159 tests across the three modules. **No test in `test_target_scope.py` performs a real DNS lookup
or opens a socket**, and that is not only about speed: a suite that resolved `example.com` to prove
`example.com` is refused would be sending traffic to establish that it must not. The resolver is
injected, and three tests assert `resolver.calls == []` rather than only that the refusal happened,
because "refused" and "refused without touching the network" are different claims and only the
second is this project's rule.

`test_http_client.py` passed 32/32 on its first run, so it was not believed yet. The probe —
`follow_redirects=True`, the budget check replaced with `if False:`, and the rate-cap call deleted:

```
6 failed, 26 passed in 0.40s
FAILED test_the_budget_stops_the_run_at_the_limit
FAILED test_a_refused_request_does_not_consume_more_of_the_budget
FAILED test_consecutive_requests_are_spaced_by_the_rate_cap
FAILED test_the_rate_cap_interval_follows_the_configured_rate
FAILED test_a_redirect_is_returned_and_never_followed
FAILED test_follow_redirects_is_off_on_the_underlying_client
(restored)  32 passed in 0.14s
```

Two tests per removed control, which is the useful shape — the mechanism and the behaviour are
asserted separately. That mattered most for the redirect: the behavioural test would have been
worthless if `httpx2.MockTransport` did not re-enter on a 3xx, and the probe shows that it does.

The rate cap is proved with `tests.clock.FakeClock` and a sleep recorder that **advances** the
clock, in 0.16 seconds rather than by taking a second. A recorder that only recorded would leave
the clock frozen, every request would compute the same shortfall, and the test would pass while the
limiter looped.

### The whole tool, run against the real reference API

Not only against fixtures. uvicorn on 127.0.0.1:8000, then:

```
api-guard scope show --target http://127.0.0.1:8000
  http://127.0.0.1:8000 is IN SCOPE: http://127.0.0.1:8000
    [built-in; authorised by built-in (loopback); never expires]            exit 0

api-guard scope show --target http://example.com
  http://example.com is REFUSED: http://example.com is not an authorised target. The built-in
  targets are ['127.0.0.1', '::1', 'localhost'] on any port; anything else needs an entry in a
  scope file naming base_url, authorized_by, purpose and expires.           exit 3

api-guard test-local --out reports\results.json                             exit 0
  requests_made: 1 · reachability: {"path": "/api/v1/health", "status_code": 200}
  not_tested: 10 checks, each with a reason

api-guard test-local   (with nothing listening on the port)
  the target did not answer: GET /api/v1/health could not be completed: ConnectError:
  [WinError 10061] ...
  Nothing was checked. Start the reference API on 127.0.0.1 and run this again.
                                                                            exit 4

api-guard inspect-openapi <openapi.json>                                    exit 0
  title: API Guard · paths: 15 · operations: 21
```

The refusal of `example.com` sends no packet and performs no lookup: a target with no scope entry
is rejected at the allow-list, which runs before resolution. That ordering is itself a tested
property, not a hope.

### One rule broken by a script, and corrected visibly rather than amended

Commit `76f11a5` claims in its message that it added a README setup step for the CLI. It did not.
The edit was one of several in a scripted patch; its anchor failed to match because of how
backslashes in the Windows paths survived the shell, and the script aborted **after** writing the
other edits to disk, so the commit was made on a half-applied result.

Fixed by a following commit that adds the step and says so — `a5a6b46` — and **not** by
`git commit --amend`, although the commit was local and unpushed and the history rule would have
allowed it. Decision D12 says a correction to the record is visible and never a silent rewrite,
because a document quietly edited to match today's belief cannot answer *what did we actually
know, and when?* A commit message is that kind of record. An amend leaves a history in which the
claim was always true; this leaves one in which it was wrong for exactly one commit and says so.

The underlying mistake will recur, so: a multi-edit patch script must assert **every** anchor
before writing **any** of them. The remaining scripts in this session do.

### Verification

```
.venv\Scripts\ruff.exe check .                        ->  All checks passed!
.venv\Scripts\alembic.exe current                     ->  0013 (head)
.venv\Scripts\alembic.exe -x db=test current          ->  0013 (head)
.venv\Scripts\alembic.exe check                       ->  No new upgrade operations detected.

.venv\Scripts\python.exe -m pytest tests/unit/test_target_scope.py \
    tests/unit/test_http_client.py tests/unit/test_cli.py -q
  ->  159 passed in 5.35s

.venv\Scripts\python.exe -m pytest -q --durations=10
  ->  1365 passed in 395.51s (0:06:35)        [exit 0]
```

**1365** against **1206** at the end of Phase 5: +159, every one of them a test of the CLI
itself rather than of the API. No failures, no errors, no skips, no `xfail`.

`pip-audit` was re-run by hand, because a dependency **did** move between sections of
`pyproject.toml` this phase even though no package set changed — and the rule is to run it at the
moment the answer could change rather than to wait for CI to say so afterwards:

```
.venv-audit\Scripts\pip-audit.exe -r requirements.lock        ->  No known vulnerabilities found
.venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock  ->  No known vulnerabilities found
```

The full-suite figure and the CI run on the merge commit are in the PR and in `FINISH_PLAN.md`.

### CI found something older and larger than this phase: it never installed the project

The first CI run on PR #8 failed, and the failure was correct:

```
FAILED tests/unit/test_cli.py::test_the_version_is_the_installed_distributions
E   AssertionError: the package is not installed in this environment
E   assert '0.0.0+unknown' != '0.0.0+unknown'
1 failed, 1364 passed in 173.30s (0:02:53)
```

**`.github/workflows/ci.yml` installed `requirements.lock` and never installed the project.** The
suite imported `app` and `api_guard` only because pytest puts the rootdir on `sys.path`, so no
distribution metadata existed on the runner, `importlib.metadata.version("api-guard")` raised
`PackageNotFoundError`, and `__version__` fell through to its honest fallback — which the new test
refuses to accept.

The finding is not about this phase. **Nothing in CI has ever exercised the packaging metadata**,
in any phase since 2d. A broken `[project.scripts]`, a package missing from
`[tool.setuptools.packages.find]`, or a `pyproject.toml` that simply would not build would all
have gone green, and would have been discovered by a human running `pip install -e .`. It only
surfaced now because Phase 6a is the first phase that ships something whose *installation* is part
of the deliverable.

Fixed by installing the project the way the README's own step 1 does — `pip install --no-deps -e .`
after the lock, because the dependencies are already there. The test was never a candidate for
being weakened: a report prints its tool version as the provenance of its own results, and
`0.0.0+unknown` is a legitimate state for a bare source tree but not one CI should run the suite
in.

The gap also allowed a missing test, now added:
`test_the_console_script_entry_point_is_declared_and_resolves` reads the installed distribution's
`console_scripts`, asserts the set is exactly `{"api-guard"}` and the target exactly
`api_guard.cli:run`, and **loads** it. By metadata rather than by shelling out, which would have
depended on PATH.

It was probed **twice, one assertion at a time**, by editing `pyproject.toml`, reinstalling and
running the one test:

```
api-gaurd = "api_guard.cli:main"   (a typo'd name)
  E  AssertionError: the declared console scripts changed: ['api-gaurd']   1 failed in 0.41s
api-guard = "api_guard.cli:main"   (right name, wrong target)
  E  AssertionError: assert 'api_guard.cli:main' == 'api_guard.cli:run'    1 failed in 0.37s
(restored, reinstalled)                                                    1 passed in 0.14s
```

Separate probes because the first one changed the name *and* the target, so the name assertion
fired first and the target assertion was still unproved. One probe, two assertions, one of them
untested is exactly the vacuity this project keeps finding in its own work.

**And the probe corrupted a file on its first attempt, which is worth recording.** It wrote
`pyproject.toml` through PowerShell's `Set-Content -Encoding utf8`, which prepends a **UTF-8 BOM**,
and `pip` answered `ERROR: pyproject.toml: Invalid statement (at line 1, column 1)`. Restored from
a copy and rewritten through `pathlib`. The BOM hazard this phase documented for
`requirements.lock` turns out to be one `Set-Content` away from every file in this repository — and
the second lesson is the same as the patch-script one: **the shell is where this session's
mistakes came from, not the Python.**

### What Phase 6a did not do, so it is not read as more than it is

**It built no check and therefore found nothing.** `api-guard test-local` sends one request. The
first thing in this project that attacks the API from outside is Phase 6b, and the deliberately
vulnerable lab app is what will prove the CLI can find anything at all — until it exists, a clean
run from this tool means only that it looked for nothing. The scope control also has one window it
does not close, now written up as accepted risk **R15**: it resolves a name, and the HTTP client
resolves it again when it connects.

### Next

Milestone 3 — Phase 6b: the four check modules, `lab/vulnerable_app/` with exactly three planted
bugs, and the integration tests that confirm each bug against the lab and *pass* against the
reference API. True positives and no false positives, proved rather than argued.

---

## 2026-12-10 — Phase 5 at a narrowed scope: the secret-leak guard, the methodology, and a document that lied

The owner put the project into "FINISH MODE" — complete Phase 4b's closeout through Phase 8 in
one continuous, resumable run — and narrowed Phase 5 explicitly: **minimal, speed over breadth.**
`docs/FINISH_PLAN.md` is the new execution record and is how a later session finds its place.

Two things happened before Phase 5 could start, and both belong to Phase 4b.

### Phase 4b's closeout: CI failed the commit a local green run had blessed

PR #6 was open at `b15b710` with **two** red checks, and both failures were real. They are
written up in full in the 2026-12-09 entry below; the part worth repeating here is the shape:
**a green local suite is not the gate.** The ROADMAP's Phase 4 evidence block had recorded a run
on a commit CI then rejected, and it now records the re-run on the fixed tree and says, in place,
why it was rewritten.

```
CI run 48564300414 on 9c17486 (the merged HEAD):
test (py3.13 + postgres 18)        pass   4m07s
audit (pip-audit, both locks)      pass     29s
secrets (gitleaks, full history)   pass      9s
```

PR #6 squash-merged as `f34aacd`. **Phase 4 is done.**

### What shipped in Phase 5, in commit order

| Commit | What |
|---|---|
| `fb62c40` | `docs`: FINISH_PLAN, the resumable record for the run to Phase 8 |
| `43d897f` | `fix(test)`: make the statement-timeout test produce its slowness, not hope for it |
| `d79dd0b` | `fix(ci)`: a third gitleaks allowlist entry, for the document that quotes the finding |
| `1bbd78b` | `docs`: the CI race, the misdiagnosis before it, and the allowlist correction |
| `b2ec5f5` | `docs`: ROADMAP evidence on the merged tree, README status |
| `9c17486` | `docs`: tick Milestone 0 in FINISH_PLAN |
| `a7f69ab` | `docs`: record the Phase 4b merge, open Milestone 1 |
| `eb07d1a` | `test(phase5)`: the secret-leak guard |
| `427318d` | `docs`: TESTING_METHODOLOGY |
| `d7dca83` | `test(phase5)`: the route inventory fails for a route that ships unauthenticated |

**One of those commits breaks a rule, and is left in place rather than rewritten.** `d7dca83` was
made with `git add -A` and swept in three unrelated subjects: the route-inventory test its message
describes, plus `tests/unit/test_owasp_mapping_doc.py` and a 120-line ROADMAP rewrite. That is
exactly what the one-control-per-commit rule exists to prevent, and the commit cannot now be
reverted or bisected down to one of its three parts. It was **not** rewritten, and the reason is
that the rule about rewriting is stricter than the rule it broke: a rewrite needs the owner's
permission even while local, and the cost of this error is a less useful history rather than lost
or wrong work. Recorded here so the history is readable despite it. The lesson is small and
concrete: `git add -A` is not a staging command, it is a "commit whatever happens to be lying
around" command.

### 1. The secret-leak guard (`tests/secret_leak_guard.py`)

Promised since the Phase 2c-1 roadmap entry. Phase 1 of this project leaked a database password
into pytest's output, and **it was found by a human reading a terminal.** `SecretStr` fixed the
instance; this fixes the class — the detection gap, which is that the control which caught it was
somebody's attention.

It is a pytest plugin loaded from the **root** conftest, not opt-in per module: a guard each
module had to enable would be absent exactly where nobody thought about it, which is where a leak
happens. After every test phase it scans that phase's captured stdout/stderr/log sections **and**
its failure report for the current value of `SECRET_KEY`, every database password and every
database URL. The registry is the **union** of `.env` and the process environment, because
locally the values are in the file and in CI they are environment variables with no `.env` on the
runner at all.

Three design points that are the actual content:

**It reports names, never values.** A guard that quoted its evidence would be a second copy of
the leak, in the one place everybody looks.

**It suppresses the output it found the value in** — including the test's own failure report when
that is where the value was. Detecting a leak and then letting pytest print the section anyway
would be theatre. The cost is a lost traceback, and it is deliberate: the way to see it is to stop
printing the secret, and the message says so.

**Vacuity is the failure mode of a scanner**, so three things stand against it: a header on every
run printing how many values are watched (counts only — `watching 12 value(s) under 12 name(s)`),
a test asserting the registry built from the *real* environment contains `SECRET_KEY` and a
database password, and three tests that drive a real pytest subprocess over a generated test
which prints a throwaway secret and assert the run **fails**, that the name appears and that the
value does not.

#### Why a throwaway value and not the live key, stated because the brief asked for the probe

The literal probe — print the real `SECRET_KEY` once, watch the guard fail, delete the test —
**was deliberately not run.** It would put a real credential into a terminal and into this
session's output, and this project's own rule then requires rotating it and saying so. So the
probe would have cost a `SECRET_KEY` rotation to demonstrate once what the subprocess tests
demonstrate on every commit with a value that authorises nothing. The registry test is what joins
the two halves: it asserts the *real* secrets are the watched ones, and the subprocess runs assert
that a watched secret in output fails the run.

The real output of a failing run, with a throwaway value:

```
FAILED <tmp>/test_leaky.py::test_a_careless_test_prints_the_signing_key
SECRET LEAK - the value of SECRET_KEY appears in the Captured stdout call of this test's call
phase.
---------------------------- Captured stdout call -----------------------------
[suppressed by the secret-leak guard: this text contained the value of SECRET_KEY. The guard
does not print it. Reproduce locally after fixing the leak.]
================================ SECRET LEAKS =================================
SECRET_KEY  in the Captured stdout call of <tmp>/test_leaky.py::test_a_careless... (call)

Names only, by design. Rotate any real secret that reached a terminal or a CI log.
1 failed in 0.08s
```

#### A bug in the guard's first version, and why it is a near-miss worth recording

The first version hooked `pytest_runtest_logreport`, which fires when a report is **published**.
The terminal reporter is one of that hook's consumers, so marking the report failed there was too
late to change what the terminal had already counted. The run printed `SECRET LEAKS` above a
cheerful **`1 passed`**:

```
================================ SECRET LEAKS =================================
SECRET_KEY  in the Captured stdout call of ...::test_a_careless_test_prints_the_signing_key (call)
SECRET_KEY  in the Captured stdout call of ...::test_a_careless_test_prints_the_signing_key (teardown)
============================== 1 passed in 0.17s ==============================
```

**And its own test went green anyway.** The assertion was `result.ret != 0`, and the non-zero exit
came from the `pytest_sessionfinish` safety net — so the belt passed while the braces did nothing.
That is the exact argument the methodology document makes for counting *which* tests fail rather
than noting *that* something failed: "the run failed" was true and was not enough. It is now a
`pytest_runtest_makereport` wrapper, where the report is built.

The same output shows the second bug: the leak was reported twice, for `call` and for `teardown`,
because `item._report_sections` accumulates and the teardown report carries the call phase's
captured sections too. The text is now suppressed every time it is seen — that is the point — but
reported and failed on the **first** sighting only, or one careless `print` produces a FAILED and
an ERROR for one mistake.

A third, smaller one: the guard's messages used an em dash, the subprocess encoded stdout as
cp1252, and pytester decodes as UTF-8 — `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x97`.
Runtime output is ASCII-only now. The docstrings keep their typography.

### 2. `docs/TESTING_METHODOLOGY.md`

The method rather than the results, in ten sections, built around one sentence: *a test that
passes proves something about the test; it proves something about the control only once you have
seen it fail for the right reason.* It covers the seven-step method and why step 5 (the positive
test) is the one people skip; negative tests asserting the status **and** the side effect, with
the two load-bearing details (`expire_all()`, and reading back through the application's own
session); non-vacuity in three forms with the counts; the rolled-back fixture default and the one
remaining reason to escalate to the owner's engine; the eight inventories and why two of them
assert *equality* rather than containment; indistinguishability tested by comparing bytes and
headers; concurrency tested with real threads **and** with the mechanism asserted separately; the
three costs of running it, stated rather than minimised; **what the suite cannot prove**; and
mutation testing, deferred with its scope.

**Every test name in it was checked against the tree rather than written from memory, and four
were wrong on the first pass**: the BOLA inventory's name, the audit inventory's name, the
byte-identical login test (which moved to `test_deactivated_subject.py` in 4b), and the header
inventory's response types — nine from four producers, not the seven I had guessed. Which turned
out to be a preview of the next finding.

### 3. The finding: `OWASP_MAPPING.md` cited a test that had not existed since Phase 4b

Checking the Phase 5 DoD item *"every in-scope row links to at least one passing test"* by script
rather than by eye found this:

```
cited in OWASP_MAPPING.md: 70
test functions defined in tests/: 675
cited names that are neither a test function nor a test module: 1
  MISSING: test_the_three_failure_responses_are_byte_identical
```

The row for *"Login failures are indistinguishable"* — this project's headline API2 evidence —
named a test that had been **moved and renamed in Phase 4b**. Nothing had gone red, because a
document is not executed.

**A stale citation is worse than a missing one.** A row naming a test that does not exist *reads
as proof*, and the reader has no reason to go looking; an evidence table is most trusted exactly
when it is stale. So the check is mechanical from here: `tests/unit/test_owasp_mapping_doc.py`
asserts every test name the document cites is a test that exists, with its own
"the scan is not vacuous" companion — same shape as `test_security_architecture_doc.py`, which
already parses the permission matrices out of `SECURITY_ARCHITECTURE.md` and checks them against
the code.

That module also asserts the mapping never claims the system is secure, and **the first version of
that check failed immediately — correctly, on a false positive.** It looked for the substring
`"is secure"`, and the HSTS row legitimately contains *"send it when the request is secure" would
key a control on attacker-controlled input*. A pattern that flags a correct explanation of why a
control is built the way it is would be deleted by the next person to hit it, taking the real
check with it. The pattern now requires the **system** as the subject, and it has a non-vacuity
test carrying both the claims it must catch and the four innocent sentences it must not.

### The DoD item that is NOT met, with its number

`Every in-scope row in OWASP_MAPPING.md links to at least one passing test` — **not met**, and
left unticked in the ROADMAP with the measurement rather than reworded into something it does
satisfy. Of **122** rows marked ✅, **53** name at least one test function and **69** describe
their evidence in prose instead (`"6 parametrised mass-assignment tests"`, `"27 tests"`, a module,
a mechanism). Rewriting sixty-nine rows is a larger job than this narrowed phase.

The first count said 52/70, from a script that read only each row's third cell while two rows
carry a `|` inside their evidence text. Recorded because **a number in a definition of done is
worth exactly as much as the thing that produced it.**

Also not done, each with where it went: *the suite runs with one command against the lab* →
deferred to **6b**, where the lab comes into existence. *Mutation testing* → **post-MVP**, with
its four-module scope written into the ROADMAP. *`tests/security/` organised by Top 10 ID* →
**dropped, not deferred**: the suite is organised by subject and `OWASP_MAPPING.md` is already the
index from Top 10 ID to evidence, so a second organisation by the same taxonomy is a directory
rename that tests nothing and a second place for the mapping to contradict itself.

### Verification

```
.venv\Scripts\alembic.exe current               ->  0013 (head)
.venv\Scripts\alembic.exe -x db=test current    ->  0013 (head)
.venv\Scripts\alembic.exe check                 ->  No new upgrade operations detected.
.venv\Scripts\ruff.exe check .                  ->  All checks passed!

.venv\Scripts\python.exe -m pytest tests/unit/test_secret_leak_guard.py -q
24 passed in 5.42s

.venv\Scripts\python.exe -m pytest -v --durations=10
1206 passed in 762.62s (0:12:42)        [exit 0; "SECRET LEAK" appears 0 times in the output]
secret-leak guard: watching 12 value(s) under 12 name(s)

1206 against 1177 at the end of Phase 4b: +24 for the guard, +4 for the mapping-document check,
+1 for the route-inventory non-vacuity test. The 12:42 wall time is slower than the 7:32 of the
same suite yesterday and the cause is not this phase's tests (they account for ~35s of it): the
run-to-run spread on this machine is about 2x, which the 4b entry already measured. CI is the
gate and runs the full suite in about four minutes.
```

`pip-audit` was **not** re-run by hand: no dependency, pin or lock changed in this phase
(`git diff main..HEAD -- pyproject.toml requirements.lock requirements-audit.lock` is empty). CI
runs it on this PR and weekly.

### What Phase 5 did not do

**It did not test any control adversarially.** Nothing in this phase attacks the API; the guard
attacks the *suite*. The first thing that attacks the API from outside is the Phase 6 CLI, and the
deliberately vulnerable lab app is what will prove the CLI can find anything at all. Until then
the standing claim applies to every control in this project: *the specific checks we ran did not
find the specific issues they look for.*

### Next

**Milestone 2 — Phase 6a:** the CLI skeleton and `api_guard/target_scope.py`, which is the safety
core of the whole tool. The first decision it needs is the one Phase 2d deferred to here: `httpx`
or `httpx2` as a **runtime** dependency.

---

## 2026-12-09 — Phase 4b: HTTP hardening, deactivation as an operator act, and Phase 4 closed

Phase 4b's four controls, the documentation for all of them, and the verification that closes
Phase 4. One decision from the owner (history rewriting) is now a rule in `CLAUDE.md`. The branch
is `phase-4b`; nothing was merged.

### What shipped, in commit order

| Commit | What |
|---|---|
| `3111378` | `feat(api8)`: security response headers on every response |
| `9311a73` | `test(api8)`: the header inventory on every response type, and non-vacuity |
| `2da3890` | `feat(api8)`: CORS reviewed — explicit allow-list, credentials off, no wildcards |
| `88c6f99` | `feat(api8)`: a Host-header allow-list, refusing in this API's error envelope |
| `f71734c` | `feat(api2)`: revoke `UPDATE (is_active)` from the runtime role (D13's deadline) |
| `27ce068` | `feat(api2)`: the operator deactivation script (D13) |
| `a52bed1` | `docs`: Phase 4b in the threat model and the architecture document |
| `4662b8d` | `docs`: the rule on rewriting history |
| `5a669de` | `docs`: Phase 4b in the OWASP mapping |
| `716d4ab` | `docs`: the README for Phase 4b |
| `7d61f7f` | `docs`: ROADMAP 4b with its DoD checked, and Phase 4 closed |

One control per commit, which is the rule the 4a report earned
([`CLAUDE.md`](../CLAUDE.md) workflow section): the headers, CORS, the Host list, the revoke and
the script are five separable changes and each is revertible on its own.

### The finding this phase produced: the 500 response bypassed every middleware

Not reasoned about — **probed**. A forced-exception route was added temporarily to check the
headers on a 500, and the headers were absent, while present on the 200 and the 404.

Starlette builds its stack as `ServerErrorMiddleware` → user middleware → `ExceptionMiddleware`
→ router, and a handler registered for `Exception` is installed on the **outermost** of those.
So a route that raises propagates past every middleware this application adds, and the response
is produced above all of them. The header middleware was never wrong; it was never called.

The fix is one `SecurityHeaderPolicy` object on `app.state`, read by the middleware **and** by the
500 handler, with `test_headers_for_is_the_single_source_both_call_sites_use` and
`test_the_policy_is_frozen` to stop the two drifting apart. The same probe also re-confirmed
Phase 1's claim that a forced 500 carries no traceback — so **one probe closed a Phase 1 claim and
opened a Phase 4b bug**, which is the argument for probing rather than reading in one line.

### What was decided, and what was deliberately not built

- **`Cache-Control: no-store` on every response, not the authenticated ones.** The predicate it
  replaces is already wrong twice: login carries no `Authorization` header and returns two tokens,
  register carries none and returns an email address. No response here wants caching, so the
  exemption list would be empty — **decision D16**, an exemption mechanism with no user is attack
  surface. The deployment consequence is written in the README rather than implied: *this API
  cannot be placed behind a cache for performance without changing that line.*
- **The relaxed `/docs` CSP does not exist in production.** It is *built* only outside production,
  so it is absent rather than unreachable, and the test asserts the object is `None` rather than
  that the path 404s. An unreachable branch becomes reachable the day somebody changes a path
  comparison.
- **Four headers deliberately not sent**, with a reason each in `app/core/headers.py`:
  `X-Frame-Options`, `X-XSS-Protection`, `Permissions-Policy`, COOP/COEP. A header sent because a
  scanner asks for it is cargo cult; the scanner's opinion is not a threat model.
- **The Host attack class was named before the middleware was written**, which the DoD required.
  Password-reset poisoning **does not apply** — this API builds no absolute URL, sends no email,
  returns no `Location` header. What is real: cache poisoning, routing confusion, reflection into
  logs and metric labels (**T8.7**). The honest statement, recorded as such: *this control closes
  no hole the API has today; it stops a future feature opening one.*
- **`app/core/host_check.py` instead of Starlette's `TrustedHostMiddleware`**, on four measured
  differences and not on preference: the refusal is this API's `{detail, request_id}` envelope,
  it carries the security headers, it issues **no redirect** (Starlette 307s a bare host to the
  `www` form, which would make an unrecognised `Host` a *reflected redirect*), and wildcard
  patterns are refused in every environment.
- **Deactivation revokes every live refresh-token family, and the reason is not the obvious one.**
  `is_active = false` already refuses every request. The revocation is what makes *reactivation*
  safe: surviving families would mean that switching the account back on — what an operator does
  after a password reset — silently restores every session that existed at the moment of
  deactivation, **including the attacker's**, with nothing saying so. Reactivation revokes nothing
  and records `revoked_session_count: 0`, which is the trail stating that nothing was revived.
- **R14, a new accepted risk:** HSTS, `ALLOWED_HOSTS` and the reverse proxy's body limit are
  deployment facts this repository cannot observe. Production refuses to boot on `ALLOWED_HOSTS`
  of `"*"` or empty, and on a `"*"` or `http://` CORS origin — the strongest thing a codebase can
  do about a fact it cannot see. It deliberately does **not** cover HSTS: a deployment behind a
  proxy that sets the header itself would then be unable to start, and a start-up refusal that
  fires on a correct configuration is one somebody routes around.

### The six tests that moved, and the rule that was followed rather than bent

Migration `0013` revoked the runtime role's column-level `UPDATE (is_active)` on `users` — the one
entry in 0012's grant inventory that 0012 itself named as having **no application call site**,
granted only because six test arrangements wrote it.

The `db_owner` marker was the wrong tool, and that mattered: it swaps the *whole* connection, so
it would have moved the request under test to the owner as well. The six are now
`writes_committed` tests in `tests/integration/test_deactivated_subject.py`, where the
**arrangement** commits through the owner's engine and the **request under test** runs as
`apiguard_app` — *escalate the setup step, not the test*, the rule at the top of
`tests/integration/conftest.py`. Two of the six are this project's headline API2 evidence
(`test_the_three_login_failure_responses_are_byte_identical`,
`test_every_refresh_failure_returns_a_byte_identical_body`, **D6**), and until this phase they
were the only tests of their kind never exercising the runtime role's grants.

The full set of writes the runtime role may now make to `users` is
`INSERT (id, email, password_hash)` and `UPDATE (password_hash, updated_at)`, with no exception
beside them. `is_active` and `is_platform_admin` — the two columns deciding whether an account may
act at all — are both outside the application's reach.

### A local history rewrite, named rather than left in the reflog

Earlier in this session a `git reset --soft` moved commit boundaries on **unpushed** work, so the
five 4b changes became five commits instead of fewer. The commits existed nowhere but this
machine and no content was lost. The owner accepted it and made it a rule
(`CLAUDE.md`, commit `4662b8d`): **rewriting is allowed only while history is local and unpushed,
and only without losing content; pushed history is never rewritten.** The reasoning is D12's and
the append-only trigger's — a rewritten commit makes every record citing it a dangling pointer —
and a rewrite must be named in the session report, which is what this paragraph is.

### Verification, with the real output

Both databases confirmed at head **first**, because a suite run against a stale schema fails in
ways that look like code faults:

```
.venv\Scripts\alembic.exe current               ->  0013 (head)
.venv\Scripts\alembic.exe -x db=test current    ->  0013 (head)
.venv\Scripts\alembic.exe check                 ->  No new upgrade operations detected.
.venv\Scripts\ruff.exe check .                  ->  All checks passed!   (ruff 0.17.6)
```

The full suite, run to completion:

```
.venv\Scripts\python.exe -m pytest -v --durations=25
collected 1177 items
1177 passed in 388.29s (0:06:28)
[exited with code 0]
```

No failures, no errors, **no skips, no `xfail`, and no warnings summary**. 1177 tests against
1032 at the end of 4a. The six new modules collect **147** between them — 42 header (unit), 23
CORS, 49 Host allow-list, 4 header-over-HTTP, 21 `user_status`, 8 deactivated-subject — and the
net is **+145**, because the six `is_active` arrangements left `test_login.py` and
`test_refresh.py` as they moved.

`pip-audit` was **not** re-run by hand, and the reason is that the condition for running it did
not occur: `git diff main..HEAD -- pyproject.toml requirements.lock requirements-audit.lock` is
empty, so no dependency was added, no pin changed and no lock regenerated. CI runs it on this PR
and weekly regardless.

### Where the suite's wall time actually goes, measured

The owner asked for this with the phase's final run, on the stated premise that the suite takes
**~35 minutes locally against ~3 in CI**. **That premise did not reproduce, and the correction
matters more than the measurement**, so it goes first.

| | tests | wall time | per test |
|---|---|---|---|
| This machine, `pytest -v --durations=25` | 1177 | **388.29s** (6:28) | 0.330s |
| CI, `pytest -q`, run 48035512173 on `main` | 1032 | **226s** (3:46) | 0.219s |

The pytest *step* timing was read from the API (`10:02:53` → `10:06:39`) rather than from the job
total, which includes checkout, `pip install` and two bootstrap passes. **The real ratio is about
1.5× per test, not 10×.**

> **Corrected later the same day, and the original left in place (D12):** this row compares 1177
> local tests against CI's 1032, so it needed normalising. CI then ran **the same 1177 in 195s**,
> making the real figure **1.99×**, not 1.5×. See "CI on PR #6" below. The conclusion does not
> change. Nor is 35 minutes a figure this machine has produced recently: the 4a
entry below records `1032 passed in 672.33s (0:11:12)` on 2026-12-08, which is itself 1.7× *today's*
run with 145 *fewer* tests. Today's run was on AC power, Balanced power plan.

**No cause is offered for that spread, because none is verifiable after the fact.** The candidates
are machine state — thermals, power plan, background load, a Docker VM that had just started — and
all of them are gone by the time the number is read. What is worth recording is the spread itself:
**this suite's wall time on this machine varies by ~2× between runs for reasons the repository does
not contain**, which makes "did that change make it faster?" unanswerable without a controlled
measurement. That is the finding, not the 6:28.

#### The slowest 25, and why they are not the problem

```
6.06s call     tests/integration/test_readiness.py::test_readiness_503_when_database_unreachable
3.27s call     tests/integration/test_database_privileges.py::test_an_unreachable_database_is_a_failed_check_in_production
2.64s call     tests/integration/test_last_owner_concurrency.py::test_two_owners_demoting_each_other_leave_exactly_one_owner
2.05s call     tests/integration/test_register_concurrency.py::test_second_insert_blocks_until_the_first_commits_then_fails
2.02s call     tests/integration/test_refresh_concurrency.py::test_the_second_update_blocks_until_the_first_commits_then_matches_nothing
1.72s setup    tests/integration/test_notes.py::test_editing_a_note_as_every_identity_and_the_row_is_unchanged_when_refused[private-a_admin]
1.71s call     tests/integration/test_membership_actions.py::test_deleting_a_workspace_cascades_memberships_and_notes
1.66s call     tests/integration/test_last_owner_concurrency.py::test_the_lock_does_not_serialise_unrelated_workspaces
1.25s setup    tests/integration/test_request_body_ceiling.py::test_a_fifty_megabyte_note_body_is_refused
... (the remaining 16 rows are all 1.10s–1.21s, almost all `setup`)
```

**The whole top 25 sums to roughly 40s of 388s — about 10%.** There is no hot spot to fix. Seven of
the nine slowest are deliberate: two wait on an unreachable database by design, three synchronise
real concurrent transactions, and one sends 50 MB at the body ceiling. The other sixteen are
`setup`, all within a hundred milliseconds of each other, which is the actual shape of the problem:
**the suite does not have slow tests, it has 1177 slightly expensive ones.**

#### Argon2's share (decision D3), instrumented

A second run under a profiling plugin kept in the scratchpad — **no repository file was changed** —
wrapped `hash_password`/`verify_password` and summed per-module pytest phase durations:

```
hash_password  :  2166 calls,    77.58s (  35.8 ms each)
verify_password:  2178 calls,    76.66s (  35.2 ms each)
TOTAL ARGON2   :  4344 calls,   154.24s
share of measured test time (411.9s): 37.4%
```

**Argon2 is 37.4% of the suite**, and that is the price of **D3** stated as a number for the first
time. 4344 calls across 1177 tests is **1.84 hashes per test** — the suite's fixtures register
their identity set through `POST /auth/register` for every test, including every parametrised case
of the same test.

The per-call figures need one honest qualification before they are compared with anything. The
log's long-standing recorded number is **"measured verify time is 24 ms"**, and 35.2 ms is not a
correction to it, because it is not the same measurement: it includes the bounded-semaphore
acquire, Python wrapper overhead, and whatever contention 1177 tests create. Benchmarked directly
on an idle machine, same parameters:

```
hash_password    n=15  min=  24.7  median=  28.4  mean=  31.0  max=  57.5  (ms)
verify_password  n=15  min=  20.9  median=  23.1  mean=  23.7  max=  34.9  (ms)
```

**The recorded ~24 ms holds** (verify median 23.1 ms, min 20.9 ms), so no **D12** correction is
owed. What the two measurements together say is more interesting than either: the *same* operation
costs ~1.5× more inside the suite than on an idle machine — and `min=20.9 / max=34.9` is a 1.7×
spread on an idle machine with nothing else running, which is what an i7-1255U looks like
(a 15 W mobile part, 2 performance cores and 8 efficiency cores, 1.7 GHz base).

#### The Phase 4a waits, which turn out to be noise

| Module | Time | Share |
|---|---|---|
| `test_request_body_ceiling.py` | 4.83s | 1.2% |
| `test_database_timeouts.py` | 1.83s | 0.4% |
| `test_hashing_capacity.py` | 0.99s | 0.2% |
| **4a's deliberate waits, total** | **7.65s** | **1.9%** |
| …plus the three concurrency modules and `test_readiness` | 23.66s | 5.7% |

**4a's waiting costs 1.9% of the suite.** The 250 ms hash-wait timeout and the two database
timeouts are tested at tiny configured values rather than at their shipped 5 s / 2 s, which is why
`test_hashing_capacity` — seven tests whose subject *is* waiting — costs under a second. The
estimate that 4a's waits were a major contributor was wrong by more than an order of magnitude.

#### Where the time really is

```
 118.71s   28.8%   107 tests    1109 ms/test  tests/integration/test_notes.py
  98.12s   23.8%   108 tests     909 ms/test  tests/integration/test_membership_actions.py
  75.83s   18.4%    82 tests     925 ms/test  tests/integration/test_workspaces.py
  17.96s    4.4%    22 tests     816 ms/test  tests/integration/test_admin_audit_events.py
  11.60s    2.8%    22 tests     527 ms/test  tests/integration/test_rate_limit.py
```

**Three modules are 71% of the suite across 25% of the tests**, and they are the same three: the
permission matrix exercised over HTTP, parametrised across every identity. Each case re-registers
owner, admin, member and an outsider — four real Argon2 hashes — to assert one cell. That, not the
algorithm and not 4a, is the suite's cost centre. Phase 4b's own modules are cheap by comparison:
`test_security_headers` 2.27s, `test_host_allow_list` 0.88s, `test_security_headers_over_http`
0.86s, `test_deactivated_subject` 2.09s, `test_user_status_script` 4.20s — **about 10.3s for 124
of the 147 new tests**, with `test_cors` below the top-30 cutoff of 0.86s. 145 net new tests cost
roughly 3% of the suite.

Profiling overhead, for completeness: the instrumented run was `1177 passed in 413.61s`, **+25.3s
(+6.5%)** over the plain run. CI uses `-q`; this session used `-v --durations=25`.

#### Why local is slower than CI — hypothesis, not conclusion

Four contributors, in the order the measurements support them:

1. **CPU class, on the 37% that is pure CPU.** Argon2 is single-threaded arithmetic plus a 19 MiB
   allocation, and the bench above shows a 1.7× spread on an *idle* i7-1255U — hybrid P/E-core
   scheduling and boost behaviour on a 15 W part. A GitHub `ubuntu-24.04` runner is 4 vCPU of
   server silicon at a steady clock. A 1.5× difference on a third of the runtime is most of a
   1.5× difference overall on its own.
2. **Every database round-trip crosses a VM boundary here and does not in CI.** PostgreSQL runs
   inside the Docker Desktop WSL2 VM and is reached through a `127.0.0.1` port relay; on CI it is
   a service container on the same kernel over real loopback. The ~57% of the suite that is not
   Argon2 is almost entirely HTTP plus database round-trips, and this suite is round-trip dense
   (a transaction per test, plus the committing arrangements).
3. **Windows process and filesystem overhead.** Defender inspects the venv on import, and two
   modules — `test_user_status_script` and `test_platform_admin_script`, 34 tests — spawn real
   Python subprocesses, each paying a fresh interpreter start and a SQLAlchemy import.
4. **Observation cost**, measured rather than assumed: +6.5% for the plugin, plus `-v` against
   CI's `-q`.

**This is a hypothesis.** Confirming it means isolating one variable at a time — the same suite on
Linux on this hardware, or against a native PostgreSQL — and none of that was done.

#### Options for Phase 5, none of which weaken a control — OPEN QUESTION

The lever is **not** the Argon2 parameters. **D3** settles that, and correctly: an escape hatch for
tests is the same escape hatch somebody reaches for in production. The lever is the *number of
calls* — 2166 hashes to run 1177 tests, most of them re-hashing the same four fixture passwords.

- **A. Register the identity set once per module instead of once per test.** Real Argon2, real
  parameters, no test-only flag, so D3 is untouched; per-test isolation still comes from the
  rolled-back transaction. Upper bound on the saving is most of the 154s — **~35% of the suite**.
  *The cost to name, which is why it is a decision and not a cleanup:* a shared fixture is shared
  state, and the first test that mutates a shared user becomes order-dependent — a flaky
  authorization test is worse than a slow one.
- **B. Insert `password_hash` directly for fixture users**, computing one real hash once, the way
  the committed arrangements already write through the owner's engine. Still real Argon2. *The
  cost:* the arrangement stops going through `POST /auth/register`, which is a real loss of
  fidelity for any test whose subject is registration.
- **C. `pytest-xdist` across 12 logical cores.** Attractive on a 37%-CPU-bound suite, and it
  collides with three controls' own test assumptions: the rate limiter's state is per process
  (**R4**), the hashing semaphore is per process (8 × 19 MiB, so N workers is N × 152 MiB), and the
  suite shares one test database. Probably the wrong first move.
- **D. Do nothing.** 6m28s locally and 3m46s in CI, and CI is the gate that actually blocks a
  merge. **This is the recommendation for now**, for the reason the measurement produced: the
  run-to-run spread on this machine is ~2×, so any improvement smaller than that cannot be
  demonstrated, and A, B and C all pay in isolation or fidelity for minutes nobody is waiting on.
  Revisit — with A first — if the suite crosses roughly 15 minutes or CI crosses 10.

### CI on PR #6: the secrets job failed, and what it caught

**The first push was not green, and that is recorded rather than smoothed over.** Run
`48255145728` on `a91a999`:

```
test (py3.13 + postgres 18)        pass   3m15s
audit (pip-audit, both locks)      pass     31s
secrets (gitleaks, full history)   FAIL      8s
```

The finding, reproduced locally with the same digest-pinned image and the same config, run
without `--redact` so the matched value could actually be read:

```
Finding:     ...uction", secret_key=strong_secret, hsts_max_age_seconds=86_400
Secret:      hsts_max_age_seconds=86_400
RuleID:      generic-api-key
Entropy:     3.940073
File:        tests/unit/test_security_headers.py
Line:        477
Commit:      9311a730622f0c9dba450de1342ad35eb819fe95
```

**That paste is itself the second finding of this episode, and the first attempt to handle it was
wrong.** Quoting gitleaks' output verbatim reproduced the matching pattern, so **the next scan
flagged this document**: `docs/DEVELOPMENT_LOG.md:335`, same rule, same entropy, on commit
`b15b710`. The first fix elided the `Finding:` line's tail and argued that this avoided a second
allowlist entry, on the principle that **allowlist entries are the one thing in this setup that
can hide a real secret, so the count should stay as small as the truth allows**. The principle is
right and the application of it was impossible: `b15b710` is **pushed**, CI scans history with
`--log-opts=--all`, and no edit made today changes what that commit contains. Eliding the line
would have silenced scans of future commits while the job kept failing on the one that exists -
which is, word for word, the argument the second allowlist entry already records about
`9311a73` three paragraphs below. It was written down and then not applied to the next instance
of the same situation.

So the paste above is **verbatim** again, and a third allowlist entry covers it, scoped the same
way: that exact value, in that exact file, `condition = "AND"`. Nothing was gained by hiding it.
Two general lessons, recorded because both will recur: *a write-up of a secret-scanner finding is
itself scannable, and will be scanned*; and **once a commit is pushed, the only remedy for a
false positive inside it is an allowlist** - which is why the entry has to be justified rather
than merely added, and why the justification belongs in the file beside it.

**The "secret" is the string `hsts_max_age_seconds=86_400`** — a Python keyword-argument name and
the integer 86 400, which is one day, the floor on a non-zero HSTS max-age. The rule saw
`secret_key=` as a key assignment and captured the *next* comma-separated token as its value. The
thing actually assigned to `secret_key` is `strong_secret`, a pytest fixture that returns
`secrets.token_urlsafe(48)` per test run, so no secret — real or fake — is in the file at all.
Entropy 3.94 is what a long snake_case identifier scores.

**Why reformatting the line was not the fix.** gitleaks scans *history*, and commit `9311a73` is
already pushed. Changing line 477 today would silence future scans while the job kept failing on
the commit that exists, so an allowlist entry is the only thing that can turn this green — which is
precisely why it has to be justified rather than just added. The entry follows the rule
`.gitleaks.toml` already states for itself: name **both** the exact value and the exact file, never
a rule-wide or file-wide exclusion, because a broad entry hides the next real secret that lands in
the same place.

**The allowlist was then proved narrow, not taken on trust.** The existing entry (2026-12-01) set
the precedent of a non-vacuity scan, so this one got the same. Rather than committing probe data
to this repository, a throwaway repository was built in a scratch directory holding only
`.gitleaks.toml` and two files, and scanned in git mode exactly as CI does:

| Probe | What it was | Expected | Result |
|---|---|---|---|
| A | the allowlisted string in `tests/unit/test_security_headers.py` | no finding | **no finding** |
| B | a *different* fake secret in that same file | still a finding | **`stripe-access-token`, line 9** |
| C | the allowlisted string at a *different* path (`test_cors.py`) | still a finding | **`generic-api-key`, line 4** |

```
leaks found: 2        (exactly B and C; A is allowed)
```

So the entry is scoped in **both** directions: it does not exclude the file, and it does not
excuse the string anywhere else. The probe repository was deleted afterwards; the fake key it
contained never entered this repository.

Then the real scan, on the real history, with the entry in place:

```
145 commits scanned.
no leaks found
```

**What this episode is actually evidence of**, and it is the reason it gets this much space: the
secret scanner's value is not that it is right, it is that it is *loud*. A scanner tuned until it
never fires is a scanner nobody would notice going quiet. The cost is that every false positive
has to be read, understood and written down — and the moment that cost is paid with a rule-wide
exclusion instead, the control is gone while the green check remains.

**A measurement correction the CI run supplies.** The entry above compared this machine's 388.29s
to CI's 226s for 1032 tests, giving ~1.5× per test. CI has now run **the same 1177 tests in
195s (3m15s)**, which is the comparison that does not need normalising: **388.29s against 195s is
1.99×**, and per test 0.330s against 0.166s. So the local penalty is **about 2×, not 1.5× and not
10×**. The conclusion is unchanged and slightly strengthened: CI is the gate, it runs the full
suite in under four minutes, and the run-to-run spread on this machine is itself about 2×.

### CI found a race in a Phase 4a test, and the first diagnosis of it was wrong

The second CI run on this PR failed **two** jobs, and the `test` job's failure had nothing to do
with the commit that triggered it:

```
FAILED tests/integration/test_database_timeouts.py::test_a_statement_timeout_during_a_request_is_a_503_and_not_a_500
AssertionError: {"detail":"Invalid email or password","request_id":"b22ff09ce4fe417f903ebb07debae1d9"}
assert 401 == 503
1 failed, 1176 passed in 163.98s (0:02:43)
```

**The test was passing on timing.** Its arrangement armed `SET LOCAL statement_timeout = 1` on the
request's session and then expected the login route's `SELECT ... FROM users WHERE email = ...` to
be cancelled. On the CI runner that query *completed* inside the millisecond - a tiny table, a
warm index, fast hardware - so nothing was cancelled, login legitimately answered
`401 unknown_email`, and the captured log says `"reason": "unknown_email"` rather than
`database_timeout`. It needed the statement under test to be **slower than the control**, which is
a property of the machine and not of the code. It passed locally, where every query crosses a
WSL2 boundary, and it passed on this PR's *first* CI run ten minutes earlier. That is exactly how
a race hides: it is green until the machine changes.

**The fix makes the slowness rather than hoping for it.** A `do_orm_execute` listener on the
doomed session runs `SELECT pg_sleep(1.0)` on the session's own connection before each ORM
statement, and the timeout moves from 1 ms to **50 ms**. The margin now runs in both directions,
which is the part worth keeping: a 1 ms budget risked the *opposite* flake, where the
arrangement's own `SET` or `SAVEPOINT` is the thing cancelled. 20x either way.

`do_orm_execute` rather than `before_cursor_execute`, and **measured rather than assumed**: both
work, but `before_cursor_execute` fires for every cursor execution, so a direct probe showed the
first statement it slows is the Session's own `SAVEPOINT sa_savepoint_1` and the 57014 arrives
from there, before the route's query is built. `do_orm_execute` fires only for ORM executions, so
the cancellation lands inside `db.scalar(select(User)...)`. The residual cost is in the docstring:
the statement PostgreSQL cancels is the sleep, not the `SELECT` - which the timing-based version
never reliably achieved either.

Evidence: the single test run **8 times consecutively**, then the module:

```
1 passed in 0.57s / 0.39s / 0.47s / 0.40s / 0.43s / 0.46s / 0.47s / 0.48s
9 passed in 2.33s          (the whole module)
```

#### The misdiagnosis, recorded because it cost the most time in this session

Between those two states, the test appeared to **hang**: three runs in a row timed out with no
output. A deadlock was diagnosed - plausibly, since the first attempt did re-enter psycopg's
cursor from inside `before_cursor_execute` - and a docstring was written asserting it. **That
claim was false and has been removed.** The database container had stopped: `docker compose ps -a`
read `Exited (0) 15 minutes ago`, a *clean* exit nobody in this session issued, and the hang was
`engine.connect()` waiting on a port with nothing behind it. The probe above then showed
`before_cursor_execute` does not deadlock at all.

Two things are worth taking from that. The first is the 4a entry's own warning, which was written
down and then not applied: **an environment failure wears a code bug's clothes**, and the
cheapest first question when something hangs is whether the thing it talks to is running. The
second is about the tooling used to look: all three timed-out runs were `pytest -q` piped into
`tail`, so **nothing was ever printed** - the buffer died with the process and every run produced
exactly zero bytes of evidence. A diagnosis was then built on the *absence* of output. The
direct, unbuffered probe script found the real cause in one run.

### One repair to an older entry, named because the log is evidence (D12)

A control-character scan of this file found **two BEL bytes** in the 2026-12-02 entry, at what
should read `.venv\Scripts\alembic.exe`: an earlier session's `\a` was interpreted as an escape
somewhere between the shell and the file, so two pasted commands in the log's own evidence could
not be copy-pasted. Both were repaired.

**This is not a D12 case, and the distinction is worth keeping straight.** D12 governs a wrong
*claim* — a number, a date, a statement about what happened — which is struck through and
corrected in place with a dated note, never silently replaced. This was byte corruption: no claim
changed, the command that ran was obviously `alembic`, and restoring it restores the content
rather than rewriting it. It is named here anyway, in its own commit, because "I silently edited
the evidence file and it was fine" is exactly the sentence D12 exists to prevent anybody writing.

**The same mangling then hit this very paragraph, which is the useful part.** Writing the note
through a Python replacement turned its own `\Scripts\alembic` into a BEL byte a second time, and
the roadmap's `\Scripts\ruff.exe` into a carriage return earlier in the session — both caught by
re-running the scan rather than by reading the diff, because a BEL byte is invisible in a diff.
**A Windows path in these documents must be written through a quoted heredoc, never through a
string literal in a scripted edit, and the control-character scan belongs after every such edit.**

### What was NOT checked

- **No adversarial testing of any 4b control.** The headers, CORS, the Host list and the revoke
  were tested by assertion, not by attack. Phase 5 is where that happens, and until then the only
  honest claim is the standing one: *the specific checks we ran did not find the specific issues
  they look for.*
- **No browser was involved.** Every CORS conclusion comes from the response headers Starlette
  emits, not from observing a real browser refuse. The refused-preflight disclosure is measured
  from the response; what a given browser does with it is inferred from the specification.
- **No HSTS behaviour was tested in a browser**, and it cannot be: the control's whole effect is
  what the browser *remembers*. The tests assert the header's value and the floor, nothing else.
- **No real deployment, so R14 is untested in the direction that matters.** The production
  start-up refusals are tested with constructed `Settings`; no proxy, no TLS terminator and no DNS
  were involved anywhere.
- **The CI/local comparison is one run against one run.** No repeats, no confidence interval, and
  the 2× historical spread means a single pair is weak evidence for anything but the order of
  magnitude.
- **`pip-audit` was not re-run by hand** — correctly, because no dependency, pin or lock changed on
  this branch. CI runs it on the PR and weekly.
- **Nothing was merged**, and the PR's CI result is recorded separately below.

### Next task

**Phase 5 — the security test suite.** `tests/security/` organised by API Top 10 ID, the route
inventory test, and mutation testing, which is the thing a hand-run non-vacuity probe cannot do
because it proves one control at a time. The open question above (A/B/C/D) is the owner's to
settle, and it belongs to Phase 5 rather than to 4b because it is a change to how tests are
arranged, not to a control.

---

## 2026-12-08 — Phase 4a closed out: the full suite run to completion, CI on PR #5, and two owner decisions

The previous session hit a usage limit with the verification unfinished. This entry is that
verification and nothing else: no application or test code changed, and `git diff -- app tests`
was empty before any of it (the 4a non-vacuity probes were all reverted).

### The full suite, run to completion

The earlier session's **1012 passed** run is superseded and does not count as evidence for 4a:
it was taken before the last two commits (`1e7042f` and `ee84dac`) were on the branch, so it did
not include the three over-HTTP ceiling tests. The real number for `ee84dac`:

```
.venv\Scripts\python.exe -m pytest -q
1032 passed in 672.33s (0:11:12)
[exited with code 0]
```

No failures, no skips, no errors, no `xfail`. Eleven minutes is the expected cost of decision
**D3** — the Argon2 floor applies in the test suite too, so every login test pays a real ~24 ms
verify, and 4a's concurrency tests add deliberate waiting on top.

Both databases were confirmed at `0012 (head)` first, as `apiguard_owner`, because a suite that
runs against a stale schema fails in ways that look like code faults.

**One environment note, recorded because it cost time and will again:** Docker Desktop was not
running, and `docker compose up -d` failed with
`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`. The install
here is **per-user**, at `%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe`, not under
`C:\Program Files\Docker` — so the obvious path check reports "not installed" when it is. Start
it and wait for `docker info` to answer and for the container's health to read `healthy` before
running anything; the suite's failures otherwise are connection errors wearing a test's name.

### CI on PR #5 — all three jobs, on the commit that is actually HEAD

```
gh pr checks 5
audit (pip-audit, both locks)      pass   31s
secrets (gitleaks, full history)   pass    7s
test (py3.13 + postgres 18)        pass   3m24s

run 47982377827: conclusion success, event pull_request,
headSha ee84daccd5390b91f5aae08b11f58a1868598eb0  == local HEAD
```

The SHA is checked rather than assumed, because "the checks are green" is a claim about a
*commit* and a green run on an earlier push says nothing about the one that would be merged.
`mergeStateStatus: CLEAN`, `mergeable: MERGEABLE`. **Nothing failed, so nothing was fixed** —
this session pushed no code.

### Two decisions from the owner, answering the 4a report's open questions

**One commit for three controls: accepted this time, not again** — now a rule in `CLAUDE.md`'s
workflow section. 4a shipped the body ceiling, the hashing cap and the database timeouts in a
single `feat(api4)` commit (`61fbf79`), on the argument recorded in `docs/ROADMAP.md` that the
three are one subject and splitting them would split hunks rather than logical changes. The
owner's ruling: that argument is good enough for merging them into one *sub-phase* and not for
merging them into one *commit*. A commit holding three controls cannot be reverted, reviewed or
bisected down to one of them, which is most of what a small commit buys; and sharing a `Settings`
block is a fact about one module, not about the change. Going forward the settings a control needs
land **with the first control that needs them**, and the next control adds only its own. The
phase merge stands; only the single commit was the error.

**No per-route streaming exemption — decision D16.** The report asked whether the body-limit
middleware should grow a per-route opt-out for a future upload endpoint. No. No endpoint streams a
body today, and **an exemption mechanism with no user is attack surface**: it would be a
documented, tested way to switch the ceiling off, reachable by any future change that finds the
limit inconvenient, and it would need tests for a path nothing exercises. The cost is accepted and
named instead — a streaming endpoint cannot be added without editing this middleware on purpose,
which is the right amount of friction. Revisit only when such an endpoint actually exists, and
write the exemption then, for that endpoint, with its own ceiling. Recorded in `CLAUDE.md` (D16),
the README's limitations, `docs/THREAT_MODEL.md` T4.2 and the 4a DoD.

### What was not run

No `pip-audit` by hand: no dependency, pin or lock changed this session, and CI's `audit` job
passed on this commit. No migration and no `alembic check` beyond the `current` readback, because
no model changed. PR #5 is **not merged** — that is the owner's action, and branch protection
(D8) binds the owner too.

### Next

**Phase 4b**, unchanged: security headers, the CORS and `TrustedHost` review, and
`app/scripts/deactivate_user.py` with the runtime role's `UPDATE (is_active)` grant removed in the
same migration (decision **D13**). Not started.

---

## 2026-12-08 — Phase 4a: resource consumption, and the mitigation that nearly rebuilt the oracle it mitigates

Branch `phase-4a`, off `main` with PRs #3 and #4 merged (checked first; the task said stop if
either was not, and both were). Five commits. **59 new tests**, no migration.

**What landed:** `app/core/body_limit.py`, a bounded semaphore in `app/core/security.py`,
`statement_timeout`/`lock_timeout` on the runtime engine, two 503 handlers in
`app/core/errors.py`, five new `Settings` values, a `concurrent_api` fixture, and seven test
modules.

### The one finding that changed the design

The task asked for the cap to include the dummy verify on the unknown-email path, and gave the
reason. Working through it before writing the code showed the reason is sharper than "response
time becomes an oracle again" — it is that **the naive cap is a worse oracle than the one the
dummy verify exists to close.**

`authenticate_user` has two paths. A known address verifies against the stored hash; an unknown
one verifies against `dummy_password_hash()`, paying the same ~24 ms so timing does not reveal
whether the account exists (D4). Put the cap around the *real* verify — the obvious place, since
that is "the expensive one that matters" — and under saturation:

```
unknown address -> no slot needed   -> fast 401
known address   -> waits for a slot -> 250 ms later, or 503
```

Three things make that worse than the original leak. The signal is hundreds of **milliseconds**
instead of microseconds, so it needs no statistics. The attacker can **create** the condition
themselves by sending concurrent requests. And they do not have to measure at all: under load,
*fast 401* means no account and *503* means there is one.

So the slot is taken inside `hash_password` and `verify_password`, not at the call sites. The
dummy verify is then capped **by construction** rather than by a caller remembering, and a route
added in Phase 7 that hashes a password inherits the cap without knowing it exists. "There is no
code path on which the cap can be bypassed" is a different and stronger claim than "every current
caller acquires it", and the second is what a call-site cap buys.

`test_the_unknown_email_path_is_capped_too` is the test that fails if that placement is ever
lost, and the probe below confirms it does.

### Starlette already had a body limiter. It was tried, measured, and rejected

Writing a body-size middleware when the pinned framework ships one is usually the wrong
instinct, so the framework's was tried first. Starlette 1.10 has
`starlette.middleware.body_limit.RequestBodyLimitMiddleware`; FastAPI 0.165 exposes it as
`FastAPI(max_body_size=...)` with per-route overrides, and it does both halves — the
`Content-Length` check and the streamed count. Measured against this project's error-shape rule:

```
FastAPI(max_body_size=2048), oversized Content-Length:
  413, Content-Type: text/plain, body `Content Too Large`, NO X-Request-ID
same app, same limit, oversized chunked body (no Content-Length):
  413, body {"detail": "Content Too Large", "request_id": "..."}
```

The two differ because `RequestBodyLimitResponder.send_with_limit` **discards the application's
response** and substitutes a `PlainTextResponse` whenever the declared length exceeded the limit.
That is a defensible framework choice — the connection cannot be reused, so there is little point
finishing a polite response — and it is not one this API can take: the *most common* oversized
request would get a plain-text body with no `request_id` and no `X-Request-ID`, so the field a
user can quote and the field that ties a response to a log line would both be missing from an
error. "Every error has the same shape" either holds everywhere or is not a property.

Setting both was considered and is worse than either: Starlette's responder would override our
JSON 413 with its plain-text one for exactly the declared-length case, so the project would have
two limits and the weaker response.

**The second reason is the one that turned out to matter more.** Both the framework's middleware
and the obvious hand-written version wrap `receive` and abort mid-read. By the time a route calls
`await request.body()`, FastAPI has already resolved every dependency — for `POST /notes` that is
an access-token decode, a database session, a user lookup and a membership check. The refusal
arrives *after* all of it has been paid for. So this middleware reads the body itself, up to the
limit, and replays it, which means the route function is **never called**:
`assert recorder.calls == 0`. That is the difference between bounding consumption and reporting
on it.

The cost, named rather than discovered later: no endpoint can stream a request body. Nothing here
does — every route parses JSON, which buffers the whole body anyway — and the buffer is bounded by
the limit, which is the point of having one.

### The arithmetic, written down because a number without one drifts

```
content   NOTE_CONTENT_MAX_LENGTH is 20 000 CHARACTERS (the schema and the
          char_length CHECK both count characters, not bytes):
            ASCII                        20 000 x 1  =  20 000 bytes
            worst-case raw UTF-8         20 000 x 4  =  80 000 bytes
            every character \uXXXX-escaped by the client (JSON permits it)
                                         20 000 x 6  = 120 000 bytes
title     200 characters x 4                          =     800 bytes
envelope  keys, braces, quotes, visibility, a UUID    <     200 bytes
                                                        -------------
needed                                                    121 000 bytes

MAX_REQUEST_BODY_BYTES = 131 072 (128 KiB)
```

Not covered, deliberately: 20 000 *astral* characters escaped as surrogate pairs
(`😀`, 12 bytes each, 240 000 bytes). That body gets a 413. No real client JSON-escapes
its entire payload, and sizing for the pathological case would double the ceiling for every
endpoint to accommodate nobody.

`tests/unit/test_resource_limits_config.py` re-derives this from `NOTE_CONTENT_MAX_LENGTH` rather
than from a copied number, so raising the schema bound is a red test. It also asserts the ceiling
stays **under 1 MiB**, which is the pair to it: a limit eight times larger than the largest
legitimate request is a limit nobody can defend, and a number nobody can defend drifts.

The hash cap is asserted as a **product** for the same reason:

```
MAX_CONCURRENT_PASSWORD_HASHES x ARGON2_MEMORY_KIB
                           8   x 19 456 KiB = 155 648 KiB = 152 MiB resident, worst case
```

The cap alone bounds nothing. Raising the Argon2 memory cost without lowering the cap is exactly
how a parameter that is "stronger" on paper becomes a self-inflicted denial of service — a warning
that has been in the Argon2 block since Phase 2a with nothing enforcing it. Now something does.

### Connect options or `ALTER ROLE`: D10's argument, one layer down

`ALTER ROLE apiguard_app SET statement_timeout` has a real advantage: it covers **every**
connection by that role, including a `psql` session somebody opens during an incident. The connect
options cover one engine.

It lost on D10's reasoning about table grants: **a setting that lives only inside the database is
invisible in a code review and absent from a fresh volume.** It would have to be applied by
`02-create-roles.sh` or a migration, so a developer who rebuilds their volume runs different
timeouts from production until a script is re-run — and nobody finds out until something hangs.
The connect options are versioned with the code, appear in the diff, are configurable through
`Settings`, and are asserted by a test that reads the values back **from PostgreSQL** rather than
from our own `connect_args`:

```
-c statement_timeout=5000 -c lock_timeout=2000
```

The cost is recorded as hardening **H4** rather than hidden: a connection made as `apiguard_app`
by anything that is not this engine has PostgreSQL's default of `0`, which means *no limit*. Today
nothing else holds that credential (alembic connects as the owner, D7), so the uncovered set is
empty; the day a worker is added, `ALTER ROLE` becomes the right *additional* layer.

**`lock_timeout` is deliberately below `statement_timeout`, and that ordering is the control.**
3c-1's `SELECT ... FOR UPDATE` makes the second of two racing requests *wait*, which is the
mechanism and is correct — but with the values reversed a blocked waiter would hit the statement
limit first and be logged as a **slow query**. "A query is too slow" and "a lock is held too long"
have different causes, different fixes and different people to call, and they would become
indistinguishable in the log precisely when the difference matters. The test asserts **55P03 and
not 57014**.

### Two things that cost real time

**`create_app()` rebuilds the hasher over any earlier monkeypatch.** The integration tests
substitute a blocking fake hasher; installed from a fixture — i.e. before the test body builds the
app — `configure_password_hashing` inside `create_app` throws it away. The symptom is every
request completing normally while the test waits for arrivals that never come, which describes a
dozen different bugs. Fixed by making installation an explicit `blocking_hasher.install(monkeypatch)`
call *after* the build, and by having `wait_for` check `security._hasher is self` and name that
specific cause when it is not. The ordering is now visible in the test rather than hidden in a
fixture.

**The shared `db_session` cannot serve a concurrency test.** Two simultaneous requests through one
`Session` fail with *"This session is provisioning a new connection; concurrent operations are not
permitted"* — SQLAlchemy correctly refusing, not a bug in the application. The first attempt
assumed an unknown-email login never touches the database; it does, because the
`SELECT ... FROM users` that *establishes* the address is unknown runs before the dummy verify.
Hence the `concurrent_api` fixture: each request gets its own connection, transaction and session,
each rolled back when the request ends. The isolation property is unchanged; what changed is that
it is per request rather than per test. `test_last_owner_concurrency.py` is deliberately **not**
moved onto it — a race between two transactions is invisible unless both really commit, so it has
to, whereas here the contention is between two in-process semaphore waiters and the database is
incidental.

### 422s and the rate limiter: decided keep (R12)

The 2c-2 report left this open as gap 5 and the task asked for a keep-or-change decision now that
the body ceiling exists. **Keep**, for three reasons; the third settles it.

The cost per request is now a known, small constant — that is what changed. Before the ceiling,
"an unmetered path" meant an unmetered path of *unbounded size*. Now it is one bounded JSON parse:
no hash, no query, no write, no audit row.

Moving the check into middleware would trade a proven control for an unproven one. It is the
arrangement 2c-2 rejected on the record: a dependency or a middleware makes the ordering invisible
at the call site and verifiable only by somebody who already knows FastAPI's internals. That
ordering being readable is what protects the *expensive* path.

And it would invert the control. A malformed body counted against the login bucket lets a caller
spend an allowance **without attempting a login** — and the per-IP bucket is shared by everyone
behind one NAT address, so an attacker sending junk could stop an office from signing in. A denial
of service built out of the rate limiter, delivered by requests that are not even well-formed.

What belongs there instead is an **edge** control, and it is named in the README as a deployment
requirement rather than left as a silence: a reverse proxy refuses before a Python process is
involved at all, which is the only place metering malformed traffic is genuinely cheap.

### Non-vacuity, run by hand and also encoded as tests

Each probe was applied to the real code, the suite run, and the probe reverted
(`git diff -- app tests` empty afterwards).

```
PROBE 1  body-limit middleware removed from create_app()
         -> 2 failed: test_a_fifty_megabyte_note_body_is_refused,
                      test_an_oversized_body_is_refused_before_authentication
         (the 11 unit tests still pass: they install the middleware themselves, which is the
          point of a unit test - their own non-vacuity is test_the_control_is_not_vacuous,
          which sends the same bodies to an app with no middleware and requires them SERVED)

PROBE 2  verify_password skips the slot when the hash is the dummy one
         (i.e. a cap applied only to the "real" verify)
         -> 3 failed, including test_the_unknown_email_path_is_capped_too

PROBE 3  lock_timeout removed from the connect options
         -> 3 failed; the lock test reports 57014 instead of 55P03 - cancelled as a slow
            STATEMENT rather than as a lock wait, which is the exact misdiagnosis the ordering
            exists to prevent. It did not hang: statement_timeout is the test-level guard.

PROBE 4  GET /notes loses the maximum on its `limit`
         -> test_every_list_endpoint_caps_its_page_size:
            'GET /api/v1/notes: `limit` has no declared maximum'
            and test_every_cap_is_the_one_the_service_configured: {'/api/v1/notes': None} != 50
```

Every one of those is also a test that runs on every CI run, which is the mechanism complaint
Phase 5 makes about this project's earlier non-vacuity checks: they were the right check performed
by the wrong mechanism, once, on an afternoon.

### What was not done

No migration (nothing schema-shaped changed), and `alembic check` confirms it on both databases.
No dependency added or changed, so `pip-audit` was not re-run by hand — CI runs it on every push,
every PR and weekly.

### Next

**Phase 4b** — security headers, the CORS and `TrustedHost` review, and
`app/scripts/deactivate_user.py` with the `UPDATE (is_active)` grant removed in the same migration
(decision D13). Not started.

---

## 2026-12-07 — Phase 3c-2: the platform administrator, and D2 moved from a schema to the database

Branch `phase-3c-2`, branched off `phase-3c-1` rather than `main` — see the note at the end about
PR #3. Seven commits. **Phase 3 closes with this.**

**What landed:** migration `0012`, `require_platform_admin`, `GET /api/v1/admin/audit-events`,
`app/services/admin_service.py`, `app/schemas/admin.py`, a per-administrator rate limit,
`app/scripts/platform_admin.py`, and three test modules.

### The probe ran first again, and it found the half of D2 I was not asked about

The task asked for column-level `UPDATE` on `users` excluding `is_platform_admin`. Before writing
the migration I measured the current state on the **test** database only, with every change made
and reversed by the schema owner and the grant map verified unchanged afterwards
(`RESTORED EXACTLY: True`).

```
as apiguard_app, with today's TABLE-level grants:
  UPDATE users SET is_platform_admin = true   -> ALLOWED (0 rows, but permitted)
  INSERT INTO users (id, email, password_hash, is_platform_admin)
         VALUES (gen_random_uuid(), 'probe@example.com', 'x', true)  -> ALLOWED

after REVOKE INSERT, UPDATE + GRANT INSERT (id, email, password_hash),
                              GRANT UPDATE (password_hash, is_active, updated_at):
  UPDATE users SET is_platform_admin = true   -> permission denied for table users
  INSERT ... is_platform_admin               -> permission denied for table users
  UPDATE users SET password_hash = 'x'        -> ALLOWED        (the positive control)
  UPDATE users SET is_active = false RETURNING is_platform_admin -> ALLOWED
```

Five things worth keeping:

1. **`INSERT` was the hole I was not asked to close.** Table-level `INSERT` let the role *create*
   a ready-made platform administrator. It fails today only incidentally — the `NOT NULL` on `id`
   when `id` is omitted — which is not a control, it is a coincidence of how the ORM writes. A
   migration that revoked only `UPDATE` would have left D2 half made and the test suite would have
   been perfectly green about it.
2. **The refusal message does not name the column.** `permission denied for table users`, not
   `... column is_platform_admin`. Good for us (no oracle) and worth knowing when reading a log.
3. **`RETURNING is_platform_admin` still works**, because `SELECT` stays table-level. That is
   hardening item H3's read half, still deferred, and it means this phase narrowed the blast
   radius of an injection with *write* access and not of a read-only one. Said plainly in the
   README rather than implied by the word "column-level".
4. **`updated_at` has to be in the `UPDATE` list.** `onupdate=func.now()` puts it in *every* ORM
   `UPDATE`, so a list derived from "which columns does the code assign?" is wrong. This is the
   kind of thing a column grant surfaces and a table grant hides, and it only showed up because
   the probe ran the real code path.
5. **`information_schema.table_privileges` does not report column grants.** A test that checked
   only that view would have reported this migration as having removed the privilege entirely.
   `column_privileges` is the view, and it also lists columns covered by a table-level grant — so
   the test has to subtract those or every column of every table looks individually granted.

### The one column in the list with no call site, and why it is still there

`UPDATE (is_active)` is granted and **no application code writes it.** No endpoint deactivates a
user; the column exists for an operator path that does not exist yet.

What writes it is **six rolled-back test arrangements**, as the runtime role, under the rule
recorded on 2026-12-02: a test's *setup* may not escalate to the schema owner. They cannot
escalate, because a second connection cannot see a row this test's transaction has not committed.
So the choice inside this phase was: grant a column the application does not need, or rewrite six
tests — including the headline byte-identical API2 tests — as committed modules.

I granted it and named it, in the migration's docstring, in the test's expectation map, in the
ROADMAP under 3c-2 and in the README's limitations. A grant wider than the code needs is exactly
the kind of thing that stops being noticed, and the way it stops being noticed is being correct
and undocumented. The follow-up is to give deactivation a real home — an operator script like the
promotion one (the grant moves to the owner, and those six arrangements move with it), or an
endpoint (the column gains a call site).

### 404 and not 403, and the reason is not "404 for authorisation failures"

This project's rule has never been that. A workspace **member** who lacks the role gets **403**,
because they already know the workspace exists and a 404 would be a lie that breaks clients. A
**non-member** gets 404, because the status would otherwise confirm a workspace id. A
non-administrator has no relationship with the admin surface at all, so it is the second case.

So: **404, `{"detail": "Not Found"}`**, byte-identical to the response for a path that does not
exist — compared body *and* headers against a real unrouted path under the same prefix, with
`X-Request-ID` pinned because that header is the one field designed to differ. The guard also runs
**before** query-parameter validation, so six malformed-filter variants are 404 too; a 422 there
would prove the route exists and the whole effect would be gone.

What it honestly buys: nothing against anybody reading this public repository, where the route is
in the source. What it does is deny a *prober* a signal — a scan cannot tell the admin surface
from a typo, and `/docs`, `/redoc` and `/openapi.json` are all off in production, so the route
list is not available either. A small, cheap property; the boundary is the guard, not the status.

### Why this one read is audited when no other read is

Ordinary reads are the traffic. Auditing them would grow an append-only table with no retention
policy (R6) in proportion to request volume, and bury the handful of events somebody looks for
during an incident. A caller reading their own data is not an event — it is the product working.

This read is a **cross-tenant disclosure of other people's data to somebody with no relationship
to it**, which is the definition of the thing an audit trail exists to record. A privileged-access
control nobody can review afterwards is half a control.

The row records the **query** and not the result: administrator, filters, `returned_count`. So a
reviewer can re-run it and see what that administrator saw, without copying a slice of the audit
log into the audit log — which would double the growth of the one table nobody can clean up, in
the name of recording it. A **refused** read writes nothing, because a row per refusal is a write
amplifier on an append-only table available to anybody with a token and a loop (the same shape
`rate_limited` is exempt for).

### The gates are ordered, and the ordering costs something

Admin check first (a declared dependency), freshness second (3c-1's `FreshnessGate`, called in the
handler body). A caller who is both unauthorised and stale gets the 404 with **no**
`WWW-Authenticate` header: asking somebody to re-enter their password and then refusing them
anyway trains them to type it on request, which is the behaviour every credential-phishing attack
needs.

The cost is a disclosure and it is pinned by a test so a later change of mind has to be
deliberate: a stale **administrator** gets 401, a stale non-administrator gets 404, so a thief
holding a live token learns whether the account they stole is a platform administrator.

### Two things I did not build, as decisions

- **No per-workspace audit-events endpoint**, which 3c's original scoping listed here. Returning
  audit rows to a *workspace* role needs its own decision about which event types and which
  metadata fields a member may see — a `member_removed` row names who removed whom, and a
  `note_visibility_changed` row is about a note the reader may not be allowed to see. "The
  cross-tenant page with a predicate added" is how that decision gets made by accident.
- **No metadata free-text search and no actor filter** on the admin endpoint. A `LIKE` over a
  JSONB column is an unindexed scan of an ever-growing table behind an authenticated endpoint; and
  an actor filter is one `WHERE` clause from being the most useful tool a hostile administrator
  could ask for — *everything this one person has ever done*. `workspace_id` plus a time window
  answers the investigative question without either.

### Found by running it

- **The test database's `audit_events` holds every row this suite has ever written**, and my first
  version of the cross-tenant module did not account for it. `assert len(events) == 2` (two
  workspaces created) **measured 20**, and a paged walk of three-row pages never terminated inside
  its 50-page bound. Both assertions were about the whole history of the database rather than
  about the test. Fixed by bracketing each arrangement with two instants read from the
  **database's** `clock_timestamp()` — not Python's `now()`, which in CI is a different container —
  and passing them as `since`/`until`. The general lesson: in a table nothing can delete from, a
  test that counts rows has to say *which* rows, and the only honest way to name them is the
  window it created them in.
- **A bug in my own script, found by the test written to prove its error path.** `_owner_engine`
  was called **outside** `main()`'s `try`, so a missing `MIGRATION_DATABASE_URL` raised
  `InsecureConfigurationError` as a traceback instead of returning exit 1 — against the module's
  own rule that a management command reports and does not raise, and a traceback is the output most
  likely to carry a connection string. Moved inside the `try`, with the reason in a comment.
- **Ruff `S608` fired on an assertion *message*.** The refusal test's failure message began
  `"UPDATE users SET ..."` as an f-string. The rule was right: the fix was to make every probe
  statement a **literal** in the parametrise data, not to add a `noqa`. A lint rule suppressed
  where it is inconvenient is a rule nobody can cite.
- **One pre-existing test was broken by the new grant, by design.**
  `test_me_never_exposes_the_hash_or_the_platform_admin_flag` set the flag on its own session,
  which is now `permission denied for table users` — the control working. It **moved** to the
  committed module with a pointer left in `test_login.py`: the same move the three deleted-subject
  tests made on 2026-12-02, and for the same rule, *escalate the setup step, not the test*.
- **A test of mine passed locally and failed in CI, and it was asserting a fact about the
  machine.** `test_a_missing_migration_url_is_refused_by_name` substituted a `Settings` built by
  `make_settings()`, whose `_env_file=None` disables the **file** and not the **environment**.
  Here `MIGRATION_DATABASE_URL` lives in `.env`, so it was absent and the test measured what it
  claimed; in CI it is an exported environment variable, so pydantic-settings picked it up, the
  engine built, and the command got as far as `FAILED (no account with that email address: ...)`.
  Fixed by passing `migration_database_url=None` **explicitly** - an init keyword beats both
  sources - plus a setup assertion that it really is `None`. A test about a missing variable
  should name the missing variable in its own code rather than hope for its absence. Reproduced
  locally by exporting the variable before running the module, which is the only honest way to
  confirm a CI-only failure is understood:
  `MIGRATION_DATABASE_URL=... pytest tests/integration/test_platform_admin_script.py` ->
  `13 passed`.
- **`test_no_generated_table_claims_a_platform_admin_bypass` was over-broad**, and a correction
  rather than a weakening (D12). It scanned every table row in the **whole** security document for
  the word "platform", so the new §10 table *describing* the four controls on the admin surface
  failed it — as would any future table that merely mentions the flag. The test was wrong about
  its own subject: its docstring says "a permission table", and the permission tables are the two
  **generated** regions. Scope narrowed to those, with the correction in the docstring. The
  stronger claim — that `app/core/permissions.py` contains no such branch — is a different test
  and is untouched.

### Non-vacuity, run and restored

```
admin dependency replaced with CurrentCaller:
  9 failed, 28 passed
  (6 in test_admin_surface.py incl. the inventory and its own non-vacuity test,
   3 in test_admin_audit_events.py)
restored -> 37 passed

GRANT UPDATE ON users TO apiguard_app (table level, test DB only):
  6 failed, 24 passed
  (both grant-map equality tests + all four column refusals)
restored -> 30 passed
```

### A note on PR #3

The task opened with "PR #3 is merged". It is **open**: `gh pr view 3` reports `state: OPEN`,
`mergedAt: null`, `mergeStateStatus: CLEAN`, all three checks `SUCCESS`. So `phase-3c-2` is
branched off `phase-3c-1` and its PR is stacked on that branch rather than on `main` — a PR based
on `main` would have shown 3c-1's diff as part of this phase's, which makes the one thing a
reviewer needs (what changed *here*) unreadable. Recorded rather than silently worked around.

---

## 2026-12-07 — Phase 3c-1: the destructive actions, and the invariant that had to be re-stated

Branch `phase-3c-1`. Ten commits, two of them the chores the 3b report had flagged for the owner
(`058d70d` the cursor codec, `53dfba1` the licence field), then eight for the phase itself.

**What landed:** `PATCH /api/v1/workspaces/{id}/members/{user_id}`,
`DELETE /api/v1/workspaces/{id}/members/{user_id}`, `DELETE /api/v1/workspaces/{id}`, migration
`0011`, a third policy table, a declared freshness policy, and the at-least-one-owner invariant
held under real concurrency.

### The privilege probe ran first, and it falsified one of my expectations

Before deciding how to lock, I measured what locking costs in privileges. Read-only, on the
**test** database, every transaction rolled back; the grants under test were granted and revoked
by the schema owner and the grant map was verified unchanged before and after.

Two findings:

```
FOR UPDATE on workspace_memberships as apiguard_app (SELECT + INSERT):
  permission denied for table workspace_memberships
  ... same for FOR SHARE and FOR KEY SHARE
with DELETE granted (SELECT + INSERT + DELETE), no UPDATE:
  permission denied for table workspace_memberships
with UPDATE granted:
  OK - two rows locked

FOR UPDATE on workspaces as apiguard_app (SELECT + INSERT + DELETE):
  permission denied for table workspaces

DELETE FROM workspaces with DELETE on workspaces ONLY (no privilege on notes at all):
  succeeded; after the cascade: memberships=0, notes=0, audit_rows=1
```

1. **`SELECT … FOR UPDATE` requires the `UPDATE` privilege specifically.** I had expected `DELETE`
   to satisfy it — a lock taken in order to delete a row seemed like it should — and it does not.
   Worth knowing because it means a lock is not a read as far as the grant map is concerned.
2. **`ON DELETE CASCADE` needs no privilege on the child table.** PostgreSQL runs referential
   actions as internal triggers that do not re-check the caller's rights. So `DELETE ON workspaces`
   is, in effect, the right to destroy every membership and every note in a tenant, while the role
   holds no `DELETE` on `notes` at all. Anybody auditing this role's grants would otherwise
   conclude notes are safe from it.

Both findings are recorded in migration `0011`'s docstring and in
`tests/integration/test_database_privileges.py`, where the expected grant map changed:

```python
"workspaces": {"SELECT", "INSERT", "DELETE"},
"workspace_memberships": {"SELECT", "INSERT", "UPDATE", "DELETE"},
```

**That widening retracts a claim this project used to make.** 3a's README, mapping and
`SECURITY_ARCHITECTURE.md` §6 all said a fully compromised application process cannot promote
anybody, evict anybody or delete a tenant, *because the credential it holds is not permitted to*.
It holds both privileges now, because the endpoints cannot work without them, so the sentence is
gone from all three documents and what replaced it says what the role still cannot do. That is the
honest shape of a defence-in-depth claim: it was true, a feature needed the privilege, and the
layer is gone rather than quietly still being cited.

### CORRECTION — the invariant Phase 3a wrote down was the wrong invariant

3a's roadmap DoD, its `ASSIGNABLE_ROLES` comment, `SECURITY_ARCHITECTURE.md` §7 and
`OWASP_MAPPING.md` all said: **"exactly one owner per workspace"**, with "an owner can't be
demoted or removed except via transfer".

**What is true:** the enforceable invariant is **at least one owner**. "Exactly one" cannot be
enforced without making ownership untransferable. There is no transfer endpoint by design — the
flow is *promote a successor, then step down or leave* — so every handover spends a window with
**two** owners. A constraint forbidding that window would forbid the handover. And "can't be
demoted or removed except via transfer" is the same mistake from the other end: an owner may be
demoted or removed freely, as long as they are not the last one.

**Why it changed:** nothing new was learned about the threat. 3a wrote the invariant down from the
outside, before there was an endpoint that could violate it, and the moment the endpoints existed
the first question was "what request must this refuse?" — at which point "exactly one" refuses the
second request of every transfer.

Per **D12** the old wording is struck through where it appears in the roadmap rather than edited
away, and the mapping row records both the old claim and the replacement.

### Three tables, because two is the wrong number for this question

3a's matrix is keyed *(role, action)*, and that remains the right control for "may this caller call
this endpoint at all". It is not sufficient here: a role change also depends on **whose** membership
is acted on and **which** role is granted. So:

| Table | Keyed on | Answers |
|---|---|---|
| `PERMISSIONS` | (role, action) | may this role do this kind of thing |
| `MANAGEABLE_ROLES` | (actor role, target's current role) | whose membership may this role act on |
| `ASSIGNABLE_ROLES` | (actor role, role granted) | which role may this role hand out |

Checks 3 and 4 are both needed and **neither implies the other**:

- an admin demoting a peer admin passes the assignment check (`admin` may grant `member`) and must
  fail the management check;
- an admin promoting a member to admin passes the management check (`admin` may act on a `member`)
  and must fail the assignment check.

A single combined check would have to get both right at once, and the version somebody writes in a
hurry is `if target_role == Role.OWNER: raise` — which stops the takeover and lets one admin
quietly demote every other admin and be the only administrator left. The `(admin, admin)` cell is
the one to look at twice.

The cost is named: an admin cannot demote **themselves** either, because they are an admin. An
admin who wants out leaves (`MEMBER_LEAVE` is its own action, which is also why routing a
departure through `MANAGEABLE_ROLES` would have trapped every admin in every workspace) or asks an
owner.

### The invariant needs the database, and a Python check cannot be fixed into working

Two owners, Alice and Bob. Alice demotes Bob and Bob demotes Alice at the same instant. Each
request selects the owners, sees two, concludes "there will still be one left", and writes. Both
commit. Zero owners — a workspace nobody can administer and nobody can delete — and no single
request did anything wrong.

Under READ COMMITTED each transaction's pre-check runs against a snapshot taken before the other's
uncommitted write exists. **The pre-check cannot see the conflict it exists to prevent.** More
checks, earlier checks, a re-check after the write: all read the same invisible row.

Three mechanisms were considered:

| Candidate | Verdict |
|---|---|
| `SELECT … FOR UPDATE` on the owner membership rows | **Chosen.** Needs `UPDATE ON workspace_memberships`, which the role change needs anyway — the lock costs no extra privilege |
| Locking the `workspaces` row | Rejected. Needs `UPDATE ON workspaces`: a privilege with no endpoint behind it, on the table whose `name` is what `confirm_name` compares against. A role that can rename a workspace can defeat the deletion confirmation |
| A `CONSTRAINT TRIGGER` counting owners | Rejected. It runs inside the writing transaction, against that transaction's snapshot, so both racing demotions still see one remaining owner and both pass. The same blindness, moved into the database and harder to read |

Only the **owner** rows are locked, and only when the target is an owner: a lock taken on an
operation that cannot break the invariant is contention bought for nothing. One conservative false
409 is accepted as the cost.

`tests/integration/test_last_owner_concurrency.py`, `writes_committed`, barrier-synchronised:

```
tests/integration/test_last_owner_concurrency.py::test_the_arrangement_really_has_two_owners PASSED
tests/integration/test_last_owner_concurrency.py::test_two_owners_demoting_each_other_leave_exactly_one_owner PASSED
tests/integration/test_last_owner_concurrency.py::test_two_owners_removing_each_other_also_leave_one PASSED
tests/integration/test_last_owner_concurrency.py::test_a_demotion_and_a_removal_racing_still_leave_one_owner PASSED
tests/integration/test_last_owner_concurrency.py::test_a_demotion_and_the_targets_own_departure_may_both_succeed PASSED
tests/integration/test_last_owner_concurrency.py::test_the_second_transaction_blocks_on_the_lock_until_the_first_commits PASSED
tests/integration/test_last_owner_concurrency.py::test_the_lock_does_not_serialise_unrelated_workspaces PASSED
============================== 7 passed in 8.20s ==============================
```

The mutual demotion runs **20 times inside one test**, on a freshly built workspace each time. A
race asserted once tells you about one scheduling. The hand-sequenced test is the one that proves
the **blocking** path rather than a lucky ordering: A holds the lock, B is asserted to still see
two owners with a plain `SELECT` (the time-of-check half, made visible), B's `FOR UPDATE` hits a
750 ms `lock_timeout` instead of answering, and after A commits B re-reads and finds one owner.

### Two things the suite found that reasoning had not

**1. A 500 on a plausible request.** Racing "Alice demotes Bob" against "Bob leaves" left the
loser flushing an `UPDATE` that matched zero rows:

```
AssertionError: run 1: ['succeeded', "unexpected StaleDataError: UPDATE statement on table
'workspace_memberships' expected to update 1 row(s); 0 were matched."]
```

Over HTTP that is an unhandled exception — a 500, a stack trace in the logs, and a response that
tells the caller nothing true. The owner lock does not close this window and should not, because it
is only taken when the *target* is an owner. Both write paths now convert `StaleDataError` to
`MemberNotFoundError`: the 404 the caller would have got a millisecond later, identical to every
other "no such membership". Deliberately **not** a retry — re-applying a role to a membership
somebody else has since recreated is worse than an honest 404.

**2. One of my expectations was wrong, not the code.** I asserted that "Alice demotes Bob" racing
"Bob removes himself" must produce one refusal. It produced two successes, and the code was right:
the invariant is *at least one owner*, not *no two concurrent requests may touch one membership*.
Refusing one of those would be a serialisation rule wearing the invariant's name, and it would turn
"I'm demoting you" plus "I'm leaving anyway" into an error somebody has to retry. The test now
asserts only what the phase promised — an owner remains — and its docstring says it was written
with the wrong expectation.

### The freshness line, and the justification for where it sits

Reuses 2c-4's `require_fresh_authentication`, as the phase-wide DoD required — but **not** as a
route dependency, which is what the DoD's wording would have meant literally. The decision depends
on which roles the request touches, and a route cannot know that because routes do not read the
membership tables. So the gate is wrapped as a callable (`FreshnessGate`) and invoked by the
service **after** authorization. One mechanism, one `auth_time`, two call shapes.

| Action | Fresh password required | Why |
|---|---|---|
| `DELETE /workspaces/{id}` | **Yes**, unconditionally | irreversible, and takes every note with it |
| any change granting or revoking `owner` | **Yes** | `owner` can delete the workspace and grant itself to anybody |
| removing an owner, or leaving as one | **Yes** | the third way to take `owner` away |
| member ↔ admin changes | No | undone with one more request by an owner who still holds the workspace |
| removing a plain member | No | reversible, and the member's content is untouched (R10) |
| a non-owner leaving | No | affects nobody but them |

**The cost, stated plainly and asserted as a test:** a thief with a live token can evict every
plain member and demote every admin without ever proving they know the password. That is accepted.
Gating every removal would spend a password prompt on routine administration to protect something
recoverable, and a prompt people see routinely is a prompt they answer routinely.

Two orderings matter as much as the policy:

- **403 before the 401 challenge.** A stale admin attempting to demote an owner fails both checks
  and is told the authorization one. Asking somebody to re-enter their password and then refusing
  them anyway trains them to type it on request, which is what every credential-phishing attack
  needs. It costs nothing to get right: freshness bounds what a token *thief* may do, and a thief
  who fails authorization has already been stopped.
- **403 before the 409.** An admin aiming at the last owner gets 403. A 409 would disclose that
  the workspace has exactly one owner — a fact about its governance that an admin is not otherwise
  told, and that a takeover wants first.

### `confirm_name`, and what it is not

`DELETE /workspaces/{id}` requires `{"confirm_name": "<the workspace's exact name>"}`.

**What it does:** a `DELETE` with an empty body is one request away from being sent by a mis-wired
client, a double-clicked button, a retried script or a forged cross-origin request, and the result
is unrecoverable. Typing the name of the thing makes the request impossible to send *by accident*
while leaving it entirely possible to send on purpose. OWASP **API6**.

**What it is not:** authentication, authorization, or a secret. Every member knows the name. It
stops a mistake, not an attacker — and treating it as a second factor is the misreading worth
guarding against, which is why there are tests proving a non-owner sending the **correct** name
still gets 403 and a stranger sending it still gets 404.

**409, not 422**, on a mismatch: the body was well-formed and was processed, and what failed was a
comparison against the resource's current state. A missing, blank or wrong-typed field is a shape
error and really is 422. The refusal echoes neither the real name (that would hand over the
confirmation) nor the submitted one (reflecting input into an error body is how a stored-XSS lands
in whatever renders it). Whitespace is trimmed; case is **not** folded, because case folding is
where "delete the workspace called Production" starts matching "production".

### The removed-member decisions

**Access ends immediately, and nothing is revoked to make that true.** Every workspace-scoped
request resolves the membership row on the way in, so the row's absence *is* the revocation — no
cache, no role in the token, nothing to expire. Their token still passes `GET /users/me`, which is
correct: eviction from one workspace is not a logout from the product. The test is what would fail
if membership were ever cached or copied into the access token, which is the natural performance
fix and would silently turn removal into "access ends within fifteen minutes".

**Their notes are kept — accepted risk R10.** Two reasons, and the second settles it:

1. removal is reversible and content destruction is not;
2. if a removal deleted the member's notes, **evicting somebody would be a way to destroy the
   team's shared material**, available to any admin in one request that reads as routine
   administration in every log.

The cost is real: while the member is out, their *private* notes are readable by **nobody** — not
the author (no membership → 404), not the owner or an admin (no role may read another member's
private note). The rows exist, are counted, are backed up, and are reachable by no API caller.
Handing them to the owner instead was considered and refused: a rule that unlocks a note "once its
author leaves" means every private note is one removal away from being readable by whoever can
issue the removal.

### `test_every_audit_workspace_id_refers_to_a_real_workspace` was structurally wrong from here on

This test scanned the **whole** `audit_events` table for a `workspace_id` with no matching
workspace, and its docstring reasoned: *"Inside this test's transaction no workspace has been
deleted, so every row must resolve."*

That was true only while nothing in the system *could* delete a committed workspace. From this
phase an orphaned `workspace_id` is the **designed** outcome of an ordinary authorised action — it
is the entire point of `audit_events.workspace_id` having no foreign key — so the whole-table
version would go red for every real deletion and every `writes_committed` test that performs one.

It went red first for a different reason, which is worth recording as the debris it was: my second
privilege probe inserted one audit row carrying the probe workspace's id and then deleted that
workspace, leaving exactly one orphan row in the test database (`57ceb690-…` → workspace
`148bc56e-…`, 2026-12-07 03:35). The table is append-only and the row cannot be removed without
the schema owner disabling the trigger, so **no destructive recovery was attempted** — not
deleting the row, not recreating the database, not `docker compose down -v`. The right fix was the
one the finding pointed at anyway: the test is now scoped to the rows its own fixture's actors
wrote, with a guard that fails if there are none, the correction visible in its docstring, and the
opposite property (an audit row *surviving* the workspace it names) asserted by a new test.

### Non-vacuity — four probes, each weakened, run, and restored

| Probe | Result |
|---|---|
| `.with_for_update()` removed from `_lock_owner_memberships` | **3 race tests fail**, each in its **first** run: `AssertionError: run 1: ['succeeded', 'succeeded']` |
| the freshness gate neutered (policy still says yes, nothing invokes it) | **6 tests fail**, all five "stale caller cannot …" plus the not-logged-out test |
| `ASSIGNABLE_ROLES[admin]` widened to include `owner` | **4 unit** (incl. the property test and both generated-document tests) **+ 1 integration** (`[admin-member-owner]`) |
| `MANAGEABLE_ROLES[admin]` widened to every role | **5 unit + 3 integration** (`[admin-owner]`, `[admin-admin]`, and the 403-before-409 test) |

One honest note on the first probe: `test_the_second_transaction_blocks_on_the_lock_until_the_first_commits`
still passes with the lock removed, because it issues the locking `SELECT` itself as raw SQL. It
tests the *mechanism*, not the service's use of it, and the three race tests are what cover the
latter. Worth saying rather than counting it as four.

### Real output

```
.venv\Scripts\ruff.exe check .
All checks passed!

.venv\Scripts\python.exe -m pytest -q --no-header
914 passed in 439.41s (0:07:19)

.venv\Scripts\alembic.exe upgrade head ; .venv\Scripts\alembic.exe check
No new upgrade operations detected.

.venv\Scripts\alembic.exe -x db=test upgrade head ; .venv\Scripts\alembic.exe -x db=test check
No new upgrade operations detected.
```

`pip-audit` was **not** re-run this session and did not need to be: no dependency was added,
removed or re-pinned, and neither lock file changed. CI runs it on every push and pull request and
weekly on a schedule.

### What was NOT checked

- **No mutation testing.** The four probes above each prove one control at a time, by hand. Phase 5.
- **No load or concurrency testing beyond two contending transactions.** Two threads is not
  contention at scale, and measuring that is the thing this project refuses to build. What the
  concurrency suite proves is a *correctness* property under contention, not behaviour under load.
- **The lock's behaviour with many simultaneous owners is untested.** Every race here is two
  transactions. Three owners demoting in a ring is a different interleaving and is not exercised.
- **No deadlock testing.** The lock order is "owner rows of one workspace, in scan order", which is
  consistent, and nothing in these paths takes a second lock afterwards — but that is an argument,
  not a test.
- **`StaleDataError → 404` is proved at the service level, not over HTTP.** Forcing that
  interleaving through the test client would need two real connections inside one request, which
  the test client does not offer.
- **Nothing was tested against a multi-worker deployment.** The MVP runs one uvicorn worker (R4).
- **No external host was contacted at any point.** Every test ran against `127.0.0.1`.

### Next task

**Phase 3c-2 — the platform-admin surface.** `/api/v1/admin/*` behind a dedicated
`require_platform_admin` dependency that checks only `is_platform_admin` and never a workspace
role, the local promotion script that sets the flag and writes an audit event (D2), and the
workspace audit-events endpoint. The inventory test must then assert that every `/admin/*` route
carries the dependency, and a platform admin with no membership must still get 404 on another
workspace's notes.

---

## 2026-12-04 — README made accurate, the private-note decision recorded, MIT licence

Docs only, no code changed, on branch `phase-3b` **before PR #2 is merged**. Three commits:
`21e704f` (licence), `4ab8108` (threat model), `b01da7b` (README + CLAUDE.md).

### The README was the project's most-read inaccuracy

It had drifted in four places, and every one of them was something a reader would have believed:

- **"Phase 3 (authorization) is next"** and `3 | ... | ⚪ next`, while 3a was merged and 3b was in
  review. "Not built yet: workspaces, notes, anything multi-tenant" described a repository that
  had both, with 10 endpoints serving them.
- **Setup step 5 told the reader to re-run `02-create-roles.sh` after every migration**, which
  decision **D10** deleted two days earlier - table grants moved into the migrations. Following
  the README would not have broken anything (the script is idempotent and now makes no table
  grants), which is the quieter failure: the step does nothing, so nobody finds out it is wrong.
- **"417 tests (180 unit, 237 integration)"** - the real number was 693 - and **"Nine tests are
  marked `db_owner` ... six because ..., three because ..."**, which described the arrangement
  deleted on 2026-12-02 when the three deleted-subject tests were rebuilt as `writes_committed`.
  There are **seven**, and one acceptable reason.
- **`docs/SECURITY_ARCHITECTURE.md` was not linked at all**, in either the design section or the
  docs list, although Phase 3a generates half of it from the code.

Both counts are now **gone rather than corrected**, and that is the rule added to `CLAUDE.md`
(*"README is updated in every phase PR"*, with *"never put a test count or any other number that
drifts in README.md"*): the badge is the live answer, and a number copied into prose is wrong on
the next commit without anything going red. The phase table, the endpoint list, the setup steps,
the limitations and the links are now the per-PR checklist.

### What was added

- **"What this project demonstrates"** at the top - five claims, each naming the test file or the
  document that proves it, because a claim a recruiter cannot click is a claim.
- **A Mermaid architecture diagram** (client → routes → services → policy → scoped `select()` →
  PostgreSQL as `apiguard_app`, with alembic as `apiguard_owner` and CI gating merges). The one
  idea it has to carry is that the authorization is **the predicate in the query**, not a check
  after the fetch, so that is the labelled edge. Verified to render on GitHub by opening the file
  on the branch, not assumed - Mermaid fails as an error box, not as a missing picture.
- **"How this was built"**: the design and the security decisions are the owner's, the
  implementation was done with a coding agent, every phase goes through a PR, CI and this log.
  Stated plainly, because a reader who finds that out elsewhere will discount everything else.
- **An MIT `LICENSE`** (2026, Erbolbek). A public repository with no licence file is "all rights
  reserved" by default: readable, but with no permission to use or adapt anything.
- **Eight repository topics** via `gh repo edit`: `fastapi`, `python`, `owasp`, `api-security`,
  `postgresql`, `jwt`, `security-testing`, `sqlalchemy`.

### The private-note decision, recorded where decisions live

The owner's answer (2026-12-04) to the question Phase 3b left open: **no owner access path to a
member's private note, and no consent path either.** T1.6 already held the threat and
`SECURITY_ARCHITECTURE.md` §2.3 the policy; what was missing was the standing decision, now in
`THREAT_MODEL.md` at the end of section 8. The argument that was not written down before is the
third one: a consent flow needs a request object, a notification channel this project does not
have, an expiry, its own audit trail and a revocation story - and under organisational pressure
"please approve my access request" is not consent. The cost is stated as a cost: a deployment with
a duty to inspect its workspaces **cannot meet it with this design**.

### Verification (real output)

Local, before pushing:

```
$ .venv\Scripts\python.exe -m pytest -m "not integration" -q
280 passed, 413 deselected in 12.02s
```

Every relative link and anchor in the README was resolved against the files on disk (32 links,
0 problems) - an anchor like `#23-notes-the-object-level-policy-phase-3b` is exactly the kind of
thing that rots silently.

CI on PR #2 after the push, run `47268956374`, **all three checks green**:

```
test (py3.13 + postgres 18)     pass    2m16s
audit (pip-audit, both locks)   pass    31s
secrets (gitleaks, full history) pass   11s
```

From the test job's log:

```
ruff check .
All checks passed!
...
693 passed in 96.93s (0:01:36)
```

**Not run this session:** the integration suite locally (Docker Desktop was not running; CI ran
it on Linux against PostgreSQL 18), and `pip-audit` by hand - no dependency changed, and CI's
`audit` job ran it on both locks.

**Not done:** `pyproject.toml` still has no `license` field, and GitHub still reports the
repository as unlicensed, because it reads `LICENSE` from the **default branch** - both resolve
when PR #2 merges. PR #2 is **not merged**; that is the owner's call.

**Next:** Phase 3c - member removal, role changes, ownership transfer, workspace deletion, and the
first use of the 2c-4 freshness gate outside security-events. Its first chore is the owner's
decision: extract the keyset cursor codec into `app/core/pagination.py` (rule of three).

---

## 2026-12-03 — Phase 3b: notes and object-level authorization (BOLA)

Branch `phase-3b`, opened as a pull request and **not merged**. **693 tests pass** (517 before
this phase, 176 added). Real output at the foot of this entry.

Also in this session, before any of it: **branch protection on `main` is active and proved**, and
the owner's two decisions are recorded as **D8** (resolved) and **D12** (visible log corrections).

### Step 0 — branch protection, proved rather than assumed

The repository went public and PR #1 was merged (`eb9c10d`), so D8's deferral expired. Protection
was applied and then *tested*, because a setting that has not refused anything is a setting
nobody has checked:

```
$ git commit --allow-empty -m "test: prove branch protection rejects a direct push to main"
$ git push origin main
remote: error: GH006: Protected branch update failed for refs/heads/main.
remote:
remote: - 3 of 3 required status checks are expected.
 ! [remote rejected] main -> main (protected branch hook declined)
```

Settings: the three CI checks required, `strict` (a branch must be up to date before merge),
force-push and deletion blocked, **`enforce_admins: true`**, and **PR reviews deliberately not
required**.

Two of those are worth the words. **`enforce_admins`** is the difference between protection and
advice: without it the owner bypasses every rule, and the push above would have *succeeded* -
the proof would have "passed" by proving nothing. **Reviews are not required** because the owner
is the only human and GitHub will not let an author approve their own pull request, so requiring
one review would make `main` unmergeable. The cost is named: nothing but CI reviews a change, so
the checks *are* the review, and weakening them weakens everything.

### The phase in one idea: fetch-and-authorize, not fetch-then-check

Phase 3a's risk was **API5** - a missing role check on the eleventh endpoint. Phase 3b's is
**API1**, and the omission is *smaller*, which is why it is worse. The natural way to write a note
endpoint is two steps:

```python
note = db.get(Note, note_id)          # step 1: load the object
if note.owner_user_id != user.id:     # step 2: check whose it is
    raise Forbidden
```

That code is correct. It is also the most common source of real BOLA findings, for three
structural reasons:

1. **Step 2 is optional and step 1 is not.** Step 1 is required for the endpoint to do anything,
   so it is never forgotten. Step 2 does not affect the happy path - delete it and every test
   written from the user's point of view still passes, the feature still works, and the endpoint
   now serves every note in the database. A control whose absence is invisible in testing is a
   control that will eventually be absent.
2. **It has to be repeated once per handler.** Four endpoints, four copies; API1 is a bug of
   omission, and the fourth copy is the one that ships without it.
3. **The intermediate value is the vulnerability.** After step 1 the handler is *holding* another
   tenant's row. A log line, an early return, an exception renderer, a refactor that moves the
   check into a branch - each is a way to leak it. The object does not need to be returned to
   leak; being loaded is enough.

So `visible_notes_statement` carries **both** predicates - the membership join and the visibility
test - and every read in the module starts from it. There is no `db.get(Note, ...)` anywhere in
the codebase and no function that loads a note without the predicates, *not even "for internal
use"*, because the existence of such a function is what a future handler would call.

The consequence: a missing check cannot be a bug here, because there is no step at which the check
is a separate statement that could be removed. Removing a predicate changes the **query** - one
line, in one function, used by four endpoints - and thirteen or eleven tests fail at once.

### The decision most likely to be argued with: owners cannot read private notes

A `private` note is readable by its author and **nobody else** - not the workspace's owner, not
its admins. The case *for* an administrative exception is real (it is their workspace, they may
be accountable for its contents, and every corporate tool works that way), and it was rejected
for three reasons that compound:

1. **A privacy control with an administrative exception is not a privacy control.** If the product
   offers "private", a user reads that as "nobody else sees this". If an owner can read it, the
   honest label is "private from your colleagues" - and users would behave differently if they
   knew. Promising confidentiality and quietly excepting the most powerful account is the worst of
   both: the data is exposed *and* the user has been told it is not.
2. **It would make workspace ownership a data-exfiltration path.** Roles are grantable - an owner
   may grant `owner` - so "owners may read private notes" means *the way to read somebody's
   private notes is to become an owner*, which the current owner can arrange with one
   `member_added` event. The blast radius of a compromised owner account grows from "the shared
   content of this workspace" to "everything anybody ever wrote in it", retroactively.
3. **The alternative exists and is visible.** A user who wants their note moderatable sets
   `visibility=workspace`. That is an explicit act, it is audited, and it leaves the decision with
   the person whose content it is.

**The cost, stated and not minimised:** a workspace owner cannot moderate, review or export
content they are nominally responsible for while it is private, and **cannot discover that it
exists** - the scoped query makes it a 404, so it is invisible rather than forbidden. An
organisation with a legal duty to inspect everything in its workspaces cannot meet it with this
design. The right answer for such a deployment is not a back door in the policy table; it is a
declared, audited, consent-visible access path, which would be a feature with its own threat
model.

**Editing is author-only at both visibilities**, which is the asymmetry with deletion. An admin who
could edit a colleague's note could alter what that person is recorded as having written, under
their name, with only `updated_at` to suggest it happened. That is attribution forgery, not
moderation - and the moderation need ("something must be done about this note") is served by
deletion, which removes content without rewriting authorship.

### Why the policy is a table keyed on (action, visibility)

Three actions x two visibilities is **six** decisions. Written as conditionals they would sit in
three service functions, each reading plausibly on its own, with nothing listing them. The
specific bug that produces is worth naming because it looks finished:

```python
if is_author or role in (Role.OWNER, Role.ADMIN):   # moderation branch
    delete(note)
```

That grants a workspace owner the right to delete a **private** note, because the branch tests the
*role* without re-testing the *visibility*. One missing conjunct. Here it is not expressible:
`(DELETE, PRIVATE)` and `(DELETE, WORKSPACE)` are two different keys with two different answers,
so the visibility cannot be forgotten - it is **half of the lookup**.

### 404 covers three cases, and the third is the interesting one

Not visible → **404**, byte-identical for: no such note, a note in another tenant, and **a private
note belonging to a colleague in the caller's own workspace**. A 403 on the third would confirm
the note exists, letting a workspace owner walk the id space and learn how many private notes a
colleague keeps and when they were written, without reading one.

Visible but not permitted → **403**. A workspace note the caller may read but not edit is already
in their list, so 403 discloses nothing new and tells a correct client not to retry; a 404 there
would be a lie about an object they can see.

### Audit: two of four note operations, and the exemptions are arguments

| Operation | Audited? | Why |
|---|---|---|
| `DELETE` | yes - `note_deleted` | destructive, irreversible, and the **only** operation in the API where a user acts on somebody else's object |
| `PATCH` changing visibility | yes - `note_visibility_changed` | changes **who can see the content**; rare; a disclosure event |
| `PATCH` changing text | no | the highest-volume operation there is; an author-only edit changes who can see nothing, and `updated_at` records that it happened |
| `POST` | no | the note row **is** the record, more durably than a copy of it would be |

`note_deleted` carries `author_user_id`, `by_moderator` and **the visibility at the moment of
deletion**. The last is the one that makes the decision checkable: the policy permits a moderator
delete only for a workspace-visible note, and the note is gone afterwards, so without it a
`by_moderator=True` row would be indistinguishable from the one case the policy forbids. Title and
content are **not** recorded - they are the user's text, the deletion is very likely a request to
be rid of them, and this table has no deletion path at all (R6), so copying content in would turn
"delete my note" into "move my note somewhere it can never be deleted".

### Two inventories, both equalities

**Audit coverage** (promised by the phase-wide DoD since Phase 3): every state-changing operation
from `app.openapi()` must be either audited or exempt. It is **behavioural** - each audited route
is really invoked and the row really counted - because a declarative check ("the service calls
`record_event`") would be satisfied by a call that was unreachable, inside a branch, or rolled
back. The two exemptions are themselves tested: a reason must be over 80 characters and must name
`audit_service`, because `"n/a"` is how an exemption list becomes a way to opt out of the control
it exists to enforce.

**BOLA coverage:** every operation with an object id in its path must appear in the cross-tenant
matrix - and the tests it names are **verified to exist**, so the mapping cannot rot into a list of
tests somebody renamed. Both are compared as equalities, so a stale entry fails as loudly as a
missing one.

### Non-vacuity, four probes

Each weakened, run against the **full** suite, restored with `git checkout --` before the next.

| Weakening | Result |
|---|---|
| The visibility predicate removed from `visible_notes_statement` | **13 failed**, 680 passed |
| The membership predicate removed from `visible_notes_statement` | **11 failed**, 682 passed |
| `(DELETE, PRIVATE)` widened to workspace owner and admin | **7 failed**, 686 passed |
| An unaudited state-changing route added | **2 failed**, 169 passed* |

\* the fourth was run against the two integration modules that hold every inventory test (169
tests) rather than the whole suite, because an added route can only affect the three inventories
and they all live there. Stated so the number is not mistaken for a full-suite count.

**Two things the probes taught that the design did not predict:**

1. **The membership predicate does two jobs, and only one is obvious.** Removing it was expected
   to leak across tenants. It also made the caller's **role arbitrary**: the join becomes
   one-to-many over the workspace's memberships, so `.first()` returns *somebody's* role -
   possibly the owner's - and the failure list included
   `test_deleting_a_note_as_every_identity[workspace-a_other_member]`, a plain member who was
   suddenly able to delete a shared note. A predicate that selects the right row is also what
   makes the role the *caller's*.
2. **Widening a policy cell is masked by the scoped query.** Probe 3 failed 7 unit and document
   tests and **zero integration tests**, because the query refuses a private note before the
   policy is consulted. That is defence in depth working exactly as intended, and it is an honest
   limit on what the HTTP matrix can prove: the unit property tests are the control for the
   policy table, which is why `NOTE_PERMISSIONS` has three property tests and not only
   cell-by-cell equality.

### Found by running it rather than reading it

- **Alembic applies the naming convention to `drop_constraint` too.** The `audit_events` CHECK has
  to be dropped by its **bare** name (`event_type_allowed`), not the name `\d audit_events` shows,
  or the migration fails with
  `constraint "ck_audit_events_ck_audit_events_event_type_allowed" does not exist`. 3a hit this
  and the comment did not survive into the obvious place, so 0010 now carries the reasoning.
- **The route-isolation test failed on its own module docstring**, which explains at length that
  `db.get(Note, ...)` does not appear in the file. Rebuilt as an **AST check** - the session is
  asserted to have no attribute access at all, no ORM name is referenced, nothing is imported from
  `app.models`. A substring scan cannot tell code from prose, and would force the documentation to
  avoid naming the thing it documents. It is also *stronger*: three checks that fail at three
  different moments (adding the import, using it, reaching for the session without either).
- **The byte-identity test failed at index 41** of the body - the error envelope contains a
  per-request `request_id`. Fixed by pinning `X-Request-ID` across both requests, which is
  stronger than excluding the field from the comparison: it proves the bodies are *identical*
  rather than identical-apart-from-the-bits-we-chose-not-to-look-at.
- **The doc-table parser blanked every visibility.** It stripped the word "workspace" from labels
  to turn `workspace `admin`` into `admin` - and `workspace` is also one of the two *visibility
  values*, so all six rows collapsed onto three keys and the table appeared to disagree with the
  code. Two label functions now, with a comment saying why they are not interchangeable.
- **Adding two `Action` members produced 16 failing tests before a single note endpoint was
  tested** - the independent expectation table, the HTTP probes and the generated document each
  naming what had not been declared. The 3a completeness machinery doing precisely its job, which
  is the first time it has been load-bearing for somebody *else's* change.

### Real output

```
$ .venv\Scripts\ruff.exe check .
All checks passed!

$ .venv\Scripts\python.exe -m pytest -q
693 passed in 154.80s (0:02:34)

$ .venv\Scripts\alembic.exe check
No new upgrade operations detected.

$ .venv\Scripts\alembic.exe -x db=test check
No new upgrade operations detected.

$ .venv\Scripts\python.exe -m pytest tests/integration/test_database_privileges.py -q
23 passed in 3.56s

$ docker compose exec -T db psql -U apiguard -d apiguard -tA -c "select privilege_type from information_schema.table_privileges where grantee='apiguard_app' and table_name='notes' order by 1;"
DELETE
INSERT
SELECT
UPDATE
```

(The grants are the ones migration `0010` makes, which is why they are checked here rather than
assumed: D10 moved table grants into the migration that adds the table, so a grant is now part of
the diff that introduces the table and `test_the_runtime_role_holds_exactly_the_expected_grants`
asserts the whole map as an **equality** - a hand-widened privilege is a failing test, since a
migration cannot repair one the way the old bootstrap script did.)

### What is NOT done

- **No global request-body ceiling.** Field bounds are enforced in the schema, the column type and
  a `char_length` CHECK, but a 50 MB body aimed at `POST /notes` is read and parsed before any of
  them apply. **Phase 4b**, and the honest limit of this phase's answer to T4.2.
- **No per-note sharing, no permission flags on the response, no revision history** - each a
  decision with a reason, all three in `docs/ROADMAP.md` and `SECURITY_ARCHITECTURE.md` §7.
- **A third copy of the keyset cursor codec** (security-events, workspaces, notes). Knowingly
  added: unifying it would rewrite two already-tested services during the phase whose subject is
  object authorization. **Flagged for the owner** - this is the one piece of debt 3b adds on
  purpose.
- **Owner invariants, demotion, removal, transfer and the `auth_time` freshness gate** are still
  3c. Adding a note is not destructive, so 3b again had nothing to hang
  `require_fresh_authentication` on.

### Next task

**Phase 3c — member removal, role changes, owner invariants, the freshness gate, and the platform
admin endpoint.** It is the phase of **destructive** actions, so it is the one that must reuse
`require_fresh_authentication` rather than build a second definition of "recently authenticated",
and the one where `workspace_memberships` finally needs `UPDATE` and `DELETE` grants - which
should arrive in the migration that needs them, visible in the diff.

## 2026-12-03 — Phase 3a closed out: the pull request, and the first `pull_request` CI run

No application code changed in this session. Phase 3a's five commits were already pushed; what
was missing was the pull request, a CI run triggered by one, and the honest re-verification that
the numbers in the entry below still hold when somebody else runs them.

### Everything re-run from a clean tree, not carried over

The branch was confirmed identical to `origin/phase-3a` (`b7fc9cb`, empty diff) before anything
ran, so these are measurements of the committed state and not of a working tree:

```
$ .venv\Scripts\python.exe -m pytest -q
517 passed in 273.95s (0:04:33)

$ .venv\Scripts\ruff.exe check .
All checks passed!

$ .venv\Scripts\alembic.exe check
No new upgrade operations detected.

$ .venv\Scripts\alembic.exe -x db=test check
No new upgrade operations detected.
```

All four non-vacuity probes were re-run too, each against the **full** suite, restored with
`git checkout --` between. Two came back higher than recorded; the correction and what it means
are written up under the 2026-12-02 entry rather than here, next to the numbers they fix.

### The pull request

[#1](https://github.com/erbolka25/api-guard/pull/1) — `phase-3a` → `main`, 6 commits, 28 files,
+5001/−21. **Not merged; the owner merges.** The body states the two decisions worth the review
time (role assignment as a second table, and 404-not-403), the generated matrix, the real test
output, the four probe counts, and a "what was NOT checked" section that names nine gaps
including the ones Phase 3a deliberately left to 3b and 3c.

### The first `pull_request`-triggered CI run

Run [47022065571](https://github.com/erbolka25/api-guard/actions/runs/47022065571) on `973c82f`.
Before this, CI had only ever fired on `push` to `main`, so the `pull_request` trigger itself was
unverified — a workflow that works on push and not on PR is a plausible failure, and it would
have been discovered at the exact moment it was being relied on. All three jobs passed first
time, with their real output:

| Job | Result | Real output |
|---|---|---|
| `test (py3.13 + postgres 18)` | success, 1m30s | `All checks passed!` · `No new upgrade operations detected.` (x2) · **`517 passed in 49.56s`** |
| `audit (pip-audit, both locks)` | success, 39s | `No known vulnerabilities found` (x2, one per lock) |
| `secrets (gitleaks, full history)` | success, 9s | `no leaks found` |

**These checks are advisory, not required** — D8: branch protection is not purchasable on a
private repository, so a red run on this PR would block nothing but a human reading it. That is
recorded here rather than left to be rediscovered, because "CI is green" and "CI can stop a merge"
are different statements and only the first one is true today.

### CI runs the suite in 49s and this laptop takes 274s — checked, not assumed

A 5.5x gap is exactly the shape of a test-only cost reduction, and **D3 forbids one**: the Argon2
floor applies in every environment, with no fast-hashing flag, so a suite that got cheap in CI
would mean the floor had a hole in the place that matters most. Checked rather than hand-waved:

- `ci.yml` sets no `ARGON2_*` variable at all, so `Settings` falls back to the constants in
  `app/core/security.py` — `t=2, m=19456 KiB, p=1`, the floor itself.
- Locally, `.env` and `.env.example` carry the same three values.
- Measured on this machine: `t=2 m=19456KiB p=1`, `verify(correct) -> True in 21.1 ms`,
  `verify(wrong) -> False in 21.4 ms` — real hashing, and the two paths within 0.3 ms of each
  other, which is the D4 equaliser's property showing up incidentally.

So the gap is hardware and contention, not parameters. Local timings in this one session ranged
**274s → 115s → 121s → 128s → 145s** across five full runs of the same code, which is most of the
answer on its own: the 274s was the cold run. **No finding.** Worth keeping as a worked example
of the right reflex — a suspicious performance number on a security control gets explained, not
accepted, and "it's probably the hardware" is a hypothesis until the parameters are read.

### One self-inflicted scare, kept because the lesson is cheap

The first attempt to measure the hash cost printed `verify ms = 0.0`, which looks like Argon2 not
running. The cause was the measurement, not the code: `verify_password(password_hash, password)`
takes the **hash first**, the call passed the password first, and the function did exactly what it
documents — an unparseable "hash" raises `InvalidHashError`, which it deliberately collapses to
`False` rather than letting it become a 500 or an oracle. So the 0.0 ms was a correct, instant
refusal of a malformed hash.

Two things worth taking from it. The defensive design *worked* and that is precisely why the bug
was invisible for a moment: a function that never raises also never tells you that you called it
wrongly. And a benchmark that silently measures the failure path is the easiest way to "prove" a
cost control is cheap when it is not — the fix is to assert the result (`-> True`) and not only
the duration, which the corrected measurement above does.

### What is NOT done

- **The PR is open and unmerged**, by instruction. Nothing in Phase 3a is on `main`.
- **No new code, tests or migrations** were written in this session, so nothing here changes what
  Phase 3a's DoD claims.
- The three CI checks are still **advisory** (D8). Unchanged, and not fixable while the repository
  is private.

### Next task

**Phase 3b — notes and BOLA.** Not started, deliberately: the first endpoint taking the id of an
object with an *owner* rather than a *membership*, which is where API1 is usually lost. The
`two_tenants` fixture built in 3a exists for exactly that. Also landing with 3b, per the roadmap:
the **audit-coverage inventory test** over every state-changing route, which 3a left out because
two routes do not justify it.

## 2026-12-02 — Phase 3a: workspaces, memberships, the permission matrix ✅

Branch `phase-3a`, **not merged**. The first phase done on a branch, per decision D8's "on the
switch to public" plan being adopted early.

> **Corrected 2026-12-03.** This line originally read "opened as a pull request and not merged".
> It was written before the pull request existed - the session ended with the branch pushed and
> nothing opened. The PR is
> [#1](https://github.com/erbolka25/api-guard/pull/1), opened 2026-12-03. Recording an intended
> step as a completed one is the same failure mode as a fake pass, in the document whose whole
> job is to say what actually happened.

**517 tests pass** (420 before this phase's tests, 90 added for workspaces and permissions, 7 for
the generated document). Real output at the foot of this entry.

### What the phase is about

This is the project's first code about **other people's data**. Everything before it was either
`/users/me`-shaped — no identifier in the request at all — or scoped by a `WHERE` clause over the
caller's own rows. `GET /api/v1/workspaces/{id}` is the first endpoint that takes the identifier
of a shared object, which makes it the first real OWASP **API1** surface.

### The decision that matters most: role assignment is a SECOND table

An `admin` may add members. If that were the only check, an admin could add **another admin** — a
peer they did not have to convince anybody about — or an **owner** they control, and the
workspace is theirs. One POST.

The reason this is interesting rather than routine is that **it arrives through an endpoint the
admin is legitimately allowed to call.** Nothing is wrong with the request, the caller, the route
or the first permission check. What is wrong is the *value of one field*, and the only thing that
can refuse it is a second question asked after the first has already said yes:

```
authorize(role, MEMBER_ADD)        ->  may this caller add somebody?
may_assign(role, requested_role)   ->  may this caller create one at that level?
```

So `PERMISSIONS` and `ASSIGNABLE_ROLES` are two tables, consulted in that order. The invariant
behind the second is that **the privilege ceiling of a workspace cannot be raised from inside
it**, and there is a test asserting that as a property over the whole table — so a widened cell
fails twice: once as "this is not what we decided", once as "this breaks the rule the decisions
came from". The second message is the one that explains the first.

### 404 or 403, and why getting it backwards is a vulnerability

A non-member gets **404**, byte-identical to a workspace that never existed. If they got 403 the
status code would be an *existence oracle*: an attacker with any valid account could send
workspace ids and sort the answers into "real workspace I am not in" and "no such workspace".
UUIDs make blind guessing impractical (122 bits), which is why that is defence in depth and not
the control — identifiers leak constantly through shared links, copied URLs in support tickets,
referrer headers, screenshots and log aggregators. **The moment an attacker has an id, 403
confirms it and 404 does not, and confirmation is what turns a leaked identifier into a target.**

It is **structural rather than careful**: `get_membership_or_404` asks one question through an
inner join, so at the point of refusal the function *does not know* whether the workspace exists.
There is no branch that could leak it because there is no knowledge to leak — the difference
between a response that happens to be identical and one that cannot differ.

A *member* who lacks the privilege gets **403**, the mirror image: they already know the workspace
exists, so 403 reveals nothing new and tells a correct client the one thing it needs — do not
retry, this needs a different role. A 404 there would be a lie that breaks clients.

**404 protects existence; 403 is correct once the caller is already known to know.**

### `audit_events.workspace_id` gets no foreign key, reversing migration 0004's promise

Migration 0004 left the comment "Phase 3 adds the FK". Phase 3a looked and added nothing, and the
reason is worth more than the FK would have been: **every referential action either destroys
evidence or breaks workspace deletion outright**, because the append-only trigger and a foreign
key want opposite things from the same rows.

| Action | What happens |
|---|---|
| `CASCADE` | deletes the record of what happened in a deleted workspace — and the trigger refuses `DELETE` on `audit_events`, so `DELETE FROM workspaces` would fail **forever** |
| `RESTRICT` | a workspace becomes undeletable the instant `workspace_created` is written, i.e. always |
| `SET NULL` | issues `UPDATE audit_events SET workspace_id = NULL`; the trigger permits exactly one shape of `UPDATE` (anonymising `actor_user_id`) and refuses this |

The conflict is general, not a quirk of our trigger: **an audit row must outlive the thing it is
about, and a foreign key exists precisely to stop a reference outliving its referent.** A
reference that must survive its target is not a foreign key — it is a recorded value that happens
to be an id.

Widening the trigger to permit `workspace_id -> NULL` was considered and rejected: that specific
mutation is the one an attacker would want, because detaching events from their workspace hides
*which tenant* an action happened in while leaving the table looking complete. A control with one
documented exception is a control with one documented way through it.

The cost is named: nothing in the database stops a garbage value. What bounds it is that
`record_event` is the only writer, always called with an id resolved or created in the same
transaction, plus a test asserting every row resolves — honestly vacuous for a workspace since
deleted, which is the case the design exists to preserve.

### The failure worth the most: a route-inventory test that passed vacuously

The DoD asked for a test over all registered routes asserting each requires authentication. The
first version walked `app.routes` for `fastapi.routing.APIRoute` instances.

**On FastAPI 0.165 it found none.** `include_router` is now lazy: it installs an
`_IncludedRouter` placeholder and the real routes live behind private attributes
(`effective_route_contexts`) resolved on demand. So the test enumerated an empty list, found no
unprotected routes, and passed — **a route-inventory test that inventoried nothing**, which is
worse than no test, because it reports a control that is not there.

It was caught only by accident: a *second* test asserted the public allowlist had no stale
entries, and that one failed with all five entries reported "missing" while the inventory test
was green. Reading the two failures together is what exposed it.

```
$ .venv\Scripts\python.exe -m pytest tests/integration/test_workspaces.py -q
FAILED ...::test_the_public_route_allowlist_has_no_stale_entries
E   AssertionError: PUBLIC_ROUTES names routes that do not exist:
    [('GET', '/api/v1/health'), ('GET', '/api/v1/health/ready'),
     ('POST', '/api/v1/auth/login'), ('POST', '/api/v1/auth/refresh'),
     ('POST', '/api/v1/auth/register')]
```

Three changes came out of it, and they generalise beyond this test:

1. **Enumerate from a published interface, not a framework internal.** `app.openapi()` is
   documented and stable, and it is conceptually the right source: it is the list of operations
   this API *claims to offer*, which is what OWASP API9 is about.
2. **Assert behaviour, not declaration.** Each operation is now called with no credential and must
   answer 401. Strictly stronger than inspecting a dependency tree — a declared dependency that
   returned `None` instead of raising would satisfy a declaration check and leave the endpoint
   open — and it survives a framework change, which the declarative version did not.
3. **An enumeration must not be able to come back empty quietly.**
   `test_the_route_inventory_is_not_empty` is its own test, because "the inventory is empty" and
   "a route is unprotected" are different findings and conflating them is what hid this one.

Plus three supporting tests, each closing a hole the main one does not: the allowlist's entries
must be genuinely reachable without a credential (otherwise an allowlist whose entries are all
broken looks exactly like one that works), no entry may be stale, and no route may use
`include_in_schema=False` — which would make it live and invisible to an OpenAPI-based inventory,
the API9 failure in miniature.

Verified non-vacuous by adding an unprotected route:

```
E   AssertionError: these operations answered something other than 401 without a credential,
    and are not in PUBLIC_OPERATIONS with a reason:
    ['GET /api/v1/workspaces/leaky/probe -> 200']
```

### Non-vacuity, four probes

Each weakened, run, restored. The counts are the evidence that the tests are load-bearing:

| Weakening | Result |
|---|---|
| An unprotected route added to the workspaces router | **1 failed** (the inventory test, naming it) |
| The membership predicate removed from `get_membership_or_404`'s `WHERE` clause | **14 failed** — all three cross-tenant roles, the byte-identity 404 test, the email-probe ordering test, the no-side-effect test |
| `ASSIGNABLE_ROLES[admin]` widened to every role | **7 failed** — both escalation cases, the escalation log assertion, the two unit cells and the "nobody may grant a role above their own" property. **Re-run 2026-12-03: 9 failed** — see the correction below |
| An `Action` added with no entry in `PERMISSIONS` | **9 failed**, in *both* directions: the unit completeness test and the integration `test_every_action_has_an_http_probe`. **Re-run 2026-12-03: 13 failed** — see the correction below |

That last pair is the one worth keeping. Closing only one direction would let a matrix cell exist
with no endpoint behind it, or an endpoint exist with no policy — and both pass every behavioural
test.

**Correction, 2026-12-03.** All four probes were re-run from a clean tree before the pull request
was opened, and the last two counts came back **higher** than recorded above: 9 instead of 7, and
13 instead of 9. This is not a behaviour change. The four tests in
`tests/unit/test_security_architecture_doc.py` landed in `e15a01e`, *after* these probes were
first run, and §2 of that document is generated from the matrix — so widening a cell or adding an
undeclared `Action` now also breaks its cell-by-cell and byte-for-byte checks:

```
$ .venv\Scripts\python.exe -m pytest -q      # ASSIGNABLE_ROLES[admin] widened
FAILED tests/unit/test_security_architecture_doc.py::test_the_role_assignment_table_matches_the_code
FAILED tests/unit/test_security_architecture_doc.py::test_the_document_is_byte_identical_to_what_the_renderer_produces
9 failed, 508 passed in 128.46s (0:02:08)

$ .venv\Scripts\python.exe -m pytest -q      # an Action with no PERMISSIONS entry
13 failed, 510 passed in 144.88s (0:02:24)
```

The original numbers are left in the table rather than overwritten, because the useful fact is
not "the number was wrong" but **that a probe's count is only valid for the suite that existed
when it ran** — which is the argument for Phase 5's mutation testing in one line: a non-vacuity
check done by hand ages the moment the next test lands, and nothing re-runs it.

### Four more things found by running rather than reading

- **Assigning `event.workspace_id` after `record_event`** leaves the row INSERTed without it and
  makes SQLAlchemy issue an `UPDATE` on the next flush — which `audit_events` refuses, because the
  append-only trigger permits exactly one shape of `UPDATE` and this is not it. `record_event`
  takes `workspace_id` as a parameter now; the signature is the only correct place for it.
- **`Workspace.id` is `None` immediately after construction.** `default=uuid.uuid4` is a
  *Python-side column default*, evaluated at INSERT. Building the workspace and its owner
  membership and then flushing once gave `workspace_id = NULL` and a `NotNullViolation`. A flush
  between them fixes it and is still one transaction — a flush is not a commit.
- **Alembic applies the metadata naming convention to `drop_constraint`**, so passing the rendered
  name produced `ck_audit_events_ck_audit_events_event_type_allowed`.
- **`../../etc/passwd` as a workspace id answers 404, not 422** — the client and the ASGI router
  normalise the path before matching, so the request never reaches the UUID validator. And
  `{id}/..` normalises to the *list* endpoint and correctly answers 200. That second case is kept
  as its own test, because the interesting question is not the status but whether a request
  arriving somewhere other than where it was aimed is still scoped. It is, for a reason unrelated
  to path handling: the list endpoint takes no identifier at all.

### The document cannot drift from the matrix

`docs/SECURITY_ARCHITECTURE.md` §2 is **generated** from `app/core/permissions.py`, and
`tests/unit/test_security_architecture_doc.py` parses the tables back out of the Markdown and
asserts cell-by-cell equality *and* byte identity. A security document that drifts is worse than
no document, because people act on it: a reviewer answers "can an admin grant admin?" from the
table, and a stale table answers confidently wrong.

Byte identity matters as well as cell equality: a hand-edited but *equivalent* table would make
the next `--write` produce a diff in which formatting churn hides the policy change.

`--write` is deliberately **not** part of the test suite. A suite that silently rewrote a
checked-in security document would turn a drift failure into an invisible commit.

### R9, and why the rate limit is keyed on the caller

`POST /workspaces/{id}/members` takes an email address and answers 404 if nobody is registered
with it, so an owner or admin can test whether an address has an account here. Accepted as **R9**.

The new limiter dimension is the substance of the mitigation: **per authenticated caller, not per
IP.** An attacker changes source address for free, so an IP limit would be no limit at all; they
cannot change which account a token belongs to without logging in again, and registering another
account has its own per-IP limit. 20/hour is literally *how many address-existence checks one
account may make per hour* — chosen against the legitimate activity, because tuning it to the
attacker means about 2, which breaks the real case on the first typo, and a control users route
around is not a control.

The endpoint also has **two different 404 bodies** — "no such workspace" and "no such user" —
which looks like an oracle and is not, because reaching the second requires having passed the
membership check. **The ordering is the control, not the wording**, and a test asserts the
property the distinct bodies rest on: a non-member gets the workspace 404 whatever address they
send.

### Real output

```
$ .venv\Scripts\ruff.exe check .
All checks passed!

$ .venv\Scripts\alembic.exe upgrade head
INFO  [alembic.runtime.migration] Running upgrade 0008 -> 0009, workspaces and memberships:
      the tenant boundary, plus its two audit event types

$ .venv\Scripts\alembic.exe check
No new upgrade operations detected.
$ .venv\Scripts\alembic.exe -x db=test check
No new upgrade operations detected.

$ .venv\Scripts\python.exe -m pytest -q
517 passed in 125.85s (0:02:05)
```

The grant backstop from D10 fired on its first real migration, which is the behaviour it was
built for:

```
FAILED tests/integration/test_database_privileges.py::test_every_table_in_the_schema_is_accounted_for
FAILED tests/integration/test_database_privileges.py::test_the_runtime_role_holds_exactly_the_expected_grants
E         'workspaces'
```

Both named the new tables, in development, at the moment the migration landed — rather than as a
`permission denied for table workspaces` after deployment.

### Least privilege on the new tables, and what it buys

Migration 0009 grants `apiguard_app` **`SELECT, INSERT` only** on both tables — no `UPDATE`, no
`DELETE`. Derived from what the code does, and in 3a the code changes no roles and removes no
members, because those endpoints are 3c.

The consequence is worth stating plainly: **a fully compromised application process cannot promote
anybody, evict anybody or delete a tenant**, because the credential it holds is not permitted to.
When 3c lands, widening those grants is a reviewed line in a migration and a visible diff in
`test_database_privileges.py`.

### What is NOT done, recorded rather than implied

- **Owner invariants are not enforced.** An owner may grant `owner`; nothing enforces "exactly one
  owner"; there is no transfer endpoint. 3c. There is a test asserting the document keeps saying
  so.
- **The `auth_time` freshness gate is not wired in.** The phase DoD requires the first
  *destructive* action to reuse the 2c-4 gate. Adding a member is additive, so 3a has nothing to
  hang it on. **3c must reuse `require_fresh_authentication` rather than build a second
  mechanism** — two definitions of "recently authenticated" would be free to drift, and the one
  nobody is thinking about is the one that stamps a new `auth_time` on rotation.
- **Audit coverage is not yet an inventory test.** 3a's two state-changing routes are both
  audited, by hand-written tests. The enumerate-every-route version lands with 3b, where the route
  count makes it pay.
- **Membership concurrency is reasoned, not demonstrated.**
- **`docs/ENDPOINTS.md` does not exist**; the role matrix the phase DoD points at now lives in
  `docs/SECURITY_ARCHITECTURE.md` §2, generated and tested, which is better than a second
  hand-written document. The DoD line is stale rather than unmet.

### Next

**Phase 3b — notes + BOLA.** Not started. The `two_tenants` fixture was built in the shape it is
so 3b inherits the tenants rather than inventing a second idea of them.

---

## 2026-12-02 — Owner decisions: grants move into the migrations (D10, D11)

Four owner decisions answered the open questions from the Phase 2e report. Two of them change
how every later phase works, so they landed before any Phase 3 code.

### D10 — each migration grants on its own tables

The `apiguard_app` table grants moved out of `docker/postgres/init/02-create-roles.sh` and into
the migration history (`0008`). From here on, the migration that creates a table is the migration
that grants on it.

The argument is that a grant is a property of a *table*, and a table is created by a migration.
Keeping the two in separate files had three costs, and the third is the one that decided it:

1. The script's `wanted` VALUES list and the schema were two independent statements about the
   same thing, free to disagree with nothing to say so.
2. A pull request adding a table showed the table, the index and the constraint — and not the
   privileges it would be queried with, which sat in a shell script the diff never touched.
3. Correctness depended on a human re-running a script after every migration that added a table.
   That is the same class of control as the end-of-session `pip-audit` this project already
   replaced with a CI schedule: **a control that depends on somebody remembering is the weakest
   kind.**

**What it costs, named rather than discovered later.** The script used to begin its grant section
with `REVOKE ALL ON ALL TABLES ... FROM apiguard_app` and then re-assert every intended
privilege, so a role somebody had widened by hand at 2am was *repaired* by a re-run. That is gone:
a migration runs once, so it cannot re-assert anything, and the script no longer holds the list it
would need to revoke against. **Detection replaces repair.**
`test_the_runtime_role_holds_exactly_the_expected_grants` asserts the whole grant map as
*equality*, so an extra privilege is a red test naming the table — and
`test_every_table_in_the_schema_is_accounted_for` stays as the backstop for a table nobody made a
decision about. The repair is now a human revoking it (or writing the migration if it was meant);
the noticing is automatic, and the noticing is the half that was never going to survive as a
habit.

`ALTER DEFAULT PRIVILEGES ... REVOKE ALL ON TABLES` stays in the script, and D10 is what makes it
still right: a new table grants nothing until a migration says otherwise, in a reviewed line.

**Proved non-vacuously, not assumed.** A migration that claims to control the grants has to be
shown to control them:

```
$ .venv\Scripts\alembic.exe -x db=test downgrade 0007
INFO  [alembic.runtime.migration] Running downgrade 0008 -> 0007, grants for the runtime role

$ docker compose exec -T db psql -U apiguard -d apiguard_test -tA -c "<grant query>"
(no rows)

$ .venv\Scripts\python.exe -m pytest tests/integration/test_database_privileges.py -q
FAILED tests/integration/test_database_privileges.py::test_the_runtime_role_holds_exactly_the_expected_grants
1 failed, 22 passed in 5.54s

$ .venv\Scripts\alembic.exe -x db=test upgrade head        # grants restored, test passes
```

**Fresh-volume verification (the one-line claim, actually run).** D10 claims a fresh volume now
needs *one* bootstrap pass instead of two. Checked on a scratch database rather than by destroying
the development volume — `CREATE DATABASE apiguard_freshcheck`, then
`docker compose exec -e POSTGRES_TEST_DB=apiguard_freshcheck db /docker-entrypoint-initdb.d/02-create-roles.sh`
(reported `(0 rows)` of grants, correctly, since no tables existed yet), then a single
`MIGRATION_DATABASE_URL=...apiguard_freshcheck alembic upgrade head`, which ended at `0007 -> 0008`
and left:

```
       table_name       |            granted
------------------------+--------------------------------
 audit_events           | INSERT, SELECT
 refresh_token_families | DELETE, INSERT, SELECT, UPDATE
 refresh_tokens         | DELETE, INSERT, SELECT, UPDATE
 revoked_access_tokens  | DELETE, INSERT, SELECT
 users                  | INSERT, SELECT, UPDATE
(5 rows)
```

One bootstrap pass, one migrate, no second script run. The scratch database was dropped
afterwards; `apiguard` and `apiguard_test` are the only two that remain. **What this does not
prove:** that `/docker-entrypoint-initdb.d` auto-execution works on a genuinely new volume, which
only `docker compose down -v` would show and which needs the owner's explicit go-ahead.

### D11 — NOLOGIN owner + a member login role: recorded, not scheduled

Both roles have `LOGIN` and a password today, so a leaked `apiguard_owner` password is DDL on the
schema from anywhere that can reach the port. The hardening is a `NOLOGIN` owner with a thin login
role granted into it, which makes *using* the privilege a visible, separable act (`SET ROLE`) and
lets the login credential rotate without touching ownership. Deferred by the owner: it doubles the
roles and the passwords for a benefit that is mostly about credential rotation, and this project
has no rotation story yet. Revisit with Phase 7 or a first real deployment.

### R8 — accepted as written

One runtime role reaching both the development and the test database stays accepted (local
development only; a production deployment has one database). No change to the entry in
`docs/THREAT_MODEL.md`.

### `.env` resynced against `.env.example`

`.env` had drifted: seven keys the template defines were missing (`REFRESH_TOKEN_EXPIRE_DAYS`,
`SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES`, `JWT_ISSUER`, `JWT_AUDIENCE`, `ARGON2_TIME_COST`,
`ARGON2_MEMORY_KIB`, `ARGON2_PARALLELISM`). All seven have code defaults, so nothing was broken —
but a `.env` that silently lacks the key for a security-relevant setting is a file nobody can read
to find out what this machine is configured to do, which is the entire point of having one.

Rebuilt from `.env.example` with the 17 existing values carried across verbatim and the 7 missing
keys taking the template's defaults. The script refuses if `.env` holds a key the template does not
define (dropping a key something reads would be a silent breakage) and it prints **key names
only** — never a value. No `CHANGE_ME` placeholder remains.

### Author-email check before anything else

```
$ git log --format='%an <%ae>' | sort -u
erbolka25 <238949926+erbolka25@users.noreply.github.com>

$ git log --format='%cn <%ce>' | sort -u
erbolka25 <238949926+erbolka25@users.noreply.github.com>

$ git config user.email
238949926+erbolka25@users.noreply.github.com
```

Author *and* committer were both checked — they can differ, and a rebase or a `--author` override
is exactly how a personal address gets into one and not the other. Every commit uses the GitHub
`noreply` form, so no history rewrite was needed.

---

## 2026-12-02 — Phase 2e: least-privilege database roles ✅

Three owner decisions landed first (`5f77d65`), because two of them change what every later phase
does:

**D7 — three roles, three URLs, three passwords.** `DATABASE_URL` is the runtime role,
`MIGRATION_DATABASE_URL` is the schema owner and is read by `alembic` alone, and the image's
`POSTGRES_USER` superuser is demoted to one job: running the bootstrap script.

**D8 — branch protection is deferred until the repository is public, because it is not available
here at all.** The owner suspected this; it was verified rather than assumed:

```
$ gh api repos/{owner}/{repo}/branches/main/protection
{"message":"Upgrade to GitHub Pro or make this repository public to enable this feature.",
 "documentation_url":"https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
 "status":"403"}

$ gh api repos/{owner}/{repo}/rulesets
{"message":"Upgrade to GitHub Pro or make this repository public to enable this feature.",
 "status":"403"}
```

Rulesets were checked as well as branch protection, which matters: rulesets are the *replacement*
API, so a reader who saw only the first 403 would reasonably conclude that rulesets are the way
round it. They are not, on this plan. From the switch to public: require the three checks, block
force-push and deletion, and each phase becomes a branch and a PR.

**D9 — Dependabot for `github-actions` only**, weekly, grouped into one PR (`b603c9e`). The two
ecosystems pull in opposite directions and that is the whole argument. Actions are pinned by
commit SHA, which is immutable — so they *never* update themselves, not even when a fix lands
upstream, and without a watcher the pin quietly ages into "the tree we reviewed in December".
`pip` is the opposite: the locks are regenerated deliberately, `pip-audit` already watches both on
push, PR and a weekly schedule, and a bot resolving dependencies would skip the provenance check a
new transitive package is supposed to get.

---

### What was actually wrong, measured before changing anything

```
 current_user | rolsuper | rolcreatedb | rolcreaterole | rolbypassrls
 apiguard     | t        | t           | t             | t
```

and all six tables owned by that same role. The consequence was not theoretical, so it was
demonstrated — inside a transaction that was rolled back, on the test database, so nothing was
destroyed to prove a point:

```
BEGIN
ALTER TABLE audit_events DISABLE TRIGGER ALL;   -> ALTER TABLE
DELETE FROM audit_events;                       -> DELETE 174
TRUNCATE audit_events;                          -> TRUNCATE TABLE
ROLLBACK
```

2c-3's append-only trigger was therefore **advisory**: it stops application bugs and ordinary SQL
injection, and it does not stop the role the application itself uses.

### The bootstrap script, and the case that actually matters

`docker/postgres/init/02-create-roles.sh` creates both roles, moves ownership of every table and
function to `apiguard_owner`, and grants the runtime role its table privileges.

The important design point is that **`/docker-entrypoint-initdb.d` runs exactly once**, when the
data directory is first initialised. Our volume already existed. A bootstrap that only worked
there would mean the privilege split was real on a fresh clone and absent on the machine the
project was developed on — the worst possible split, because the claim would be true in the
document and false in practice. So the script is idempotent, re-runnable, and the re-run is the
documented path:

```
docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh
```

Idempotent here means more than "survives being run twice". Every role attribute and every grant
is re-asserted, and the runtime role's privileges are revoked before the intended ones are
granted — so the script **repairs** a role that somebody widened by hand, rather than tolerating
it. That property was tested, not assumed (see the non-vacuity probe below).

Two psql details worth recording because both cost time:

- `psql` does **not** interpolate variables into a `-c` argument. `-c "... datname = :'db'"`
  reaches the server literally and fails with `syntax error at or near ":"`. Feeding the same
  statement on stdin works, because stdin goes through psql's own parser.
- Passwords are read with `\getenv` rather than passed as `-v` arguments, so they never appear in
  `ps` inside the container. The residual exposure is named rather than hidden: they still travel
  inside an `ALTER ROLE` statement, so a cluster running with `log_statement = 'ddl'` or `'all'`
  would log them. The default is `'none'`. Closing that would mean computing the SCRAM verifier
  client-side, which is protocol crypto this project does not write by hand.

### Grants, derived from what the code does rather than from what seemed reasonable

| Table | Runtime role | Why exactly this |
|---|---|---|
| `users` | `SELECT, INSERT, UPDATE` | `SELECT` resolves the subject of every authenticated request; `INSERT` is registration; `UPDATE` is the `needs_rehash()` upgrade on a successful login. **No `DELETE`** — no code path in the application deletes a user. |
| `refresh_token_families` | `SELECT, INSERT, UPDATE, DELETE` | revocation check on every refresh; a new session at login; revoke on logout or reuse; `DELETE` for `purge_expired_tokens`, which runs as this role. |
| `refresh_tokens` | `SELECT, INSERT, UPDATE, DELETE` | lookup by hash, mint on rotation, mark used or revoked, purge. |
| `revoked_access_tokens` | `SELECT, INSERT, DELETE` | deny-list read on every authenticated request, insert on logout, purge. **No `UPDATE`** — a deny-list row is written once and never changed, so the privilege would have no caller. |
| `audit_events` | `SELECT, INSERT` | the point of the phase. |
| `alembic_version` | *(nothing)* | only `alembic` reads it, as the owner. |

Read back from the catalog rather than claimed:

```
       table_name       |            granted
------------------------+--------------------------------
 audit_events           | INSERT, SELECT
 refresh_token_families | DELETE, INSERT, SELECT, UPDATE
 refresh_tokens         | DELETE, INSERT, SELECT, UPDATE
 revoked_access_tokens  | DELETE, INSERT, SELECT
 users                  | INSERT, SELECT, UPDATE
```

### Default privileges: the decision, and the cost that was accepted with it

`ALTER DEFAULT PRIVILEGES` grants the runtime role **nothing** on tables the owner creates later,
and that is stated explicitly in the script rather than left to PostgreSQL's default, so a stray
`GRANT` somebody added is removed by a re-run.

The choice is between two failure modes and only one of them is visible. Granting DML on future
tables automatically would mean Phase 3's `notes` table is fully writable the moment it is
created, and so is every table after it — the privilege model stops being a decision and becomes
a default, and nobody sees that happen. Granting nothing fails the other way: the first query
against a new table raises `permission denied for table notes`, in development, immediately, with
the table named.

The cost is real and was accepted on purpose: **every migration that adds a table must be
followed by a re-run of the script.** Two things make that survivable rather than a trap. The
failure is loud and names the table. And `test_database_privileges.py` has a test asserting that
*no table in the schema is unaccounted for*, so a forgotten grant is a red test naming the table
before it is ever a 500.

### The start-up check, and why the script is not enough on its own

The bootstrap script is a statement about one machine at one moment. It is not a property of the
running system, and every way the two diverge is ordinary: a deployment points `DATABASE_URL` at
the credential already in the secret store (the superuser one, because it works); somebody
debugging a `permission denied` at 3am runs `GRANT ALL` and never takes it back; a restore or a
managed provider hands back an owner. In each case the split silently stops existing while
everything reports healthy — which is exactly what the "security misconfiguration" category is
about.

So `app/db/privileges.py` asks the database, in the lifespan, before the server accepts anything.
Four decisions inside it are worth defending:

- **It checks privileges, not identity.** `current_user = 'apiguard_app'` would pass for a role of
  that name somebody had made a superuser, and fail for a correctly constrained role a deployment
  happened to name something else. The name is a label; the privileges are the control.
- **Ownership is checked separately from grants**, because `ALTER TABLE ... DISABLE TRIGGER ALL`
  needs *ownership* and no DML privilege at all. A role with no `DELETE` on `audit_events` but
  ownership of it can still erase the history. Measured with `pg_has_role(c.relowner, 'USAGE')`
  rather than `relowner = current_user`, so membership in the owning role counts too — a role
  that can `SET ROLE` to the owner is an owner whenever it chooses.
- **Every problem is reported at once.** A deployment handed one problem, which it fixes, restarts
  and is handed the next, has learned that the control is adversarial rather than informative.
- **A connection failure is a failed check, not a pass.** "Could not verify" must never be allowed
  to read as "verified". The cost is stated: a database unreachable at deploy time now fails the
  deploy, which is right, because an API whose database is unreachable is not serving anything.

Production refuses; development logs at ERROR and starts. The asymmetry is deliberate and this way
round because the first thing anyone does on a new machine is start the app before bootstrapping
it, and an app that will not boot until the privilege model is perfect teaches that the privilege
model is an obstacle. Real output, same code, three credentials:

```
runtime + production   -> {"level": "INFO", "msg": "database_role_privileges_verified",
                           "db_role": "apiguard_app"}
owner   + production   -> ExcessiveDatabasePrivilegeError: Refusing to start in production with
                          an over-privileged database role: role 'apiguard_owner' owns (or can
                          SET ROLE to the owner of) 6 table(s); an owner can disable the triggers
                          on them; role 'apiguard_owner' has CREATE on schema public.
owner   + development  -> {"level": "ERROR", "msg": "over_privileged_database_role", ...} and
                          /api/v1/health -> 200
```

### The attack, re-run as the runtime role

Every statement, as `apiguard_app`, against the real test database:

```
ALTER TABLE audit_events DISABLE TRIGGER ALL  -> ERROR: must be owner of table audit_events
DELETE FROM audit_events                      -> ERROR: permission denied for table audit_events
TRUNCATE audit_events                         -> ERROR: permission denied for table audit_events
CREATE TABLE exfil (data text)                -> ERROR: permission denied for schema public
DROP TABLE audit_events                       -> ERROR: must be owner of table audit_events
COPY audit_events FROM PROGRAM 'id'           -> ERROR: permission denied to COPY to or from an
                                                 external program
SELECT rolname, rolpassword FROM pg_authid    -> ERROR: permission denied for table pg_authid
SELECT * FROM pg_shadow                       -> ERROR: permission denied for view pg_shadow
SELECT pg_read_file('/etc/passwd')            -> ERROR: permission denied for function
                                                 pg_read_file
CREATE EXTENSION dblink                       -> ERROR: permission denied to create extension
psql -U apiguard_app -d postgres              -> FATAL: permission denied for database "postgres"
psql -U apiguard_app -d template1             -> FATAL: permission denied for database "template1"
SELECT * FROM apiguard.public.users           -> ERROR: cross-database references are not
                                                 implemented
```

Two of those deserve a note rather than a tick.

**`SELECT datname FROM pg_database` still succeeds.** `pg_catalog` is readable by `PUBLIC`, so the
role can *list* database names. It cannot connect to them, which is what the `REVOKE CONNECT ...
FROM PUBLIC` on `postgres` and `template1` is for. The remaining capability is reconnaissance, and
it is recorded rather than quietly omitted from the list above.

**The cross-database refusal is PostgreSQL's architecture, not our privilege model.** There are no
cross-database queries, which is why that one reads differently from the rest. It is asserted so
the claim has a test behind it, and the *reason* is written down — because if a later phase ever
installs `dblink` or `postgres_fdw`, that test keeps passing while the claim stops being true.
Which is why `CREATE EXTENSION` is tested separately.

### The suite now runs as the role production runs as

This is the part with the most consequence, and it was not free. Swapping the suite's connection
from the superuser to `apiguard_app` broke **13 tests**. Every one of them needed a privilege the
application genuinely must not hold — none of them revealed a grant that was missing — and each
is now marked `@pytest.mark.db_owner` with the reason written next to it:

- **6 trigger tests** (`UPDATE`/`DELETE`/`TRUNCATE` on `audit_events`, the anonymisation
  carve-out, the `users` delete that drives it). As `apiguard_app` the statement is refused by the
  grant and **the trigger never fires at all**. That is a real and now separately tested defence,
  but it is not those tests' subject: the trigger is the layer that catches a role which *does*
  hold the privilege, so the test has to connect as one. The two layers are tested separately,
  which is the only way to know you have two.
- **3 "deleted subject" tests** (a token for a deleted user, a deleted user cannot refresh, and
  the D6 log-versus-response comparison). Deleting a user is an **operator's** act — no code path
  in the application does it — so the deletion is *arrangement*, not the behaviour under test.
  **The honest cost:** those three no longer exercise their routes under the runtime role's
  grants. Many other tests do, over the same code paths, so the coverage is not lost; but it is a
  cost and not a nil.
- **4 `writes_committed` cleanup errors.** The two concurrency modules delete committed `users`
  rows to clean up after themselves. Only the **cleanup** escalates — it takes `owner_engine`
  now — and the test bodies still run as `apiguard_app`.

Why a marker that swaps the whole connection rather than a second `owner_session` fixture used
alongside the first: the suite's isolation comes from one transaction on one connection, rolled
back at the end, with the application's session bound to that same connection. A second
connection on another role cannot see anything the first one did, because every row in these
tests is uncommitted — so the privileged statement would run against an empty table and assert
nothing. One connection per test is the design; the marker chooses which role it authenticates
as. The marker is also deliberately hard to reach for: `conftest.py` lists the only two
acceptable reasons, and "the test fails otherwise" is explicitly not one of them.

### Non-vacuity, run rather than claimed

A privilege test that passes for the wrong reason is worse than none, so the error **text** is
asserted and not merely the exception type. And the grants were widened to watch the tests fail:

```
$ psql -c "GRANT DELETE, UPDATE ON audit_events TO apiguard_app;"
$ python -m pytest tests/integration/test_database_privileges.py -q
FAILED ...::test_the_runtime_role_is_refused[DELETE FROM audit_events-]
FAILED ...::test_the_runtime_role_holds_exactly_the_expected_grants
      {'audit_events': {'DELETE', 'INSERT', 'SELECT', 'UPDATE'}} != {'audit_events': {'INSERT', 'SELECT'}}
2 failed, 21 passed
```

Then repaired by **re-running the bootstrap script**, not by a hand-written `REVOKE` — which is
what demonstrates the self-repair property rather than asserting it:

```
$ docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh
$ python -m pytest tests/integration/test_database_privileges.py -q
23 passed
```

Note that `TRUNCATE` kept failing correctly throughout, because `TRUNCATE` needs its own
privilege and `DELETE` does not confer it.

### Results

Local, all real:

```
$ .venv\Scripts\ruff.exe check .
All checks passed!

$ .venv\Scripts\python.exe -m pytest -q
417 passed in 107.74s (0:01:47)          # 180 unit, 237 integration

$ .venv\Scripts\alembic.exe check
No new upgrade operations detected.
$ .venv\Scripts\alembic.exe -x db=test check
No new upgrade operations detected.
```

CI, run `46799663665`, all three jobs green on the first attempt:

```
test (py3.13 + postgres 18): success   1m 24s    417 passed in 41.71s
                                                 All checks passed!
                                                 No new upgrade operations detected.  (x2)
audit (pip-audit, both locks): success    35s    No known vulnerabilities found       (x2)
secrets (gitleaks, full history): success  8s    83 commits scanned. no leaks found
```

CI runs the **same script**, mounted into a throwaway `postgres:18-alpine` client rather than
reimplemented in the workflow — a reimplementation would be a second source of truth for the
control the suite is about to assert, and the two would drift. A GitHub service container cannot
run its own init directory: those scripts execute before the repository is checked out, so there
is nothing to mount.

It runs **twice**, which is the documented sequence rather than a workaround — roles must exist
before `alembic` can migrate as the owner, and tables must exist before they can be granted on.
The CI log shows exactly that, which is the nicest confirmation that the ordering note in the
script is true:

```
# first run, before the migrations
 table_not_present_yet  |     privileges_not_granted
------------------------+--------------------------------
 audit_events           | SELECT, INSERT
 refresh_token_families | SELECT, INSERT, UPDATE, DELETE
 refresh_tokens         | SELECT, INSERT, UPDATE, DELETE
 revoked_access_tokens  | SELECT, INSERT, DELETE
 users                  | SELECT, INSERT, UPDATE
(5 rows)

# second run, after them
 table_not_present_yet | privileges_not_granted
-----------------------+------------------------
(0 rows)
       table_name       |            granted
------------------------+--------------------------------
 audit_events           | INSERT, SELECT
 ...
```

### What was NOT done, and what is not claimed

- **T2.10 is closed for the threat it names, not absolutely.** `apiguard_owner` owns the tables
  and can still disable the trigger, and the bootstrap superuser can do anything. That is what
  the split is *for* — the power moved onto credentials the running process never loads — but it
  is not the same as nobody being able to do it. Full statement in THREAT_MODEL under "What
  remains of T2.10", including the revisit condition: an "auto-migrate on startup" convenience
  would collapse the migration credential back into the application and reopen T2.10 in full.
- **No tamper-evidence.** Resistance is not evidence. There is no second copy, no off-host
  shipping and no hash chain, so an actor who does hold the owner's credential edits history and
  leaves no trace of having done so. Different control, not in this project.
- **One runtime role reaches both databases** — new accepted risk **R8**. Per-database roles would
  double the credentials and, more importantly, stop the suite running as the role production
  uses, which is the property this phase was moved earlier to obtain.
- **No column-level grants.** `users` is granted at table level, so the runtime role can read
  `password_hash` — which it must, to verify a password. Recorded so the absence is a decision.
- **`--network host` in the CI bootstrap step was not exercised locally.** The rest of that
  `docker run` invocation was, against this project's own container (same mount, same
  `--entrypoint sh`, same `PGHOST`/`PGPASSWORD` path); `--network host` is standard on a Linux
  runner and CI then confirmed it.
- **Nothing was run against anything but `127.0.0.1` and the project's own container.**

### Next

**Phase 3 — authorization:** workspaces, memberships, notes, and object-level authorization. Not
started. The privilege work lands first on purpose: Phase 3 adds tables, and each migration that
does now has to declare its grants, which is a visible step rather than an inherited default.

---

## 2026-12-01 — Phase 2d: history secret scan, first push, CI ✅

Three owner decisions landed first (`fda78f1`): **R6** audit retention deferred to Phase 7/8 with
no partitioning now, because retention is a deployment decision and building the mechanism first
would quietly *become* the policy; **audit coverage becomes an inventory** in Phase 3's DoD —
every state-changing route either writes an event or is on an explicit exemption list with a
reason, enforced by a test that enumerates the app's own router; and **least-privilege database
roles moved from Phase 4c to a new Phase 2e**, before Phase 3, because it is the half of 2c-3's
append-only trail that makes the other half true.

### The scan came before the remote, on purpose

A push is the one irreversible step here. Once a commit carrying a secret reaches a remote,
rewriting history locally does not un-publish it and the correct response stops being "amend" and
becomes "rotate the credential". So: two independent scans, and a review of commit metadata,
before `git remote add`.

**gitleaks, full history, official image pinned by digest.** Provenance recorded rather than
assumed — the image is in the `gitleaks` namespace on GHCR (only that org can push there) and its
OCI labels name the upstream repository:

```
RepoDigest: ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
org.opencontainers.image.source  = https://github.com/gitleaks/gitleaks
org.opencontainers.image.version = v8.30.1
org.opencontainers.image.revision = 83d9cd684c87d95d656c1458ef04895a7f1cbd8e
$ docker run --rm <digest> version
v8.30.1
```

```
72 commits scanned.
leaks found: 1
```

**One finding, reviewed rather than waved through.** `tests/unit/test_logging.py:33`,
rule `generic-api-key`, from commit `a89742a` (2026-11-24): the fake Stripe-style key the
log-redaction test feeds **in** so it can assert the filter takes it **out**. It is malformed for
any real service, authorises nothing, and deleting it would *weaken* a control — a redaction test
fed a harmless string passes whether or not the filter works. Allowlisted in `.gitleaks.toml`
with `condition = "AND"` on both the exact value and the exact file.

**The allowlist is verified narrow, not assumed narrow.** A rule-wide or file-wide exclusion would
hide the next real secret in the same place, so: two copies of the identical line, one at
`tests/unit/test_logging.py` and one at `elsewhere.py`, scanned with this config.

```
findings: 1
  /scan/elsewhere.py generic-api-key
```

The allowlisted path is silent; the same string elsewhere still fails. Re-scanning the history
with the config: `72 commits scanned. no leaks found`, exit 0.

**The project's own check, which gitleaks cannot do.** gitleaks looks for things that *look* like
secrets. This looks for the exact strings this deployment is using — a hand-made `SECRET_KEY` or a
word-like password matches no pattern and is invisible to the first check:

```
revisions scanned: 72
values checked:    15 (from .env; values never printed)

KEY                          SECRET?  LEN   REVISIONS CONTAINING IT
DATABASE_URL                 yes      86    0
DATABASE_URL::password       yes      32    0
POSTGRES_PASSWORD            yes      32    0
SECRET_KEY                   yes      86    0
TEST_DATABASE_URL            yes      91    0
TEST_DATABASE_URL::password  yes      32    0
ENVIRONMENT                  no       11    72
POSTGRES_DB                  no       8     70
POSTGRES_TEST_DB             no       13    70
POSTGRES_USER                no       8     70

.env in any revision's tree: never
objects named .env anywhere in history: none

RESULT: CLEAN
```

The non-zero rows are a database name, a role name and the string `development` — not secrets,
and they appear in documentation and migrations legitimately. The six that matter are 0.

**Commit metadata, checked before publishing it.** This was the step most likely to need a
decision, and it did not:

```
$ git log --all --format='%an <%ae>' | sort -u
erbolka25 <238949926+erbolka25@users.noreply.github.com>
```

Author *and* committer, every commit, already the GitHub noreply form — so no personal address
was about to be published and **no history rewrite was needed**. Commit messages and file
contents carry none either (0 revisions matching `gmail`, no non-example address in any tracked
file).

### The push

`gh auth status` showed two authenticated accounts; the **active** one is `erbolka25`, which is
the required one, with `repo` and `workflow` scopes. Repository created **private**:

```
{"defaultBranchRef":{"name":"main"},"isPrivate":true,"nameWithOwner":"erbolka25/api-guard",
 "url":"https://github.com/erbolka25/api-guard","visibility":"PRIVATE"}
```

94 tracked files, 72 commits. Visibility deliberately left private — that switch belongs to the
owner after reviewing it on GitHub.

### CI, and why it looks the way it does

Three jobs, not three steps: they fail for unrelated reasons, and a red `audit` must not hide a
green `test`.

**Every third-party action is pinned by full commit SHA**, with the reasoning in the file, because
this is the part of a workflow that is easy to get subtly wrong. A tag is a *mutable pointer*:
`actions/checkout@v7.0.1` resolves to whatever that tag points at **when the workflow runs**, so
the publisher — or whoever takes over that account — can change the code your CI executes with no
diff in your repository. CVE-2025-30066 is the precedent rather than a hypothetical: in March 2025
every tag of `tj-actions/changed-files` was re-pointed at code that dumped runner memory, secrets
included, into public build logs; SHA-pinned workflows were unaffected. The cost is in the file
too, because a pin is not free: a pinned action receives no security fixes until somebody updates
it. That is the right trade — an explicit update in a reviewable diff instead of silent change —
for something that runs arbitrary code with access to the job.

Other choices worth defending:

- **`SECRET_KEY` generated per run and masked**, never a literal and never a repository secret:
  nothing outside one job ever verifies a token it signed, so a long-lived shared key would be
  exposure for no benefit.
- **The CI database password is a literal**, and the comment says why it may be: created empty,
  fixtures only, reachable only inside the job's network, destroyed with the runner VM. A secret
  would imply it matters and make the workflow unreviewable by anyone who cannot read it.
- **The test database is created by a step**, because a service container cannot run
  `docker/postgres/init/01-create-test-db.sh` — init scripts execute before a checkout exists.
  The identifier is quoted by the driver rather than interpolated, even though the name is a
  constant, because "it is a constant today" is how string-built SQL gets written.
- **No pip cache.** A cache is a mutable store the job trusts, and `--require-hashes` is Phase 7;
  putting a cache in front of an install that cannot yet be verified trades a real property for
  forty seconds on a two-minute suite.
- **`ubuntu-24.04`, not `ubuntu-latest`**, and a `pg_isready` health check. A floating runner
  label changes the OS under a suite meant to be reproducible, and a service container is
  "started" long before PostgreSQL accepts connections — the resulting flake is the worst kind,
  because it teaches people to re-run red builds.
- **`--redact` on the CI scan.** A findings report is itself a disclosure channel: without it, the
  first real secret this job catches is printed into a retained build log.

### CI results — first run, all three jobs green

<https://github.com/erbolka25/api-guard/actions/runs/46668105415>

```
run: completed / success
  job 'test (py3.13 + postgres 18)':     completed / success  (70s)
  job 'audit (pip-audit, both locks)':   completed / success  (36s)
  job 'secrets (gitleaks, full history)': completed / success  (8s)
```

Real output from the logs:

```
test:    created database apiguard_test
         All checks passed!                        (ruff)
         Running upgrade  -> 0001 ... 0006 -> 0007 (both databases)
         No new upgrade operations detected.       (alembic check, dev)
         No new upgrade operations detected.       (alembic check, test)
         384 passed in 31.81s
audit:   No known vulnerabilities found            (requirements.lock)
         No known vulnerabilities found            (requirements-audit.lock)
secrets: 74 commits scanned.
         no leaks found
```

No job failed, so there is nothing to report as fixed. The suite runs in 31.8s on the runner
against 53s locally, which is the same tests on faster storage, not fewer tests.

### WHAT WAS NOT CHECKED

- **Branch protection is not configured.** Nothing prevents a direct push to `main`, or a push
  that skips CI — the workflow **reports**, it does not gate. A stated choice for a single-author
  private repository, and the first thing to add if a second contributor appears.
- **Nothing updates the action pins.** That is the half of SHA pinning people forget: the pins are
  frozen, security fixes included, and no Dependabot or Renovate configuration exists yet.
- **The gitleaks image's provenance was verified by registry namespace and OCI labels only.** The
  digest is pinned and the labels name the upstream repository, but no signature or SLSA
  attestation was verified — `cosign` is not installed and installing it was out of scope.
  Labels are self-asserted by whoever built the image.
- **The PostgreSQL service image uses a mutable tag**, deliberately, so CI and compose cannot
  drift. That tag can still move.
- **The scan proves nothing about the future.** It says the 72 commits that existed before the
  first push carried no secret. The `secrets` job is what keeps that true going forward, and it
  runs *after* a push, not before it — a pre-commit hook would be the earlier gate and is not
  installed.
- **CI does not test on Windows**, which is the platform this project is developed on. A
  path-handling or line-ending bug that only appears on Windows would pass CI and fail locally.
- **No `pull_request` run has happened yet** — the trigger is configured and has never fired,
  because there has been no branch or pull request.
- **CI runs no CLI or lab checks**, because neither exists yet (Phase 6).

### Next task

**Phase 2e — least-privilege database roles.** Not started. It is the enforcing half of 2c-3's
append-only audit trail: today the application connects as a superuser that owns `audit_events`,
so the trigger is advisory and the project has demonstrated it can be disabled in three
statements by the role the app itself uses.

---

## 2026-12-01 — Phase 2c-4: a row per session, and step-up authentication freshness ✅

Built on top of the `fid` check from earlier today. The requirement came from the owner, in
response to the correction below: the freshness gate 2c-3 rejected, implemented **against the
database instead of against a token claim**, and aimed at the window `fid` cannot see.

### The conflict I was asked to explain before changing anything

The schema had `family_id` as a **bare UUID column on `refresh_tokens`** with no parent row, so a
"family" existed only as a value shared by a rotation chain. A session therefore had nowhere to
keep a session-level fact, and `auth_time` is exactly that: it belongs to the login, not to any
one token in the chain. Stored on the token rows it would have to be **copied forward by
rotation** — and rotation is precisely the code path that must never be able to change it.

So a parent table is the right move, and it has one trap that is worth more than the refactor:

- the old revocation predicate was *"a family is revoked when no live token row remains"*. For a
  family whose rows had all been **purged**, that answered **revoked** — fail-closed, by
  accident;
- the natural new predicate, `refresh_token_families.revoked_at IS NOT NULL`, is **fail-open** in
  that same case: the parent row outlives its tokens and reads as alive.

Handled with two independent mechanisms, either sufficient today: an unknown `family_id` reads as
**revoked** (so a forged `fid` and a purged family both refuse), and cleanup deletes a family as
soon as its last token row is gone. The second one is also what keeps the new table bounded —
without it, it grows by one row per login forever, and it is the parent of the hottest check in
the system.

Second conflict, with an existing rule rather than with the schema: **this project refuses RFC
6750 error codes** so that every authentication failure is indistinguishable. RFC 9470's
`error="insufficient_user_authentication"` is one. It is sent anyway, with the reasoning and the
cost written at the point of exception (`app/api/deps.py::_stale_authentication`): the
distinguishable 401 tells a caller their token is otherwise good, which is not a new oracle
because `GET /users/me` already answers 200 for a live token and 401 for a dead one — and without
it a correct client cannot tell "re-enter your password" from "your token is broken", so it
refreshes forever against a gate that rotation can never satisfy. The **body** keeps the rule.

### What was built

- `refresh_token_families(id, user_id, auth_time, created_at, revoked_at)`, migration 0007, and
  `refresh_tokens.family_id` is now a real FK. The backfill reconstructs existing families from
  the rows that imply them (`auth_time = MIN(created_at)`, revoked only when **every** token is
  revoked — exactly the old predicate, so existing sessions answer the same as before — and
  `GROUP BY family_id, user_id` so a family spanning two users fails loudly instead of picking
  an owner).
- `issue_token_pair(family_id=None)` → **`start_session()`**: "a new session" is no longer
  expressed by *omitting* an argument. It is the only function in the application that writes
  `auth_time`, and it is called from exactly one place — the login route, after
  `authenticate_user()` has returned.
- `GET /users/me/security-events` requires a live family **and** `auth_time` within
  `SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES` (default 10, bounded 1–60), read from the database.
- The `fid` check became one **primary-key** lookup. `revoke_family()` now revokes the parent row
  **and** the token rows — not redundancy: reuse detection asks whether the presented token's own
  row was already revoked, so leaving the rows live would turn detected reuse into "unknown
  token" and the audit event would stop being written.
- Time became a request dependency (`deps.get_now`), so one request has one instant.

### Four real problems, all found by running it

**1. A faked-forward clock mints tokens PyJWT refuses.** The first version threaded the injected
instant into token minting as well, for a consistent timeline. The suite rejected it immediately:

```
{"level": "WARNING", "logger": "app.api.deps", "msg": "token_rejected", "error_type": "ImmatureSignatureError"}
```

An `iat` in the future is immature. The injected instant now governs `auth_time` and the
comparison **only**; tokens keep the wall clock, which they are verified against. In production
the two are one reading, so nothing is given up — and in the suite the separation is what lets a
test age a *session* without aging the *token*, which is the exact state the gate exists to
distinguish.

**2. The rotation tests were VACUOUS, and the probe is what said so.** Making rotation stamp a new
`auth_time` — the bug the whole design is arranged to prevent — left them **passing**. The reason
is worth keeping: a buggy rotation writes `datetime.now(tz=UTC)`, the *wall* clock, and `FakeNow`
started at the wall clock too. The bug's instant and the login's instant were therefore the same
one, so advancing only the gate's clock left the session stale either way and the test that exists
to catch exactly that bug could not see it.

Fixed two ways. `FakeNow` now starts **12 hours behind** the wall clock, so a wall-clock write to
`auth_time` lands in its *future*, reads as fresh, and fails loudly; and a second rotation test
uses **no injected clock at all**, aging the session by backdating `auth_time` and running the
application on the real clock. With the bug re-injected afterwards:

```
FAILED tests/integration/test_auth_freshness.py::test_rotating_every_minute_for_thirty_minutes_does_not_keep_the_session_fresh
FAILED tests/integration/test_auth_freshness.py::test_ten_rotations_leave_auth_time_byte_identical
FAILED tests/integration/test_auth_freshness.py::test_rotation_does_not_renew_freshness_on_the_real_clock_either
FAILED tests/integration/test_auth_freshness.py::test_a_stolen_refresh_token_never_becomes_fresh
FAILED tests/unit/test_auth_time_invariant.py::test_auth_time_is_written_in_exactly_one_place
FAILED tests/unit/test_auth_time_invariant.py::test_no_update_statement_touches_the_family_row_s_auth_time
6 failed, 11 passed in 11.74s
```

and the failure message of the first one is the whole point — the endpoint answered **200** with
the user's sign-in history:

```
AssertionError: {"events":[{"event_type":"login_succeeded","event_time":"2026-12-01T13:47:17.938989Z","summary":"Signed in successfully."}],"next_cursor":null}
```

The structural test named the second writer directly:

```
AssertionError: auth_time must have exactly one writer, found: [('services/token_service.py', 162, 'keyword'), ('services/token_service.py', 326, 'keyword')]
```

Reverted with `git checkout --`; 17 passed afterwards.

**3. "Byte-identical bodies" cannot be asserted on raw bytes here.** Every error body carries the
request's own `X-Request-ID`, so two 401s are never byte-identical. The test compares the field
*set* and every field except `request_id`, which is the property D6 is actually about.

**4. A fixture was building a session the application could never produce.** `add_refresh_token`
in the purge tests inserted a token with `family_id=uuid.uuid4()` and no family. The FK caught it,
and the fix is not "satisfy the FK": such a token is refused by the `fid` check, so the purge
assertions would have been made against rows that cannot occur.

### Why 401 and not 403 (asked, and worth writing down)

The deficiency is in the **authentication**, not in the caller's permissions. 403 means "I know
who you are and you still may not", which tells a correct client there is nothing to retry. Here
there is exactly one thing to retry — the password — and RFC 9110 pairs 401 with a
`WWW-Authenticate` challenge that says *how* to authenticate. RFC 9470 standardises this exact
case as a 401 with `error="insufficient_user_authentication"`; RFC 6750 reserves 403 for
`insufficient_scope`, where re-authenticating cannot help because the problem is what the caller
may do rather than how long ago they proved who they are.

### Results (real output)

```
.venv\Scripts\ruff.exe check .
All checks passed!

.venv\Scripts\alembic.exe check
No new upgrade operations detected.

.venv\Scripts\python.exe -m pytest -q
384 passed in 116.94s (0:01:56)

.venv\Scripts\python.exe -m pytest -q -m "not integration"
170 passed, 214 deselected in 11.43s

tests/integration/test_refresh_concurrency.py, 20 consecutive runs
clean runs: 20/20

.venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
.venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
```

### WHAT WAS NOT CHECKED

- **Freshness does not protect the first N minutes after a genuine login.** A token stolen inside
  that window belongs to a session whose password really was just verified, so it **is** fresh and
  this gate admits it. What covers that case is the `fid` check plus reuse detection: the moment
  the owner refreshes, the family dies and every access token minted from it stops working
  everywhere. Freshness and `fid` cover **adjacent** windows and neither covers the other's. R7 is
  narrowed, not closed.
- **A thief who stole the password passes every gate.** Nothing here changes that.
- **No push notification**, so time-to-discovery is still bounded by the owner's curiosity.
- **Clock dependence.** A backwards clock step makes recent sessions read fresh for the length of
  the step — a negative age is deliberately admitted rather than refused, because refusing would
  turn an NTP correction into a logout for everyone who logged in during the skew. Nothing here
  detects clock tampering by someone who already controls the host.
- **No load or timing measurement.** The gate adds one primary-key lookup on one endpoint and its
  cost under load was not measured (load testing is out of scope by project rule).
- **The migration's backfill was not tested against a large table.** It ran against the dev and
  test databases, which hold a handful of families; `INSERT ... SELECT ... GROUP BY` over a
  production-sized `refresh_tokens` would hold a transaction open for as long as it takes, and
  nothing here measures that.
- **The structural tests read Python source only.** A write through raw SQL, a dynamic `setattr`,
  or a migration would not be seen. Raw SQL is already refused by Ruff S608 and the project's no
  string-built-SQL rule; a migration is reviewed as DDL.
- **Downgrading 0007 loses every `auth_time`** and cannot reconstruct it for families created
  after the migration. Noted in the migration's `downgrade()` docstring; not exercised beyond
  reading it.

### Next task

Phase 2d (CI), or Phase 3 (authorization). Two items from this phase belong to whichever comes
first: the `refresh_token_families` cleanup is still only reachable through
`python -m app.scripts.purge_tokens` (R3 — a command is not a schedule), and the step-up
`auth_time` now exists, so gating a destructive Phase 3 action on it is nearly free and should be
decided when that action is designed rather than bolted on after.

---

## 2026-12-01 — Phase 2c-3: audit events, family-bound access tokens, security-events ✅

Two owner decisions landed first, then 2c-3. **Phase 2c is complete.**

### Owner decisions, implemented before any 2c-3 code

**1. The three 2c-2 gaps written into Phase 4** (`792253d`) — a bounded semaphore around Argon2
hashing, request body size limits plus the unmetered 422 path, and least-privilege database
roles. Each got a DoD rather than joining a vague "security controls" bucket. Two items were
flagged for *design before code*: the hash semaphore's refusal status is a real choice (503 and
429 tell an attacker different things about whether they are throttled or the box is busy), and
its interaction with the D4 timing equaliser has to be analysed first — a semaphore acquired
only on the real password path would reintroduce exactly the oracle D4 exists to close, because
queueing changes response time.

**2. The design correction** (`25b40e3`), below, which is the more important of the two.

### THE CORRECTION: the freshness gate did not hold

Yesterday's design said a thief cannot read the security-events page because the gate requires a
*fresh password login* and the thief holds only refresh tokens. **That was wrong**, and the way
it was wrong is the lesson.

An access token is **self-contained**. It carried `sub`, `jti`, `exp`, `iat`, `iss`, `aud`,
`type` — and nothing tying it to the refresh family it came from. Reuse detection revokes the
family, which stops the thief **minting new** access tokens and does nothing to the one the
triggering rotation already handed them: still signed, still unexpired, absent from the `jti`
deny-list (only logout writes to that). So for up to 15 minutes the thief holds a working
credential, which is long enough to read the page and learn they were detected — the single
fact the whole design exists to withhold.

**It also corrects a stronger claim in the 2c-1 log**, which said revoking the family "kills the
attacker's `R2` as well". True of `R2` *the refresh token*, false of the access token minted
beside it. Reuse detection ended a thief's ability to **renew** access, not their access. The
distinction was invisible because every test asked whether a *refresh* still worked.

The freshness gate would not have saved it either. A thief who stole the **login response**
holds both tokens — they arrive in one JSON body, so a leaked log or a compromised device yields
both — and that access token's family came from a genuine password verification, so under the
recorded design's inherited `auth_time` it was *fresh by construction*. More basically, it was a
gate reading a claim out of a token the attacker is holding, which is the same mistake as
trusting `sub` without checking the signature, one level up.

**The lesson, recorded because it is why designs get written down before being built:** the
original reasoning asked *"what does the attacker not have?"* (the password) and stopped. The
question that catches this is **"what does the attacker still hold that we have not looked
at?"** — and the answer was a credential this project's own docstrings describe as impossible to
un-issue.

### Family-bound access tokens (`fid`)

Every access token now carries `fid`, the id of the refresh family it was minted from. It is in
`REQUIRED_CLAIMS` **and** the independent presence check, and it is parsed to a UUID with the
same care as `sub` — the value goes straight into a database predicate, so a non-UUID has to be
a token rejection rather than an exception in the query layer, where it would surface as a 500
(an availability bug and, since a 500 is distinguishable from a 401, an oracle).

`family_id` is a **required parameter** of `create_access_token` with no default. A default
would let a caller mint a token with no family, or with a placeholder family nothing ever
revokes, which is precisely the hole reintroduced by convenience.

The check is one predicate: a family is alive while some row in it has `revoked_at IS NULL`.
That covers reuse detection, logout **and** a deactivated subject at once, and it needed no new
state — `refresh_tokens` already recorded the fact. What was missing was a way to **ask**.

**The cost:** one extra indexed lookup per authenticated request. `family_id` is already
indexed and the query selects a constant with `LIMIT 1`, so it is an index probe that stops at
the first live row, on a connection already open for the two reads the request does anyway. We
pay it because a revocation mechanism that takes effect in 15 minutes is not revocation — it is
a shorter expiry with extra steps. Not merged into the user lookup as a join, because the two
answer independent questions and fail for different reasons and D6 requires the log to say
which; if profiling ever demands it, the right shape is one query with three labelled `EXISTS`
columns, not a join that loses the labels.

**Two things the correction did not anticipate, both found by running it:**

1. **The check's position matters for the log, not for security.** Placed before
   `get_active_user`, a *deleted* user's token is refused by the family check — deleting a user
   cascades away their refresh rows — and the log says `token_family_revoked` instead of
   `token_subject_not_servable / deleted`, collapsing two of D6's six reasons. Caught by the D6
   test, not by review. Moved after the user lookup, with the reason written into the code so
   nobody tidies the order back.
2. **Logout had a second hole of the same shape.** It denies the `jti` of *the token used to
   make the logout request*. A client that had refreshed first holds an **earlier** access
   token, unexpired, whose `jti` nobody ever wrote down — and it kept working after "log out".
   2c-1 closed the obvious version of "logged out is a lie" and left this one. Both mechanisms
   are now kept: the deny-list survives a purged family, the family check survives a missing
   deny-list row.

### `audit_events`: append-only in the database, and what that does not buy

Append-only is enforced by **triggers**, not by a convention in the service layer — the service
layer is what gets a bug, and "we only ever insert" is a statement about today's code rather
than about the table.

The refusing trigger is **statement-level**, and the second reason is the one that matters:
`TRUNCATE` does not fire row-level triggers *at all*, so a row-level trigger alone would have
left the single fastest way to erase the whole table completely unguarded. (It also means
`DELETE ... WHERE false` is refused rather than silently succeeding, so "did the delete fail?"
stays a reliable signal.)

Verified against the real database:

```
UPDATE   -> ERROR: audit_events is append-only: UPDATE is not permitted
DELETE   -> ERROR: audit_events is append-only: DELETE is not permitted
TRUNCATE -> ERROR: audit_events is append-only: TRUNCATE is not permitted
bad type -> ERROR: violates check constraint "ck_audit_events_event_type_allowed"
```

**What it does not stop is demonstrated, not asserted**, because the application connects as a
role that owns the table:

```
ALTER TABLE audit_events DISABLE TRIGGER ALL;   -- ALTER TABLE
DELETE FROM audit_events;                       -- DELETE 1
ALTER TABLE audit_events ENABLE TRIGGER ALL;    -- ALTER TABLE
rows_before: 1    rows_after: 0
```

Three statements and the history is gone. So the trigger stops application bugs and ordinary SQL
injection — an injected `DELETE` trips it unless the attacker also thinks to disable it — and
does not stop anyone who can issue DDL. **Phase 4c is the other half**, and the control is
marked amber in OWASP_MAPPING rather than green until it lands.

### THE PROBLEM THAT COST THE MOST: `ON DELETE SET NULL` is an `UPDATE`

Migration 0004 shipped with `actor_user_id ON DELETE SET NULL` and a trigger refusing every
`UPDATE`. **A referential `SET NULL` action is implemented as an `UPDATE`.** So from 0004
onwards, deleting a user who had ever done anything failed with `audit_events is append-only:
UPDATE is not permitted` — which is exactly the `ON DELETE RESTRICT` behaviour the model
docstring **explicitly rejects**, reached by accident through a different mechanism.

It surfaced as **18 failures in `test_register.py`**, all asserting zero users, because the
`writes_committed` concurrency tests could no longer clean up after themselves and left two
committed rows in the test database. The failing tests had nothing to do with audit events,
which is what made it worth chasing rather than patching.

This is not a PostgreSQL detail. It is the direct collision of two requirements that cannot both
hold unqualified — *rows never change* and *we can remove the actor from old rows* — because
**anonymisation is a mutation**.

Resolved in migration 0005 by a row-level `UPDATE` trigger permitting exactly one transition:
every other column byte-identical (`IS NOT DISTINCT FROM`, so NULLs compare equal),
`actor_user_id` going non-NULL → NULL and never the reverse, **and no `users` row with that id
existing**. That last condition is what keeps the carve-out narrow and is the reason it is
acceptable: without it, anyone able to `UPDATE` this table could anonymise history at will —
erasing *who* from every row while leaving *what* intact, which is most of the value of an audit
trail. With it, reaching the permitted transition requires the user to already be gone, and
deleting a user is a far larger and louder act than editing a log line.

Verified:

```
DELETE FROM users WHERE email IN (...)   -> DELETE 2, audit rows anonymised, events intact
UPDATE audit_events SET event_type = ... -> ERROR: UPDATE is only permitted to drop the
                                            actor of a deleted user
```

The alternative — drop the FK and let `actor_user_id` dangle, like `workspace_id` — gives
absolute immutability at the cost of making erasure of attribution impossible rather than merely
unimplemented. Recorded as the opposite trade, because choosing between them is policy.

**A consequence worth knowing:** an append-only table **cannot be cleaned up by a test that
commits.** The two `writes_committed` concurrency tests therefore leave audit rows in the test
database permanently. No test in this phase asserts on the whole table — every query is scoped
to the user the test created — which is the same discipline the endpoint itself needs.

### `clock_timestamp()`, not `now()` (migration 0006)

`event_time` defaulted to `now()`, which in PostgreSQL is **`transaction_timestamp()`**: the
moment the *transaction* started, identical for every statement inside it. Right for almost
every column in this schema and wrong for an audit trail.

Two consequences. Two audit rows written in one transaction would be **indistinguishable in
time** — today at most one row is written per request, so production ordering happens to be
fine, but Phase 3 writes several per action and would have inherited the bug. And the ordering
tiebreak is a **random UUID**: `ORDER BY event_time DESC, id DESC` is *stable*, which is all
keyset pagination needs to avoid duplicating or skipping rows, but when the timestamps tie the
resulting order is arbitrary rather than chronological — and a user reading their own security
history in an order unrelated to when things happened is being shown the opposite of what they
asked for.

Found by the test suite: the first ordering assertion failed because *every* audit row in a test
shares the fixture transaction's start time.

`clock_timestamp()` is the wall clock at the moment the statement runs. What is given up is
transaction consistency on this one column, which is the correct trade — an audit event's time
is a fact about the world, not about our transaction boundaries — so it is changed on this table
and nowhere else.

### `alembic check` caught a second thing

After 0006, `alembic check` reported `Detected removed index 'ix_audit_events_actor_time'`: the
index existed in the database (created by raw SQL in 0004) and not in the model's metadata, so
the **next autogenerate would have wanted to DROP it** — a silent performance cliff on the
endpoint's keyset query, delivered by a migration nobody would read closely because it looked
like cleanup. Now declared on the model as well, and `alembic check` reports no drift. This is
the first use of `alembic check` in the project and it earned its place immediately.

### What is audited, and the two deliberate omissions

**Audited:** `user_registered`, `login_succeeded`, `logout`, `refresh_reuse_detected`, and
`login_failed` **only for addresses that exist**.

**`login_failed` for an unknown address writes no row.** Two reasons. *An attacker controls the
volume* — anybody can POST a thousand made-up addresses, and the table is append-only **by
design**, so there is no cleanup path to lean on: the control that makes it evidence is the same
control that makes unbounded growth unfixable. An audit table an anonymous caller can inflate is
a denial-of-service target wearing a compliance badge. And *every row should tie to a real
account* — `actor_user_id` is what makes a row reachable (the endpoint filters on it, an
investigation pivots on it), so a row for an address that was never registered has nobody to
attribute it to and nobody to show it to.

**`rate_limited` and `token_refreshed` are not audited**, for the two halves of the same
argument. `rate_limited` is entirely attacker-driven, so a row per refusal hands an anonymous
caller a write amplifier on an append-only table — using the rate limiter, whose whole job is to
*bound* attacker-driven work, as the trigger. `token_refreshed` is legitimate and relentless:
every client, every fifteen minutes, forever. It would be the overwhelming majority of rows and
would bury the handful that mean something — a page where a user scrolls past two hundred "token
refreshed" lines to find "a session token was reused" has made the important event *harder* to
see.

Both reduce to one sentence worth keeping: **an audit trail is only evidence if a reader can find
the signal in it, and only durable if an attacker cannot choose how fast it grows.**

### Fail closed

Every audit insert shares the action's transaction, so if it raises, the action rolls back and
the caller gets a **500 rather than a 200**. Between "the action did not happen" and "the action
happened invisibly", the first is recoverable — the client retries — and the second is
permanent. The cost is stated rather than discovered: **a fault in the audit path is an outage of
the audited endpoints.** Integrity over availability, which is the right way round for
authentication and would not obviously be right for a read-only reporting endpoint, so it is a
decision about *these* events and not a principle.

Tested on logout *and* login. The logout test is the stronger one because the effect is
observable: after the 500, the refresh family must still be live.

**What that test does and does not prove, stated in the test itself.** The rollback is performed
*by the test*. In production it is `get_db`'s: the session is yielded from inside
`with session_factory() as session:`, so when the route raises, FastAPI closes the generator, the
context manager exits, `Session.close()` runs and the pending work is discarded. The integration
fixture deliberately overrides `get_db` to hand every request the **same** session — that is
what keeps a test inside one rolled-back transaction — so the uncommitted revocation survives
between requests there in a way it never does in a server. Without the explicit rollback, the
next refresh in the test sees the pending `revoked_at` and reports reuse. So what is proved is
the part that matters and the part the test can see: **the revocation was never committed.** The
per-request teardown is a property of `get_db` and SQLAlchemy's context manager, read rather
than exercised, and it is named here instead of being claimed as covered.

### `GET /users/me/security-events`

**No user identifier exists in the route** — no path parameter, no query parameter, no body
field. Identity comes from `CurrentUser`, resolved from a verified token in one place. That is
deliberately stronger than adding an authorization check to `/users/{id}/security-events`: a
check can be forgotten or be subtly wrong about which id it compares, and the classic API1 bug
is a handler that loads by a path id and forgets to ask whose it is. Here there is no input to
get the check wrong about. The scoping predicate also lives in the query's `WHERE` clause, so no
intermediate value ever holds another user's row — two independent reasons, and a test asserts
against the **OpenAPI schema** that no `user_id` parameter exists, so the day somebody adds one
"for admin convenience" it fails.

**Keyset, not `OFFSET`, and the decisive reason is correctness rather than cost.** These rows
arrive *while the user is reading them* — a login, a failed attempt, a logout. With `OFFSET`, a
row inserted between page 1 and page 2 shifts everything down, so the last row of page 1 is
served again as the first row of page 2; a deleted row would skip one. A user auditing their own
account for signs of intrusion is precisely the person who must not be shown a list that
silently duplicates or drops entries. The cost argument stands too: `OFFSET n` produces and
discards *n* rows, so a deep offset is one cheap request for an attacker and an expensive scan
for us.

The cursor is opaque **by contract, not by obscurity**, and deliberately **unsigned**: signing
would imply the value is trusted, and it is not — the query is scoped to the authenticated
caller whatever the cursor contains, so the worst a forged cursor can do is move the caller's own
window. A test hands user B a cursor built from a year-2999 timestamp and a random id — the most
permissive cursor there is — and B still sees only B's rows.

The response is a **three-field allow-list** with a server-rendered summary and no raw metadata,
so the day somebody adds a field to a metadata schema it does not silently appear in an API
response.

**The first BOLA test in this project**, and its shape is the one Phase 3 should copy: two real
users, **both with data**, asserting B sees exactly B's events — the right rows, not merely not
the wrong ones. A filter that returned nothing at all would pass a test that only checked for
absence.

### Non-vacuity probes (real output)

Round one, mutating application code:

```
> PROBE A: remove the family-revocation check from get_current_caller
6 failed, 22 passed in 11.13s

> PROBE B: remove actor_user_id from the security-events WHERE clause (the BOLA filter)
8 failed, 12 passed in 7.16s

> PROBE C: drop the id tiebreak from the keyset ORDER BY
20 passed in 6.99s          <- NO FAILURES

> PROBE D: drop the event_type CHECK constraint from the model
27 passed in 2.93s          <- NO FAILURES
```

**Two probes found gaps, and one of them was in my own probe design.** Probe D was simply wrong:
the `CHECK` constraint lives in the *database*, and removing it from `__table_args__` changes
nothing at runtime — `__table_args__` only feeds autogenerate. Probe C was a real discovery:
removing `id` from the `ORDER BY` changes nothing because `ix_audit_events_actor_time` is
`(actor_user_id, event_time DESC, id DESC)`, so an index scan supplies that order whether the
query asks for it or not. The tiebreak in the `ORDER BY` is **redundant with today's index** and
protects only against the index changing.

What is *not* redundant is the `id` in the **cursor comparison**, and nothing covered it. Added
`test_events_sharing_a_timestamp_are_each_served_exactly_once` — three rows with an identical
`event_time`, walked one page at a time so every boundary falls inside the tie — then re-probed
against the database:

```
> PROBE C': compare the cursor on event_time only, dropping the id tiebreak
1 failed, 20 passed in 8.02s
  FAILED test_events_sharing_a_timestamp_are_each_served_exactly_once

> PROBE D': drop the event_type CHECK constraint from the DATABASE
1 failed, 26 passed in 3.23s
  FAILED test_an_event_type_outside_the_allow_list_is_refused_by_the_database

> PROBE E': drop the append-only triggers from the DATABASE
5 failed, 22 passed in 3.09s
  FAILED test_update_on_audit_events_is_refused_by_the_database
  FAILED test_delete_on_audit_events_is_refused_by_the_database
  FAILED test_truncate_on_audit_events_is_refused_by_the_database
  FAILED test_anonymisation_is_refused_while_the_user_still_exists
  FAILED test_attribution_cannot_be_invented_or_moved

> PROBE F': drop the keyset index from the DATABASE
21 passed in 7.31s          <- correct: correctness must not depend on an index
```

Probe F' passing is the right result and worth stating: the index is a **performance** control,
and every correctness property holds without it. A test that failed when the index was dropped
would be testing the query plan.

Schema restored and verified afterwards: `2 triggers, 1 check, 1 index`. `git status --short`
empty, so no probe was left in the tree.

### Test results (real output)

```
> .venv\Scripts\ruff.exe check .
All checks passed!

> .venv\Scripts\alembic.exe check
No new upgrade operations detected.

> .venv\Scripts\python.exe -m pytest -v
============================ 364 passed in 44.80s =============================

> for i in 1..20: pytest -q tests/integration/test_refresh_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0

> for i in 1..20: pytest -q tests/integration/test_register_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0
```

364 = 307 before this phase + **57 new**: 8 family-bound-token tests, 27 audit-event tests, 21
security-events tests, and 1 extra case the missing-claim test picked up automatically because it
is parametrised over `REQUIRED_CLAIMS` itself and `fid` joined the tuple. No skips, no
deselections.

### Dependency audit (real output)

```
> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
exit=0

> .venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
exit=0
```

**No dependency was added**, again. `uuid`, `base64`, `hashlib`, SQLAlchemy and Pydantic cover
all of it.

### The database role the application uses today

Asked for explicitly, and the answer is the reason Phase 4c exists:

```
SELECT current_user, session_user, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls ...
 current_user | session_user | rolsuper | rolcreatedb | rolcreaterole | rolbypassrls
 apiguard     | apiguard     | t        | t           | t             | t

SELECT d.datname, pg_get_userbyid(d.datdba) AS owner ...
 apiguard      | apiguard
 apiguard_test | apiguard
```

The application connects as **`apiguard`, a SUPERUSER with `rolbypassrls`, which also owns both
databases.** `POSTGRES_USER` in the `postgres` image creates a superuser; nothing in this project
ever created a lesser role. Three consequences: the append-only trigger is advisory (demonstrated
above); the Row-Level Security evaluation planned for Phase 7 would appear configured and do
nothing, because `rolbypassrls` is set; and SQL injection or RCE in the web process inherits
`DROP TABLE`, `COPY ... FROM PROGRAM` (command execution as the database OS user) and read access
to every other database on the cluster.

### Problems found and fixed

1. **`ON DELETE SET NULL` vs the append-only trigger** — the big one, written up above. Found via
   18 unrelated failures in `test_register.py`.
2. **The family check's position collapsed two of D6's six log reasons.** Caught by the D6 test.
3. **`now()` is `transaction_timestamp()`**, so every audit row in one transaction shares a time
   and the user-visible ordering fell back to a random UUID. Found by an ordering assertion.
4. **`alembic check` found a model/database index drift** that would have had the next
   autogenerate drop the endpoint's index.
5. **Two of my own non-vacuity probes were badly designed** (mutating the model where the control
   lives in the schema), and fixing them exposed a genuine coverage gap in the cursor comparison.
6. **Two of my own tests tripped the real rate limits** — nine failed logins against one address
   is six more than 2c-2 permits. Raised through `Settings`, which is legitimate where overriding
   the Argon2 floor would not be: the limiter's numbers are policy configuration, not a security
   floor, which is exactly why production refuses `RATE_LIMIT_ENABLED=false` but accepts any
   limit.
7. **`TestClient` re-raises server exceptions by default**, so the fail-closed tests saw a
   `RuntimeError` instead of the 500 the server really sent. Fixed with
   `raise_server_exceptions=False`, which is also the only way to assert the 500 body does not
   narrate the cause.

### What was NOT checked

- **The append-only trigger is advisory today** (see the role above). Demonstrated, not
  theorised. Nothing in this phase tests what a *least-privileged* role can do, because no such
  role exists yet — Phase 4c.
- **No retention or deletion policy** (accepted risk **R6**). The table grows forever, nothing
  measures it, nothing alerts on it, and a wrong event is permanent — the only remedy would be a
  second row saying so, which nothing writes.
- **A thief reads the security-events page until detection fires** (accepted risk **R7**). The
  window is theft-until-next-refresh, which is R2's window, and this phase does not shorten it.
- **No notification push.** The page is pull-only — no email, no device notification — so the gap
  between a theft and the owner noticing is bounded by their curiosity. There is no email channel
  in this project.
- **No freshness claim.** Deliberately not implemented; the reasoning and the trap (stamping
  `auth_time` at rotation instead of at password verification, which fails open and silently) are
  in THREAT_MODEL R7.
- **Audit writes are not tested under concurrency.** Two simultaneous logins by one user write
  two rows, which is correct by construction (independent inserts, no shared predicate), but it
  is reasoned rather than raced — the same gap 2a had before its concurrency proof.
- **`workspace_id` has no foreign key** until Phase 3, so nothing stops a garbage value in it.
  Nothing writes it yet.
- **The `event_time` ordering is approximate under clock adjustment.** Neither
  `clock_timestamp()` nor `now()` is monotonic if the cluster's clock moves, and neither is commit
  order. True of every timestamp column in this schema.
- **`alembic check` is not in CI**, so the drift it caught today is caught only when somebody runs
  it. Phase 2d.
- **No test for a user with thousands of events.** Pagination is correct at page sizes of 1-3 over
  a dozen rows; nothing exercises the index at a scale where a plan change would show.
- **Audit rows accumulate in the test database** and cannot be removed, because the trigger is
  real. Harmless — they are anonymised and carry no secrets — but it means the test database grows
  with every `writes_committed` run.
- **Nothing verifies that every audited action is audited.** The tests assert that the five
  implemented events fire; nothing fails if a *future* security-relevant action is added without
  an audit call. That is the route-inventory shape of test, and it belongs in Phase 5.

### Next task

**Phase 2d — full git-history secret scan, first push to GitHub, CI.** Not started. The scan has
to happen *before* the first push: once history is on a remote, a secret in an old commit is not
removable by deleting a file — it has to be rotated, possibly after it has already been cloned or
indexed.

---

## 2026-12-01 (phase 2c-2) — Phase 2c-2: rate limiting on the auth routes + token cleanup command ✅

Three owner decisions landed first as one commit, then 2c-2.

### Owner decisions, implemented before any 2c-2 code (`7cc2cee`)

**1. Reuse-detection visibility: no reason code in any API response; a freshness-gated
security-events endpoint in 2c-3.** The rejection is the part worth keeping. Reuse detection
fires exactly when two parties hold one token, and whoever presents it second gets the 401 — so
the caller being told *"your family was revoked because a token was reused"* is at least as
likely to be the thief as the victim. That converts a silent control into a notification that
the attacker was detected, which is the one fact that tells them to act now or fall back to the
credentials still working. A control that announces itself to whoever triggers it has taught the
attacker how to avoid triggering it.

The replacement channel is gated on something the thief does not have. In the T2.6 scenario they
hold **refresh tokens**, not the password — if they had the password the refresh family would be
redundant to them — so a page readable only after a *fresh password login* selects for the owner,
and can then be as specific as the user needs.

One detail decides whether that gate is real, and it is recorded in THREAT_MODEL before the
implementation exists: **"fresh" must mean the time of the password verification that produced
this token's family**, carried as an `auth_time`-shaped claim and *inherited unchanged through
rotation*. A token minted by rotation must not refresh it, or a thief refreshing in a loop stays
permanently fresh and reads the page describing their own detection. "This caller is
authenticated" is no gate at all, because every token in the system traces back to a login.

Its limits went in with it rather than after: pull-only (no email, so the window between theft
and discovery is bounded by the user's curiosity rather than by anything we control), useless
against an attacker who holds the password, and it does not make R2 go away — the user is told
what we observed, not which of theft and a second browser tab it was.

**2. Cleanup gets a management command. No new dependency, no in-process scheduler.** The
in-process timer looks free and is not: the API runs behind N uvicorn workers, so each would
start its own and "purge hourly" in the source silently becomes N overlapping purges per hour —
a number that appears nowhere in the code, because the code says one. It would also tie data
retention to the lifetime of the *web* process, so a scale-to-zero or a restart loop stops
cleanup without reporting it, which is a control that fails silently exactly when the system is
already unhealthy. And it would mean a dependency to re-implement cron.

**3. Mutation testing in Phase 5, scoped to `app/core/security.py` and the token service.**
Those two modules are where a passing suite is most likely to be lying. 2b and 2c-1 each verified
non-vacuity by hand, once — the right check on the wrong mechanism, because it ran on one
afternoon and nothing re-runs it. Scoped rather than whole-repo because the suite pays real
Argon2 cost by D3, and a run nobody waits for is a run nobody does.

### Why a sliding window and not a fixed one

A fixed window is one integer plus a start time and is what most tutorials show. Its flaw is the
boundary: with a limit of 5 per minute, an attacker sends 5 at `11:00:59` and 5 more at
`11:01:00` — ten attempts in two seconds, every one of them inside the rules. **The effective
limit is 2N per window, and the doubling happens exactly when somebody is trying.**

The usual objection to a sliding log is memory, and here it does not apply, because the log is
self-bounding: once a key holds `limit` timestamps the next attempt is refused and *nothing is
appended*. One key can never hold more than `limit` floats, however long the flood lasts. With a
limit of 5 that is five floats.

The dimension that *is* unbounded is the number of **keys**, and that is the one an attacker
controls — the keys come from a source address and from an email in a request body. An uncapped
table would make the control that exists to prevent resource exhaustion the cheapest way to
exhaust the process's memory (T4.5). So insertion into a full table sweeps expired entries first
(free: they cannot change any answer, and in ordinary traffic this is the only step that ever
runs) and then evicts LRU.

**Eviction is itself an attack on the limiter, and LRU is what makes it survivable.** Flood
enough distinct emails and some victim's counter is discarded, resetting their allowance. But
the attacker's own per-IP key is touched on every request they send, so it is by construction the
*most* recently used entry and the last thing eviction reaches — they would have to evict their
own counter to clear a victim's. Degraded, not defeated. LFU would resist better and was
rejected: it needs a frequency counter per key, which is more state in the structure whose size
is the problem, and the decisive argument is that the real fix is the shared store (R4), not a
cleverer eviction policy for state that a restart erases anyway.

The honest cost of refusing-without-appending is that there is no penalty box: a persistent
attacker gets a fresh burst as the window rolls off rather than being pushed further back. That
is asserted by a test rather than left implicit, because the alternative — extending the window
on every refusal — would let anyone who knows a victim's email keep that victim permanently
saturated, which is R5 with the brakes off.

### `time.monotonic`, not `time.time`

A wall clock can jump backwards: NTP correction, a VM resuming from suspend, somebody fixing a
timezone. A backwards jump would make every live window look like it started in the future, and
the limiter would **fail open** — the direction a security control must never fail. Monotonic
time cannot go backwards. The price is that it is meaningless across processes and across
restarts, which costs nothing here because the state is already per-process (R4).

### Three methods on the interface, not one

`check` / `record` / `hit`, because the two rules on `/auth/login` need different things and
collapsing them would make one of the two wrong. The per-IP rule counts *every* attempt, so the
route wants check-and-count in one step (`hit`). The per-email rule counts **failures only**, so
it must `check` before the outcome is known and `record` afterwards only if the password was
wrong. A single `hit()` would count a successful login as an attempt against the account — the
rule protecting an account would throttle the account's owner for using it, under exactly the
conditions that look like normal life (a phone and a laptop both signing in).

`hit()` does both under a **single** lock acquisition, because `check()` then `record()` from the
route would reintroduce the race the lock exists for.

The lock is not optional. FastAPI runs synchronous route handlers in a worker **thread pool**, so
several requests really do reach this object at once; without it, two threads can both read
`limit - 1` and both be allowed. That race produces a limit which is occasionally off by one
under precisely the load an attacker generates, and never in a single-threaded test — which is
why there is one test with 40 real threads on a barrier.

### Why the limit is checked before the Argon2 verify

This is the control, not a micro-optimisation. By decision D3 every login pays a real Argon2id
verify — ~24 ms of CPU and a genuine 19 MiB allocation — and by the timing equaliser it pays that
**even for addresses that do not exist**, so an attacker does not even need valid addresses to
spend it. Checked after authentication, a refused request would still have paid in full: 100
concurrent attempts is ~1.9 GiB resident and every core busy. The limiter would be bounding
*guessing* while doing nothing at all about *resource consumption*, and T4.3 is half the reason
the endpoint needs a limit.

That ordering is why the checks are called explicitly at the top of each route handler rather
than declared as `dependencies=[Depends(...)]`. A dependency is tidier and would make the
ordering a property of FastAPI's resolution order — true today, invisible in the route, and
verifiable only by someone who already knows the framework's internals. The cost is that a new
auth route could forget to call them, which belongs to Phase 5's route inventory test.

### Two rules on two axes, because neither sees the other's attack

- **Per IP, counting every attempt.** The only rule that notices one origin trying a thousand
  accounts once each. No per-account counter can see that: every account received one attempt.
- **Per email, counting failures only.** The only rule that still works when the attempts arrive
  from a thousand different addresses, which is what a botnet is. Every per-IP counter sees one
  request and is perfectly happy.

`test_the_two_login_rules_fire_independently` asserts they trip at **different attempt counts**.
That specific assertion is what proves there are genuinely two rules: if one were accidentally
enforcing the other's numbers, both halves would still refuse eventually and the suite would pass
with a single control wearing two names.

### Throttling, never lockout

Lockout disables the account after N failures and needs something — an admin, a timer, an email
link — to re-enable it. That hands an attacker a **persistent** denial of service for one request
per victim, against any address they can guess, and addresses are discoverable by design. It also
creates an unlock flow, which becomes its own attack surface: a helpdesk to socially engineer, or
an "unlock" link that is a password reset wearing a different name.

Throttling sets no state on the account at all. `is_active` is never touched — asserted on the
**row**, not inferred from a 200, because a future change that flipped it would still return 401s
during the window and look identical from outside — and the allowance returns on its own. The
failure mode degrades and self-heals instead of latching.

The cost is **R5**: an attacker who knows an address can spend that address's failure allowance
and slow the owner's logins. Kept anyway, and the honest statement is in THREAT_MODEL: *there is
no configuration of these two rules that resists both distributed guessing and distributed
targeted throttling.* They pull in opposite directions. We chose the side where the failure is
lost availability rather than a cracked password, and the 15-minute window (rather than an hour)
is where that concession is actually made.

### `X-Forwarded-For` is ignored by default

It is a request header. Anyone can send it, with any value. A limiter that believes it
unconditionally has **no per-IP limit at all** — the attacker increments the header on every
request, lands in a fresh bucket each time, and the control reports healthy while counting
nothing. It is worse than merely useless: it also lets them attribute their traffic to an address
of their choosing and throttle a chosen third party (T4.4).

So the header is read only when the direct peer is in `TRUSTED_PROXIES`, which is **empty by
default** — a deployment with no proxy is correct by doing nothing, and a deployment with one has
to say so. When the peer *is* trusted, the list is walked **from the right**, skipping trusted
hops, and the first remaining entry is the client. Right-to-left matters: the rightmost entries
were appended by infrastructure we control, the leftmost were supplied by the original caller.
Taking the **first** entry — the common implementation, and what most tutorials show — is
equivalent to trusting the client, because a caller can send `X-Forwarded-For: 1.2.3.4` and have
their own address appended after it. A candidate that does not parse as an IP address is
discarded, because otherwise the caller is writing arbitrary strings of arbitrary length straight
into the table whose size is bounded on purpose.

Both halves are tested. `test_a_spoofed_x_forwarded_for_does_not_escape_the_per_ip_limit` alone
would also pass if the header were simply never read, which is not the behaviour we want — so
`test_the_header_is_believed_when_the_peer_is_a_trusted_proxy` pins the other direction.

A matching start-up refusal went in with it: a `TRUSTED_PROXIES` entry that is not a valid IP
address refuses the boot, **in every environment**. The typo fails *safe* in the narrow sense,
and that is exactly why it cannot be tolerated — the operator who added the entry believes the
header is honoured, it is not, so every request behind that proxy is attributed to the proxy's own
address and the entire internet shares one bucket. The per-IP limits then throttle all legitimate
users together, and the deployment has a self-inflicted outage whose cause is a silently ignored
string in a config file. A CIDR range is in the test's parametrisation on purpose: it is the most
plausible mistake, because it is what the equivalent setting accepts in several other frameworks.

### Why the email is hashed into the key

The limiter's keyspace would otherwise be a plaintext directory of every address anybody has
tried to log in as, sitting in process memory and in any heap dump or core file taken from it. It
is **data minimisation, not secrecy**: the digest is unkeyed and the space of email addresses is
guessable, so anyone who can read the keys and wants a specific address confirmed can hash it
themselves. It removes the bulk-readable list, and that is all it claims to do.

What keeps the keyspace and `normalize_email` from drifting apart is not the docstring but
`test_the_same_address_in_a_different_case_shares_one_bucket`. Without it, a caller who forgot to
normalise would hand out a fresh allowance per capitalisation — a free multiplier on the
per-email limit that no comment would catch.

### `RATE_LIMIT_ENABLED` is refused in production

The flag exists so a developer can poke at the API by hand without tripping a limit. In
production it is the difference between bounded and unbounded guessing, and a control that can be
switched off by one environment variable **will** be switched off by one environment variable —
during an incident, by somebody debugging a 429, at 3am. Refusing to start is the only moment
that decision is visible.

Note this is treated *differently* from the Argon2 floor (D3), which applies in every environment
including tests. The asymmetry is deliberate and is recorded in a test: a weak hashing parameter
buys a developer nothing but faster tests and weakens a stored credential, while a disabled
limiter locally protects a database of fake users from nobody. For the same reason, the limiter's
*numbers* are ordinary configuration rather than a floor — so the test suite overriding them is
legitimate, where overriding Argon2 would not be.

### The cleanup command

`python -m app.scripts.purge_tokens`. Output is two counts and a status, nothing else, because
cron mails its output and schedulers ship it to log aggregators — both with weaker access control
than the database the rows came from. An exception prints its **type** and not its message: a
psycopg connection failure can echo the connection string back (host, user, database), and in
this project a secret that reaches any output is a secret that gets rotated (see the Phase 1
incident above). The type is enough to tell "database unreachable" from "schema wrong"; the detail
belongs in the application log, which passes through the redaction filter. The test feeds it an
exception whose message contains a fake password and asserts that string never appears in stdout
or stderr.

`main()` takes an optional `session_factory` — the same injection seam `create_app` uses for
`Settings` — so the tests hand in a factory bound to their rolled-back transaction. The
alternative is driving a subprocess against a database it commits to for real: slower, and a test
that leaves debris when it fails.

### Non-vacuity probes (real output)

```
> probe A: remove the per-IP check from /auth/login
7 failed, 2 passed in 5.72s

> probe B: remove the per-email check from /auth/login
3 failed, 6 passed in 3.76s

> probe C: enforce both limits AFTER authenticate_user (i.e. after Argon2)
1 failed, 8 passed in 4.07s
  FAILED test_argon2_is_not_called_for_a_rate_limited_request
```

Probe C is the one that matters most, and the number to notice is **1**. Every limit still fires
when the checks run after the hash, so every other test in the file still passes — which is
exactly why it would have shipped unnoticed without a test aimed at the ordering specifically.
One test failing, and that test, says the ordering is guarded and says what guards it.

`git status --short` was empty after restoring, so no probe was left in the tree.

### Test results (real output)

```
> .venv\Scripts\ruff.exe check .
All checks passed!

> .venv\Scripts\python.exe -m pytest -v
============================ 307 passed in 40.67s =============================

> for i in 1..20: pytest -q tests/integration/test_refresh_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0

> for i in 1..20: pytest -q tests/integration/test_register_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0
```

307 = 229 before this phase + 78 new: 23 limiter unit tests, 29 settings/wiring unit tests, 22
rate-limit integration tests, 4 purge-command tests. No skips, no deselections.

### Dependency audit (real output)

```
> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
exit=0

> .venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
exit=0
```

**No dependency was added.** `collections.deque`, `threading.Lock`, `time.monotonic`,
`hashlib` and `ipaddress` are the entire mechanism. This was a constraint, not an accident: the
obvious packages (`slowapi`, `limits`) would each have brought a dependency tree into the
authentication path to implement about eighty lines of arithmetic.

### Problems found and fixed

**1. Building an app silently destroyed the test's log capture.** Two logging assertions failed
while the exact event they were looking for sat visible in the captured stdout. `create_app()`
calls `configure_logging()`, which **replaces the root logger's handlers** — and the new
`rate_limited` fixture is a factory called from inside the test body, so it always ran *after*
`captured_logs` had installed its buffer, throwing that buffer away. The existing log tests never
hit this because their app is built during fixture setup, before the capture.

The fix restores the root handlers around `create_app()` in the fixture, the same shape as the
Argon2 restore already in `app_factory`: **building an application must not reconfigure the test
harness around it.** Worth recording because of the failure mode — the assertions were made
against an empty string, so they failed *honestly*, but a weaker assertion (`"token" not in
text`) would have **passed** against that same empty string. A test that proves an absence has to
prove it against a buffer that was actually being written to.

**2. One of my own tests measured the wrong control.** `test_the_per_email_rule_counts_failures_
and_not_successes` logs in successfully several times before failing twice. Those successes are
counted against the **per-IP** rule — correctly, it counts every attempt — so with the default
test limit of 5 the per-IP rule fired first and the test was asserting the per-email rule while
exercising the other one. Fixed by raising the per-IP limit out of the way, which is the same
isolation technique `nth_email()` exists for and which I had applied everywhere except there.
The generalisable lesson: with two rules on one endpoint, every test of one of them has to state
how the other was kept out of the way, or the test name is a claim the test does not support.

**3. Access tokens do not cross apps; refresh tokens do.** The logout test logged in through the
default `client` fixture and logged out through the rate-limited one, and got
`InvalidSignatureError`. Every app built by `make_settings()` gets a fresh random `SECRET_KEY`, so
a JWT signed by one is rightly refused by another — the signature check working as designed. The
refresh test, doing the same cross-app thing, passed, because refresh tokens are **opaque and
database-backed** (D5): they carry no signature, so the only thing that has to agree between the
two apps is the shared session. A small, clean demonstration of the difference between a
self-validating credential and a stateful one.

**4. `main()` owns the session it is given.** `test_the_output_contains_no_token_digest_or_
identifier` raised `DetachedInstanceError` reading `user.id` *after* calling the command: the
command's `with session_factory() as session` closes the session on the way out, expunging every
ORM instance. That ownership is correct for the production path, where the command really does
open and close its own session, so the test reads the ids it needs beforehand and says why.

### What was NOT checked

- **The limiter's state is per process** (accepted risk R4) and nothing here tests the behaviour
  with more than one worker, because with more than one worker the behaviour *is* the risk: the
  configured numbers hold only at one worker. Untested because it is unfixable without the shared
  store, not because it is unimportant.
- **No Redis implementation exists.** The interface is written so one is a substitution, and that
  claim is reasoned, not demonstrated — nothing has ever been substituted for
  `InMemoryRateLimiter`. The first real implementation is where an interface's seams get found.
- **Nothing under load.** Two or forty threads in a test is not contention at scale, and measuring
  that would be load testing, which is permanently out of scope. So the lock's cost under real
  concurrency is unmeasured — it is a few microseconds of dict and deque work with no I/O inside
  it, but that is an argument, not a measurement.
- **No test for limiter behaviour across a clock that jumps.** `time.monotonic` is used precisely
  so it cannot, and the tests use a fake clock that only moves forward. A test that drove the
  clock backwards would be testing a situation monotonic time forbids.
- **IPv6 is accepted in `TRUSTED_PROXIES` but no request test uses an IPv6 peer.** The validator
  is tested with `::1` and `2001:db8::1`; the forwarding path is only exercised over IPv4.
- **No CIDR support in `TRUSTED_PROXIES`.** Exact addresses only, and a CIDR entry is *refused* at
  start-up rather than silently ignored. A deployment behind a pool of proxies must list them.
- **422 requests are not counted.** A malformed body is rejected by FastAPI's validation before
  the handler runs, so it never reaches the limiter. Those requests hash nothing and write nothing,
  so the resource argument is weak — but it is a path that is not rate limited, and it is a path
  an attacker can generate.
- **`/auth/logout` is deliberately not limited** (reasoning in the route docstring and tested as a
  decision), so an authenticated caller can make unbounded deny-list writes. Bounded by the fact
  that they must already hold a live credential.
- **Nothing limits total concurrent in-flight Argon2 hashes.** The limiter bounds requests per key
  per window, not simultaneous memory use. 10 permitted logins arriving in the same millisecond
  still allocate ~190 MiB at once, and the per-IP limit does not see ten different source
  addresses as one event. A concurrency semaphore around hashing is the control for that and does
  not exist.
- **The per-email log event carries no account identifier**, only a truncated digest — by design,
  because resolving the account is the work the refusal exists to avoid. The consequence is that
  an operator cannot tell *from the log alone* which account is being attacked. Per-account
  visibility is 2c-3's job.
- **R5 is not detectable today.** An attacker slowing a victim down looks, in the logs, like
  per-email refusals clustering on one digest. Nothing alerts on that, and the victim is told
  nothing — they see a 429 indistinguishable from the service being busy.
- **No audit table.** 2c-2 adds one more structured *log* event (`rate_limit_exceeded`). A log can
  be rotated away, filtered or never shipped. Phase 2c-3.
- **Cleanup is still not scheduled** (R3). The command exists and is tested; the crontab line is
  in the README and nothing in this repository can detect a deployment that omits it.
- **No HTTPS**, unchanged from 2c-1. A rate limit keyed on a source address means nothing against
  an attacker who can read and replay the credentials in transit.

### Next task

**Phase 2c-3 — append-only `audit_events` + `GET /users/me/security-events`.** Not started. The
design, including the freshness-gate detail that decides whether it works, is in THREAT_MODEL.

---

## 2026-12-01 (earlier) — Phase 2c-1 re-verification after an interrupted session ✅

No code changed. The previous session was interrupted **while writing the Phase 2c-1 final
report**, so the question this session had to answer first was not "is the code good" but "is
anything only in the working tree". It was not: `git status --porcelain` was empty and `git log`
ended at `418caff docs: log phase 2c-1 and mark its DoD honestly`. Every piece of 2c-1 — the
migration, the service, the routes, the tests, the docs — was already committed as its own
logical step. The interruption cost the *report*, not the work. That is the per-step commit rule
paying for itself: the recovery was a re-run, not a reconstruction.

Every number below was produced in this session. **None was copied from the interrupted one**,
because a figure reused across a crash is a figure nobody has actually seen hold twice.

### Environment note

The Docker daemon was not running at session start (`docker compose up -d` failed with
`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`). Docker
Desktop lives at `C:\Users\user\AppData\Local\Programs\DockerDesktop\`, not under
`C:\Program Files\`. Started it, waited for the daemon, then brought the container up. Recorded
because "integration tests fail" and "the daemon is down" look identical from the pytest output,
and an environment failure is a failure, not a pass.

Both databases were already at head — `alembic upgrade head` and `alembic -x db=test upgrade
head` each reported no migration to run, confirming `0003` was applied before the interruption
and not left half-done.

### Re-verification results (real output)

```
> .venv\Scripts\ruff.exe check .
All checks passed!

> .venv\Scripts\python.exe -m pytest -m "not integration" -q
111 passed, 118 deselected in 2.65s

> .venv\Scripts\python.exe -m pytest -v
============================ 229 passed in 20.47s =============================

> for i in 1..20: pytest -q tests/integration/test_refresh_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0

> for i in 1..20: pytest -q tests/integration/test_register_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0

> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
EXIT: 0

> .venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
EXIT: 0
```

229 is the same total as the 2c-1 entry, and the split is unchanged: 111 unit + 118 integration.
The wall time differs (20.47s vs 29.42s) because the machine was otherwise idle this time; the
test count is the number that carries meaning, not the duration.

The register concurrency file was run 20× as well, which the 2c-1 entry did not do — it ran 20×
only on the refresh race. Phase 2a's race is older code and nothing in 2c-1 touched it, but
"older and untouched" is an argument, and the point of these runs is that a race either survives
repetition or it does not.

### What this session did NOT establish

- **A 20× pass is not proof of correctness under concurrency.** It is 20 samples from one
  machine, one PostgreSQL version, one isolation level (READ COMMITTED), and one scheduler. It
  raises confidence that the race is not *frequently* lost; it cannot show the window is closed.
  The argument for closure is the conditional `UPDATE`, and the tests exist to catch that
  argument being wrong — not to replace it.
- **`pip-audit` clean is a statement about today.** It means no advisory *published and indexed
  so far* matches these pins. It will be false the day one is, with no commit of ours in between.
  Phase 2d moves this to a schedule for exactly that reason.
- **Nothing new was tested.** The ten gaps listed under "What was NOT checked" in the 2c-1 entry
  are all still open, unchanged — rate limiting, the audit table, scheduled cleanup, the
  reuse-detection notification path, the untested family/logout races, load, non-default
  isolation levels, rotation storms, HTTPS, and cookie transport. Re-running a suite closes none
  of them, and R2 and R3 remain unchecked on the DoD.

### Next task

**Phase 2c-2 — rate limiting on the auth routes.** Not started.

---

## 2026-11-30 — Phase 2c-1: refresh tokens, rotation, reuse detection, logout ✅

Four owner decisions landed first, one commit each, then 2c-1.

### Owner decisions, implemented before any 2c-1 code

**1. Advisory URLs, and a correction to my own count** (`65b437e`). Every python-jose and
`ecdsa` advisory now carries its URL, grouped by underlying issue rather than listed flat.
Collecting them turned up an error in the 2b entry: it said anyone pinning 3.3.0 "carried **7
OSV advisories**". OSV does return 7 IDs for `python-jose==3.3.0` — but four are aliases of one
another, and one of the remaining three is a **withdrawn duplicate** (`GHSA-h4pw-wxh7-4vjj`:
*"withdrawn because it is a duplicate of GHSA-cjwg-qfpm-7377"*). The honest figure is **2
distinct underlying issues**, one still unfixed in 3.5.0.

Two issues — one an authentication bypass unfixed four years on — is already sufficient grounds.
Inflating it to seven made the argument *look* stronger while making it easier to dismiss, and
the project's own rule is that a finding needs checkable evidence. The generalisable lesson is
recorded with it: **an advisory count from a vulnerability database counts rows, not bugs**, and
quoting one without collapsing aliases reports the database's indexing scheme rather than the
software's security.

**2. Decisions D3–D6 written into `CLAUDE.md`** (`e7e5e16`), each with its reasoning rather than
just its verdict: the Argon2 floor applies everywhere including tests (an escape hatch for tests
is the same hatch someone reaches for in production, and a floor with a documented bypass is a
suggestion); the dummy hash is never derived from `SECRET_KEY` (that would give the signing key
a second job, run it through a different algorithm, and make the dummy hash a weak oracle on the
key); refresh tokens will be opaque digests; and auth failures stay byte-identical to the client
while the internal log distinguishes every reason.

**3. `REFRESH_TOKEN_EXPIRE_DAYS` and a single token-policy block** (`70736a7`). Default 7, floor
1, ceiling 30. The two lifetimes sit together because they are *one policy* and only mean
anything against each other — scattered, a deployment ends up with a 60-minute access token and
a 30-day refresh token and nobody notices that the pair gives away most of what the short access
lifetime was for. Each bound is a refusal with a reason, and each is asserted by a test:

- **access ceiling 60 min** — above it the refresh mechanism is pointless, because the access
  token outlives the window in which revoking anything would matter;
- **refresh floor 1 day** — below it the pair is *worse* than useless: users re-login constantly
  **and** there is a second credential to steal;
- **refresh ceiling 30 days** — a stolen refresh token that is **never used** cannot be caught
  by reuse detection, because nothing is reused. Expiry is the only thing that eventually closes
  that door.

**4. Deleted vs deactivated, distinguished internally** (`495aef6`). `get_active_user()` now
returns `User | SubjectNotServable` rather than `User | None`. An enum, not a boolean, because it
is what stops a future caller re-conflating the two with `if user is None`, and its values double
as the log's `reason` field so adding a case cannot silently log nothing. The response stays
byte-identical, asserted **including headers** with a shared `X-Request-ID`.

### Why opaque refresh tokens rather than JWTs

The purpose of a refresh token is to be the half of the pair we **can** take back. A JWT
validates itself, which is its selling point — and the moment revocation is required, the
database has to be consulted on every use anyway, at which point the JWT's advantage is gone and
we are still paying for it:

- a JWT payload is base64, not encryption, so a thief who finds one in a log learns the user id,
  the issue time and the expiry. An opaque token is **43 characters of noise**: it says nothing
  about whose it is or what it opens;
- a JWT has an `alg` header, so it has an `alg: none` and an algorithm-confusion story. A random
  string has no parser to attack and no claim validation to get wrong;
- rotation and family tracking need server-side rows regardless (`family_id`, `replaced_by_id`),
  so there is no statelessness left to preserve.

### Why SHA-256 here, when passwords get Argon2id

This looks inconsistent with `app/core/security.py` two hundred lines above, and it is worth
being precise about why it is not. **The two hash functions are solving different problems.**

Argon2's slowness compensates for **low entropy**. A human-chosen password carries maybe 20–40
bits of real entropy, so an attacker holding the hash can enumerate the *plausible* space —
wordlists, mutations, previous breaches. Making each attempt cost ~24 ms and 19 MiB multiplies
that enumeration cost into something uneconomic. The slowness is not protecting the hash
function; it is protecting a weak secret.

A refresh token has no weak secret to protect. `secrets.token_urlsafe(32)` is 32 bytes from the
OS CSPRNG: **2^256 equally likely values, no structure, no human pattern, nothing to guess
*at***. There is no plausible subspace to enumerate, so brute force is infeasible whether an
attempt costs 24 ms or 24 nanoseconds. Argon2 would multiply a cost that is already effectively
infinite and buy exactly nothing.

What it *would* cost is concrete, which is what makes this a decision rather than a shortcut:

1. every refresh request would pay ~24 ms of CPU and 19 MiB of RAM, on an endpoint clients call
   automatically and repeatedly — so the "stronger" choice is also a self-inflicted
   denial-of-service lever (T4.2);
2. **decisively:** Argon2 salts every hash with fresh randomness by design, which makes the
   digest **non-deterministic**. `WHERE token_hash = :hash` cannot work. Looking a token up
   would mean loading every unexpired row and running a 24 ms verify against each one — a lookup
   that scales with the number of live sessions, on an unauthenticated endpoint. That is a
   *worse* security property than the one being bought.

A deterministic digest is a **requirement** of the lookup, not a convenience.

Why hash at all, then? Preimage resistance, for one specific threat: a database leak — a backup,
a read-only SQL injection, an over-broad analytics grant, a curious DBA — must not yield usable
credentials. SHA-256 gives exactly that and nothing we do not need. **No pepper either**: a
keyed digest defends against precomputation, and there is no precomputation to defend against.
Rainbow tables exist for passwords because the input space is small; nobody has a table of 2^256
random strings. A key would be a second secret to manage, rotate and lose, for no threat we face.

### Rotation: the atomicity decision, which is the whole correctness story

Claiming a refresh token is a **single conditional statement**:

```sql
UPDATE refresh_tokens SET revoked_at = now()
 WHERE token_hash = :hash AND revoked_at IS NULL
RETURNING id, user_id, family_id, expires_at
```

Two requests presenting the same token both run it. The first matches a row and locks it. The
second **blocks** — PostgreSQL cannot answer yet, because the first may still roll back. When
the first commits, the second re-evaluates its `WHERE` clause against the *new row version*
(PostgreSQL's EvalPlanQual behaviour for `UPDATE`), `revoked_at IS NULL` is now false, and it
matches **zero** rows. Exactly one caller can ever claim a given token, and the arbiter is the
database rather than a lucky interleaving.

**Why not `SELECT ... FOR UPDATE` then `UPDATE`.** It is also correct, and it is *two
statements*: the check and the set are separated by application code, so correctness depends on
a developer remembering `FOR UPDATE` — and dropping it in a later refactor reintroduces the race
**silently, with every test still passing**, because a race does not fail until it is raced.
Here the correctness lives inside the SQL: there is no window to forget about, and no
read-then-write at all. Probe C below shows what removing the condition actually does.

**Deliberately not in that `WHERE` clause: `expires_at > now()`.** Filtering on it would make an
expired token match zero rows and land it in the "could not claim" branch beside genuine reuse —
where, being un-revoked, it would be indistinguishable from an anomaly. An expired token is
claimed and *then* rejected instead, which also revokes it on the way out.

### Reuse detection, and the theft it catches

A failed claim is triaged three ways: **no such row** (unknown — nothing to revoke), **row
already revoked** (reuse — revoke the entire family), **row live but unclaimable** (unreachable;
logged as the anomaly it would be rather than treated as reuse, because revoking a family for a
reason we do not understand is worse than a generic 401).

The scenario: an attacker steals refresh token `R1` — from a log file, a backup, a compromised
device, a leaked crash dump.

- **The attacker uses it first.** They get `R2` and access. Later the legitimate client presents
  `R1`, because that is still the token it holds, and `R1` is already revoked. That can only
  mean somebody else used it. The **entire family** dies, killing the attacker's `R2` too, and
  the user is forced to log in again — so they notice.
- **The legitimate client uses it first.** It gets `R2`. The attacker presents `R1`, which is now
  revoked, and the same thing happens.

The crucial property is that **there is no ordering in which the theft stays quiet.** Without
rotation, a stolen refresh token is valid for its whole lifetime and nothing distinguishes the
thief's use from the owner's — the theft is undetectable *by construction*. Rotation converts
"an attacker shares the session indefinitely" into "the next refresh by either party ends the
session for both", and reuse detection performs that conversion.

Revoking only the replayed link would leave the thief holding the one that still works, which is
the opposite of the intended effect. That is why the test asserts the family's **newest** token
also stops working, not merely that the replay returned 401.

**The cost, named rather than buried (accepted risk R2).** A client that legitimately refreshes
twice with the same token — two tabs, a retry whose response was in fact delivered — is
byte-for-byte indistinguishable from a thief and loses its family. The alternative is a grace
window in which a replayed token is honoured, which is precisely the interval an attacker wants:
the one where a stolen token works *and* the theft goes unreported. Any heuristic narrowing it
(same IP, same user agent, within N seconds) is bypassable by an attacker who controls those
signals and a false-negative generator against mobile clients that change IP routinely. The
OAuth 2.0 Security BCP recommends family revocation for the same reason. **The trade-off in one
line: we prefer an occasional unexpected logout to an interval in which a stolen refresh token
is silently valid.** The fix belongs in the client — serialise refreshes behind one in-flight
lock — and that is written into the threat model rather than left for a support ticket.

### Absolute session lifetime: expiry is inherited, not extended

A rotated token keeps the expiry of the token it replaced, so `REFRESH_TOKEN_EXPIRE_DAYS` is an
**absolute maximum session lifetime**, not a sliding window. A sliding window is more convenient
and is what most implementations do, but it means an attacker who keeps a stolen family alive by
refreshing it **never faces an expiry at all** — and the only other thing that would stop them,
reuse detection, requires the victim to also present a token. A session that renews itself
forever has no outer bound. The price is that active users log in again every 7 days, which is a
price we can state.

### Logout: both halves, or it is a lie

Logout revokes the refresh family **and** the access token's `jti`. Leaving either out makes
"logged out" false in a different way:

- **refresh only** — the current access token keeps opening every endpoint for up to 15 more
  minutes, so the user is told they are logged out while their credential still works;
- **access only** — the refresh token mints a replacement immediately, so the logout lasts
  exactly as long as the client chooses to honour it.

One commit for both, because a partial logout is the worse failure mode: the user believes the
session is over and the attacker can mint a new access token.

**Another user's refresh token: always 200, nothing changed.** The ownership test is in the
service's `WHERE` clause, so such a token is never *found* — there is no code path on which it
could be acted upon. The alternative (fetch by digest, then compare `user_id`) is **one
forgotten comparison away** from letting any authenticated caller log out anyone by digest,
which is the shape of bug OWASP API1 is about. The uniform 200 also keeps the endpoint from
being an oracle for whether a token found in a log is still live.

The caller's **own** access token is still revoked in that case, because they did authenticate
with it and did ask to be logged out; honouring the half of the request that is unambiguously
theirs beats refusing both.

### The deny-list, and why not an allow-list

`revoked_access_tokens` uses the `jti` **as its primary key** — no surrogate id, so the same
jti cannot be denied twice, and the hot path (a read on every authenticated request) is the PK
index. An *allow-list* of issued tokens would be a row per minted access token, one per refresh
per client per 15 minutes, and would make the access token stateful — removing the reason it is
a JWT at all. A deny-list holds only what somebody actually revoked, so it is small, and it is
bounded for free: a row is deletable as soon as the token it names would have expired anyway,
because after that ordinary `exp` verification refuses the token unaided.

The cost, plainly: **one extra primary-key lookup on every authenticated request**, on top of
the user lookup. That is the price of immediate revocation, and it is the same trade 2b already
made for `is_active`.

### Index decisions, including the one not taken

- `uq_refresh_tokens_token_hash` — a *correctness* guarantee, not only an index: two rows sharing
  a digest would make rotation ambiguous about which row to revoke.
- `ix_refresh_tokens_family_id` — revoking a family is not a rare administrative action. It runs
  on every logout **and every reuse detection**, i.e. exactly when the system is under attack
  and least wants a sequential scan.
- `ix_refresh_tokens_user_id` — PostgreSQL does **not** index a foreign key column
  automatically. Without it, deleting a user requires a sequential scan of this table to find
  the rows to cascade.
- **No index on either `expires_at`.** The only query filtering on it is the cleanup `DELETE`,
  which removes a large fraction of the table when it runs; PostgreSQL picks a sequential scan
  for that regardless, so an index would add write cost to every token issued and buy no read.
  This is the one index call here that could go either way, and it is recorded as such rather
  than quietly guessed.

`ON DELETE CASCADE` on `user_id`, so deleting a user cannot be blocked by — or leave behind —
their live sessions. `ON DELETE SET NULL` on the self-referential `replaced_by_id`, so cleaning
up an old link never cascades into deleting a newer, live token.

### Data minimisation, as an asserted property

Neither table stores an IP address or a user agent, although both are trivial to capture here
and would make an incident investigation richer. Omitted on purpose:

- an IP address is personal data in the GDPR sense and a user agent is a fingerprinting surface;
  collecting either means a retention policy, a subject-access answer and a breach consequence,
  per row;
- they would not improve any control we implement — reuse detection keys off the **token**, not
  its origin. "Alert if the refresh IP changed" sounds useful and is mostly a false-positive
  generator: mobile clients change IP constantly, and an attacker behind the same NAT or VPN
  exit looks identical to the user;
- the honest version: this is a learning project with no incident-response process, so the data
  would be collected for a use that does not exist.

It is a **test** (`test_no_ip_or_user_agent_is_recorded`) and not a comment, because a column
added later "just in case" is exactly the quiet scope creep this project is supposed to notice.

### Problems found during this session

**The redaction filter caught my own log field — and the fix was to rename the field, not the
filter.** `revoke_family()` logged `extra={"tokens_revoked": 2}`, and the assertion came back:

```
>       assert log_events[0]["tokens_revoked"] == 2
E       AssertionError: assert '[REDACTED]' == 2
```

`app/core/logging.py` matches any `extra=` field whose **name** contains `token`
(case-insensitive substring) and replaces the value. A *count* is not a credential, so the
filter over-matched. The tempting fix is to narrow the regex — and it is the wrong one: the
substring match is deliberately broad **because a filter that under-matches leaks**, and the
cost of over-matching is a renamed metadata field. So the fields became `revoked_count`,
`revoked_session_count`, `refresh_rows_deleted`, `denylist_rows_deleted`, and a note went into
`revoke_family()`'s docstring so the next person does not "fix" the filter instead.

**A wrong assertion of mine, corrected rather than coerced.** I had asserted
`revoked_count == 2` on reuse detection. It is **1**: `revoke_family` only touches rows that are
still live, and `R1` was already consumed by the rotation. The count means "live tokens killed
by this detection", which is the number an operator actually wants — *how many working
credentials did this take away*. That the whole family is dead afterwards is a different claim,
and it is asserted against the database in a different test. The code was right; the expectation
was not.

**A test-suite refactor that was overdue.** `test_login.py` and `test_refresh.py` test two
halves of one flow and must agree about it, and my first draft of `test_refresh.py` tried to
*import fixtures by name* from `test_login.py` — which looks like it works and then fails lint
as 41 redefinition errors. The real problem underneath was that each file would have owned its
own `EMAIL` and its own `_login()`, so the day the login contract changed only one would be
updated and the other would keep asserting the old contract against a passing test. Constants
and helpers moved to `tests/integration/auth_helpers.py`; the shared fixtures moved to
`conftest.py` (pytest only collects fixtures from conftest files).

### Non-vacuity evidence (real output)

```
PROBE A   reuse detection disabled (revoke only the replayed token, not the family)
          -> 2 failed
            test_reusing_a_rotated_token_revokes_the_entire_family
              AssertionError: [('53533ddb-...', None), ('1b3ac4b3-...', datetime(...))]
              - the family's newest token is still live
            test_reuse_detection_logs_the_user_and_the_family

PROBE B   deny-list check removed from get_current_user
          -> 3 failed
            test_logout_revokes_both_the_access_token_and_the_refresh_family
            test_logout_still_revokes_the_callers_own_access_token_when_the_refresh_token_is_not_theirs
            test_the_deny_list_only_affects_the_revoked_token
              AssertionError: assert 200 == 401   <- the "logged out" token still works

PROBE C   rotation UPDATE made unconditional (WHERE revoked_at IS NULL removed)
          -> 1 failed
            test_two_simultaneous_refreshes_of_one_token_yield_exactly_one_success
              At index 0 diff: 'rotated' != 'rejected'
              - BOTH threads succeeded: the race, reintroduced exactly as predicted
```

Probe C is the most informative of the three: it shows that the single conditional `UPDATE` is
not stylistic. Remove the predicate and two concurrent refreshes of one token both succeed,
which is precisely the duplicate-session bug the statement exists to prevent.

`git status --short` was empty after restoring, so no probe was left in the tree.

### Concurrency test (real output)

```
> for i in 1..20: pytest -q tests/integration/test_refresh_concurrency.py
PASSED RUNS: 20 / 20   FAILED RUNS: 0
```

Two tests, no `time.sleep` anywhere, every wait timed out so a deadlock fails instead of hanging
the suite.

**Test 1 — two threads on a `threading.Barrier`.** Asserts exactly one `rotated` and one
`rejected`, which holds under **every** interleaving: whichever transaction's `UPDATE` matches
first wins, and the other either blocks and then matches zero rows, or matches zero rows
immediately. There is no ordering in which both succeed. It also asserts the accepted
consequence rather than glossing over it — the loser's failed claim reads as reuse, so the
family dies, *including the winner's brand-new token*.

**Test 2 — two sessions, interleaving constructed by hand.** This is the one that proves the
*mechanism*, because test 1 cannot control which path produced its outcome:

1. session A runs the conditional `UPDATE`, matches the row, and does **not** commit;
2. session B is asserted to still see `revoked_at IS NULL` — **this is the whole argument for
   one statement instead of two**: a pre-check `SELECT` provably cannot see the conflict it
   exists to prevent, because A's write is invisible outside A's transaction;
3. B runs the same `UPDATE` and PostgreSQL makes it **wait**. `SET LOCAL lock_timeout = '2s'`
   turns that wait into an observable error, which is the evidence B was blocked rather than
   merely slow;
4. A commits. B's retry matches **zero** rows, because the predicate is re-evaluated against the
   new row version — which is the step that makes a single conditional `UPDATE` sufficient.

`SET LOCAL`, not `SET`, so both settings die with B's transaction and cannot leak back through
the connection pool into a later test.

### Test results (real output)

```
> .venv\Scripts\ruff.exe check .
All checks passed!

> .venv\Scripts\python.exe -m pytest -v
============================ 229 passed in 29.42s =============================
```

229 = 186 before this phase + 43 new (41 in `test_refresh.py`, 2 concurrency). No skips, no
deselections.

### Dependency audit (real output)

```
> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
EXIT: 0

> .venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
EXIT: 0
```

No dependency was added in this phase — `secrets`, `hashlib` and SQLAlchemy cover all of it.

### What was NOT checked

- **Nothing limits request rates.** `/auth/refresh` is unauthenticated and performs a database
  **write** on every call. Guessing a token is guessing at 2^256, so that is not the weak point;
  the unbounded write is (T4.3). Phase 2c-2.
- **No audit table.** 2c-1 emits structured *log* events, not append-only audit rows. A log can
  be rotated away or dropped by a filter; an audit trail is supposed to be evidence. Phase 2c-2.
- **Cleanup is not scheduled** (accepted risk R3). Both tables grow with use, and
  `revoked_access_tokens` is on the hot path. Also means reuse detection has a horizon equal to
  the retention period: a replay of a purged token reports as *unknown*, not *reuse*.
- **The reuse-detection notification path does not exist.** Detection revokes and logs. Nobody
  is told — no email, no "your session was ended for security reasons". The user sees an
  unexplained logout, which is also what R2's false positive looks like, so the two are
  indistinguishable *to the user*.
- **No concurrency test for two *different* tokens of the same family**, nor for a refresh
  racing a logout. Both are reasoned to be safe (every write goes through a conditional
  `UPDATE`) but neither is proved, and 2a taught that reasoned-not-proved is exactly where the
  gap hides.
- **No test for more than two concurrent contenders**, and nothing under load. Two contenders is
  not contention at scale; measuring that would be load testing, permanently out of scope.
- **Only PostgreSQL's default READ COMMITTED** was exercised. The EvalPlanQual re-check that
  test 2 depends on is specific to it; the tests would need rewriting to say anything about
  REPEATABLE READ or SERIALIZABLE.
- **Rotation storms are not bounded.** A client in a refresh loop can mint unlimited rows in one
  family; nothing caps family length or depth. Rate limiting is the intended answer.
- **No HTTPS.** A refresh token over plain HTTP is readable in transit, and it is the
  longer-lived of the two credentials. TLS is a deployment concern (threat model §6).
- **Cookie transport is designed but not built.** The threat model records what moving refresh
  tokens to `HttpOnly; Secure; SameSite` cookies would buy and what it would cost (CSRF enters
  scope, and with reuse detection a forced rotation becomes a logout-on-demand primitive).

### Next task

**Phase 2c-2 — rate limiting on the auth routes.** Not started.

---

## 2026-11-30 (phase 2b) — Phase 2b: login, JWT access tokens, `get_current_user` ✅

Four decisions from the project owner landed first, each as its own commit, then Phase 2b.

### Owner decisions, implemented before any Phase 2b code

**1. CI moved from Phase 9 to Phase 2d** (`a1cebd4`). The block moved verbatim and gained two
DoD items. The reason it matters *where* it sits: the secret scan has to run **before** the
first push, because after a push a leaked secret is no longer removable by deleting a file — it
has to be rotated, possibly after it has already been cloned or indexed by a mirror. Everything
after 2c is then written under CI instead of retrofitted into it. Nothing else was renumbered,
so there is no Phase 9 any more and Phases 3–8 keep their numbers.

**2. `writes_committed` marker** (`face94c`). `--strict-markers` is on, so the marker had to be
declared in `pyproject.toml` to be usable at all. It earns its place because the integration
suite's isolation story is "one transaction per test, always rolled back", and the two
concurrency tests are the only ones that break it — a race between two transactions is
invisible from inside a single one. Naming the exception makes it selectable and turns it into a
review signal: the marker should stay rare, and a new test wearing it needs a reason the
rollback fixture cannot serve. Verified both ways: `-m writes_committed` → 2 selected,
`-m "not writes_committed"` → 76.

**3. `pip-audit` in the end-of-session checklist** (`f853f15`). It is the one check whose result
changes without the code changing: a pinned dependency that was clean yesterday is vulnerable
the day an advisory lands, and nothing in the workflow would trigger a re-run. Written into
`CLAUDE.md` **as a stopgap**, with an explicit instruction to delete the item once Phase 2d runs
it on a schedule — a control that depends on a human remembering is the weakest kind, and
leaving the line in afterwards would imply more coverage than it gives.

**4. Argon2 parameters configurable, with a floor** (`00b606f`). `ARGON2_TIME_COST`,
`ARGON2_MEMORY_KIB` and `ARGON2_PARALLELISM` are now settings; the defaults are byte-identical
to what 2a shipped, and a test asserts that, because the roadmap DoD rests on a 24.34 ms
measurement taken at exactly those values.

*Why configurable.* The right cost is a property of the **machine**, not of the code. The
ceiling is roughly (RAM available to the app) / (concurrent logins being hashed), because each
in-flight hash really allocates `ARGON2_MEMORY_KIB` — 19 MiB × 50 concurrent logins is ~1 GiB
resident. So the parameter that is "stronger" on paper is also a self-inflicted
denial-of-service lever (T4.2/T4.3), which is why it belongs in deployment config rather than in
a constant somebody raises on a hunch.

*Why a floor, enforced at startup in **every** environment.* Cost parameters are the entire
strength of the control; there is no other mechanism making a leaked hash table expensive. The
realistic failure is not malice but tuning under pressure — logins feel slow, someone halves the
memory cost, and the system drops below what the threat model assumes with nothing to say so.
Note this is a *different* rule from `SECRET_KEY`/`DEBUG`/`CORS`, which fail only in production:
those are things a developer genuinely needs locally, so gating them on the environment costs
nothing. Weak hashing buys a developer nothing except a faster test run, and the value comes
from the environment — which is exactly what differs between a laptop and a server.

*The floor is a curve, not a point.* ASVS 5.0 Appendix C publishes t=1→47104, t=2→19456,
t=3→12288, t=4→9216, t=5→7168 KiB, all with p=1. Above t=5 we hold the t=5 memory floor rather
than extrapolating: extrapolating a *weakening* curve is precisely the kind of guess a floor
exists to prevent, and more passes at the same memory is strictly stronger anyway. Upper field
bounds catch the opposite typo — `194560000` would try to allocate ~185 GiB per login, which
fails closed in the worst way (the process starts, then every login dies on a memory error).

*Migration needs no password reset.* Every stored PHC string carries the parameters it was made
with, so old hashes keep verifying and each is re-made on its owner's next successful login via
`needs_rehash()`. Lowering the cost is the unsafe direction, and that is what the floor blocks.

Hashing state is process-wide, which is a documented trade-off rather than an accident: cost is
a property of the process, so threading a hasher through route → service → `hash_password()`
would add a parameter to every call site to give callers a choice nobody should make per call.
The price is that a test changing it must restore it, so the `argon2_params` fixture does that in
a `finally` block and a test asserts the restore happened.

Verified non-vacuous: making `argon2_parameter_problems()` return `[]` early turns **16** of the
26 new tests red, including every `Settings`-refusal case.

### Provenance: PyJWT 2.15.1

Same method as `argon2-cffi` and `pip-audit` — attestation first, then self-declared metadata,
then the repository — with one step added at the end.

| Field | Finding |
|---|---|
| Version | `2.15.1`, uploaded 2026-09-28 |
| PyPI attestation | ✅ on **both** the wheel and the sdist (HTTP 200 from the integrity API) |
| Publisher | `kind: GitHub`, `repository: jpadilla/pyjwt`, `workflow: pypi-package.yml`, `environment: release-pypi` |
| Certificate | issuer `token.actions.githubusercontent.com`; SAN `…/pypi-package.yml@refs/tags/2.15.1`; commit `7d5ef55e42ce42221f58dc49943e92ccad1fa66a`; runner `github-hosted` |
| Rekor | log index `2986019386` (wheel), `2986019285` (sdist) |
| Predicate | `https://docs.pypi.org/attestations/publish/v1`, in-toto Statement v1 |
| **Artifact digest** | the wheel we installed hashes to the attested subject digest `42d59d63…e5e193` ✅ |
| Owner / licence | `jpadilla`, MIT, 5.7k stars, repo pushed 2026-11-26 |
| OSV | **0 advisories** for 2.15.1 |
| Dependencies | **none** on 3.13 (`typing_extensions` is gated on `python_version < "3.11"`); the `crypto` extra deliberately not installed — HS256 needs no asymmetric backend |

The last step is new and worth keeping: every earlier provenance check in this project stopped at
"an attestation exists". This one compared the SHA-256 of the artifact actually downloaded
against the digest inside the signed in-toto statement. Without that comparison, an attestation
proves a *different* file was built in CI — which is a claim about PyPI, not about the bytes on
this disk.

### Why not python-jose — the evidence, not a preference

`python-jose` is what most FastAPI tutorials use, so rejecting it needs a reason better than
taste. It has a **live, unfixed advisory in its newest release**:

```
GHSA-3qf3-8w2g-rqmx / PYSEC-2026-4298  (aliases CVE-2024-33663, CVE-2026-85394)
  summary:  python-jose algorithm confusion guard bypassed by DER-encoded public keys
  affected: introduced 0, last_affected 3.5.0   <- no `fixed` event: unfixed today
  CVSS 4.0: AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H
  details:  "...accepting DER-encoded public keys that lack PEM armor or SSH prefixes.
             Attackers holding the service's public key can forge HS256 tokens that pass
             verification when algorithms are not explicitly restricted. This is an
             incomplete fix for CVE-2024-33663."
```

That is **algorithm confusion** — the exact attack class this phase has to defend against —
present in the library that would have been doing the defending. Three further findings, each
independently sufficient:

- **A 3.7-year release gap**: 3.3.0 (2021-06-05) → 3.4.0 (2025-02-18), with known CVEs open
  throughout.
- **No PyPI attestation at all** (HTTP 404 on the integrity API), so there is nothing tying its
  artifacts to a repository.
- **It drags in `ecdsa`**, which carries an unfixed Minerva timing-attack advisory
  (GHSA-wj6h-64fc-37mp, also no `fixed` event). PyJWT's dependency count on 3.13 is zero.

Note the advisory's own wording: the bypass bites "when algorithms are not explicitly
restricted". Our decoder restricts them explicitly — but a library whose safety depends on every
caller remembering one argument is a worse starting point than one that has no such hole.

#### Sources for every advisory cited above (added 2026-11-30 at the owner's request)

A claim about a dependency's security history is worth nothing if the reader has to take it on
trust, so each ID now carries its source. All retrieved from the OSV API
(`https://api.osv.dev/v1/vulns/<ID>`), which is the same database `pip-audit` queries.

**python-jose — issue 1: algorithm confusion (affects 3.5.0, the current release, unfixed).**

| ID | URL |
|---|---|
| `GHSA-3qf3-8w2g-rqmx` | <https://github.com/advisories/GHSA-3qf3-8w2g-rqmx> |
| `GHSA-6c5p-j8vq-pqhj` | <https://github.com/advisories/GHSA-6c5p-j8vq-pqhj> |
| `PYSEC-2024-232` | <https://osv.dev/vulnerability/PYSEC-2024-232> |
| `PYSEC-2026-4298` | <https://osv.dev/vulnerability/PYSEC-2026-4298> |
| `CVE-2024-33663` | <https://nvd.nist.gov/vuln/detail/CVE-2024-33663> |
| `CVE-2026-85394` (the incomplete fix) | <https://nvd.nist.gov/vuln/detail/CVE-2026-85394> |

**python-jose — issue 2: denial of service via compressed JWE content (fixed in 3.4.0).**

| ID | URL |
|---|---|
| `GHSA-cjwg-qfpm-7377` | <https://github.com/advisories/GHSA-cjwg-qfpm-7377> |
| `PYSEC-2024-233` | <https://osv.dev/vulnerability/PYSEC-2024-233> |
| `CVE-2024-33664` | <https://nvd.nist.gov/vuln/detail/CVE-2024-33664> |
| `GHSA-h4pw-wxh7-4vjj` (**withdrawn duplicate**) | <https://github.com/advisories/GHSA-h4pw-wxh7-4vjj> |
| `PYSEC-2025-185` (alias of the withdrawn duplicate) | <https://osv.dev/vulnerability/PYSEC-2025-185> |
| `CVE-2024-29370` (alias of the withdrawn duplicate) | <https://nvd.nist.gov/vuln/detail/CVE-2024-29370> |

**`ecdsa` (python-jose's hard dependency; not a dependency of PyJWT).**

| ID | URL | Status |
|---|---|---|
| `GHSA-wj6h-64fc-37mp` | <https://github.com/tlsfuzzer/python-ecdsa/security/advisories/GHSA-wj6h-64fc-37mp> | Minerva timing attack on P-256. **No `fixed` event — unfixed.** |
| `PYSEC-2026-1325` | <https://osv.dev/vulnerability/PYSEC-2026-1325> | alias of the above |
| `CVE-2024-23342` | <https://nvd.nist.gov/vuln/detail/CVE-2024-23342> | alias of the above |
| `GHSA-9f5j-8jwj-x28g` | <https://github.com/tlsfuzzer/python-ecdsa/security/advisories/GHSA-9f5j-8jwj-x28g> | DoS via DER length validation. Fixed in 0.19.2. |
| `PYSEC-2026-2467` | <https://osv.dev/vulnerability/PYSEC-2026-2467> | alias of the above |
| `CVE-2026-33936` | <https://nvd.nist.gov/vuln/detail/CVE-2026-33936> | alias of the above |

**Correction to the claim above, found while collecting these URLs.** The entry originally read
"anyone who pinned 3.3.0 carried **7 OSV advisories** for most of four years". That number counts
*identifiers*, not problems, and it overstates the case. OSV really does return 7 IDs for
`python-jose==3.3.0` — but four of them are aliases of one another (issue 1), and the remaining
three are issue 2 plus a **withdrawn duplicate** of issue 2
(`GHSA-h4pw-wxh7-4vjj`: *"This advisory has been withdrawn because it is a duplicate of
GHSA-cjwg-qfpm-7377"*). So the honest figure is **2 distinct underlying issues**, one of which
is still unfixed today in 3.5.0.

Two distinct issues, one of them an authentication bypass that is unfixed four years later, is
already a sufficient reason not to depend on the library. Inflating it to seven by counting
alias rows would have made the argument *look* stronger while making it easier to dismiss — and
this is exactly the kind of number a report should not get wrong, since the project's own rule
is that a finding needs checkable evidence. The lesson generalises: an advisory **count** from a
vulnerability database is a count of rows, not of bugs, and a report that quotes one without
collapsing aliases is reporting the database's indexing scheme rather than the software's
security.

### The two attacks, and the line that stops each

**`"alg": "none"`.** The JWT spec includes an algorithm literally called `none`, meaning
unsigned. A decoder that reads `alg` out of the token's own header — attacker-controlled data —
accepts a token with an **empty signature** and whatever `sub` the attacker wrote. No key
needed: complete authentication bypass by typing base64.

**Algorithm confusion (RS256 → HS256).** Against a service verifying with an *asymmetric* key,
the attacker takes the public key (it is public), rewrites the header to `HS256`, and signs with
that public key as the HMAC secret. A decoder choosing its mode from the header then verifies an
HMAC under a key the attacker also holds, and the forgery checks out.

Both are stopped by the same line, `algorithms=[JWT_ALGORITHM]` in
`decode_access_token`: the header's `alg` is an *assertion by the attacker*, not an instruction,
and anything outside the allow-list is refused before the signature is examined. We are
symmetric and so not the primary target of the RS256 variant, but pinning costs one argument and
removes the class — including the day someone adds an RS256 key.

A related line matters as much and is easier to miss: `options={"require": [...]}`. **Requiring
a claim is not the same as verifying it.** PyJWT validates `exp` when present and ignores its
absence, so without the require list a token carrying no `exp` at all would be a token that
never expires.

### Design decisions

**Claims: `sub`, `iat`, `exp`, `jti`, `iss`, `aud`, `type`.** `sub` is the user's UUID as a
string (RFC 7519 defines it as StringOrURI, and PyJWT ≥ 2.10 rejects a non-string `sub`); a UUID
rather than an email, so changing an address neither invalidates a token nor re-points it.
`jti` is minted now although nothing in 2b reads it — revocation in 2c needs a handle, and a
claim cannot be added retroactively to tokens already in circulation, so minting it today means
2c does not inherit a population of unrevocable tokens. `iss`/`aud` turn "the signature is
valid" from *someone holding the key made this* into *we made this, for this API* — keys get
copied between environments far more often than anyone admits. `type` exists before refresh
tokens do, because a refresh token will share this signature and this claim shape, and without
it a long-lived refresh token would pass as an access token, silently cancelling the short
access lifetime that is the entire point of the pair.

The payload is asserted to contain **exactly** those seven claims. A JWT payload is base64, not
encryption, so anything in it is readable by whoever holds the token; the absence of email, role
and `is_platform_admin` is a confidentiality control, and that assertion is what stops a future
"just put the email in the token, it saves a lookup".

**Expiry: 15 minutes, hard ceiling 60.** A self-contained token cannot be un-issued, so the
lifetime *is* the blast radius of a leak. The ceiling exists because "just make it 24 h, users
complain" is the most common way this control is removed in practice; 2c's refresh tokens are
what make a short access lifetime stop being a usability cost.

**Why the user is loaded from the database on every request.** A signed token proves only what
was true when it was signed. Deactivation, deletion, and (from Phase 3) losing a membership are
invisible to a token minted beforehand. Trusting the token alone would mean "deactivate this
account" takes effect **up to 15 minutes later** — and for an account being locked *because* of
abuse, those are the minutes that matter. The cost is one primary-key lookup on a session the
request already has open. Stated as the trade-off it is: part of JWT statelessness given up for
deactivation that is immediate. A deployment that could not afford the lookup would need a
deny-list instead (2c builds one for revocation), but that is strictly weaker — a deny-list has
to be *told* about each change, while a fresh read cannot be out of date.

**One response for three login failures.** Unknown address, wrong password and deactivated
account return the same 401, the same body and the same headers. The response-*time* half of the
same leak is closed in the service, two ways: the unknown-address path still pays a full Argon2
verify against a precomputed dummy hash, and `is_active` is checked **after** the password —
checking the cheap boolean first would return early for a deactivated account, making it
measurably faster than an active account with a wrong password, which enumerates suspended
accounts (often the interesting ones).

The dummy hash is built **eagerly** and rebuilt when parameters change. A lazily built one would
make the very first unknown-email login pay hash+verify while every later one pays only verify —
a timing signal introduced by the mitigation for a timing signal.

**No `WWW-Authenticate` on the login 401**, unlike the protected routes. That header invites a
retry of the same request with HTTP authentication and pops the browser's native basic-auth
dialog; credentials here arrive in a JSON body. Protected routes **do** send it (RFC 9110
requires it with a 401) but deliberately omit RFC 6750's error codes — `invalid_token`,
`invalid_request` and friends narrate which of expiry, signature, audience or token type the
attacker got wrong, and a legitimate client's only correct response to any of them is "get a new
token".

**`HTTPBearer(auto_error=False)`** because FastAPI's `auto_error` answers a missing header with
**403**, which is the wrong status: 403 is "I know who you are and you still may not", while the
truth is "I do not know who you are". We raise the 401 ourselves. The scheme is kept because it
is what puts the Authorize button in `/docs` during development.

**`LoginRequest` has `max_length` but deliberately no `min_length`.** The maximum is a resource
bound: Argon2's cost scales with its input and the verify runs *before* the caller is
authenticated, so unbounded input is unbounded work an anonymous client can demand. A *minimum*
would lock out every user whose password predates the current policy — the policy governs what
we let people **choose**, not what we let them **prove** — and would turn a short guess into a
422 while a wrong guess of legal length returns 401, handing over a free bit about the policy and
breaking the identical-response rule.

**Token minting deliberately does not live in the service layer.** `auth_service` answers "are
these credentials valid and whose are they", which is a question about the database; turning that
into a bearer token is a question about HTTP. Keeping them apart lets a management script
authenticate a user with no web framework in scope, and keeps the signing key out of every
function that only needed to look a user up.

**`SECRET_KEY` is now required in every environment.** It signs tokens, so a process without one
cannot authenticate anybody, and the alternative to failing at startup is failing at the first
login — as a 500, in whatever environment nobody tested. Its *quality* checks (placeholder, ≥ 32
chars) stay production-only, because `.env.example` ships `CHANGE_ME` and a developer copying it
must still be able to boot. `make_settings()` now supplies a fresh random key per call, so no
fake secret lives in the repo and two tests cannot share a signing key.

### The bug the non-vacuity probes found

This is the part worth reading. Probing `options["require"]` by emptying it did **not** turn the
missing-claim tests into 401s — it turned them into a `KeyError`:

```
>       claims = decode_access_token(config, token)
E       KeyError: 'jti'
app\core\security.py:410: KeyError

FAILED tests/unit/test_tokens.py::test_a_token_missing_any_required_claim_is_rejected[jti]
FAILED tests/integration/test_login.py::...[missing jti-overrides3]
6 failed, 7 passed
```

The claims object was built by indexing `payload["jti"]` directly. An escaped `KeyError` is a
**500**, and a 500 on an invalid token is both an availability bug and an oracle, because it is
distinguishable from the 401 a merely-wrong token gets. This is exactly the failure mode the
module's own docstring warns about, two screens above the code that had it.

The code was never *wrong* — it was safe because one option in one dict was right. That is a
single point of failure in the one function the entire API's authentication rests on. Fixed with
an explicit presence check over `REQUIRED_CLAIMS` after the signature is verified, deliberately
duplicating PyJWT's require list. Evidence that the duplication is not dead code:

```
require=[] before the fix  -> 6 failed  (incl. KeyError: 'jti')
require=[] after the fix   -> 13 passed (our own check catches them)
both mechanisms removed    -> 6 failed  (KeyError back)
```

Honest consequence, stated rather than left to be discovered: **no single weakening of the decode
call now flips the missing-claim tests.** That is what defence in depth means, and it is also a
small loss — those tests no longer witness the require list on their own.

Worth recording that the *first* probe failed to prove anything. Widening the allow-list to
`["HS256", "none"]` left the `alg:none` tests **passing**, because PyJWT refuses an
`alg: none` token independently:

```
algorithms=[HS256, none], key present -> InvalidKeyError: When alg = "none", key value must be None.
algorithms=[HS256, none], key empty   -> InvalidSignatureError: Signature verification failed
```

So PyJWT has its own guard underneath ours, and the probe that actually bites is
`verify_signature: False` — which is also the realistic mistake, since that is the flag people
set to "just read the claims".

### Non-vacuity evidence (real output)

```
PROBE 1   algorithms=[HS256, "none"]           -> 2 passed    (no effect: PyJWT guards it too)
PROBE 1b  "verify_signature": False            -> 6 failed
            test_a_token_with_alg_none_is_rejected
            test_a_token_signed_with_a_different_secret_is_rejected
            test_a_tampered_payload_with_the_original_signature_is_rejected
            + the three route-level equivalents in test_login.py
PROBE 2   "verify_aud": False, audience removed -> 2 failed
            test_a_token_for_a_different_audience_is_rejected
            test_a_perfectly_signed_token_with_bad_claims_is_refused[wrong audience]
PROBE 3   "require": []                        -> 6 failed, and found the KeyError bug above
PROBE 4   both presence mechanisms removed      -> 6 failed (confirms the fix is load-bearing)
```

`git diff --stat app/core/security.py` after restoring showed only the intended +13 lines of the
fix, so no probe was left in the tree.

### Test results (real output)

```
> .venv\Scripts\ruff.exe check .
All checks passed!

> .venv\Scripts\python.exe -m pytest -v
============================ 179 passed in 15.11s =============================
```

179 = 104 before this phase (78 from 2a + 26 Argon2-config) + 75 new (32 unit token tests, 43
login/`/users/me` integration tests). No skips, no deselections.

### Dependency audit (real output)

```
> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
EXIT: 0

> .venv-audit\Scripts\pip-audit.exe -r requirements.lock --no-deps
No known vulnerabilities found
EXIT: 0

> .venv-audit\Scripts\pip-audit.exe -r requirements-audit.lock
No known vulnerabilities found
EXIT: 0
```

`requirements.lock` gained exactly one line (`PyJWT==2.15.1`) — no transitive dependencies.

### What was NOT checked

- **Nothing limits login attempts.** The identical responses and the timing equaliser resist
  *enumeration*; they do nothing against *guessing*. There is no rate limit, no lockout and no
  audit trail of repeated failures until 2c. This is the largest open gap in the phase.
- **No timing measurement was taken.** The dummy-verify test asserts the mechanism, not equal
  wall-clock time, and the residual difference (one database lookup, the response path, the
  network) is unmeasured. A timing test would be flaky, and a flaky security test gets deleted.
- **Register still leaks account existence** via its 409 — the same enumeration leak login now
  closes properly. Accepted risk R1.
- **No breached-password check** (ASVS 6.2.4 L1 / 6.2.12 L2). Unchanged open gap from 2a.
- **Revocation does not exist.** A stolen token is valid for up to 15 minutes, full stop. `jti`
  is minted but nothing consumes it. Deactivating the *user* is immediate; invalidating one
  *token* is not possible.
- **HS256 only.** No key rotation, no `kid` header, no asymmetric option. Rotating `SECRET_KEY`
  invalidates every token at once, which is a working emergency stop but not a rotation story.
- **No concurrency test on the rehash-on-login path.** Two simultaneous logins by the same user
  could both decide to re-hash; the outcome is benign (last write wins, both hashes verify the
  same password) but it is reasoned, not proved — the same gap 2a had before its concurrency
  tests were written.
- **No HTTPS anywhere.** A bearer token over plain HTTP is readable in transit. TLS is a
  deployment concern (threat model §6), and the token design assumes it.

### Next task

**Phase 2c — refresh tokens, revocation, login rate limiting.** Not started.

---

## 2026-11-30 (later still) — Phase 2a follow-ups: concurrency proof + first dependency audit ✅

Two gaps the Phase 2a report had flagged against itself, both now closed, plus a process rule
earned the hard way.

### Process rule added first

Phase 2a was written across 19 files and committed in **none** of them before the session hit a
usage limit. The work survived, but nothing about it was reviewable: no history, no per-step diff,
nothing to roll back to, and this session had to re-read and re-verify every file before it could
trust any of it. `CLAUDE.md` now requires committing after each logical step (model, service,
route, tests, docs) and says explicitly not to leave a phase sitting in the working tree.
Committed before any other work, so the rule governed the session that created it.

### 1. The duplicate-registration race: proved, not just argued

Phase 2a reasoned that check-then-insert is a time-of-check-to-time-of-use race and that only the
UNIQUE constraint is atomic. That reasoning had no test behind it, which the report listed as its
single weakest point. Two tests now attack it from opposite ends, both with **no `time.sleep`**
anywhere and both with timeouts, so a deadlock fails the test instead of hanging the suite.

**Test 1 — two threads on a `threading.Barrier`.** Both register the same mailbox, one as
`concurrent@example.com` and one as `CONCURRENT@Example.COM`, through the real `register_user()`.
Asserts exactly one `created`, exactly one translated conflict, exactly one row. Note *why* this is
deterministic rather than lucky: the assertion holds under **every** interleaving, because there is
no ordering in which both succeed. Hashing stays inside the critical section on purpose — both
threads burn the same ~24 ms there after the barrier releases, which widens the overlap.

**Test 2 — two sessions, no threads, interleaving constructed by hand.** This is the one that
proves the *mechanism*:

1. session A inserts and flushes, but does **not** commit;
2. session B is asserted to see **zero** rows — this is the time-of-check half of the race, and it
   is the whole argument in one assertion: *a pre-check `SELECT` cannot see the conflict it exists
   to prevent*, because A's row is invisible outside A's transaction;
3. B then tries to insert, and PostgreSQL makes it **wait** on A's transaction (it cannot answer
   "duplicate" — A may still roll back — and it cannot answer "fine" either).
   `SET LOCAL lock_timeout = '2s'` turns that wait into an observable error;
4. A commits, and B's retry gets a plain unique violation.

`SET LOCAL`, not `SET`, so both settings die with B's transaction and cannot leak back through the
connection pool into a later test. Step 4 asserts the error names **`uq_users_email`**, because
`register_user()` keys its 409 translation off that constraint name — if the name is ever changed
the service would silently re-raise as a 500, and this assertion is what would catch it.

**Why these two cannot use the shared `db_session` fixture.** Every other integration test runs
inside one transaction that is rolled back, which is how they leave no rows behind. A race between
two transactions is *invisible* from inside a single one: uncommitted work is not visible across
connections, so a second session on the same connection would simply see the first session's row
and never contend for the constraint at all. These tests open genuinely separate sessions and
really commit, and the `clean_slate` fixture purges before and after and then **asserts zero
leftover rows** — so if their cleanup ever regresses, they are the tests that say so, instead of
some unrelated test failing later with a mysterious duplicate.

**Flakiness: 20/20 clean runs.**

```
PASSED RUNS: 20 / 20   FAILED RUNS: 0
```

**Non-vacuity.** Commenting out A's `flush()` should remove the thing B blocks on:

```
>           with pytest.raises(OperationalError) as blocked:
E           Failed: DID NOT RAISE OperationalError
1 failed, 1 passed in 0.69s
```

Runtime fell from **2.43 s to 0.69 s** — the ~2 s lock wait disappearing. That delta is the
evidence that the error comes from A's held index entry and not from something incidental.

**What these tests prove, and what they do not** (the honest version). They prove that the UNIQUE
constraint is the only thing arbitrating two genuinely concurrent registrations, that a pre-check
`SELECT` provably cannot see the conflicting row, and that our `IntegrityError` → 409 translation
survives real contention rather than only a sequential duplicate. They do **not** prove anything
about more than two simultaneous contenders, nor anything under a different isolation level — we
only ever run PostgreSQL's default READ COMMITTED, and the tests would need rewriting to say
anything about REPEATABLE READ or SERIALIZABLE. Test 1 in particular cannot control *which*
interleaving occurs; that is exactly why its assertion is written to hold under all of them, and
it is test 2, not test 1, that pins the blocking path down. Neither test says anything about
behaviour under *load* — two contenders is not contention at scale, and measuring that would be
load testing, which is permanently out of scope here.

### 2. First dependency vulnerability scan (`pip-audit`)

**Provenance check.** Same method as before: PyPI publish attestation first, then self-declared
metadata, then the repository.

| Field | Finding |
|---|---|
| Version | `2.10.1`, uploaded 2026-06-10 |
| PyPI attestation | ✅ on **both** the wheel and the sdist (HTTP 200 from the integrity API) |
| Publisher | `kind: GitHub`, `repository: pypa/pip-audit`, `workflow: release.yml`, `environment: release` |
| Certificate | issuer `token.actions.githubusercontent.com`; claim `repo:pypa/pip-audit:environment:release`; Rekor log index `1784337214` (wheel) |
| Predicate | `https://docs.pypi.org/attestations/publish/v1`, in-toto Statement v1 |
| Owners | `di` (Dustin Ingram) and `woodruffw` (William Woodruff), org **`pypa`** |
| Repo / licence | `github.com/pypa/pip-audit`, Apache-2.0, `requires-python >=3.10` |

**This is the strongest provenance of any dependency in the project.** Published by the Python
Packaging Authority itself, with both artifacts cryptographically tied to a named repository, a
named workflow file *and* a named deployment environment. Stronger than `argon2-cffi` (attested,
but from a personal account) and far stronger than `email-validator` (no attestation at all).

**Decision: isolated environment, not the `dev` extra.** `pip-audit` resolves to **27 packages**
(`requests`, `urllib3`, `rich`, `cyclonedx-python-lib`, `defusedxml`, `boolean.py`, …) against the
app's 44. Two reasons to keep it out: a scanner has no business sharing an environment with the
application or with the process that reads `.env`, and the app's `requirements.lock` stays small
enough to review line by line — the same reviewability argument that made the stray UTF-8 BOM worth
fixing. It lives in `.venv-audit`, pinned in `requirements-audit.lock`, and `requirements.lock` was
verified **byte-identical** afterwards (`git diff --stat` empty).

Pinning the scanner matters for a reason that is easy to miss: an unpinned scanner changes its own
version and its advisory-matching behaviour silently between runs, which makes "nothing found" a
weaker claim than it appears.

**The argument that cut the other way, recorded because it did.** `pytest`, `ruff` and `httpx2` are
already in the main lock, so project convention would have permitted the `dev` extra. The isolation
won on its own merits, not on consistency — the convention here was evidence *against* the decision
taken, and saying so is the difference between a reasoned choice and a rationalised one.

**Audit result (real output).**

```
> .venv-audit\Scripts\pip-audit.exe -r requirements.lock
No known vulnerabilities found
EXIT CODE: 0
```

Also clean with `--no-deps` (which audits exactly the pinned set rather than re-resolving), and
clean when pointed at the scanner's own `requirements-audit.lock`. **Nothing was reported, so
nothing was upgraded and no pin was touched.**

**Non-vacuity — the result that makes the clean one worth anything.** A scanner that silently
no-ops also reports "no known vulnerabilities". Pointed at a deliberately old pin:

```
> .venv-audit\Scripts\pip-audit.exe -r <scratch file: urllib3==1.26.5> --no-deps
Found 18 known vulnerabilities in 1 package
Name    Version ID              Fix Versions
------- ------- --------------- -------------
urllib3 1.26.5  PYSEC-2026-1995 1.26.19,2.2.2
urllib3 1.26.5  PYSEC-2023-192  1.26.17,2.0.6
urllib3 1.26.5  PYSEC-2023-212  1.26.18,2.0.7
...  (18 rows total)
EXIT CODE: 1
```

So the clean result on our lock is a real negative, and a non-zero exit really does signal
findings — which is what Phase 9 will depend on to fail a build.

**pip-audit argues Phase 7's case for us.** Every `--no-deps` run prints:

```
WARNING:pip_audit._cli:--no-deps is supported, but users are encouraged to fully hash their pinned dependencies
```

That is exactly the deferred `--require-hashes` work. Worth stating precisely what each control
does: pip-audit catches a *known-vulnerable version*; hash pinning catches a *tampered artifact at
the same version number*. Neither substitutes for the other, and today we have only the first. This
is also the live mitigation gap for `email-validator`, which has no attestation.

**Outbound traffic, declared.** `pip-audit` sends the dependency list to an external advisory
service. Every name and version in it is a public PyPI package, so nothing sensitive leaves the
machine, but it *is* outbound traffic and this project documents such things rather than letting
them pass unremarked. It is the tool's normal operation and not host scanning, so it does not touch
the localhost-only rule, which governs **testing targets**.

### Problems found and fixed during this session

- **A `.gitignore` rule that would have ignored nothing.** I first wrote
  `.venv-audit/   # isolated pip-audit environment`. `.gitignore` only treats `#` as a comment at
  the **start** of a line, so the comment would have become part of the pattern and matched no real
  path — and `.venv/` does **not** match `.venv-audit/`, since that rule matches an exact directory
  name. A 27-package virtualenv would have sat untracked, one `git add -A` away from being
  committed. Fixed by putting the comment on its own line and then *verifying* instead of assuming:
  `git check-ignore -v .venv-audit/probe.txt` → `.gitignore:12:.venv-audit/`.
- **An isolation flaw in my own documentation.** The install comment initially read
  `pip install -e ".[audit]"`, which installs *the project* and would therefore pull FastAPI,
  SQLAlchemy, psycopg and the rest into the scanner's venv — undoing the whole point of isolating
  it. The `audit` extra is a pinned declaration of intent; the documented install reads from
  `requirements-audit.lock` instead.

### Test results (real output)

```
> .venv\Scripts\python.exe -m pytest -v
============================= 78 passed in 10.89s =============================

> .venv\Scripts\ruff.exe check .
All checks passed!
```

78 = 76 from Phase 2a + the 2 new concurrency tests. No skips, no deselections.

### Decisions recorded

- **Argon2id parameters: unchanged.** `t=2, m=19456 KiB, p=1` stands. Raising them toward
  argon2-cffi's own defaults is **deferred, not resolved** — still an open decision.
- `pip-audit` goes into CI in **Phase 9** (new), and Phase 7's deliverable was corrected: it had
  read as though pip-audit were introduced there.

### Open gaps carried forward

- **No breached-password check** (ASVS 6.2.4 L1 / 6.2.12 L2). Unchanged from Phase 2a.
- **No hash pinning** (Phase 7). pip-audit warns about this on every run, and it is the mitigation
  the `email-validator` attestation gap is waiting on.
- **The audit is a point-in-time result.** It is true for the advisory database as of today and
  says nothing about tomorrow. That is precisely what Phase 9's scheduled run is for.
- **R1 registration enumeration** still accepted; rate limiting is Phase 2c.

### Next task

**Phase 2b — login + JWT access token.** Not started.

---

## 2026-11-30 (later) — Phase 2a: User model, Argon2id hashing, registration ✅

### Dependency provenance checks

Same method as the `httpx2` check: PyPI publish attestation first (it is produced by CI and
cannot be typed in by hand), then self-declared metadata, then the repository.

| Package | Version | PyPI attestation | Repo | Verdict |
|---|---|---|---|---|
| `argon2-cffi` | 25.1.0 | ✅ GitHub → **`hynek/argon2-cffi`**, workflow `pypi-package.yml`, env `release-pypi` | user-owned, not a fork, created 2015-12-07, 743★, MIT, pushed 2026-11-13 | **Adopted.** Maintained by Hynek Schlawack (also `attrs`, `structlog`). The reference binding, not a wrapper. |
| `argon2-cffi-bindings` | **26.2.0** | ✅ GitHub → `hynek/argon2-cffi-bindings`, workflow `wheels.yml` | same owner, 2021, MIT | Transitive. **Note: 25.1.0 has NO attestation on any file; 26.2.0 does.** pip resolved to 26.2.0, so we get the attested one. Worth re-checking if a resolver ever pins it back. |
| `email-validator` | 2.4.0 | ❌ **none, on 2.2.0 / 2.3.0 / 2.4.0, wheel and sdist** | `JoshData/python-email-validator`, user-owned, not a fork, 2015, 1465★, Unlicense, pushed 2026-11-20 | **Adopted with a recorded gap** (see below). |
| `dnspython` | 2.9.2 | ✅ `rthalley/dnspython`, `publish.yml` | — | Transitive of email-validator. |
| `cffi` | 2.1.1 | ❌ none | — | Transitive. Long-standing, ubiquitous. |
| `pycparser` | 3.12 | ❌ none | `eliben/pycparser` | Transitive of cffi. |

**The `email-validator` gap, stated plainly.** It has no publish provenance, so we cannot
cryptographically tie the artifact on PyPI to that GitHub repository's CI — only to whoever
holds the PyPI account. Why we accepted it anyway: pydantic's `EmailStr` *is* this package (it
is what `pydantic[email]` installs), so avoiding it means hand-rolling email validation, and a
home-made email regex is a far more likely source of bugs than this dependency is of
compromise. The mitigation is Phase 7's hash pinning: with `--require-hashes`, a re-uploaded or
tampered artifact fails to install even without attestations. Absence of attestation is not
evidence of a problem — most of PyPI predates the feature — but it is a weaker link than the
others and is recorded as such rather than waved through.

Lock regenerated: **44 packages** (was 38). `pip install --dry-run -r requirements.lock`
resolves; `pip check` → `No broken requirements found.`

### Argon2id parameters and measured cost

`.venv\Scripts\python.exe` on Intel64 Family 6 Model 154 (Windows 11), 20 runs each, after a
warm-up call:

| Configuration | hash (median) | verify (median) |
|---|---|---|
| **Ours: t=2, m=19456 KiB (19 MiB), p=1** | 26.05 ms | **24.34 ms** |
| argon2-cffi library default: t=3, m=65536 KiB (64 MiB), p=4 | 62.73 ms | 63.81 ms |

The source for these numbers matters, because the usual citation is vague. **ASVS 5.0 Appendix C
("Hash Functions for Password Storage")** gives Argon2id minimums as a *curve*, not one value:

- `t = 1` → `m ≥ 47104` KiB (46 MiB), `p = 1`
- `t = 2` → `m ≥ 19456` KiB (19 MiB), `p = 1`  ← we are exactly on this row
- `t ≥ 3` → `m ≥ 12288` KiB (12 MiB), `p = 1`

More time lets you use less memory and vice versa. The "19 MiB" figure quoted everywhere is
specifically the `t=2` row, which is also what the OWASP Password Storage Cheat Sheet states.

**A finding worth flagging: these approved minimums are *lower* than argon2-cffi's own
defaults** (t=3, 64 MiB, p=4). So pinning the standard's floor is a deliberate *downgrade* from
what the library would have given us for free. It was still the right starting point — a
documented standard beats a library default that can change under us in a minor release — but
24 ms of verify time is cheap, and the headroom is large. Raising it is a one-line change in
`app/core/security.py`, and `needs_rehash()` upgrades each user's stored hash on their next
successful login. Raised as an open question rather than changed unilaterally.

### ASVS 5.0 requirements cited (looked up, not recalled)

| ID | Level | What it says | What we did |
|---|---|---|---|
| **6.2.1** | L1 | passwords "at least 8 characters in length although a minimum of 15 characters is strongly recommended" | min **12**: above the mandatory floor, below the recommendation. Reasoned trade-off in `app/schemas/user.py`. |
| **6.2.9** | L2 | "passwords of at least 64 characters are permitted" | max **128**, so the 64-char floor is satisfied with room to spare |
| **6.2.5** | L1 | "passwords of any composition can be used, without rules limiting the type of characters permitted"; no minimum count of upper/lower/digits/specials | **no composition rules** |
| **6.2.4** | L1 | check against "at least, the top 3000 passwords" | ⚪ **not implemented — open gap** |
| **6.2.12** | L2 | check against "a set of breached passwords" | ⚪ **not implemented — open gap** |
| **11.4.2** | L2 | passwords "stored using an approved, computationally intensive, key derivation function" with "parameter settings configured based on current guidance" | Argon2id via argon2-cffi |
| **Appendix C** | — | lists `argon2id` (RFC 9106) as approved, status **A**, with the t/m/p minimums above | parameters taken from the `t=2` row |

Two corrections to assumptions I would otherwise have carried over from ASVS 4.0.3:
Authentication is **V6** in 5.0 (not V2), and password storage is **V11 Cryptography** +
Appendix C (not V2.4). Also, **ASVS 5.0 sets no maximum password length at all** — our 128-char
cap is our own decision, justified by hashing cost (an unauthenticated caller can demand that
work before any authentication happens), not a requirement we are quoting.

### Why a UUID primary key (API1)

Sequential integer ids are *enumerable*. Given `/users/41` an attacker knows `40` and `42`
exist, can walk the whole table, and reads the row count and rough signup order off the id
itself. A random UUID removes the ability to **guess** an identifier you were never shown.

The important caveat, which is the actual interview answer: **this is defence in depth, not an
access control.** An attacker who legitimately learns a UUID — from a shared link, a log line,
a referrer header, a response body — must still be refused by the authorization check. UUIDs
mean a *missing* authorization check is not simultaneously an instant full-table dump. Treating
unguessable ids as the access control is how BOLA bugs survive code review.

### Why insert-then-catch, not check-then-insert

```python
# WRONG: a time-of-check-to-time-of-use race
if db.scalar(select(User).where(User.email == email)):   # (1) both requests see "free"
    raise EmailAlreadyRegisteredError
db.add(User(email=email, ...))                           # (2) both insert
```

Nothing holds a lock between (1) and (2), so two concurrent registrations both pass the check.
With no DB constraint that creates two accounts for one mailbox; with a constraint it raises
anyway — so the pre-check never removes the need to handle the error, it only makes the bug
rare and hard to reproduce. The UNIQUE index is the only atomic arbiter, because the database
serialises writes to it. We let the database decide and translate `IntegrityError` → 409.

Defence in depth on the same invariant: `ck_users_email_normalized` enforces
`email = lower(btrim(email))` **in the database**, so uniqueness cannot be defeated by a write
path (a management script, a migration, a fixture) that forgot to normalise first.

### Schema layout verified in the database

```
 Column            | Type                     | Nullable | Default
-------------------+--------------------------+----------+---------
 id                | uuid                     | not null |
 email             | character varying(254)   | not null |
 password_hash     | character varying(255)   | not null |
 is_active         | boolean                  | not null | true
 is_platform_admin | boolean                  | not null | false
 created_at        | timestamp with time zone | not null | now()
 updated_at        | timestamp with time zone | not null | now()
Indexes:
    "pk_users" PRIMARY KEY, btree (id)
    "uq_users_email" UNIQUE CONSTRAINT, btree (email)
Check constraints:
    "ck_users_email_normalized" CHECK (email::text = lower(btrim(email::text)))
    "ck_users_email_not_empty" CHECK (length(email::text) > 0)
```

`is_platform_admin` is NOT NULL with a `false` **server** default, so any insert that omits the
column — including a migration or a manual `INSERT` — yields a non-admin. Privilege is never
the product of an omission.

Migration `0002` applied to both databases:

```
> .venv\Scripts\alembic.exe upgrade head
INFO  [alembic.runtime.migration] Running upgrade 0001 -> 0002, users

> .venv\Scripts\alembic.exe -x db=test upgrade head
INFO  [alembic.runtime.migration] Running upgrade 0001 -> 0002, users
```

### Test isolation

One transaction per test, always rolled back. The app's `Session` is bound to the test's
connection with `join_transaction_mode="create_savepoint"`, so the real `db.commit()` in the
service only releases a SAVEPOINT and the outer rollback undoes everything. This lets the test
assert on *committed* state while leaving the database untouched — better than commit-then-
truncate, where one crashed test poisons every test after it. Verified afterwards:

```
rows in test db users table after the run: 0
rows in dev db users table:                0
```

### Test results (real output)

```
============================= 76 passed in 5.59s ==============================
```

76 = 29 from Phase 1 + 20 new hashing unit tests + 27 new registration integration tests.
`ruff check .` → `All checks passed!`

**Re-verified in a later session, from a cold start, before committing.** The session above hit
a usage limit while writing this entry, so none of its results were trusted on the strength of
having been written down — the whole suite was run again on a freshly started engine:

```
> docker compose ps
api-guard-db-1   postgres:18-alpine   db   Up 8 minutes (healthy)   127.0.0.1:5432->5432/tcp

> .venv\Scripts\alembic.exe current          -> 0002 (head)
> .venv\Scripts\alembic.exe -x db=test current -> 0002 (head)

============================= 76 passed in 9.58s ==============================
> .venv\Scripts\ruff.exe check .
All checks passed!
```

Same 76 tests, no skips and no deselections; the wall time differs from the 5.59 s above only
because the container had just started. Port binding is still loopback-only. `pip check` →
`No broken requirements found.`, and `pip install --dry-run -r requirements.lock` resolves.

**Non-vacuous check.** A passing test proves nothing if it would also pass with the control
removed. Temporarily changing `UserCreate`'s `extra="forbid"` to `"ignore"`:

```
8 failed, 19 passed in 1.36s
```

The result was more interesting than a simple failure. With `extra="ignore"` the request
`{"is_platform_admin": true}` returns **201** — and the flag is *still not set*, because the
field never reaches the model (`model_dump()` → `['email', 'password']`) and the service never
mass-assigns request data into the ORM. So these are **two independent controls**: removing
`extra="forbid"` costs us honesty and auditability (the API says "created" while silently
discarding part of the request, and nothing is logged) but does not by itself escalate
privilege. Both were restored and the suite re-run green.

### Problems found and fixed during the phase

- **`email-validator` rejects RFC 6761 special-use TLDs.** Every test using
  `erbol@example.test` failed with "The part after the @-sign is a special-use or reserved name
  that cannot be used with email." `.test`, `.invalid` and `.localhost` are all refused;
  `example.com` and `example.org` are accepted. Switched the fixtures to `example.com`.
- **A test that lied to me.** `test_422_response_body_never_echoes_the_submitted_password`
  failed with the password `"short"` — but the match was pydantic's own error *type*,
  `string_too_short`, which contains that substring. My test, not the app, was wrong. Replaced
  the values with distinctive sentinels (`zxqtinypw12`) that cannot occur in validation
  metadata. **Lesson for the Phase 5 secret-leak guard: it must match the actual `.env` values,
  not anything that looks like a credential, or it will fire on pytest's parametrize ids.**
  (Confirmed: the only three hits for the test password in this run's output are `-v` test ids.)
- Autogenerate initially collapsed `unique=True, index=True` into a single `ix_users_email`
  unique index. Dropped the redundant `index=True` — PostgreSQL backs a UNIQUE constraint with
  an index already — so the migration now carries a clearly named `uq_users_email` constraint.
- `alembic/env.py` imported no models, so autogenerate would have seen an empty schema. Added
  `import app.models` with a comment explaining why the unused import must stay.
- **A UTF-8 BOM had been written to the front of `requirements.lock`.** Regenerating the lock by
  redirecting `pip freeze` through PowerShell prepends `EF BB BF`, which showed up in the diff
  as a change to a line that was otherwise untouched. pip tolerates it, so nothing was broken,
  but a BOM in a dependency manifest is the kind of invisible byte that makes a lock file hard
  to review — and an unreviewable lock file is a supply-chain problem, since a tampered pin
  hides in exactly that noise. Stripped it, then re-confirmed the lock still resolves. For next
  time: write the lock with `[System.IO.File]::WriteAllText` and a no-BOM encoding, not `>`.

### Secret-leak check

| Captured run | `POSTGRES_PASSWORD` hits | `SECRET_KEY` hits |
|---|---|---|
| full suite, 76 tests | 0 | 0 |
| re-run of the full suite in the later session (verbose, captured to file) | 0 | 0 |

The re-run check compared the captured output against the **actual values** read out of `.env`
at that moment (32-char `POSTGRES_PASSWORD`, 86-char `SECRET_KEY`), not against a pattern that
merely looks like a credential — the distinction the Phase 5 guard depends on.

### Open gap carried forward

**No breached-password check** (ASVS 6.2.4 L1, 6.2.12 L2). A 12-character minimum with no
composition rules is the modern shape, but it still accepts `passwordpassword`. Not implemented
and not currently scheduled — recorded here so it is a known decision rather than an oversight.

### Next task

**Phase 2b — login + JWT access token.** Not started.

### QUIZ FOR ERBOL

1. Our `User.id` is a random UUID instead of an auto-incrementing integer. An interviewer says:
   "So you've prevented attackers from accessing other users' objects." Why is that statement
   wrong, and what exactly *has* the UUID bought us?

2. `register_user()` deliberately inserts and catches `IntegrityError` instead of checking
   whether the email exists first. Describe the precise sequence of events, across two
   concurrent requests, that makes the check-then-insert version unsafe — and say why adding
   the pre-check *back*, in front of the catch, would still not make the system any safer.

3. We set Argon2id to `t=2, m=19 MiB, p=1` from ASVS Appendix C, but argon2-cffi's own defaults
   are `t=3, m=64 MiB, p=4` — stronger than what we chose. Measured verify time is 24 ms versus
   64 ms. Make the argument for raising our parameters, then make the argument against, and say
   what you would actually need to measure before deciding. What does `needs_rehash()` let you
   do that you could not do otherwise?

4. Removing `extra="forbid"` from `UserCreate` made the API return **201** for a request
   containing `{"is_platform_admin": true}`, yet the flag was still not set and no attacker
   gained privilege. If no privilege was escalated, why do we treat that 201 as a security
   defect and not merely a cosmetic one? Name the two independent controls involved and what
   each one is actually protecting.

---

## 2026-11-30 — Phase 1 closed: Docker database verified end to end ✅

Docker Desktop was running this session (`docker info` → server 29.9.2, `ServerErrors=[]`), so the
items that had been paused on the engine were all completed. Added `CLAUDE.md` at the repo root so
future sessions load the project rules and settled decisions automatically.

### Database brought up

`docker compose up -d` pulled `postgres:18-alpine` and created the volume **fresh**
(`Volume api-guard_pgdata Created`), which matters: the init script that creates the test DB runs
**only** on first volume initialisation. Container reached `healthy`.

### Port binding (real output)

```
NAME             IMAGE                SERVICE   STATUS                   PORTS
api-guard-db-1   postgres:18-alpine   db        Up 4 minutes (healthy)   127.0.0.1:5432->5432/tcp

> netstat -ano | findstr 5432
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       11764
```

One listener, bound to the loopback address only. No `0.0.0.0:5432` and no `[::]:5432`, so the
database is unreachable from any other network this laptop joins (T8.6).

### Persistence check (postgres:18 volume layout)

The postgres 18 images moved the data directory: `PGDATA=/var/lib/postgresql/18/docker`, not
`/var/lib/postgresql/data`. Our compose file mounts the volume on the **parent** directory
(`/var/lib/postgresql`), so the versioned subdirectory lives inside the volume. Verified:

```
PGDATA=/var/lib/postgresql/18/docker
/var/lib/postgresql:  drwxr-xr-x  3 root  root  4096  18        <- inside the named volume
```

Then an actual round trip: created `persistence_probe` in the **dev** DB with one row, ran
`docker compose down` (container and network removed, `api-guard_pgdata` retained), `docker compose up -d`,
and the row was still there:

```
 id |            note
----+-----------------------------
  1 | written before compose down
```

Probe table dropped afterwards; dev `public` schema back to `(none)` tables. Had the volume been
mounted on the wrong path, this check would have silently lost the data instead.

### Test database is separate

```
  oid  |    datname    | enc
-------+---------------+------
 16384 | apiguard      | UTF8
 16385 | apiguard_test | UTF8
```

Distinct databases, not schemas. Proven functionally as well: a table created in `apiguard_test`
was visible there (`1`) and invisible from `apiguard` (`0`). The fixture guard in
`tests/integration/test_readiness.py` additionally refuses to run unless `TEST_DATABASE_URL` names
a database ending in `_test` that differs from the dev database, so a mistyped `.env` fails loudly
rather than wiping dev data.

### Migrations (real output)

```
> .venv\Scripts\alembic.exe upgrade head
INFO  [alembic.runtime.migration] Running upgrade  -> 0001, baseline

> .venv\Scripts\alembic.exe -x db=test upgrade head
INFO  [alembic.runtime.migration] Running upgrade  -> 0001, baseline

> .venv\Scripts\alembic.exe current
0001 (head)
```

`alembic_version` reads `0001` in both `apiguard` and `apiguard_test`.

### Test results (real output)

```
============================= 29 passed in 5.86s ==============================
```

29 = 27 unit + 2 integration. The previously blocked
`test_readiness_ok_against_test_database` now **passes** against the real test database, which was
the last open Phase 1 DoD item. `ruff check .` → `All checks passed!`

### Secret-leak check

A passing run prints almost nothing, so grepping it proves little. The original leak happened in a
pytest **failure report**, so the failure condition was reproduced deliberately: `docker compose stop`,
then re-run the integration tests. The fixture value now renders masked:

```
test_database_url = SecretStr('**********')
...
{"level": "WARNING", "logger": "app.api.v1.health", "msg": "readiness check failed",
 "request_id": "...", "error_type": "OperationalError"}
```

The failure log line carries only `error_type`, not the connection URL. Grepping both captured runs
for the real `.env` values (match counts only, values never printed):

| Captured run | `POSTGRES_PASSWORD` hits | `SECRET_KEY` hits |
|---|---|---|
| full passing suite | 0 | 0 |
| forced failure report | 0 | 0 |

Git history re-checked rather than assumed: `git grep -F` for both values over `git rev-list --all`
→ no matches in any commit. `.env` is untracked and ignored (`.gitignore:15`). DB restarted
afterwards and the full suite re-run → `29 passed in 4.43s`.

### Security note — incident report: test DB password printed by pytest

- **What leaked.** The local development PostgreSQL password, as part of the full SQLAlchemy
  connection URL (`postgresql+psycopg://apiguard:<password>@...`).
- **Where.** Terminal output only. The module-scoped `test_database_url` fixture returned a plain
  `str`, and pytest prints fixture values in the failure report of any test that uses them. The
  integration test was failing at the time because Docker was down, so every run printed it.
- **Blast radius.** Local terminal and anything that would have captured it — scrollback, a pasted
  log, or CI output had this run in CI. The secret only ever existed in the gitignored `.env`, so it
  never reached the repository.
- **How it was detected.** Reading the failure output during Phase 1 rather than only the summary
  line. Nothing flagged it automatically; that is the uncomfortable part.
- **Fix.** The fixture now returns `pydantic.SecretStr`, whose `__repr__` is `SecretStr('**********')`,
  so pytest has nothing to print. The test calls `.get_secret_value()` only where it is needed.
  Verified above by forcing the same failure again.
- **Rotation.** The local DB password was rotated after the exposure, on the rule that a printed
  secret is a burned secret regardless of how likely anyone else saw it.
- **History.** `.env` has been gitignored and untracked since the first commit, and a `git grep` of
  all commits for the current values finds nothing.
- **Lesson.** Secrets leak through *diagnostics*, not just through code. Test fixtures, error
  messages, log lines and crash reports are all output channels, and the type system is the cheapest
  place to close them: wrap a secret in a type that cannot print itself and every one of those
  channels is fixed at once. The sibling fix in Phase 1 was the same lesson — pydantic validation
  errors echo `input_value`, so settings validation raises `InsecureConfigurationError` with
  `hide_input_in_errors=True`.

### Next task

**Phase 2 — Authentication:** `User` model + migration, Argon2id password hashing. Not started.

---

## 2026-11-24 (night) — Decision: switch the test client to httpx2

**Decision (project owner):** replace `httpx` with `httpx2==2.16.2` in the `dev` extra.

**Reasoning:**
- PyPI's provenance attestation ties the release to `pydantic/httpx2` via GitHub Actions (`publish.yml`).
- Starlette's own `testclient` prefers it.
- It's a dev/test-only dependency, so the blast radius is limited: it's never installed in a production image.

**Checks done:**
- Plain `httpx` is **not** kept. Nothing in `app/`, `api_guard/`, `tests/` or `alembic/` imports it. The only installed packages declaring it are optional extras we don't install (`fastapi[standard]`, `starlette[full]`). `httpcore` was required only by `httpx`, so it was removed too.
- New transitive packages, both provenance-checked:
  - `httpcore2==2.16.2`: attestation → `pydantic/httpx2`, `publish.yml`.
  - `truststore==0.10.5`: attestation → `sethmlarson/truststore`, `deploy.yml`.
- `requirements.lock` regenerated: −`httpx`, −`httpcore`, +`httpx2`, +`httpcore2`, +`truststore` (38 packages). `pip install --dry-run -r requirements.lock` resolves.
- The scoped warning filter and its TODO were removed from `pyproject.toml`.

**Results (real output):**
- `pytest -m "not integration"` → `27 passed, 2 deselected in 1.42s`, with no warnings summary.
- `pytest -m "not integration" -W error` (any warning fails the run) → `27 passed, 2 deselected in 0.81s`.
- `ruff check .` → `All checks passed!`

**Deferred:** the HTTP client for the API Guard CLI (Phase 6) is a separate decision. See ROADMAP.

---

## 2026-11-24 (evening) — Phase 1: Docker-independent close-out items

Docker engine still unreachable (`docker-desktop` WSL distro stopped), so the DB items are paused on the project owner's instruction. Done in the meantime:

- **pip** upgraded 24.3.1 → 26.3 **inside `.venv` only**. Global pip unchanged (25.3).
- **`requirements.lock`** added: 37 packages from `pip freeze --exclude-editable`, and `pip install --dry-run -r requirements.lock` resolves. Hashes deferred to Phase 7.
  - Noticed `opentelemetry-api` in the lock. Traced it: it's a hard dependency of `fastapi` 0.165.0. Only the API package is installed, which does nothing without an SDK. The SDK and OTLP exporter come only with FastAPI's optional extras, which we don't install, so no telemetry is sent.
- **Warning filter** for Starlette's `httpx` → `httpx2` TestClient message. It's scoped to the exact message and to `starlette.exceptions.StarletteDeprecationWarning`. Note that this class subclasses **`UserWarning`, not `DeprecationWarning`**, so a generic `DeprecationWarning` filter would not have matched. Checked that other Starlette warnings still show.

### httpx2 provenance check (not adopted; awaiting approval)

| Question | Finding | Source |
|---|---|---|
| Does Starlette recommend it? | **Yes, in code and package metadata.** `starlette/testclient.py` (1.10.0) imports `httpx2` first, falls back to `httpx` with this warning, and its error text says `pip install httpx2`. Its README lists `httpx2` as "Required if you want to use the TestClient" and links `https://pypi.org/project/httpx2/`. | Installed `starlette-1.10.0` source + `dist-info/METADATA` |
| Official changelog? | 1.2.0 (May 28, 2026): "Support httpx2 in the test client" (#3291). 1.2.1: "Use httpx2 for type checking in the testclient module" (#3304). 1.3.0: "Add httpx2 to the full extra" (#3323). **The changelog does not explicitly announce the deprecation of `httpx`.** That's only in the code. | `https://starlette.dev/release-notes/` (raw: `github.com/Kludex/starlette/blob/main/docs/release-notes.md`) |
| Who publishes it? | PyPI **provenance attestation** (built and uploaded by CI, can't be typed in by hand): published by GitHub Actions from **`pydantic/httpx2`**, workflow `publish.yml`. Starlette 1.10.0's own attestation: `Kludex/starlette`, `publish.yml`. | `pypi.org/integrity/httpx2/2.16.2/.../provenance` |
| Metadata (self-declared, weaker) | Author: Tom Christie (same as the original `httpx`). Maintainer: Pydantic Services Inc. Links: `github.com/pydantic/httpx2`. | `pypi.org/pypi/httpx2/json` |
| Repo | `pydantic/httpx2`: organization-owned, not a fork, created 2026-05-11, ~1.7k stars | GitHub API |
| Release history | 24 releases from 2026-05-11 (`0.0.0` name reservation, then `2.0.0b1`, `2.0.0`) to `2.16.2` (2026-11-16). That's a fast cadence and a young project. | PyPI JSON |

Assessment: the evidence is consistent with a legitimate successor fork maintained by the Pydantic organization, not a typosquat. The name is referenced by Starlette's own published code and the publish provenance ties it to a real organization's CI. Caveats: it's six months old with a fast release cadence, and `httpx` and `httpx2` are separate packages, so switching is a real dependency change. Decision left to the project owner.

---

## 2026-11-24 (later) — Phase 1: secure FastAPI foundation (in progress)

### Decisions confirmed by project owner

- PostgreSQL via Docker Compose. Python 3.13. Branch renamed `master` → `main`. ASVS 5.0 numbering.
- **D1:** `owner`/`admin`/`member` are workspace-scoped only.
- **D2:** `User.is_platform_admin` (default false) guards `/api/v1/admin/*`. It is never settable through the API, only via a local management script. Recorded in THREAT_MODEL (T3.4, T5.4, T5.5) and OWASP_MAPPING (API3, API5). Not implemented yet.

### Built

- `pyproject.toml` with exact pins: fastapi 0.165.0, uvicorn[standard] 0.54.0, pydantic 2.14.4, pydantic-settings 2.16.3, sqlalchemy 2.1.9, alembic 1.20.1, psycopg[binary] 3.3.9. Dev: httpx 0.28.1, pytest 9.2.0, ruff 0.17.6. `pip check`: no broken requirements.
- Root `docker-compose.yml`: `postgres:18-alpine`, `127.0.0.1:5432` only, credentials from `.env` (`:?` = refuse if missing), named volume, `pg_isready` healthcheck, init script creating `apiguard_test`.
- `app/`: `create_app()` factory. `Settings` with production fail-fast. JSON logging with redaction + request id. Request-id middleware (validates client ids). Generic error handlers (500, 404, 422 without input echo). Engine with `hide_parameters=True` and a 3 s connect timeout. `/api/v1/health` + `/health/ready`. Docs disabled in production.
- Alembic: URL from Settings (not `alembic.ini`), `-x db=test` for the test DB, empty `0001_baseline`.
- Ruff with the `S` (bandit) rule set.

### Test results (real output)

Unit (`pytest -m "not integration"`):
```
tests\unit\test_config.py ............                                   [ 44%]
tests\unit\test_docs_exposure.py ......                                  [ 66%]
tests\unit\test_errors.py ....                                           [ 81%]
tests\unit\test_health.py .                                              [ 85%]
tests\unit\test_logging.py ....                                          [100%]
================= 27 passed, 2 deselected, 1 warning in 0.96s =================
```
Integration (`pytest -m integration`), **Docker engine not running**:
```
FAILED tests/integration/test_readiness.py::test_readiness_ok_against_test_database
============ 1 failed, 1 passed, 27 deselected, 1 warning in 6.85s ============
```
- `test_readiness_503_when_database_unreachable` **passed**. It doesn't need Docker.
- `test_readiness_ok_against_test_database` **failed: 503 instead of 200**, because no PostgreSQL is running. This is an environment failure, not a code fix, but it is **not** a pass until re-run with Docker up.
- Warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.`

`ruff check .` → `All checks passed!`

### Problems found and fixed during the phase

- **pytest leaked the test DB password.** On failure, pytest printed the fixture value (the full DB URL including the password). Fixed by returning `SecretStr` from the fixture, so output now shows `SecretStr('**********')`. The local password was rotated because it had been printed.
- **Pydantic validation errors echo input.** A `ValueError` in a settings validator would print `input_value=...` including `SECRET_KEY`. Fixed with a dedicated `InsecureConfigurationError(RuntimeError)`, which pydantic doesn't wrap, plus `hide_input_in_errors=True`. Tests assert the secret is absent from the message.

### Environment issue

- The project owner reported Docker Desktop as running, but `docker info` could not reach `npipe:////./pipe/dockerDesktopLinuxEngine` and no Docker Desktop process was found. `docker compose config` validated the file offline (port bound to `127.0.0.1`).
- Not yet run: `docker compose up`, `alembic upgrade head` (dev + test), readiness-200 integration test, and a check of the postgres:18 volume layout.

### Next task

1. Start Docker Desktop → `docker compose up -d` → `alembic upgrade head` (dev + test) → full `pytest`. If everything passes, mark Phase 1 done.
2. Then Phase 2 start: `User` model + Argon2id password hashing.

---

## 2026-11-24 — Phase 0: reconnaissance, skeleton, threat model

### Inspected

| Tool | Result |
|---|---|
| Python | `python` → **3.13.2**. The `py` launcher also has **3.14.7** (launcher default) |
| pip | 25.3 (bound to Python 3.13) |
| PostgreSQL | **Not installed natively.** `psql` not on PATH, no `postgres*` Windows service |
| Docker | CLI **29.9.2**, Compose **v5.6.1**. **Engine not running** (`dockerDesktopLinuxEngine` pipe not found), so Docker Desktop needs to be started |
| Git | 2.51.0.windows.1. Folder is a git repo on branch `master` with **no commits** and **no remote** |
| Existing project | None. Folder contained only `.git` |

### Created

- Folders: `app/`, `api_guard/`, `tests/{unit,integration,security}/`, `reports/`, `lab/`, `docs/` (`.gitkeep` where empty)
- `.gitignore`, `.env.example` (placeholders only), `README.md`, `lab/README.md`
- `docs/THREAT_MODEL.md`, `docs/OWASP_MAPPING.md`, `docs/ROADMAP.md`, this log

### Decisions made

- Modelled `admin` as a **workspace-scoped** role, with no platform superuser in the MVP (pending confirmation).
- Used **ASVS 5.0** chapter numbering (it differs from 4.0.3) and added a crosswalk table.
- Recommended PostgreSQL via Docker Compose (pending confirmation).

### Missing / to resolve

- Docker Desktop engine must be started before Phase 1 DB work.
- No native PostgreSQL. Not needed if the Docker path is chosen.
- Choose the Python version for the venv (recommend 3.13).
- Branch naming: local branch is `master`, but the expected main branch is `main`.

### Lessons

- "Authenticated" ≠ "trusted" when signup is open. The attacker with a valid account is the main threat actor.
- Tenant isolation in shared tables is a *logical* boundary that only application code enforces. That's why authorization belongs in one central layer.

### Next task

Phase 1, step 1: create a Python 3.13 virtualenv and a `pyproject.toml` with pinned core dependencies (fastapi, uvicorn, pydantic-settings, sqlalchemy, alembic, psycopg, pytest, ruff), then commit. No app code beyond that.

---

## Concepts from Phase 1

**Why fail-fast config validation is a security control (ASVS V13 / API8).** Most insecure deployments come from correct code running with the wrong configuration, such as a default signing key, debug mode left on, or CORS open to everyone. If the app refuses to start when that happens, the mistake becomes a loud deploy failure instead of a silent vulnerability that runs for months. It also has to fail *without printing the secret*, because startup errors end up in CI logs and orchestrator events.

**Why liveness and readiness are separate.** Liveness asks "is this process stuck?" and a failure gets the container restarted. Readiness asks "can it serve requests right now?" and a failure only takes it out of the load balancer. If liveness checked the database, a short DB outage would make every app instance restart repeatedly, which delays recovery and turns one incident into two.

**Why stack traces in responses are an information-disclosure risk.** A traceback shows file paths, framework and library versions, SQL statements, table and column names, and sometimes values. That is a free map for an attacker choosing which known CVE or injection point to try. We return a generic message plus a `request_id`, and the full traceback stays in server logs, where we can still debug by searching for that id.

**Why the DB port is bound to 127.0.0.1.** `"5432:5432"` in Compose means `0.0.0.0:5432`, which makes the database reachable from every network the laptop joins, such as café Wi-Fi or a university LAN. Docker inserts its own firewall rules, so the host firewall often doesn't protect it. Binding to `127.0.0.1` means only processes on this machine can connect, and that leaves only one way in to secure: local access.
