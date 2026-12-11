# Testing Methodology — API Guard

- **Version:** 1.0 (Phase 5)
- **Date:** 2026-12-10

This document is the *method*, not the results. The results are in
[OWASP_MAPPING.md](OWASP_MAPPING.md) (each control and the test that would fail if the control
were removed) and in [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) (the real output, per phase). This
file answers a different question, the one an interviewer actually asks: **how do you know your
tests are testing anything?**

The short answer, and the thesis of the whole suite:

> A test that passes proves something about the test. It proves something about the *control* only
> if you have also seen it fail for the right reason.

Everything below is machinery for that sentence.

> **The standing claim.** Nothing here licenses the word "secure". The only true statement this
> project makes is: *the specific checks we ran did not find the specific issues they look for.*
> Section 9 is the list of things the suite cannot prove, and it is part of the method rather than
> an apology appended to it.

---

## 1. The seven steps

Every security control in this repository was built in this order. The order matters: writing the
test after the code tends to produce a test that asserts what the code does, which is a tautology
with a green tick on it.

| # | Step | What it produces | Where it lives |
|---|---|---|---|
| 1 | **Threat** | A named, numbered threat with an attacker who wants something | `THREAT_MODEL.md` (T*n.m*) |
| 2 | **Expected behaviour** | What the API must do, in terms a test can assert — a status code, a header, a row, a log field | the DoD line in `ROADMAP.md` |
| 3 | **Control** | The code. Smallest thing that produces the expected behaviour | `app/` |
| 4 | **Negative test** | The attack is refused. Status **and** side effect | `tests/` |
| 5 | **Positive test** | The legitimate case still works | `tests/` |
| 6 | **Verify (non-vacuity)** | Break the control; watch the right tests go red; count them | §3, and the log entry |
| 7 | **Document** | Threat → control → trade-off, and what is *not* covered | `OWASP_MAPPING.md`, `SECURITY_ARCHITECTURE.md`, the log |

**Step 5 is not padding, and it is the step people skip.** A 404 test against an endpoint that is
broken for everybody passes for the wrong reason: the refusal must be a refusal *of something that
would otherwise have succeeded*. `tests/integration/test_notes.py` is organised so the happy paths
come first for exactly this reason, and it says so in its module docstring.

**Step 7's second half is the one that makes the document honest.** "What is not covered" is
written at the same time as the control, by the person who still knows where they stopped.

---

## 2. Negative tests assert the status **and** the side effect

A denied write is two claims, and only the second one is about the database:

```python
# tests/integration/test_notes.py — the shape every denied write follows
response = client.patch(f"/api/v1/notes/{other_tenants_note}", json={"title": "mine now"})
assert response.status_code == 404          # claim 1: the response refused
db.expire_all()
assert read_back(other_tenants_note) == before   # claim 2: nothing changed
```

A handler that refused the *response* after the service had already committed would pass claim 1
and have modified another tenant's data. That is the failure mode that makes a suite **worse than
useless**, because it reports a control that is not there.

Two details that are easy to get wrong and are load-bearing here:

- `db.expire_all()` before reading back, or SQLAlchemy serves the identity map's copy of the row
  it already loaded and the assertion compares an object with itself.
- The read-back goes through **the same session the application used**, so a write that was
  committed to the test's savepoint is visible. A fresh connection would not see it and the test
  would pass while the row was changed.

The same two-claim shape applies outside the database: a refused login asserts the response
**and** the audit row **and** that `is_active` on the row is still `true`
(`test_the_throttle_never_disables_the_account` reads the column rather than inferring it from a
200 — throttling must never become lockout).

---

## 3. Non-vacuity: the suite's own immune system

A passing test suite is evidence about the suite. To make it evidence about the code, the control
is deliberately broken and the failures are **counted**. The count is the part that carries
information: "some tests failed" is nearly worthless; "**exactly these 7** failed" says which
tests are the guard for which mechanism.

Examples, each recorded in `OWASP_MAPPING.md` with its number:

| Control broken | Result |
|---|---|
| `verify_signature: False` on JWT decode | **6** tests fail |
| the per-IP rate-limit check removed | **7** tests fail |
| the per-email rate-limit check removed | **3** tests fail |
| the rate-limit check moved *after* `authenticate_user()` | **exactly 1** test fails — and that is what makes `test_argon2_is_not_called_for_a_rate_limited_request` the guard for the *ordering* rather than for the limit |
| the `WHERE revoked_at IS NULL` condition dropped from rotation | **both** racing threads succeed |
| the append-only triggers dropped | **5** tests fail |
| `DELETE` granted to the runtime role on `audit_events` | **2** tests fail |

Three ways non-vacuity is enforced rather than remembered:

**(a) Inline "the control is not vacuous" tests.** Where a probe would have to be re-run by hand,
the probe is a test instead: `test_an_uncapped_limit_is_caught`,
`test_the_inventory_fails_for_an_unguarded_admin_route`, `test_the_cap_is_not_vacuous`,
`test_the_arrangement_really_has_two_owners`, `test_the_unrouted_comparison_path_is_really_unrouted`.
Each one feeds the checker a deliberately broken input and asserts the checker **rejects it**.

**(b) "Is the enumeration empty?" as its own test.** Every inventory (§5) has a companion test
asserting it found something. It is a separate test on purpose: *"the inventory is empty"* is a
different finding from *"a route is unprotected"*, and conflating them is what let the first
version of `test_workspaces.py` report a control it did not have.

**(c) A probe recorded in the log, with its command and output.** For the cases a test cannot
express — dropping a database trigger, revoking a grant — the probe is run by hand once, and the
log entry states what was changed, what failed, and how many. This is the weakest of the three and
is named as such: it ran on one afternoon and nothing re-runs it. That is the argument for
mutation testing, which is recorded as deferred (§10).

### The secret-leak guard is this principle applied to the suite itself

`tests/secret_leak_guard.py` (Phase 5) scans every test phase's captured output **and** failure
report for the current value of `SECRET_KEY`, every database password and every database URL. It
exists because the Phase 1 password leak was caught by a human reading a terminal.

A scanner is the control most prone to silent vacuity — an empty watch list passes everything
forever — so it carries three defences of its own:

1. a header on **every** run printing how many values are watched (counts only, never values), so
   `watching 0 values` is visible rather than inferred;
2. a test asserting the registry built from the **real** environment contains `SECRET_KEY` and at
   least one database password;
3. three tests that run a **real pytest subprocess** over a generated test which prints a
   throwaway secret, and assert the run *fails*, that the secret's **name** is in the output, and
   that its **value** is not.

Point 3 is the non-vacuity proof, and it is a *test* rather than a one-off probe deliberately — it
re-runs on every commit. A throwaway value is used rather than the live key because printing a
real credential would, by this project's own rule, require rotating it: the probe would cost a key
rotation to show once what the subprocess run shows forever.

The guard reports **names, never values**, and it **suppresses the output it found the value in**
— including the test's own failure report when that is where the value was. Losing the traceback
is the intended cost; the way to see it is to stop printing the secret.

---

## 4. Fixtures: rolled back by default, committed only when the subject demands it

**Default: one transaction per test, always rolled back.** The test opens an outer transaction on
one connection; the application's `Session` is bound to that same connection with
`join_transaction_mode="create_savepoint"`, so the `db.commit()` inside the service releases a
savepoint and never commits the outer transaction. At the end, the outer transaction is rolled
back and the database is byte-for-byte unchanged.

Why this rather than `TRUNCATE` between tests: it is faster (no DDL, no disk writes to undo), it
cannot leave debris if a test crashes mid-way, and — the real reason — it lets a test assert on
*committed-looking* state. The service really does call `commit()`; the test still sees a clean
database afterwards. The alternative, letting tests commit and then truncating, means one crashed
test poisons every test after it.

**The exception: `@pytest.mark.writes_committed`.** Some behaviour is invisible from inside a
single transaction — a race between two transactions, most obviously. Those tests really commit
and clean up after themselves, and they say so with a marker so the set stays selectable and
visible in review:

```
-m "not writes_committed"   skip them (when a shared database must stay untouched)
-m writes_committed         run only them (to check their cleanup in isolation)
```

The marker is a **review signal**: it should stay rare, and a new test wearing it needs a reason
the rollback fixture genuinely cannot serve.

### Which database role the tests connect as, and the one rule for escalating

The integration suite connects as **`apiguard_app`** — the least-privileged runtime role
production uses (decision D7). A grant the code needs and does not have is therefore a **red
test**, not a 500 after deployment; and a grant it has and does not need is visible in
`test_database_privileges.py` rather than inferred from a script.

`@pytest.mark.db_owner` swaps that connection for the schema owner's, and as of 2026-12-02 there
is exactly **one** acceptable reason: *the test's subject is a database mechanism that only becomes
operative for a role holding the privilege.* The append-only trigger is the example — as
`apiguard_app`, `DELETE FROM audit_events` is refused by a **grant** and the trigger never runs at
all, so a test asserting the trigger's message must connect as the owner. The two layers are
tested separately and deliberately.

Two things that are explicitly **not** reasons:

- *"the test fails otherwise"* — a missing grant on a table the code really uses is a finding
  about the grant;
- *"the **setup** needs a privilege the application lacks"* — this was reason 2 and it was deleted.
  It quietly moved the application's own connection to the owner, so the three deleted-subject
  tests it covered became the only tests in the suite never exercising the runtime role's grants.
  The rule that replaced it is **escalate the setup step, not the test**:
  `tests/integration/committed_helpers.py` is where that escalation lives, once, with the
  credential each step uses stated in a table — including one step that deliberately does *not*
  escalate, so the module says something about which privileges the application genuinely holds.

### Hermetic unit tests

`tests/conftest.py::make_settings` builds `Settings` without reading `.env`, with a fresh random
`SECRET_KEY` per call. Two consequences on purpose: no fake secret — which has a way of being
copied into a real `.env` — lives in the repository, and two tests can never accidentally share a
signing key. The same fixture pins `allowed_hosts` to the TestClient's own host, so **every** test
in the suite runs with the Host allow-list *enabled*; a bug in the matcher then fails hundreds of
tests rather than only the dozen that are about it.

Process-wide module state (the Argon2 hasher, the hashing-capacity cap) is installed by fixtures
with a `finally` block that restores the original. A test that lowered the cap to 1 and did not
put it back would leave the rest of the session sharing one hashing slot — a suite that
intermittently 503s for reasons no test mentions.

---

## 5. Inventories: the tests that keep working as the API grows

Every behavioural test checks a route somebody remembered to write a test for. An inventory test
enumerates the API **from the application itself** and asserts a property of *every* member, so a
new route cannot ship without the corresponding test. These are the highest-leverage tests in the
repository: each one is a promise that holds for code not yet written.

| Inventory | Asserts | Where |
|---|---|---|
| **Routes** | every published operation is refused without a credential (401) or is listed in `PUBLIC_OPERATIONS` **with a reason** | `test_workspaces.py::test_every_published_operation_requires_authentication_or_is_explicitly_public` |
| **BOLA** | every published operation with an **object id in its path** appears in the cross-identity matrix | `test_notes.py::test_every_operation_with_an_object_id_has_a_cross_tenant_test` (`BOLA_COVERAGE`) |
| **Audit** | every state-changing route either writes an audit event or is **exempt with a stated reason**, and every exemption's reason is checked for being a real sentence | `test_notes.py::test_every_state_changing_route_is_audited_or_explicitly_exempt`, `::test_every_exemption_carries_a_real_reason` |
| **Admin** | every `/api/v1/admin/*` route refuses an ordinary authenticated caller | `test_admin_surface.py::test_every_admin_route_refuses_an_ordinary_authenticated_caller` |
| **Page caps** | every list endpoint caps its page size, and the cap is the one the service configured — read from the **OpenAPI schema** | `test_pagination_inventory.py` |
| **Security headers** | the headers are present on **nine** response types from **four** distinct producers — `200`, `401`, `404`, `413`, `422`, `429`, `500`, and two kinds of `503` — an inventory over response *types*, because a middleware header is a claim about the middleware's *reach*. Each row asserts the status **first**, or a renamed route would let the header assertions pass against whatever came back instead | `test_security_headers.py::test_every_response_type_carries_the_headers`, and the same claim re-made over real HTTP in `test_security_headers_over_http.py` |
| **Database grants** | the runtime role holds **exactly** the expected grants (asserted as *equality*), and every table in the schema is accounted for | `test_database_privileges.py` |
| **The architecture document** | the permission matrices in `SECURITY_ARCHITECTURE.md` match the code cell-by-cell **and byte-for-byte** | `test_security_architecture_doc.py` |

Two notes on reading that table.

**The headers inventory is over response *types*, not endpoints**, and that is the whole shape of
Phase 4b. It is also how the phase's main bug was found: a raising route produced a `500` through
`ServerErrorMiddleware`, which sits *outside* the user middleware stack, so the header middleware
never saw it. Headers were present on the 200 and the 404 and absent on the 500. An
endpoint-shaped inventory would not have looked there.

**The grants inventory asserts equality, not containment**, because detection replaced repair
(decision D10): the bootstrap script used to `REVOKE ALL` and re-assert every privilege, so it
*fixed* a hand-widened role; a migration runs once and cannot. A superset is therefore a finding.

---

## 6. Indistinguishability: comparing bytes, not status codes

Several controls here are about what an attacker can *learn*, so the assertion compares the whole
response rather than its code. `test_the_three_login_failure_responses_are_byte_identical` and
`test_every_refresh_failure_returns_a_byte_identical_body` (both in
`tests/integration/test_deactivated_subject.py`, where they moved in Phase 4b so their
arrangement could run as the schema owner) compare `response.content` **and every header**,
holding `X-Request-ID` constant so the one field meant to differ is not the thing that differs.

This is the testable half of decision **D6**: a failure is byte-identical to the client in every
case, while the internal log distinguishes every reason (unknown email, bad password, inactive,
deleted subject, deactivated subject, reuse detected). The response is for the caller; the log is
for us. Both halves are asserted — the bytes on one side, the log field on the other.

It matters most on refresh, where "already used" versus "never existed" would tell a thief whether
the victim has refreshed since the theft.

---

## 7. Concurrency: races are tested with real threads, and the mechanism is tested too

Four modules run genuine concurrent operations, and each tests the invariant **and** the mechanism
that enforces it:

| Module | Invariant | Mechanism asserted separately |
|---|---|---|
| `test_refresh_concurrency.py` | two simultaneous refreshes of one token yield **exactly one** success | the second `UPDATE` *blocks* until the first commits, then matches nothing |
| `test_register_concurrency.py` | two simultaneous registrations of one mailbox create **exactly one** user | the second `INSERT` blocks, then fails on the unique index |
| `test_last_owner_concurrency.py` | a workspace always keeps at least one owner, under four different racing pairs | the second transaction blocks on the `FOR UPDATE` row lock — **and** the lock does *not* serialise unrelated workspaces |
| `test_hashing_concurrency.py` | the cap admits exactly its number and refuses the next | a slot is released even when the hasher raises; reconfiguring does not strand an in-flight hash |

The two-row structure is the point. "Exactly one succeeded" could be luck on a given run; "the
second transaction blocked until the first committed" is the reason it will keep being one. The
refresh race was run **20/20 clean** before being believed, and the non-vacuity probe — dropping
the `WHERE revoked_at IS NULL` condition — makes *both* threads succeed.

`test_the_lock_does_not_serialise_unrelated_workspaces` is there because a correctness fix that
serialises the whole table would pass every other test in the module while making the API
single-threaded.

---

## 8. Running it

```powershell
.venv\Scripts\python.exe -m pytest -m "not integration"   # unit only, no Docker needed
.venv\Scripts\python.exe -m pytest -v                     # everything (needs the database up)
.venv\Scripts\python.exe -m pytest -m writes_committed     # only the tests that really commit
.venv\Scripts\ruff.exe check .
```

Three things about the cost, stated rather than minimised:

- **The Argon2 floor applies in the test suite too** (decision D3). There is no "fast hashing for
  tests" flag, so the suite pays real hashing cost (~24 ms per verify). The reasoning: an escape
  hatch for tests is the same escape hatch someone reaches for in production, and a floor with a
  documented bypass is a suggestion. The cost is **accepted, not minimised**.
- **Integration tests refuse to run** unless `TEST_DATABASE_URL` names a database whose name ends
  in `_test` *and* differs from the development database. The guard is in the fixture, not in a
  convention somebody has to remember.
- **CI is the gate, not a local green run.** This was learned the expensive way in Phase 4b: a
  test that had passed locally and in one CI run failed the next, because it depended on the speed
  of the machine rather than on the code. A local pass is a useful signal about *your* machine.

---

## 9. What this suite cannot prove

The honest list. None of these is a to-do; several are permanent properties of testing from
inside the repository.

**It cannot prove the absence of a vulnerability.** Every test looks for a *specific* issue. A
green suite says those issues were not found, in those places, by those means.

**It cannot test what is not deployed.** HSTS's real effect is what a **browser remembers**, and
no browser is involved anywhere in this suite — every CORS and HSTS conclusion comes from the
headers Starlette emits. `ALLOWED_HOSTS`, HSTS and the reverse proxy's own body limit are
deployment facts this repository cannot observe (accepted risk **R14**), and the artifact that
could check them is a CLI check run against a real deployment, not a unit test.

**It cannot see outside pytest's capture.** The secret-leak guard scans captured sections and
failure reports. A secret written to a file, a database row, a Docker log, or to stdout under `-s`
is not scanned — and under `-s` the guard says so rather than reporting a clean run it did not
perform. It is also an exact substring search: a base64-encoded, hashed, or line-split secret
passes it.

**It does not prove the privilege model protects a real deployment.** It proves the application's
own credential cannot do certain things. `apiguard_owner` and the bootstrap superuser still can,
and both roles currently hold `LOGIN` and a password (hardening item **D11**, recorded and not
scheduled).

**Mutation testing has not been run** (§10), so the strength of most non-vacuity claims is the
hand-run probe recorded in the log — a check that ran once, on one afternoon.

**No control was tested adversarially until the CLI exists.** Phases 0–4 built controls and tested
them with the inputs their authors thought of. Phase 6's CLI is the first thing that attacks the
API from outside, and the lab's deliberately vulnerable app is what proves the CLI can find
anything at all.

**The project rule, restated:** no brute force, no password spraying, no wordlists, no DoS or load
flooding, no WAF/IDS evasion, no persistence, no exfiltration. These are permanently out of scope.
We *defend* against them; we do not build them — so the suite contains no evidence about how the
API behaves under them, and nothing here should be read as implying it does.

---

## 10. Mutation testing — deferred, with its scope written down

**Owner's decision (2026-12-10): deferred to post-MVP.** Phase 5 was deliberately narrowed to the
secret-leak guard and this document, choosing speed over breadth.

It is recorded rather than dropped, with the scope it would have, because the gap it covers is
real: most non-vacuity evidence in this repository is a **hand-run probe recorded in the log**,
which is the right check performed by the wrong mechanism — it ran once and nothing re-runs it.

Scope if and when it happens — four modules, not the repository:

| Module | Why it is on the list |
|---|---|
| `app/core/security.py` | the hashing and token-verification primitives: where a passing suite is most likely to be lying |
| `app/services/token_service.py` | the conditional `UPDATE` that makes rotation atomic, and reuse detection |
| `app/core/permissions.py` | the permission matrices — a mutated cell is exactly the bug a matrix is meant to prevent |
| `app/services/note_service.py` | `visible_notes_statement`, the one predicate standing between tenants |

Scoped rather than whole-repository on purpose: mutation testing is slow, this suite pays real
Argon2 cost (D3), and **a run nobody waits for is a run nobody does**.

---

## Related documents

- [THREAT_MODEL.md](THREAT_MODEL.md) — the threats the tests are derived from, every accepted risk
  with its revisit condition, and the corrections (designs that were wrong, and what replaced them)
- [OWASP_MAPPING.md](OWASP_MAPPING.md) — each control, its status, and the test that would fail if
  the control were removed
- [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) — the authorization model and the permission
  matrices generated from the code
- [ROADMAP.md](ROADMAP.md) — the definition-of-done checkboxes, and what each phase deliberately
  did *not* build
- [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) — the real output, per phase, newest first
