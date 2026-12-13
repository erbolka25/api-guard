# Project report — API Guard v1.0.0

**Date:** 2026-12-13 · **Tag:** `v1.0.0` · **Branch protection:** four required checks on `main`

The one report for the whole project: what was built, what was measured, what was **not** checked,
what is still open, and the order to read things in. Every number here was produced by running
something, and the command that produced it is named.

**This report points rather than restates.** Four documents are the authorities, and if one of
them disagrees with this page, it wins: `docs/FINDINGS.md` for what is wrong,
`docs/ASVS_REVIEW.md` for the standards review, `docs/ROADMAP.md` for phase status, and
`docs/THREAT_MODEL.md` for the threats and accepted risks.

---

## 1. What it is

Two programs and a third that exists to test the second.

| | |
|---|---|
| **The reference API** | A multi-tenant Notes API in FastAPI, built to resist the OWASP API Security Top 10, with tests that prove each control works. 21 operations, 13 migrations, PostgreSQL 18 on loopback only, three database roles with three passwords |
| **The checker** | `api-guard`, a small bounded security-testing CLI. **Localhost-only and not configurable** - an equality-asserted list of three host names, a fixed request budget, redirects never followed |
| **The lab** | A deliberately vulnerable application with three planted bugs. It exists to answer the one question a security tool cannot answer about itself: *can it find anything?* No database, no `.env`, no import from `app`, and it refuses every request whose peer is not loopback |

## 2. The headline result, stated first

**The project did not pass its own standards review.** `docs/ASVS_REVIEW.md` walked 110 ASVS 5.0
requirements and found **9 Not met**, **two of them Level 1** - the level the project aimed at
across the board:

- **V6.2.2** — there is no password-change endpoint. **This was recorded nowhere** before the
  review: not the threat model, not the roadmap, not the README's known limitations.
- **V6.2.4** — no common-password check. Tracked since Phase 2a; the review added that it is a
  *Level 1* failure rather than a nice-to-have.

**Nine of the eleven findings are controls that were never built, not controls built wrong.** That
is the finding about the *method*: a passing suite, non-vacuity probes on every control, a checker
that finds its planted bugs and a lab proving the checker works — none of it can report an
endpoint nobody wrote. The standards review was the only instrument that could, and it was the
last thing built.

## 3. Phases

All eight done; Phase 9 is deliberately unscheduled. Per-phase DoD, with the items left unticked
and their measurements, is in `docs/ROADMAP.md`, which also carries the final status table and the
post-MVP list.

| Phase | What it shipped |
|---|---|
| 0 | Threat model and OWASP/ASVS mapping, written **before** the code |
| 1 | App factory, settings, structured logging, one error envelope |
| 2 (a–e) | Argon2id with a start-up floor, HS256 access tokens, opaque rotating refresh tokens with reuse detection, two-axis rate limiting, an append-only audit trail, three database roles |
| 3 (a–c) | The permission matrix, three tables for three questions, tenant isolation in the `WHERE` clause, note object policy, the platform-admin surface |
| 4 (a–b) | Body ceiling, hashing cap, database timeouts, security headers, host allow-list, CORS, operator deactivation |
| 5 | Secret-leak guard and testing methodology, **at a deliberately narrowed scope** with three DoD items left unticked and measured |
| 6 (a–c) | The CLI: 6a the safety core with **no checks at all**, 6b the checks and the lab, 6c the report model, generated schema and redaction |
| 7 | Hash-pinned installs; the ASVS review that did not pass; RLS evaluated and rejected |
| 8 | Demo, study guide, three diagrams, final status, `v1.0.0` |

**Scope notes worth keeping:** Phase 6a shipped the tool's safety core and no checks, on the
argument that a tool able to find something before it can be stopped from pointing somewhere is a
tool whose first version is the dangerous one. Phase 5 was narrowed by the owner, and the ROADMAP
records what that cost rather than rewording the DoD.

## 4. Tests

Full suite, Docker up, run on `dcb54fa` - the Phase 8 head whose four CI checks were green:

```
.venv\Scripts\python.exe -m pytest -q
1689 passed in 322.37s (0:05:22)
```

- **42 unit test files, 28 integration test files.** The integration suite connects as
  `apiguard_app`, the least-privileged role production uses, so a missing grant is a red test
  rather than a 500 after deployment. **Seven** tests connect as the schema owner, each for the
  one permitted reason listed at the top of `tests/integration/conftest.py`.
- **Non-vacuity is the method, not a flourish.** Each important control was broken on purpose,
  one mechanism at a time, and the number of tests that went red was recorded: removing the note
  membership predicate fails **11**, the visibility predicate **13**, widening `ASSIGNABLE_ROLES`
  **7**, `GRANT UPDATE ON users` **6**, dropping the audit triggers **5**, `verify_signature:
  False` **6**. `docs/TESTING_METHODOLOGY.md` explains the practice and what it cannot prove.
- **One flaky test was found and fixed in Phase 7**, by running the suite rather than trusting CI:
  a 413-disclosure test searched the response for `512` and `568` while the error envelope carried
  a 32-character random hex request id — about 1.5% of runs failed against a response that had
  disclosed nothing. CI had never caught it.

## 5. CI

Four jobs, **all four required on `main`**, `enforce_admins: true`, `strict`, force-push and
deletion blocked, PR reviews **not** required (the owner is the only human and GitHub does not let
an author approve their own PR). Decision **D8** carries the reasoning and the cost.

| Job | What it proves |
|---|---|
| `test (py3.13 + postgres 18)` | The full suite against a real PostgreSQL 18, with both databases migrated and the bootstrap script re-run to prove it is idempotent |
| `audit (pip-audit, both locks)` | Advisory scan of both locks from an isolated environment — on push, on PR, **and weekly on a schedule**, which is the important one: an advisory is published without a commit of ours |
| `secrets (gitleaks, full history)` | Every commit on every branch, not just the diff |
| `api-guard self-check (the tool against the lab)` | The only job that runs the **installed binary** over a real socket, and **exit 1 is the pass condition** — a green run is one where the tool found the three planted bugs. Exit 0 would mean it had gone blind |

Every third-party action is pinned by commit SHA, and Dependabot watches `github-actions` only
(**D9**): a SHA pin is immutable and therefore never updates itself.

## 6. What the checker found

Run on 2026-12-13 against both targets. Real output; both runs are committed in `docs/samples/`,
where a test asserts each Markdown file is byte-for-byte what the renderer produces from its JSON.

| Target | Result |
|---|---|
| The reference API, `127.0.0.1:8000` | **7 Passed, 2 Not tested, 0 findings, 22 requests, exit 0** |
| The deliberately vulnerable lab, `127.0.0.1:8001` | **3 Confirmed, 4 Passed, 2 Not tested, 6 findings, 23 requests, exit 1** |
| `api-guard audit-dependencies` | **Passed** — no dependency with a known published advisory, exit 0 |

**The lab column is what makes the other column worth reading.** A checker that reports nothing and
a broken checker produce identical output. Each planted bug is asserted **Confirmed against the lab
and Passed against the reference API**, and the four checks with no planted bug pass against
**both** — that is the control group. A check firing against both would be detecting which
application it was pointed at rather than any bug.

**0 findings is not a clean bill of health,** and the tool says so in its own report rather than
leaving it to this page. Two of nine checks could not run at all and are reported `Not tested`
**with the reason**: `transport`, because TLS is not expected on a loopback target, and
`dependencies`, because that check asks PyPI rather than the target and is therefore a separate
command (**D21**).

## 7. Dependencies and supply chain

- **45 runtime packages**, exact pins in `pyproject.toml` (the intent) and `requirements.lock`
  (the reproducible install). The scanner lives in its own environment with its own lock.
- **Both locks are hash-pinned** (Phase 7): a `--hash` for every distribution file of every
  version — 1036 hashes across 45 pins, 376 across 27. All three CI install sites use
  `--require-hashes`.
- **Why that matters, and it is the clearest supply-chain point in the project:** a version pin
  says *which release*; it does not say *which bytes*. `pip-audit` answers "is this version
  known-vulnerable?" and cannot answer "are these the maintainer's bytes?" — so without hashes a
  malicious artifact published under an already-audited version number passed **both** controls.
- Tamper-proved: both hashes of one pin corrupted gives
  `ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE … someone may have
  tampered with them.`, exit 1.
- `pip-audit` on both locks: **`No known vulnerabilities found`**, exit 0.
- Provenance was checked **per dependency** (publisher, PyPI attestation, repository) and is
  recorded in `pyproject.toml` beside each pin. PyJWT was chosen over `python-jose`, which has an
  unfixed algorithm-confusion advisory in its current release.

## 8. What was NOT checked

The section that makes the rest of this report readable. Expanded in `docs/FINDINGS.md` §5.

- **No independent review.** No second person has read this code, this report, or the review that
  grades it. **R11** names this as the project's weakest control, and it applies hardest here.
- **No penetration test.** §6 is not one: nine checks for nine specific issues, no fuzzing, no
  brute force, no load, a fixed 300-request budget.
- **235 of ASVS 5.0's 345 requirements were not reviewed**, including all of **V15 Secure Coding
  and Architecture** — the one omitted chapter that is not an obvious `N/A` — and V14 Data
  Protection, not reviewed for PII handling.
- **No dependency's source code has been read.** 45 packages are trusted on provenance and on
  hash-pinned artifacts, which proves the bytes are the ones the index served and says nothing
  about what they do.
- **No deployment exists**, so every deployment-layer control (TLS, HSTS, egress restriction, log
  shipping, a secrets vault) is unverified by construction — accepted as **R14**.
- **No load, soak or chaos testing.** Phase 4a's resource controls are tested for correctness,
  never under real contention.
- **Ordinary note edits are not audited**, by decision, so there is no record of what a note used
  to say.

## 9. Open questions

Nothing blocks the release. These are the decisions a next session or a reviewer would face.

1. **Does F1 get built, or does the project ship honest about it?** A password change plus reset
   is the highest-value item outstanding and it closes a Level 1 failure. It is also a new
   unauthenticated state-changing surface with an emailed secret. **Shipping with it documented is
   a defensible choice; shipping with it undocumented was not,** which is what the review changed.
2. **Does the breached-password check come in as a bundled list?** It satisfies Level 1 with no
   network, which is the only form compatible with the rule that this application reaches no
   external host. Blocked on nothing but work.
3. **Is `NOLOGIN` (D11) worth doing before a deployment exists?** It is the first step of F9 and
   its benefit is mostly credential rotation, which this project has no story for.
4. **Does the lab grow variants?** The Phase 7 DoD said "variants" and there is one lab with three
   planted bugs — recorded as a narrowing. More variants would strengthen the control group.
5. **Who reviews the audit trail?** **R11** and **D15** both turn on this: the control on a
   platform administrator is that every read is audited, and nobody reads the audits.

## 10. Reading order

For somebody arriving at this repository cold.

| # | Read | Why |
|---|---|---|
| 1 | `README.md` — "Demo in 2 minutes" | Two minutes, no Docker: see the checker find real bugs and exit 1 |
| 2 | **`docs/FINDINGS.md`** | What is wrong with it, written by the person who built it. Start here if you are deciding whether to trust this code |
| 3 | `docs/STUDY_GUIDE.md` | 28 controls, each with its threat, its trade-off, and the `file:function` to open. The "if you only read five" section at the end is the project's argument in miniature |
| 4 | `docs/ASVS_REVIEW.md` | The standards review, 110 rows, and the two Level 1 failures |
| 5 | `docs/THREAT_MODEL.md` | The threats, the 17 accepted risks, and the designs that turned out to be **wrong** kept next to what replaced them |
| 6 | `app/core/permissions.py` and `app/services/note_service.py` | The code the whole project is about: authorization as a predicate in the query, not a check after the fetch |
| 7 | `docs/ROADMAP.md` | Per-phase DoD, the items left unticked with their measurements, and the post-MVP list |
| 8 | `docs/DEVELOPMENT_LOG.md` | The chronological record, including every correction left visible rather than rewritten (**D12**) |

## 11. The one-paragraph summary

API Guard is a multi-tenant FastAPI reference API whose authorization lives in the `WHERE` clause
of every query, enforced a second time by a PostgreSQL role that cannot write the columns the
application refuses to accept; a localhost-only security checker that cannot be pointed off this
machine; and a deliberately vulnerable lab whose only job is to prove the checker is not blind.
Every control was broken on purpose to see which tests noticed, and the counts are written down.
**It is not secure, and nobody has reviewed it but its author.** A requirement-by-requirement ASVS
5.0 review found nine unmet requirements, two of them Level 1, and nine of its eleven findings are
controls that were never built — including the absence of any way to change a password, which no
amount of passing tests could have revealed. Both halves of that are the deliverable.
