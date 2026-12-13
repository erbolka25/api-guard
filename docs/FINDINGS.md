# Findings — API Guard

**What this document is.** The single list of everything known to be wrong, missing or
deliberately accepted in this project, gathered from the four places that produce such things:
the ASVS 5.0 review, the security-testing CLI's own run against this API, the accepted-risk
register in the threat model, and the hardening items recorded but not scheduled.

It exists because the alternative is what this project had until Phase 7 - gaps recorded
accurately but in five documents, so that nobody could answer "what is wrong with it?" without
reading all five. A reader deciding whether to trust this code needs one list, and it needs to
include the things nobody has fixed.

**What this document is not.** It is not a vulnerability report about a deployed system, and
there is no deployed system. Nothing here was found by an attacker or by a penetration test;
every item was found by its author, which is both why the list is unusually detailed and why it
should not be mistaken for an independent assessment (see **R11**, and the last line of
`docs/ASVS_REVIEW.md`).

**The honest one-line summary.** The controls this project set out to build are built, tested, and
in several places enforced at a layer below the application; **credential lifecycle was never
built at all**, which is two Level 1 ASVS failures and the most significant thing on this page.

## Contents

| § | What |
|---|---|
| [1](#1-asvs-review-findings-f1f11) | ASVS review findings - **F1-F11**, 11 items, 2 of them Level 1 |
| [2](#2-what-the-cli-found-when-pointed-at-this-api) | What the CLI found when pointed at this API - real output, 0 findings, and why that is a weak claim |
| [3](#3-accepted-risks-r1r17) | Accepted risks - **R1-R17**, decided and recorded, not forgotten |
| [4](#4-hardening-recorded-not-scheduled) | Hardening recorded, not scheduled |
| [5](#5-what-nobody-has-looked-for) | What nobody has looked for |

---

## 1. ASVS review findings (F1–F11)

From `docs/ASVS_REVIEW.md`, which reviewed 110 requirements of ASVS 5.0 across nine chapters:
**63 Met, 10 Partial, 9 Not met, 26 N/A, 2 Deployment**, and **2 Level 1 requirements not met**.

`tests/unit/test_asvs_review_doc.py` asserts every `F` number named in the review appears here,
so a finding cannot be raised in the review and quietly omitted from the list people act on.

### F1 — There is no password change. **(Level 1: V6.2.2)**

**What it is.** The API exposes 15 operations and not one of them changes a credential. A user who
believes their password is compromised cannot rotate it; a user who wants to stop using a password
they have reused elsewhere cannot. There is also no password reset (V6.4.3), so a forgotten
password is a permanently inaccessible account.

**Why it is the most significant item here.** It is a Level 1 requirement in the chapter this
project invested the most in, and **it was not recorded anywhere before the Phase 7 review.** The
suite has 1625 passing tests and none of them could have found it: a test suite tells you whether
the code you wrote is correct, and this is a finding about code nobody wrote. That is the argument
for having done a standards review at all, and it is worth stating plainly because the review felt,
while it was being written, like a documentation exercise.

**Why it is not closed now.** It is not a one-endpoint change, and doing it badly is worse than
not doing it. A correct password change needs: the current password re-verified (V6.2.3), the new
password through the same Argon2 floor and the same length bounds, an audit event, and - the part
that is easy to miss - **every other session terminated** (V7.4.3), which this project can do
properly because revocation is already immediate rather than eventual. A reset flow is harder
again: it is an unauthenticated state-changing endpoint with an emailed secret, which means
introducing email, a single-use time-bounded token, and a new enumeration surface. The step-up
gate it needs already exists and is already used on the destructive workspace actions.

**Severity.** High for a product; it does not weaken any control that exists.

### F2 — No context-specific password denylist. (V6.1.2, V6.2.11)

No list of product, organisation or project words is documented or enforced, so `apiguard2026`
is an acceptable password. Minor, and deliberately not fixed blind: a denylist that rejects
`apiguard` also tells an attacker the word was worth trying, and its value is small next to F3,
which is the control that would actually raise password quality here.

### F3 — No common-password or breached-password check. **(Level 1: V6.2.4; also V6.2.12)**

**What it is.** Nothing checks a chosen password against the top 3000 common passwords, or against
a breach corpus. With a 12-character minimum and no composition rules, `passwordpassword` is
accepted.

**Status.** Known since Phase 2a and recorded in `docs/OWASP_MAPPING.md` and
`docs/DEVELOPMENT_LOG.md` 2026-11-30 - so unlike F1, this one was tracked; what the review added
is that it is a **Level 1** failure rather than a nice-to-have.

**The tension that has kept it open, stated rather than resolved.** The cheap, standard
implementation is a k-anonymity range query to an external breach API on every registration and
password change. **This project's hard rule is that the application reaches no external host**,
and that rule is load-bearing - it is why the CLI has an equality-asserted three-name allow-list
(D18) and why the one advisory lookup is a separate command (D21). Adding a per-request call to a
third party would be the single largest change to this application's network posture, made for a
control that a bundled top-3000 list satisfies at Level 1 with no network at all. **The bundled
list is the right answer and is not blocked on anything but work.**

**Severity.** Medium. Mitigated in part by the 12-character minimum and by rate limiting on both
IP and email axes, neither of which helps against a password already in a breach corpus.

### F4 — Single authentication factor; no MFA. (V6.3.3)

An accepted scope limit rather than an oversight, and recorded as a finding rather than as `N/A`
because the requirement's subject - access to the application - does exist here. The compensating
controls are real but do not substitute: step-up re-authentication (RFC 9470) re-checks the **same
factor**, so a stolen password defeats both the login and the step-up gate. Closing it would make
V6.5.1-V6.5.5 and V6.4.4 applicable, which is why those five rows are kept in the review rather
than dropped.

### F5 — No inactivity timeout, and no documented justification. (V7.1.1, V7.3.1)

A refresh family stays usable until its absolute expiry no matter how long it has been idle. The
absolute lifetime exists and rotation cannot extend it, which is the half usually got wrong; this
is the other half. **The trade-off, honestly:** an idle timeout is the control that most directly
limits the value of a *stolen but unused* refresh token, and rotation plus reuse detection - which
this project has - catch a thief who uses the token beside the victim and do nothing about one who
waits. ASVS also asks for a written justification of any deviation from NIST SP 800-63B
re-authentication intervals, and there is none.

### F6 — Concurrent sessions are unlimited and undocumented. (V7.1.2)

Nothing caps how many refresh-token families one account may hold. The design is deliberate as far
as it goes - families are independent, so revoking one does not disturb another, which is what
makes per-device logout work - but **"unlimited" was never written down as a decision**, and
ASVS asks for the intended behaviour at a maximum. The documentation is the finding; the cap is a
separate question.

### F7 — Nobody can enumerate or terminate individual sessions. (V7.4.5, V7.5.2)

A user can see their security history (`GET /api/v1/users/me/security-events`) and can end the
**current** session by logging out. They cannot list their active sessions, and they cannot end a
specific other one. So a user who sees a login they do not recognise - which this project built
the security-events page specifically to show them - has no self-service way to act on it, which
makes the page's usefulness lower than its 21 tests suggest. An operator can only deactivate the
whole account (`app/scripts/user_status.py`), which ends every session including the user's own.
A blunt instrument where the requirement asks for a scalpel.

### F8 — No log inventory, and no retention answer. (V16.1.1, V16.2.3; overlaps R6)

The audit layer is thoroughly documented per event type. There is no single inventory of the
**application** log - its format, where it is stored, who may read it, how long it is kept - and
for `audit_events` the retention answer is "nothing removes a row, ever" (**R6**), which is a
recorded conflict rather than a policy. Documentation-shaped, and cheap.

### F9 — Database credentials are unchanging passwords. (V13.2.1)

Three roles for three jobs with privileges asserted as an equality (D7, D10) is the strong half.
The weak half is that all three authenticate with **passwords that never change**, where ASVS asks
for short-term tokens or certificate-based authentication, and there is no rotation story at all.
**The first step is already designed and deliberately unscheduled as D11** - a `NOLOGIN` schema
owner with a thin login role that must `SET ROLE`, which makes using the privilege a visible,
separable act and lets the login credential rotate without touching ownership. See §4.

### F10 — No secrets-management solution. (V13.3.1, V13.3.2)

Secrets are environment variables read from a file on disk. **The half that is done is the half
that is testable:** nothing is in source or in a build artifact - `.env` is gitignored, secret
settings are `SecretStr` so a repr or a fixture dump cannot leak them, gitleaks scans the full
history as a required check, and a pytest plugin fails the run if a live secret reaches any test's
output. There is no vault, no KMS, no hardware backing, and no per-secret access control: anyone
who can read the file reads every secret. Deployment-shaped, but recorded as `Partial` rather than
`Deployment` because the current **design** assumes a file.

### F11 — Logs are not shipped anywhere. (V16.4.3, V13.2.5)

Logs go to stdout and nowhere else, so a host compromise takes the logs with it - which is
precisely the case log shipping exists for. Likewise nothing restricts **egress** at the server,
container or network layer, so a compromised process could open a socket anywhere the host can
reach. Both are deployment properties this repository cannot make true (**R14**), and both are
listed so that "the application logs well" is not read as "the logs are safe".

### What F1–F11 have in common

**Nine of the eleven are absences, not defects.** Not one is a control built wrong; every one is a
control never built. That is the expected shape of a project that chose depth over breadth, and it
is also the shape no test suite can find.

---

## 2. What the CLI found when pointed at this API

The project's own security-testing CLI, run against the reference API and against the deliberately
vulnerable lab, on **2026-12-13**, on commit `ee6316f`. Real output.

```
$ api-guard test-local --target http://127.0.0.1:8000     # the reference API
  7 Passed, 2 Not tested, 0 findings, 22 requests, exit 0

$ api-guard test-local --target http://127.0.0.1:8001     # the deliberately vulnerable lab
  3 Confirmed, 4 Passed, 2 Not tested, 6 findings, 23 requests, exit 1

$ api-guard audit-dependencies
  Passed  dependencies  ... no dependency with a known published advisory,
          as reported by pip-audit against requirements.lock, requirements-audit.lock
  exit 0
```

**What the 0 findings against the reference API does and does not mean.** It means nine specific
checks looked for nine specific issues and did not find them. It is not a clean bill of health,
and the tool says so in its own report rather than leaving it to this document. Two of the nine
could not run at all: `transport` because TLS is not expected on a loopback target and its absence
there is not a finding, and `dependencies` because that check asks PyPI rather than the target and
is therefore a separate command (**D21**) - both reported as `Not tested` **with the reason**.

**Why the lab column is the part that makes the other column worth reading.** A security checker
that reports nothing and a security checker that is broken produce identical output. The three
planted bugs are each asserted **Confirmed against the lab and Passed against the reference API**,
and the four checks with no planted bug (`cors-preflight`, `error-disclosure`, `page-caps`,
`body-ceiling`) Pass against **both** - that is the control group. A check that fired against both
would be detecting which application it was pointed at rather than any bug.

This satisfies the Phase 7 DoD item "CLI detects each planted weakness in the lab (true positives)
and flags nothing on the hardened app for those checks (no false positives)", and the numbers
reproduce the committed samples in `docs/samples/` request for request.

**What it is not.** Not a penetration test. No fuzzing, no brute force, no load, no authorization
matrix exploration beyond the two seeded tenants, and a fixed 300-request budget. The issues no
check looks for were not examined, and that set is much larger than the set that was.

---

## 3. Accepted risks (R1–R17)

Each was decided, with its reasoning, at the phase named. Full entries are in
`docs/THREAT_MODEL.md`; this table exists so the list can be read in one place. **Accepted means
somebody looked at it and chose to leave it, not that it is harmless.**

| # | Risk | Phase | Still open because |
|---|---|---|---|
| R1 | Account enumeration via registration | 2a | **Bounded, not closed** - 5 attempts/hour/address; all five still answer 409 for a known address. Proper close is 202-to-everything plus out-of-band confirmation |
| R2 | Concurrent refresh by a legitimate client logs it out | 2c-1 | The alternative is a grace window in which a replayed token is honoured |
| R3 | Token cleanup is not scheduled | 2c-1 | A command exists (`purge_tokens`); a schedule is a crontab line in a README, not code |
| R4 | Rate-limiter state is per process | 2c-2 | Shared state needs Redis; one uvicorn worker today |
| R5 | The per-email throttle can slow a victim down | 2c-2 | Inherent to throttling by identity; the alternative is lockout, which is worse |
| R6 | Audit events have no retention policy | 2c-3 | A retention period weakens the evidence by as much as it satisfies storage limitation. Policy, not code. Overlaps **F8** |
| R7 | A thief can read the security-events page until detection | 2c-3 | Narrowed by the 10-minute step-up gate to the first minutes after a real login |
| R8 | One runtime role reaches both dev and test databases | 2e | Convenience in development; a deployment has one database |
| R9 | Member-add reveals whether an address is registered | 3a | Inherent to inviting by address; bounded by a per-caller limit |
| R10 | A removed member's notes are kept and become unreachable | 3c-1 | Deleting on removal would make eviction a content-destruction tool |
| R11 | A platform administrator reads the whole deployment | 3c-2 | **One person is the whole control.** Every read is audited, rate limited and step-up gated; nobody reviews the trail. This also applies to `docs/ASVS_REVIEW.md` |
| R12 | A malformed body is not counted by the rate limiter | 4a | Counting it would let an attacker spend a victim's allowance |
| R13 | The hashing cap is global, so volume can 503 a login | 4a | A per-caller cap cannot bound total CPU, which is what the cap is for |
| R14 | Transport-layer controls are deployment requirements | 4b | This repository cannot enforce TLS, HSTS or egress. Overlaps **F11** |
| R15 | The scope control resolves, then the client resolves again | 6a | A check-then-connect DNS window; closing it needs connection-level pinning |
| R16 | The live checks write to the target | 6b | No honest way to test a cross-tenant boundary without two real tenants. Cleanup would be the worse risk |
| R17 | A deliberately vulnerable application lives in this repo | 6b | It is the only thing that answers "can the checker find anything?". Contained by loopback-only peers, an opt-in phrase, and an AST isolation test |

---

## 4. Hardening recorded, not scheduled

Decided to be worth doing, decided not to do now, with the reason. Listed here so that
"recorded" does not become "forgotten".

| Item | Where | What and why not now |
|---|---|---|
| `NOLOGIN` database roles with thin login roles | **D11** | `apiguard_owner` should not be able to log in; a separate login role should have to `SET ROLE`. Today a leaked owner password is DDL from anywhere that can reach the port. Not done because it doubles the roles and passwords for a benefit that is mostly about credential rotation, which this project has no story for. **This is the first step of F9.** Revisit with the first real deployment |
| PostgreSQL Row-Level Security | ROADMAP Phase 7 | Evaluated, **not adopted.** Tenant scoping is in the `WHERE` clause of every query, enforced by `visible_notes_statement` and `get_membership_or_404`, with non-vacuity probes showing 11-14 tests fail when a predicate is removed. RLS would be genuine defence in depth against a missing predicate - but it would be a **second** authorization authority for the same decision, in a different language, and the project's existing rule is that two declarations of one fact are two things that can disagree. It also cannot protect `audit_events`, where the stronger control already exists (the app's role holds `INSERT`/`SELECT` only and does not own the table). Revisit if the query layer ever stops being the single path to data |
| Mutation testing | Phase 5, post-MVP | Scoped to four modules; deferred by the owner with its scope recorded |
| A tenant audit-events endpoint | **D14** | Deferred to Phase 9: it needs its own decision about which event types a workspace role may see, and bolting a `workspace_id` predicate onto the cross-tenant page is how that decision gets made by accident |
| Scheduled token cleanup | **R3** | A crontab line in the README |

---

## 5. What nobody has looked for

The most important section, and the shortest, because a list of findings is read as a list of
what is wrong - and the real answer to "what is wrong with this?" is mostly *unknown*.

- **No independent review.** No second person has read this code, this review, or this list.
  **R11** names this as the project's weakest control and it applies hardest to the documents that
  grade the others.
- **No penetration test**, and §2 is not one.
- **235 of ASVS 5.0's 345 requirements were not reviewed**, including all of V15 Secure Coding and
  Architecture - which is the one omitted chapter that is not an obvious `N/A` and deserves a
  second look - and V14 Data Protection, not reviewed for PII handling.
- **No dependency's source code has been read.** 45 runtime packages are trusted on provenance
  (publisher, PyPI attestation, repository) and now on hash-pinned artifacts, which proves the
  bytes are the ones the index served and says nothing about what they do.
- **No deployment exists**, so every deployment-layer control is unverified by construction.
- **No load, soak or chaos testing.** The resource-consumption controls of Phase 4a are tested for
  correctness, not under real contention.
