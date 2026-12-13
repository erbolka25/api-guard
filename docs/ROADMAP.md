# Roadmap — API Guard

Each phase ends with a commit, an updated [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) entry, and the definition of done (DoD) checked off. A phase is not done because the code "works". It is done when the DoD holds.

| Status legend | |
|---|---|
| 🟡 | In progress |
| ⚪ | Not started |
| ✅ | Done |

## Final status — every phase, at v1.0.0 (2026-12-13)

| Phase | Status | What it shipped, and what it deliberately did not |
|---|---|---|
| 0 — Learning & threat model | ✅ | The threat model and the OWASP/ASVS mapping, written **before** the code |
| 1 — FastAPI foundation | ✅ | App factory, settings, structured logging, error envelope. Hash-pinned installs deferred to 7 and **done there** |
| 2 — Authentication | ✅ 2a–2e | Argon2id with a start-up floor, HS256 access tokens, opaque rotating refresh tokens with reuse detection, rate limiting on two axes, an append-only audit trail, three database roles. **No MFA, no password change, no reset** — see F1, F4 |
| 3 — Authorization | ✅ | The permission matrix, three separate tables for three separate questions, tenant isolation in the `WHERE` clause, note-level object policy, the platform-admin surface. **The core of the project** |
| 4 — Security controls | ✅ 4a, 4b | Body ceiling, hashing cap, database timeouts, security headers, host allow-list, CORS, the operator deactivation script |
| 5 — Security test suite | ✅ | **At a deliberately narrowed scope:** the secret-leak guard, the testing methodology, two document checks. Three DoD items left **unticked with their measurements**; mutation testing deferred |
| 6 — API Guard CLI | ✅ 6a, 6b, 6c | 6a the safety core with **no checks at all**, 6b the checks and the lab, 6c the report model, generated schema and redaction. **Localhost-only and not configurable** |
| 7 — Security review | ✅ | Hash-pinned installs for both locks; an ASVS 5.0 review of 110 requirements that **did not pass** — 9 Not met, two of them Level 1. RLS evaluated and rejected |
| 8 — Documentation | ✅ | This table, the study guide, the demo, the diagrams, `v1.0.0` |
| 9 — Extensions | ⚪ | Not scheduled. See below |

**The honest summary of the whole project.** Every control it set out to build is built, tested,
and in several places enforced at a layer below the application — and a requirement-by-requirement
review of it found eleven gaps, nine of which are controls that were never built at all. Both
halves are true, and the second one is the half a portfolio project normally omits.

## Post-MVP — not scheduled, with the reason

Gathered here so that "deferred" does not decay into "forgotten". Each item is already recorded
in detail somewhere; this is the index.

### Would close a Level 1 ASVS failure

| Item | Where | Why not yet |
|---|---|---|
| **Password change + reset** (F1, V6.2.2) | `docs/FINDINGS.md` | The highest-value item on this list. Not a one-endpoint change: it needs the current password re-verified, an audit event, and **every other session terminated** — which this project can do properly because revocation is already immediate. The reset half needs email, a single-use time-bounded token, and a new enumeration surface |
| **Common-password list** (F3, V6.2.4) | `docs/FINDINGS.md` | A bundled top-3000 list satisfies Level 1 with **no network**, and is blocked on nothing but work. The usual implementation — a per-request call to a breach API — conflicts with the rule that this application reaches no external host |

### Would close a reviewed gap

| Item | Where | Why not yet |
|---|---|---|
| Session inactivity timeout (F5) | `docs/FINDINGS.md` | Rotation and reuse detection catch a thief who uses a token beside the victim; an idle timeout is what catches one who waits |
| Session listing and selective termination (F7) | `docs/FINDINGS.md` | The security-events page shows a user a login they do not recognise and gives them nothing to do about it |
| A documented concurrent-session policy (F6) | `docs/FINDINGS.md` | "Unlimited" is the current behaviour and was never written down as a decision |
| A log inventory and a retention answer (F8, R6) | `docs/FINDINGS.md` | Cheap, and it collides with R6's recorded conflict: retention weakens the evidence by as much as it satisfies storage limitation |
| MFA (F4) | `docs/FINDINGS.md` | Would make five currently-`N/A` ASVS rows applicable, which is why they are kept in the review rather than dropped |

### Hardening, decided and deliberately deferred

| Item | Where | Why not yet |
|---|---|---|
| `NOLOGIN` database roles | **D11**, H1 | Doubles the roles and passwords for a benefit that is mostly credential rotation, which this project has no story for. **First step of F9.** Revisit with the first real deployment |
| Row-Level Security | threat model §8, `FINDINGS.md` §4 | **Evaluated in Phase 7 and rejected:** a second authorization authority for the same decision, in a different language. Revisit if the query layer ever stops being the single path to data |
| Scheduled token cleanup | **R3** | A command exists; a schedule is a crontab line in a README, not code |
| Shared rate-limiter state | **R4** | Needs Redis; one uvicorn worker today |
| A secrets vault | F10 | Deployment-shaped, and there is no deployment |
| Log shipping and egress restriction | F11, **R14** | Deployment-shaped by construction |

### Testing and tooling

| Item | Where | Why not yet |
|---|---|---|
| Mutation testing | Phase 5 DoD | Deferred by the owner with its four-module scope recorded |
| More weakened lab variants | Phase 7 DoD | The DoD said "variants"; there is **one** lab with three planted bugs, recorded as a narrowing rather than reworded |
| A tenant audit-events endpoint | **D14** | Phase 9. Needs its own decision about which event types a workspace role may see; bolting a `workspace_id` predicate onto the cross-tenant page is how that decision gets made by accident |
| Load, soak and chaos testing | `docs/FINDINGS.md` §5 | The Phase 4a resource controls are tested for correctness, never under real contention |
| An independent reviewer | **R11** | The one item on this page that cannot be done by the author, and the most important |

---

## Phase 0 — Learning & threat model ✅ Done (2026-11-24)

**Deliverable:** Repo skeleton, `THREAT_MODEL.md`, `OWASP_MAPPING.md`, this roadmap, development log, Phase 1 architecture proposal.

**DoD:**
- [x] Environment inspected and gaps recorded
- [x] Threat model covers assets, trust boundaries, actors, API1–API10, scope
- [x] Every API Top 10 risk has a planned control + test, or a stated reason it's out of scope
- [x] Open questions (DB path, Python version, admin role semantics, branch name) answered by the project owner
- [x] Skeleton committed

## Phase 1 — FastAPI foundation ✅ Done (2026-11-30)

**Deliverable:** App factory (`app/main.py`), `pydantic-settings` config, structured logging, SQLAlchemy 2.x + Alembic wired to PostgreSQL, `GET /api/v1/health` + `/health/ready`, Docker Compose for the DB (bound to `127.0.0.1`), pytest setup, Ruff linting, pinned dependencies.

**DoD:**
- [x] `docker compose up` starts PostgreSQL. `alembic upgrade head` runs cleanly on an empty DB. *(Run 2026-11-30 on a freshly created volume: `Running upgrade -> 0001, baseline` on dev and test; both stamped `0001 (head)`.)*
- [x] `/api/v1/health` returns 200. A test covers it.
- [x] App refuses to start in `production` with a placeholder/short/missing `SECRET_KEY`, `DEBUG=true` or CORS `*` (tests prove it, and the secret isn't echoed)
- [x] No secrets in the repo (`git grep -F` of all history for the local `.env` values: no matches). `.env` untracked and ignored (`.gitignore:15`).
- [x] Ruff passes (`All checks passed!`). **29/29 tests pass** (27 unit + 2 integration).
- [x] Integration tests pass: readiness 503 **and** readiness 200 against the real test DB.
- [x] DB port published on `127.0.0.1:5432` only, verified with `docker compose ps` and `netstat -ano` (single listener, no `0.0.0.0`/`[::]`).
- [x] Data survives `docker compose down` + `up -d` (named volume mounted at `/var/lib/postgresql`, correct for the postgres:18 `PGDATA=/var/lib/postgresql/18/docker` layout).
- [x] Test DB exists and is separate from dev (distinct OIDs; a table created in `apiguard_test` is invisible in `apiguard`).

## Phase 2 — Authentication ✅ Done (2a, 2b, 2c-1 … 2c-4, 2d, 2e)

**Deliverable:** `User` model + migration, signup, login, Argon2id hashing, JWT access tokens, refresh tokens with rotation and revocation, `get_current_user` dependency, `GET /api/v1/users/me`.

Split into slices so each one ships with its own tests. **2d (GitHub push + CI) was moved
here from Phase 9** by the project owner on 2026-11-30: the secret scan of git history has
to precede the first push, and every later phase is then written under CI rather than
retrofitted into it. **2e (least-privilege database roles) was moved here from Phase 4c** on
2026-12-01, for the same shape of reason: it makes 2c-3's audit trail enforced rather than
advisory, and Phase 3 is where that trail starts carrying authorization decisions. Nothing else
was renumbered.

### Phase 2a — User model, Argon2id hashing, registration ✅ Done (2026-11-30)

**Deliverable:** `app/models/user.py` + migration `0002`, `app/core/security.py` (Argon2id), `app/schemas/user.py`, `app/services/auth_service.py`, `POST /api/v1/auth/register`.

**DoD:**
- [x] Argon2id hashing via `argon2-cffi` (no wrapper, no custom crypto, library-generated per-hash salt). Parameters from ASVS 5.0 Appendix C: `t=2, m=19456 KiB (19 MiB), p=1`. Median verify **24.34 ms** over 20 runs on this machine.
- [x] `verify_password()` returns False — never raises — for a wrong password *and* for a malformed/foreign hash (7 malformed cases tested).
- [x] `needs_rehash()` supports raising parameters later without locking existing users out.
- [x] UUID primary key (non-enumerable, API1 defence in depth). Email stored normalised, uniqueness enforced by `uq_users_email` **in the database**; duplicates handled insert-then-catch, not check-then-insert. A `CHECK` constraint enforces the normalisation the uniqueness depends on.
- [x] `is_platform_admin` NOT NULL default false, in no input schema (D2 / T3.4). 7 tests assert 422 **and** no row created / flag unchanged.
- [x] `UserRead` is a 3-field allow-list; the exact response field set is asserted, so a new column cannot leak silently.
- [x] Password bounds 12–128 enforced, boundaries tested inclusive; 422 body never echoes the password.
- [x] Registration logs `user_registered` with the user id only — no email, no password (asserted on captured logs).
- [x] Migration `0002` applied to dev **and** test. `ruff check .` clean. **76/76 tests pass.**
- [x] Verified non-vacuous: temporarily changing `extra="forbid"` → `"ignore"` makes 8 tests fail.
- [x] **Concurrency proved, not just argued** (added as a follow-up, 2026-11-30): two simultaneous registrations of the same mailbox in different cases create exactly one user. A second test pins down the blocking path itself — session B cannot see A's uncommitted row, so a pre-check `SELECT` provably cannot see the conflict it exists to prevent. 20/20 clean runs.
- [x] **Dependency vulnerability scan** (added as a follow-up, 2026-11-30): `pip-audit` → `No known vulnerabilities found` on `requirements.lock`. Tool verified non-vacuous (18 findings on a deliberately old `urllib3==1.26.5`). Scanner isolated in `.venv-audit`; CI'd in **Phase 2d** (was Phase 9 until 2026-11-30).
- [ ] **Open gap:** no breached-password check (ASVS 6.2.4 L1 / 6.2.12 L2). Recorded, not scheduled.

### Phase 2b — Login + JWT access token ✅ Done (2026-11-30)

**Deliverable:** `PyJWT 2.15.1` (provenance checked), HS256 token minting/verification in
`app/core/security.py`, `POST /api/v1/auth/login`, `app/api/deps.py::get_current_user`,
`GET /api/v1/users/me`.

**DoD:**
- [x] Tests: tampered (`sub` edited, original signature), expired, `alg:none` (hand-crafted),
      wrong secret, wrong `iss`, wrong `aud`, `type="refresh"` and every missing required claim
      → 401. 8 malformed-header cases and 8 garbage-token cases too. **75 new tests.**
- [x] Login error for unknown email, wrong password **and** deactivated account is identical in
      status, body **and headers** — compared byte-for-byte with a shared `X-Request-ID`, so the
      one field designed to differ is held constant instead of being normalised away.
- [x] Timing half of the same leak closed: unknown email still pays a full Argon2 verify against
      a precomputed dummy hash with the current parameters (proved by spying on
      `verify_password`, not by timing), and `is_active` is checked **after** the password so a
      deactivated account does not answer faster than a wrong password.
- [x] Successful login re-hashes when `needs_rehash()` is true: hash in the DB changes, carries
      the new parameters, and the original password still verifies against it. A hash already
      current is not rewritten.
- [x] `get_current_user` loads the user from the database on **every** request: deactivation and
      deletion take effect immediately on a token that is otherwise still valid.
- [x] `GET /api/v1/users/me` returns `UserRead` only — exact 3-field set asserted, with
      `is_platform_admin=True` on the user so its absence means something.
- [x] Captured logs contain no password, no email, no stored hash and no token — each token
      **segment** checked separately. Failure reason and user id are logged internally.
- [x] `ruff check .` clean. **179/179 tests pass** (104 before + 75 new).
- [x] Verified non-vacuous: `verify_signature: False` → 6 tests fail; dropping the `aud` check
      → 2 fail. The probe on `options["require"]` found a **real bug** (missing `jti` became a
      `KeyError`/500 instead of a 401), now fixed with an independent presence check.
- [ ] **Open gap (unchanged):** register still answers 409 for a known address — the same
      enumeration leak by another route. Accepted risk **R1**, THREAT_MODEL §8; 2c is the
      mitigation.

### Phase 2c-1 — Refresh tokens, rotation, reuse detection, logout, revocation ✅ Done (2026-11-30)

**Deliverable:** migration `0003` (`refresh_tokens`, `revoked_access_tokens`),
`app/services/token_service.py`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, a
`jti` deny-list checked by `get_current_user`, and `REFRESH_TOKEN_EXPIRE_DAYS`.

**DoD:**
- [x] Refresh tokens are **opaque** (`secrets.token_urlsafe(32)`), returned once, stored only as
      a SHA-256 digest. A test scans **every column** of the row for the plaintext, not just the
      one it should be in.
- [x] Rotation is **atomic in SQL**: a single `UPDATE ... WHERE revoked_at IS NULL RETURNING`,
      so two concurrent refreshes of one token resolve to exactly one winner in the database
      rather than in application code.
- [x] **Reuse detection:** presenting an already-rotated token revokes the **entire family**,
      returns 401, and logs `refresh_token_reuse_detected` with user and family ids. Asserted
      against the database *and* by checking that the newest token in the family — the one a
      thief would hold — also stops working.
- [x] Unknown / expired / malformed / cross-type tokens → 401. All four failure bodies compared
      **byte-for-byte including headers**, with a shared `X-Request-ID`.
- [x] A deactivated or deleted user cannot refresh, and the family is revoked.
- [x] **Logout** revokes the refresh family **and** the current access token's `jti`; the access
      token is refused on the very next request, not 15 minutes later.
- [x] Another user's refresh token is **not revocable**: generic 200, nothing changed, asserted
      by the victim's own client still working. The ownership check is in the `WHERE` clause, so
      there is no code path on which it could be acted upon.
- [x] `purge_expired_tokens()` deletes only expired rows (both directions tested), and
      specifically **keeps** revoked-but-unexpired rows, which are what make a replay report as
      reuse rather than unknown.
- [x] Logs contain no refresh token, no access token (each JWT **segment** checked separately)
      and no SHA-256 digest.
- [x] **Concurrency proved, not argued: 20/20 clean runs.** Two tests — a two-thread barrier
      race, and a hand-sequenced pair of sessions that demonstrates the blocking path and that
      a pre-check `SELECT` provably cannot see the conflict.
- [x] `ruff check .` clean. **229/229 tests pass** (186 before + 43 new).
- [x] Verified non-vacuous: disabling family revocation → 2 tests fail; removing the deny-list
      check → 3 fail; making the rotation `UPDATE` unconditional → the race test fails with
      **both** threads succeeding.
- [ ] **Accepted cost (R2):** a client that refreshes twice concurrently with the same token is
      indistinguishable from a thief and loses its family. THREAT_MODEL R2.
- [ ] **Open (R3):** cleanup is **not scheduled** — no scheduler exists in this project. Both
      tables grow with use. THREAT_MODEL R3.

### Phase 2c-2 — Rate limiting on auth routes + token cleanup command ✅ Done (2026-12-01)

**Deliverable:** `app/core/rate_limit.py` (in-memory **sliding-window** limiter behind an
interface a shared store can replace — the choice was left open in the plan and is justified
in the DoD below), per-IP and per-email limits on the three unauthenticated auth routes,
a `TRUSTED_PROXIES` setting that decides whether `X-Forwarded-For` is believed at all, and
`python -m app.scripts.purge_tokens` as the tool R3 was missing.

**Audit events moved to Phase 2c-3** (owner's decision, 2026-12-01). They were listed here, but
an append-only audit table and the endpoint that exposes it are a schema change plus an
authorization design (freshness-gated reads), not a side effect of adding a limiter.

**DoD:**
- [x] Limiter behind a small interface (`RateLimiter`, three methods and one `Decision`), so a
      Redis-backed implementation is a substitution rather than a rewrite. **No new dependency** —
      `deque`, `threading.Lock`, `time.monotonic`.
- [x] **Sliding** window, not fixed, and justified: a fixed window's boundary lets 2N attempts
      through in two seconds, and the doubling happens exactly when somebody is trying.
      `test_the_window_slides_rather_than_resetting_in_one_step` fails if it is swapped back.
- [x] Clock **injected** — nothing in the 78 new tests sleeps
- [x] **Memory is bounded** in both dimensions: one key holds at most `limit` timestamps however
      long the flood lasts, and the key table is capped, sweeping expired entries before evicting
      LRU. 50,000 distinct keys through a 100-entry cap stays at 100.
- [x] `/auth/login` limited per client IP (**all** attempts) **and** per normalised email
      (**failed** attempts only). `test_the_two_login_rules_fire_independently` asserts they trip
      at *different* attempt counts, so one rule cannot be wearing both names.
- [x] `/auth/register` limited per client IP — **bounds** accepted risk R1
- [x] `/auth/refresh` limited per client IP
- [x] Over the limit → **429** with `Retry-After` (counting down to when the oldest attempt rolls
      off, never 0, never beyond the window) and a body naming nothing about why
- [x] The rate-limit check runs **before** the Argon2 verify. Asserted on the mechanism, not a
      stopwatch: a spy on `verify_password`. Non-vacuity: moving both checks after
      `authenticate_user()` fails **exactly that one test**.
- [x] **Throttling, not lockout:** `is_active` is read off the row and is still `true`, and the
      allowance returns on its own with no admin action and no unlock flow
- [x] The 429 for a non-existent email is **byte-identical** to the one for a real address —
      structurally, because the per-email check runs before any database lookup, so there is no
      knowledge of existence to branch on
- [x] `X-Forwarded-For` ignored unless the direct peer is in `TRUSTED_PROXIES` (default empty),
      then read **right-to-left** with non-IP candidates discarded. A client spoofing the header
      on every request does **not** escape the per-IP limit; with the proxy listed, the header
      **is** used (both halves tested, because the first alone would also pass if the header were
      never read).
- [x] `python -m app.scripts.purge_tokens` prints counts only, exits 0/1, sample cron line in the
      README
- [x] Non-vacuity, three probes: removing the per-IP check → **7 fail**; removing the per-email
      check → **3 fail**; enforcing both after Argon2 → **1 fails**, and it is the ordering spy
- [x] `ruff check .` clean, **307/307** tests pass, both concurrency tests **20/20**, `pip-audit`
      clean on both locks
- [x] Accepted risks **R4** and **R5** written up in THREAT_MODEL with their revisit conditions
- [ ] **Accepted cost (R4):** the limiter's state is **per process** — it resets on restart and is
      multiplied by the worker count, so the configured numbers are the enforced numbers **only
      with a single uvicorn worker**. Production needs a shared store. THREAT_MODEL R4.
- [ ] **Accepted cost (R5):** the per-email throttle can be spent *by an attacker* against a
      victim, slowing that victim's logins. There is no setting of these two rules that resists
      both distributed guessing and distributed targeted throttling. THREAT_MODEL R5.
- [ ] **Still open (R3):** cleanup now has a **tool** but still no **schedule** — that is a
      crontab line in the README, not code, and nothing inside the application can detect a
      deployment that omits it. THREAT_MODEL R3.
- [ ] **Still open (R1):** registration enumeration is **bounded, not closed**. All five
      permitted attempts per hour still answer 409 for an address that exists. THREAT_MODEL §8.

### Phase 2c-3 — Append-only audit events + `/users/me/security-events` ✅ Done (2026-12-01)

**Deliverable:** an `audit_events` table (append-only, migrations 0004-0006), audit rows written
on registration, login success, login failure, logout and reuse detection, family-bound access
tokens (`fid`), and `GET /api/v1/users/me/security-events`.

~~readable **only after a fresh password login**~~ — struck through rather than deleted: the
freshness gate was the plan and it did not survive review. See the design correction below. The
endpoint requires authentication, and what protects it from a thief is the `fid` family check.

**Why it is its own phase.** It closes the gap 2c-1 recorded as its most uncomfortable item: a
real refresh-token theft and R2's false positive are indistinguishable *to the user*. Writing
the design down first is what made the correction possible before any code existed.

**Design correction, recorded before any code.** The freshness gate this phase was planned
around did not hold: an access token minted from a stolen family stayed valid for up to 15
minutes after reuse detection, so a thief could read the page and learn they had been detected.
Replaced by a `fid` (refresh-family) claim checked against **server state** on every request.
Full write-up in THREAT_MODEL.md under CORRECTION; the missed threat is now T2.9.

**DoD:**
- [x] Every access token carries `fid`, in `REQUIRED_CLAIMS` **and** the independent presence
      check, parsed as a UUID with the same care as `sub`
- [x] `get_current_user` refuses a token whose family has no live row, so reuse detection,
      logout and a deactivated subject take effect **immediately** rather than within 15 minutes.
      Cost: one indexed probe per authenticated request, paid because a revocation that takes
      effect in 15 minutes is a shorter expiry with extra steps
- [x] Tokens minted before this change have no `fid` and are refused. Tested, not hoped: they
      live at most 15 minutes, so the effect is a short burst of 401s whose clients recover
- [x] After reuse detection, an access token minted from that family is refused **immediately**.
      Non-vacuity: removing the family check fails **6** tests
- [x] A second hole of the same shape, found while building this: logout denied only the `jti`
      of the token used to log out, so an **earlier** token of the same family kept working.
      Closed, with both mechanisms kept
- [x] `audit_events` (migration 0004): `CHECK` on `event_type`, `ON DELETE SET NULL` on
      `actor_user_id`, nullable `workspace_id` with no FK until Phase 3, `metadata` JSONB,
      `event_time` server-defaulted
- [x] **Append-only enforced in the database**: triggers refusing `UPDATE`, `DELETE` and
      **`TRUNCATE`**, statement-level where it must be (`TRUNCATE` does not fire row-level
      triggers at all). Non-vacuity: dropping them fails **5** tests
- [x] What the trigger does **not** stop is demonstrated rather than asserted: three statements
      (`DISABLE TRIGGER ALL`, `DELETE`, `ENABLE TRIGGER ALL`) as the role the app actually uses
- [x] Migration 0005: the `ON DELETE SET NULL` action is an `UPDATE`, which the first trigger
      refused — so deleting a user became impossible, the `RESTRICT` behaviour we had explicitly
      rejected. Now exactly one mutation is permitted (anonymisation of an **already-deleted**
      user), asserted in both directions
- [x] Migration 0006: `clock_timestamp()` rather than `now()`, because `now()` is
      `transaction_timestamp()` and two events in one transaction would share a timestamp
- [x] `login_failed` audited **only** for existing accounts; unknown addresses write no row
- [x] `rate_limited` and `token_refreshed` deliberately **not** audited, and tested in both
      directions
- [x] Metadata through a per-event-type Pydantic allow-list (`extra="forbid"`, `frozen=True`),
      parametrised over every event type × nine forbidden field names. A full-flow test scans
      **every column of every row** for both addresses, both passwords, every token and every
      JWT **segment**
- [x] The audit insert shares the action's transaction, so the system **fails closed**: a failing
      insert rolls the action back and returns 500. Tested on logout *and* login
- [x] `GET /users/me/security-events`: authentication required, **no user identifier anywhere**
      in the route, asserted against the OpenAPI schema
- [x] **The project's first BOLA test**: two users, **both with data**, asserting B sees exactly
      B's events. Non-vacuity: removing `actor_user_id` from the `WHERE` clause fails **8** tests
- [x] A forged cursor cannot reach another user's rows (asserted with the most permissive cursor
      there is)
- [x] Keyset pagination on `(event_time, id)`, `limit` validated 1–50 (51 → 422), cursor
      length-bounded, every decode failure one 422 and never a 500, and every event served
      exactly once across pages — including when timestamps **tie**
- [x] Response is a three-field allow-list with a server-rendered summary and **no raw metadata**
- [x] The reuse-detection flow end to end: the thief's token is refused after detection, and the
      owner — after a fresh password login — sees the event with a sentence telling them what to do
- [x] `alembic check` reports no model/database drift (added after it caught a real one)
- [x] `ruff check .` clean, **364/364** tests pass, both concurrency tests **20/20**, `pip-audit`
      clean on both locks
- [ ] **Accepted risk R6:** audit events have **no retention or deletion policy** and the table
      grows forever. The conflict is recorded rather than resolved — a retention period weakens
      the evidence by exactly as much as it satisfies storage limitation, and the choice is
      policy, not engineering. THREAT_MODEL R6.
- [ ] **Accepted risk R7:** a thief can read the security-events page **until detection fires**.
      The window is "theft until the owner's next refresh", which is R2's window, and this phase
      does not shorten it. THREAT_MODEL R7.
- [ ] **Open (depends on Phase 4c):** the append-only trigger is **advisory** while the
      application connects as a superuser that owns the table. Demonstrated. Only the
      least-privilege runtime role makes it enforced.
- [ ] **Open:** no notification *push* exists. The page is pull-only — no email, no device
      notification — so the window between a theft and the owner noticing is bounded by their
      curiosity. Not scheduled; there is no email channel in this project.

### Phase 2c-4 — Step-up authentication freshness on the security-events endpoint ✅ Done (2026-12-01)

**Deliverable:** a `refresh_token_families` table (migration 0007) giving every login session a
row that carries `auth_time` — the moment the **password** was verified — and a freshness
requirement on `GET /api/v1/users/me/security-events`: a valid, unrevoked family **and** a
password verification within `SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES` (default 10, bounded 1–60),
read from the **database** and never from a token claim.

**Why it exists.** It narrows accepted risk **R7**, which 2c-3 left open: before reuse detection
fires, a thief holding an access token from a live family is indistinguishable from the owner and
can read the owner's history — including whether anything has been detected yet. The `fid` check
cannot see them, because the family really is alive.

**Why it is the gate 2c-3 rejected, built differently.** The 2c-3 correction rejected a freshness
gate on two grounds. One of them — that it would read a claim out of a token the attacker holds —
is a reason to build it differently, and this version reads server state. The other — that `fid`
closes the hole the gate was aimed at — still stands, and this gate is aimed at the *adjacent*
window instead. Full write-up in THREAT_MODEL.md.

**DoD:**
- [x] `refresh_token_families(id, user_id, auth_time, created_at, revoked_at)`, and
      `refresh_tokens.family_id` is now a real **foreign key**, so a token cannot name a session
      that does not exist
- [x] Migration 0007 backfills existing families from the rows that imply them: `auth_time` =
      `MIN(created_at)`, revoked **only** when every token in the family is revoked (which is
      exactly the old predicate, so existing sessions answer the same as before), and
      `GROUP BY family_id, user_id` so a family spanning two users fails **loudly**
- [x] `auth_time` is written by `start_session()` **only**, called from exactly one place (the
      login route, after `authenticate_user()` returns). `issue_token_pair(family_id=None)` was
      renamed to `start_session()` so that "a new session" is no longer expressed by *omitting*
      an argument
- [x] Rotation carries the family forward by reference and has **no** parameter, keyword or clock
      that could reach `auth_time`
- [x] The fail-open trap in the schema change is handled in **two** independent ways: an unknown
      `family_id` reads as **revoked** (so a forged `fid` and a purged family both refuse), and
      cleanup deletes a family as soon as its last token row is gone. The old predicate ("no live
      token row remains") was fail-closed *by accident* for a purged family; the new one would be
      fail-**open** there
- [x] `revoke_family()` revokes the parent row **and** the token rows — not redundant: reuse
      detection asks whether the presented token's own row was already revoked, so leaving the
      rows live would turn detected reuse into "unknown token" and stop the audit event being
      written
- [x] The `fid` check is now one **primary-key** lookup instead of an indexed scan
- [x] A stale session gets **401** with `WWW-Authenticate: Bearer
      error="insufficient_user_authentication", max_age="600"` (RFC 9470) and the **same generic
      body** as every other 401. 401 rather than 403 because the deficiency is in the
      authentication and the caller can fix it by re-entering their password; 403 is RFC 6750's
      `insufficient_scope`, where re-authenticating cannot help
- [x] The cost of that header is recorded rather than hidden: it is the one place this project
      sends an RFC 6750 error code, so this 401 is distinguishable. It is not a *new* oracle —
      `GET /users/me` already answers 200 for a live token — and the body stays byte-identical
- [x] **The gate is a gate, not an expiry**: a stale caller still passes `GET /users/me` and can
      still rotate, asserted. Otherwise this setting would silently become the maximum session
      length
- [x] Time is a request dependency (`deps.get_now`), so one request has one instant and the
      tests own the clock. It governs `auth_time` and the comparison **only**: tokens keep the
      wall clock, because an `iat` from a faked-forward clock is an `ImmatureSignatureError` from
      PyJWT — found on the first run of the new tests
- [x] Behavioural tests, **no sleeps**: a fresh login reads 200; the **same** token is refused
      once the login is too old; 30 rotations over 30 minutes stay stale; 10 rotations leave
      `auth_time` **byte-identical** with no second family; a stolen refresh token rotated 12
      times never becomes fresh; a new password login creates a new family with a later
      `auth_time`; two sessions of one user have **independent** `auth_time`; the **configured**
      window is the one enforced
- [x] Structural tests (`tests/unit/test_auth_time_invariant.py`): `auth_time` has **exactly one
      writer** in the whole application and it is inside `start_session()`; no `UPDATE` statement
      sets it; the column is declared exactly once so the other two cannot pass vacuously. A
      behavioural test can only prove *today's* rotation path leaves it alone
- [x] **Non-vacuity probe, and it found a real hole.** Making rotation stamp `auth_time` left the
      rotation tests **passing**: a buggy rotation writes the wall clock, and the fake clock
      started at the wall clock too, so the bug's instant and the login's instant were the same
      one. Fixed by starting the test clock 12 hours **behind** the wall clock (a wall-clock write
      then lands in its future and reads as fresh) and by adding a second rotation test that uses
      **no injected clock at all** and ages the session by backdating `auth_time`. After the fix
      the probe fails **6** tests; the endpoint had been returning 200 with the user's sign-in
      history
- [x] `alembic check` reports no model/database drift
- [x] `ruff check .` clean, **384/384** tests pass (170 unit, 214 integration), concurrency
      **20/20**, `pip-audit` clean on both locks
- [ ] **Accepted risk R7 (narrowed, not closed):** freshness does **nothing** in the first N
      minutes after a genuine login — a token stolen inside that window belongs to a session
      whose password really was just verified, so it *is* fresh. What covers that case is the
      `fid` check plus reuse detection. Freshness and `fid` cover adjacent windows and neither
      covers the other's. THREAT_MODEL R7.
- [ ] **Open:** a thief who stole the **password** passes every gate, now and under any future
      design.
- [ ] **Open:** the gate is still pull-only — no push notification exists, so time-to-discovery
      is bounded by the owner's curiosity.
- [ ] **Open:** freshness depends on this deployment's clock. A backwards clock step makes recent
      sessions read fresh for the length of the step (a negative age is deliberately admitted),
      and nothing here detects clock tampering by someone who already controls the host.

### Phase 2c — complete (2026-12-01)

All four sub-phases are done: 2c-1 (refresh rotation, reuse detection, logout, revocation),
2c-2 (rate limiting, token cleanup command), 2c-3 (audit events, family-bound access tokens,
security-events endpoint), 2c-4 (a row per session carrying `auth_time`, and step-up freshness
on the security-events endpoint). **384 tests**, `ruff` clean, both concurrency tests 20/20,
`pip-audit` clean on both locks.

Seven accepted risks are open and documented with revisit conditions: **R1** (registration
enumeration, now bounded), **R2** (concurrent refresh reads as theft), **R3** (cleanup has a
tool but no schedule), **R4** (limiter state is per process — one uvicorn worker), **R5**
(per-email throttle can slow a victim), **R6** (no audit retention policy), **R7** (a thief
reads the security page until detection fires — **narrowed** by 2c-4 from "until the owner's
next refresh" to "the first 10 minutes after the login that produced the stolen session", and
still accepted because a token stolen inside that window is fresh by construction). Two controls are **amber pending Phase 4c**: the
append-only trigger is advisory while the app connects as a database superuser, and that is
demonstrated rather than assumed.

### Phase 2d — Full-history secret scan, first push, CI ✅ Done (2026-12-01)

**Deliverable:** a secret scan of the entire git history *before* a remote existed, the first
push to GitHub as a **private** repository, and CI that runs the suite, the dependency audit and
the secret scan on every push, every pull request and **weekly**.

**Why the order matters.** The scan came first because a push is irreversible in the way that
matters: once a commit carrying a secret reaches a remote, rewriting history locally does not
un-publish it, and the correct response stops being "amend" and becomes "rotate the credential".
Everything else in this phase is cheap to redo; that is not.

**DoD:**
- [x] **gitleaks over every commit on every branch** (`--log-opts=--all`), using the official
      image pinned by **digest** rather than tag:
      `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0…abbb7f` (v8.30.1,
      `org.opencontainers.image.source = https://github.com/gitleaks/gitleaks`). 72 commits
      scanned pre-push, 74 in CI
- [x] **Every finding reviewed individually.** Exactly one: `tests/unit/test_logging.py:33`,
      the fake Stripe-style key the log-redaction test feeds **in** so it can assert the filter
      takes it **out**. Not a credential — malformed for any real service, authorises nothing,
      and removing it would weaken the control it tests
- [x] Allowlisted in `.gitleaks.toml` with `condition = "AND"` on **both** the exact value and
      the exact file, plus the justification in the file. `useDefault = true`, so the default
      rule set is extended and never replaced
- [x] **The allowlist's narrowness is verified, not asserted:** a scan of two copies of the same
      line — one at `tests/unit/test_logging.py`, one at `elsewhere.py` — reports exactly one
      finding, the second. A rule-wide exclusion would have reported none
- [x] **Every revision grepped for the current `.env` values** (counts only, values never
      printed): `SECRET_KEY`, `DATABASE_URL`, `TEST_DATABASE_URL`, `POSTGRES_PASSWORD` and both
      URL password components → **0 revisions each**. This is the check gitleaks cannot do: a
      secret that matches no pattern is invisible to a pattern scanner and obvious to this
- [x] **`.env` was never committed** in any revision — no object named `.env` anywhere in
      history, and `git log --all --full-history -- .env` is empty
- [x] **Commit metadata checked before publishing it.** Every author and committer identity is
      already `238949926+erbolka25@users.noreply.github.com`, so no personal address was about
      to be published and **no history rewrite was needed**. Commit messages and file contents
      also carry no personal address
- [x] Repository created **private**, under the intended account (`erbolka25`, not the other
      authenticated account), default branch `main`. Visibility is the owner's to change after
      reviewing it on GitHub
- [x] CI (`.github/workflows/ci.yml`): three **separate** jobs, because they fail for unrelated
      reasons and a red audit must not hide a green test
- [x] `permissions: contents: read` at **workflow** level, so no job can widen it
- [x] **Every third-party action pinned by full commit SHA** with a version comment, and the
      reason written in the file: a tag is a mutable pointer, so `@v7.0.1` runs whatever that tag
      points at *when the workflow runs*. CVE-2025-30066 (tj-actions/changed-files, March 2025)
      is the precedent — every tag re-pointed at code that dumped runner secrets into public
      build logs, and SHA-pinned workflows were unaffected. The cost is named too: a pinned
      action receives no security fixes until the pin is updated
- [x] `SECRET_KEY` is **generated per run** and masked (`::add-mask::`) — never a literal, never
      a repository secret, since nothing outside one job needs to verify a token it signed
- [x] The CI database password **is** a literal, with the reason in a comment: the database is
      created empty, holds only fixtures, is reachable only inside the job's network and dies
      with the runner VM. A repository secret would imply it matters and would make the workflow
      unreviewable
- [x] The test job creates the test database in a step, because a service container cannot run
      the compose init script (init scripts execute before the checkout exists). The identifier
      is quoted by the driver, not interpolated — the discipline kept even where the name is a
      constant
- [x] `ubuntu-24.04` rather than `ubuntu-latest`, and a `pg_isready` health check, so the suite
      is not racing the database. An intermittent CI failure teaches people to re-run red builds
- [x] **No pip cache**, deliberately: a cache is a mutable store that the job trusts, and hash
      pinning is Phase 7 — adding a cache in front of an unverifiable install trades a real
      property for forty seconds
- [x] The weekly schedule exists because **advisories are published without a commit of ours**.
      `CLAUDE.md`'s end-of-session `pip-audit` item is replaced accordingly, as that item itself
      instructed; a manual run stays required when dependencies change
- [x] **CI green on the first run**, all three jobs, with real output: `384 passed in 31.81s`,
      `No new upgrade operations detected.` (both databases), `All checks passed!`,
      `No known vulnerabilities found` (both locks), `74 commits scanned. no leaks found`
- [ ] **Open: branch protection is not configured, and on this plan it cannot be** (owner
      decision **D8**, 2026-12-02). Verified rather than assumed — both the branch-protection
      and the rulesets API answer the same thing for a private repository on the free plan:
      `403 {"message":"Upgrade to GitHub Pro or make this repository public to enable this
      feature."}`. Rulesets were checked as well as branch protection, because a reader would
      reasonably assume rulesets are the way round the first 403. They are not. So the workflow
      reports and does not gate. **Deferred to the moment the repository goes public**, at which
      point: require the `test`, `audit` and `secrets` checks, block force-push and deletion on
      `main`, and do each phase on a branch opened as a PR for the owner to merge
- [x] **Closed (2026-12-02): nothing updated the action pins.** That is the cost of SHA pinning
      and the half people forget — a pinned action is frozen, security fixes included.
      `.github/dependabot.yml` now watches `github-actions` only, weekly, grouped into one PR
      (owner decision **D9**). `pip` is deliberately excluded: the locks are regenerated
      deliberately, `pip-audit` already watches both on push, PR and a weekly schedule, and a
      bot resolving dependencies would skip the provenance check a new transitive package is
      supposed to get
- [ ] **Open: the gitleaks image's provenance was verified by registry namespace and OCI labels
      only.** The digest is pinned and the labels name the upstream repository, but no signature
      or SLSA attestation was verified (`cosign` is not installed, and installing it was out of
      scope for this phase). Labels are self-asserted by whoever built the image
- [ ] **Open: the PostgreSQL service image uses a mutable tag** (`postgres:18-alpine`), on
      purpose, so CI and `docker-compose.yml` cannot drift apart. The trade is stated rather
      than hidden: that tag can move

### Phase 2e — Least-privilege database roles ✅ Done (2026-12-02)

**Moved earlier by the project owner on 2026-12-01**, from Phase 4c to here: *before* Phase 3,
immediately after 2d. The reason is that it is not an independent control - it is the half of
2c-3's append-only audit trail that makes the other half true, and Phase 3 is where the audit
trail starts carrying authorization decisions. Retrofitting the privilege split after a phase
that adds eleven tables' worth of grants is strictly harder than doing it while the schema is
three tables, and every phase after this one is then written against the privileges it will
actually run with. It also unblocks two things recorded elsewhere: PostgreSQL RLS as defence in
depth (Phase 7) is silently ineffective while the connection has `rolbypassrls`, and R6's
eventual retention job needs a role that can delete from `audit_events` *without* the
application having that privilege too.

**The gap this closes, and it is the one that undermines another control.** As of 2026-12-01 the
application connects as `apiguard`, which the `postgres` image creates as a **SUPERUSER** —
verified, not assumed:

```
SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls ...
 current_user | rolsuper | rolcreatedb | rolcreaterole | rolbypassrls
 apiguard     | t        | t           | t             | t
```

It is also the **owner** of both `apiguard` and `apiguard_test`. Three consequences:

1. **The append-only audit trigger from 2c-3 is advisory, not enforced.** A superuser — or the
   table's owner — can `ALTER TABLE audit_events DISABLE TRIGGER ALL` and then rewrite history
   freely. The trigger stops application bugs and ordinary SQL injection; it does not stop the
   role the application itself uses. An audit trail that the compromised process can edit is
   not evidence.
2. **`rolbypassrls = true`** means PostgreSQL Row-Level Security — evaluated as defence in depth
   in Phase 7 — would be silently ineffective for this connection. The control would appear to
   be configured and would do nothing.
3. SQL injection anywhere, or any remote code execution in the web process, inherits `DROP
   TABLE`, `COPY ... FROM PROGRAM` (command execution as the database OS user) and the ability
   to read every other database on the cluster.

**DoD:**
- [x] **Two distinct roles**, because they need opposite privileges: a **migration** role that
      owns the schema and may run DDL, and a **runtime** role with
      `SELECT`/`INSERT`/`UPDATE`/`DELETE` on exactly the tables it uses and no DDL, no
      ownership, no `SUPERUSER`, no `BYPASSRLS`, no `CREATEROLE`.
      Read back from `pg_roles` after the bootstrap, both `f` across the board:
      `apiguard_app | f | f | f | f | f | t` and `apiguard_owner | f | f | f | f | f | t`
      (super / createdb / createrole / bypassrls / replication / canlogin). Ownership of all
      six tables and both trigger functions moved to `apiguard_owner`; `apiguard_app` owns 0.
- [x] The runtime role's grant on `audit_events` is **`INSERT` and `SELECT` only** — no
      `UPDATE`, no `DELETE`, no ownership. `information_schema.table_privileges` read back:
      `audit_events | INSERT, SELECT`. **Two independent mechanisms:** as `apiguard_app` the
      statement is refused by the grant and the trigger never fires; as `apiguard_owner` the
      grant permits it and the trigger refuses it. Both halves are tested, separately, and the
      trigger tests are marked `db_owner` so which role proves which layer is explicit.
- [x] `DATABASE_URL` uses the runtime role; `alembic` uses `MIGRATION_DATABASE_URL`. Visible in
      configuration, and with **no fallback** — `alembic/env.py` exits naming the variable
      rather than quietly migrating as the runtime role.
- [x] Tested, not asserted: `tests/integration/test_database_privileges.py` (23 tests) connects
      as the runtime role and asserts the **real error text**, not merely that something
      raised. `DISABLE TRIGGER ALL` → `must be owner of table audit_events`;
      `DELETE`/`TRUNCATE` → `permission denied for table audit_events`; `CREATE TABLE` →
      `permission denied for schema public`; `DROP TABLE users` → `must be owner of table`;
      `COPY ... FROM PROGRAM` → `permission denied to COPY to or from an external program`;
      `pg_authid`, `pg_shadow`, `pg_read_file`, `CREATE EXTENSION dblink`, and connecting to
      `postgres`/`template1` → all `permission denied`. Non-vacuity probed: granting
      `DELETE, UPDATE` on `audit_events` makes 2 tests fail, and re-running the bootstrap
      script repairs it.
- [x] `REVOKE` where the defaults are too generous: `CREATE` on `public` from `PUBLIC`, `ALL` on
      each database from `PUBLIC` (so `TEMPORARY` is gone too), and `CONNECT` on `postgres` and
      `template1` from `PUBLIC` — without which a connection intended for one database is also
      a catalog reader from a database nobody watches.
- [x] The roles are created by a checked-in script
      (`docker/postgres/init/02-create-roles.sh`), idempotent and **self-repairing**: every
      attribute and grant is re-asserted and unwanted ones revoked, so a role widened by hand
      is fixed by re-running it rather than merely tolerated. It works on an **existing**
      volume as well as at first initialisation, which is the case that matters — the init
      directory runs once, so a bootstrap that only worked there would be real on a fresh
      clone and absent on every machine the project had already been used on. CI runs the same
      file, mounted into a throwaway client container, rather than a reimplementation.

**Added beyond the DoD, and why:**
- [x] **A start-up check** (`app/db/privileges.py`): the application asks the database what its
      role may do and, in production, refuses to serve if the answer is wrong. The bootstrap
      script is a statement about one machine at one moment; this is a property of the running
      system. It checks privileges rather than the role's *name* (`current_user = 'apiguard_app'`
      would pass for a role of that name somebody had made a superuser), measures ownership with
      `pg_has_role(relowner, 'USAGE')` so membership in the owner counts, reports **every**
      problem at once, and treats a connection failure as a failed check — "could not verify"
      must never read as "verified". Development logs at ERROR and starts, because the first
      thing anyone does on a new machine is boot before bootstrapping.
- [x] **The suite runs as the runtime role.** Swapping it broke 13 tests, every one of which
      needed a privilege the application must not have; each is now marked `db_owner` with the
      reason written next to it, or escalates only its cleanup. 417 tests pass.
- [x] **A grant inventory asserted as equality in both directions**, plus a test that no table
      in the schema is unaccounted for — which is what makes "default privileges grant nothing"
      a safe choice rather than a trap waiting for Phase 3's tables.

**Not done, and recorded rather than left implicit:**
- [ ] **Per-database roles.** One runtime role has `CONNECT` on both the development and the
      test database — accepted risk **R8**. Splitting it would stop the suite running as the
      role production uses, which is the property this phase was moved earlier to obtain.
- [ ] **Tamper-evidence for the audit trail.** Resistance is not evidence: an actor holding the
      owner's credential can still edit history and leave no trace, because there is no second
      copy, no off-host shipping and no hash chain. Different control, not in this project yet.
- [ ] **Column-level grants.** `users` is granted at table level, so the runtime role can read
      `password_hash` — which it must, to verify a password. Nothing would be gained here, and
      it is noted so the absence is a decision.

**Owner decisions on the above, 2026-12-02** — R8 **accepted as written** (local development
only; a production deployment has one database). The other two, plus a new one, are now written
up as `docs/THREAT_MODEL.md` §9 "Recorded hardening, not scheduled" (H1–H3) so they are
re-makeable decisions rather than items in a finished phase's checklist:
- [ ] **H1 — both database roles can log in** (decision **D11**). A `NOLOGIN` owner with a
      separate login role granted into it. Deferred: the benefit is mostly credential rotation,
      which this project has no story for yet.
- [ ] **H2 — tamper-evidence for the audit trail** (moved from this list).
- [ ] **H3 — column-level grants on `users`** (moved from this list).

**Also landed after the phase closed (decision D10):** the table grants moved out of
`docker/postgres/init/02-create-roles.sh` and into the migrations — migration `0008` for the five
tables that existed at the time, and from here on the migration that creates a table grants on it.
A fresh volume is one bootstrap pass instead of two, verified on a scratch database rather than
claimed. The script's `REVOKE ALL`-and-re-assert *repair* property is gone and is replaced by
*detection* (`test_the_runtime_role_holds_exactly_the_expected_grants`, asserted as equality);
that trade is recorded in full in the migration's docstring.

## Phase 3 — Authorization ✅ Done (2026-12-07)

**Deliverable:** `Workspace`, `Membership`, `Note` models. CRUD endpoints. Central permission matrix. Service-layer authorization. Tenant-scoped repositories.

**Split into three sub-phases** (owner's scoping, 2026-12-02), because "authorization" as one
phase is the bucket in which the eleventh endpoint goes unchecked:

- **3a — workspaces, memberships, the permission matrix.** ✅ Done (2026-12-02). The tenant
  boundary itself.
- **3b — notes + BOLA.** ✅ Done (2026-12-03). Object-level authorization *inside* a tenant.
- **3c — the destructive actions and the platform-admin surface.** Split again once started,
  because the two halves share nothing but a letter:
  - **3c-1 — member role changes, member removal, workspace deletion.** ✅ Done (2026-12-07).
    The destructive actions, the at-least-one-owner invariant under real concurrency, and the
    first use of the 2c-4 freshness gate outside security-events.
  - **3c-2 — the platform-admin endpoint and the promotion script.** ✅ Done (2026-12-07).
    `/api/v1/admin/*` behind `require_platform_admin`, the local script that sets
    `is_platform_admin` and writes an audit event (decision D2), and a **database-level**
    guarantee for D2 that the original scoping did not ask for. **The workspace audit-events
    endpoint was NOT built** — see the 3c-2 section for why it is a different decision rather
    than a smaller version of this one.

**Phase-wide DoD (the original list; every item now has a sub-phase against it):**
- Cross-tenant matrix test: every note/workspace endpoint × method returns 404 for non-members, and the DB is unchanged
- Role matrix test: every role × privileged action matches `docs/ENDPOINTS.md`
- ~~Owner invariants enforced (exactly one owner, can't be demoted or removed except via
  transfer)~~ **✅ 3c-1, and the invariant as written here was wrong.** "Exactly one owner" is
  not enforceable without making ownership untransferable: there is no transfer endpoint, the
  flow is promote-a-successor-then-step-down, and the window between those two requests is a
  workspace with two owners. The enforceable invariant is **at least one**, and "can't be demoted
  or removed except via transfer" is the same mistake from the other side - an owner may be
  demoted or removed freely, as long as they are not the last one. Correction recorded in
  `docs/DEVELOPMENT_LOG.md` 2026-12-07.
- Mass-assignment tests: forbidden fields → 422
- **Audit coverage is an inventory, not a habit.** Every **state-changing** route (anything
  that is not a read) either writes an audit event, or appears in an **explicit exemption list
  with a reason** next to it. A test enumerates **all registered routes** from the app's own
  router — not a hand-written list, which is the thing that drifts — and fails if a route is
  neither audited nor exempt. Why mechanically: 2c-3 chose what to audit by thinking about it,
  which works exactly until the phase that adds eleven routes at once, and the one nobody
  thought about is the one whose absence from the trail is discovered during an incident. The
  exemption list is as important as the coverage: "not audited" must be a decision with a
  reason attached (`token_refreshed` and `rate_limited` already are), never an oversight that
  looks identical to one.
  **✅ Landed in 3b** as `test_every_state_changing_route_is_audited_or_explicitly_exempt`,
  enumerated from `app.openapi()` and compared as an equality so it fails for a stale entry as
  well as for a missing one. It is **behavioural**: each audited route is really invoked and the
  audit row really counted, because a declarative check ("the service calls `record_event`")
  would be satisfied by a call that was unreachable, inside a branch, or rolled back. Two
  exemptions (`POST /auth/refresh`, `POST /notes`), each required by its own test to be an
  argument of real length that names where the decision is written up - because `"n/a"` is how an
  exemption list becomes a way to opt out of the control it exists to enforce. Non-vacuity: an
  unaudited state-changing route fails it by name.
- **The first destructive action — workspace deletion or a member role change, whichever lands
  first — requires `auth_time` freshness through the existing 2c-4 gate.** Reuse it; do not build
  a second mechanism. Concretely: depend on `require_fresh_authentication`, read `auth_time` from
  the family row, and answer a stale caller with the same RFC 9470 401 challenge. A second
  freshness mechanism would mean two definitions of "recently authenticated" that are free to
  drift, and the one nobody is thinking about is the one that stamps a new `auth_time` on
  rotation — the silent failure 2c-4 is built to prevent. The window may differ per action (the
  setting is a number, not a mechanism); the source of truth may not.
  **✅ Landed in 3c-1**, reusing the gate and not rebuilding it - but *not* as a route
  dependency, which is what "depend on `require_fresh_authentication`" above would have meant
  literally. The decision depends on which roles the request touches (granting or revoking
  `owner` needs it; a member↔admin change does not), and a route dependency cannot know that
  because the route does not read the membership tables. So the gate is wrapped as a callable
  (`FreshnessGate` in `app/api/deps.py`) and invoked by the service **after** authorization. One
  mechanism, one `auth_time`, two call shapes. The cost is named: the requirement is no longer
  visible in the route's signature.

### Phase 3a — Workspaces, memberships, permission matrix ✅ Done (2026-12-02)

**Deliverable:** `Workspace` + `WorkspaceMembership` models and migration `0009`,
`app/core/permissions.py` (the matrix and the role-assignment rules),
`app/services/authorization_service.py` (the 404/403 gate),
`app/services/workspace_service.py`, `app/schemas/workspace.py`,
`app/api/v1/workspaces.py` (4 endpoints), two new audit event types,
`docs/SECURITY_ARCHITECTURE.md` generated from the code, and a per-caller rate-limit dimension.

**No notes** (3b) and **no removal or role changes** (3c), by the owner's scoping.

**DoD:**
- [x] **Models + migration**, with the grants in the migration (D10). `workspaces` (id, name,
      created_at) and `workspace_memberships` (UNIQUE(user_id, workspace_id), `CHECK` on role,
      three justified indexes). Every index is justified by a query, including the one on
      `workspace_id` that exists for the FK cascade — PostgreSQL does not index a referencing
      column.
- [x] **`audit_events.workspace_id`: FK or no FK, decided and explained.** **No FK,
      permanently**, reversing migration 0004's note. All three referential actions fail:
      `CASCADE` destroys evidence *and* is refused by the append-only trigger, so workspace
      deletion would break forever; `RESTRICT` makes a workspace undeletable from the instant
      `workspace_created` is written; `SET NULL` issues an `UPDATE` the trigger also refuses.
      The general conflict: an audit row must outlive its subject, and a foreign key exists to
      prevent exactly that. Bounded by a test instead.
- [x] **Permission matrix as code**, with an `Action` enum, one table, one
      `authorize(role, action)` pure function, and **no role checks in any route** (asserted by
      reading the route modules' source).
- [x] **Role-assignment rules as a second table.** owner → any; admin → `member` only; member →
      nothing. The separation is the control: an admin is *legitimately allowed to call* the
      member-add endpoint, so the escalation cannot be caught by any check on the endpoint.
- [x] **The matrix is in `docs/SECURITY_ARCHITECTURE.md`, generated from the code** and checked
      back against it cell-by-cell *and* byte-for-byte.
- [x] **Service-layer authorization**: `get_membership_or_404` — a non-member gets a 404
      byte-identical to a nonexistent workspace, structurally (an inner join, so the function
      cannot know which case it is refusing). The 404-vs-403 reasoning is written out.
- [x] **Four endpoints**: create (creator → owner, one transaction, `extra="forbid"`), list
      (keyset-paginated, caller's own only), read one (members only), add member (assignment
      rules enforced, duplicate → 409).
- [x] **Audit events** `workspace_created` and `member_added`, with `workspace_id`, in the same
      transaction as the action. The invited address is not stored; the granted role is.
- [x] **R9 recorded and rate-limited per caller** (not per IP — an attacker changes address for
      free and cannot change which account a token belongs to).
- [x] **Reusable `two_tenants` fixture** for 3b, built entirely through the real endpoints.
- [x] **Exhaustive role × action matrix test**, generated from the enums, with the expectation
      written independently of the matrix so the test can disagree with the code.
- [x] **Route-inventory test** over every published operation, with an explicit allowlist.
- [x] **Mass-assignment tests**: 6 cases → 422 **and** no row created.
- [x] **Non-vacuity demonstrated**, four probes, each weakened/run/restored: an unprotected route
      (1 failure), the membership predicate removed (**14**), admin allowed to grant admin
      (**7**, re-run 2026-12-03 as **9**), an undeclared `Action` (**9**, re-run 2026-12-03 as
      **13**). The two higher counts are the generated-document tests, which landed after the
      probes first ran; the correction and its lesson are in `docs/DEVELOPMENT_LOG.md`.
- [x] `ruff`, full `pytest` (**517 passed**), `alembic check` on both databases.

**Found by running it rather than reading it, and recorded because each was a real trap:**
- [x] **The first route-inventory test passed vacuously.** FastAPI 0.165 made `include_router`
      lazy, so `app.routes` holds a `_IncludedRouter` placeholder and **no** `APIRoute` objects.
      The test enumerated nothing and reported a control that was not there. Rebuilt on
      `app.openapi()` (published, not internal), made behavioural (each operation must actually
      answer 401), and given an explicit non-empty guard as its own test.
- [x] Assigning `event.workspace_id` after `record_event` makes SQLAlchemy issue an `UPDATE`,
      which the append-only trigger refuses. `record_event` takes the parameter now.
- [x] `Workspace.id` is `None` immediately after construction (a Python-side column default is
      evaluated at INSERT), so the owner membership needs a flush between.
- [x] Alembic applies the metadata naming convention to `drop_constraint` too.
- [x] `../../etc/passwd` as a workspace id is **404, not 422** — the path is normalised before
      the UUID validator is reached. And `{id}/..` normalises to the *list* endpoint and
      correctly answers 200.

**Not done, and recorded rather than left implicit:**
- [x] ~~**Owner invariants are not enforced.** An owner may grant `owner`; nothing enforces
      "exactly one owner"; there is no transfer endpoint.~~ **Enforced in 3c-1 — but the
      invariant named here was the wrong one.** "Exactly one owner" is not enforceable without
      making ownership untransferable; what is enforced is **at least one**. There is still no
      transfer endpoint, by decision. Correction recorded in `docs/DEVELOPMENT_LOG.md` 2026-12-07
      (D12).
- [x] ~~**The `auth_time` freshness gate is not wired in.**~~ **Wired in by 3c-1**, reusing
      `require_fresh_authentication` and not building a second mechanism — though as a callable
      invoked by the service rather than a route dependency, because the decision depends on
      which roles the request touches.
- [ ] **Audit coverage is not yet an inventory test.** The phase-wide DoD asks for a test that
      enumerates every state-changing route and requires it to be audited or explicitly exempt.
      3a's two state-changing routes are both audited, by hand-written tests. The *inventory*
      lands with 3b, where the route count makes it pay.
- [ ] **No per-user cap on workspace creation.** Rate-limited only. An API4 concern, not an
      authorization one.
- [ ] **Membership concurrency is reasoned, not demonstrated.** Two simultaneous adds race on the
      unique index; the argument is the one `test_register_concurrency.py` demonstrates for
      `users`.
- [ ] **An email invitation flow**, which is what would actually close R9 rather than bound it.
      Needs an email channel this project does not have.
- [ ] **`docs/ENDPOINTS.md` does not exist.** The phase-wide DoD above refers to it for the role
      matrix; that matrix now lives in `docs/SECURITY_ARCHITECTURE.md` §2, generated from the
      code and checked by a test, which is strictly better than a second hand-written document.
      The DoD line is stale rather than unmet.

### Phase 3b — Notes and object-level authorization (BOLA) ✅ Done (2026-12-03)

**Deliverable:** `Note` model and migration `0010`, the object-level policy in
`app/core/permissions.py` (`NoteAction` x `Visibility` -> `NoteGrant`), `app/services/note_service.py`
(fetch-and-authorize in one scoped query), `app/schemas/note.py`, `app/api/v1/notes.py`
(5 endpoints), two new audit event types, `docs/SECURITY_ARCHITECTURE.md` §2.3 generated from the
code, a per-caller note-write rate limit, and **two inventories** - audit coverage and BOLA
coverage.

**DoD:**
- [x] **Model + migration**, with the grants in the migration (D10). `notes` (id, workspace_id,
      owner_user_id, title ≤ 200, content ≤ 20 000, visibility, created_at, updated_at), three
      CHECK constraints, two justified indexes. `notes` is the **first table where the runtime
      role can destroy user data** (all four privileges), which is stated rather than passed over;
      `audit_events` stays INSERT+SELECT, so the damage cannot be quiet.
- [x] **Object-level policy as a second table**, keyed on `(action, visibility)` and resolved
      against the caller's relationship to the row. Six cells, complete over the product of both
      enums, asserted by a test. The shape is the control: the moderation bug
      (`if is_author or role in (OWNER, ADMIN)`, which drops the visibility test) is **not
      expressible**, because the visibility is half of the lookup.
- [x] **A private note is readable by its author and by nobody else**, workspace owners and
      admins included, with the privacy reasoning written out and **the cost named** (an owner
      cannot moderate or even discover content they are nominally responsible for).
- [x] **Edit is author-only at both visibilities** - attribution forgery, not moderation.
- [x] **Delete is the author, or a workspace owner/admin for workspace-visible notes only**,
      audited with `by_moderator` and the visibility at deletion.
- [x] **Fetch-and-authorize in ONE scoped query.** `visible_notes_statement` carries the
      membership join and the visibility predicate; all four read paths start from it; there is no
      `db.get(Note, ...)` in the codebase. Why fetch-then-check is where BOLA comes from is
      written out in the service module.
- [x] **Not visible → 404** (three cases byte-identical, including a colleague's private note in
      the caller's own workspace); **visible but not permitted → 403**. Byte-identity asserted
      with a pinned `X-Request-ID`.
- [x] **Five endpoints**: create (author from the token only, `extra="forbid"`), list
      (`workspace_id` required, keyset-paginated, per-row filtered), read one, PATCH (title,
      content, visibility only), DELETE (204, no body).
- [x] **`workspace_id` / `owner_user_id` on PATCH → 422 with no change**, by **absence from the
      model** rather than by a check.
- [x] **Per-caller rate limit on all three write endpoints**, one shared budget, with a test
      proving the configured number fires and that a second account on the same address is not
      affected.
- [x] **Audit**: `note_deleted` (author id, moderator flag, visibility at deletion) and
      `note_visibility_changed` (both directions). Creation and text edits **exempt with a
      written argument**, plus a test asserting a title-only edit writes nothing.
- [x] **The audit-coverage inventory** promised by the phase-wide DoD above.
- [x] **The BOLA inventory**: every operation with an object id in its path must appear in the
      cross-tenant matrix, and the named tests are **verified to exist** so the mapping cannot rot
      into a list of tests somebody renamed.
- [x] **The exhaustive cross-identity matrix**: 3 operations x 8 callers x 2 visibilities, against
      a table written independently of `NOTE_PERMISSIONS`, with **the row asserted after every
      denied write**.
- [x] **Mass-assignment tests**: 8 cases → 422 **and** the row unchanged. Oversized title and
      content → 422, with the exactly-at-the-limit case asserted too.
- [x] **Non-vacuity demonstrated**, four probes, each weakened/run/restored: the visibility
      predicate removed (**13**), the membership predicate removed (**11**), admins allowed to
      delete private notes (**7**), an unaudited state-changing route added (**2**).
- [x] `ruff`, full `pytest` (**693 passed**), `alembic check` on both databases.

**Found by running it rather than reading it:**
- [x] **Alembic applies the naming convention to `drop_constraint` too**, so the `audit_events`
      CHECK must be dropped by its **bare** name. The prefixed name is the one `\d` shows, so it
      is the one a person naturally writes - and the failure is
      `constraint "ck_audit_events_ck_audit_events_event_type_allowed" does not exist`.
- [x] **The route-isolation test failed on its own module docstring**, which explains at length
      that `db.get(Note, ...)` does not appear in the file. Rebuilt as an **AST check**: a
      substring scan cannot tell code from prose, and would force the documentation to avoid
      naming the thing it documents.
- [x] **Byte-identity failed at index 41** - the error body contains a per-request `request_id`.
      Fixed by pinning `X-Request-ID`, which is stronger than excluding the field: it proves the
      bodies are identical rather than identical-apart-from-what-we-chose-not-to-look-at.
- [x] **Removing the membership predicate also makes the caller's ROLE arbitrary.** The join
      becomes one-to-many over the workspace's memberships, so `.first()` returns *somebody's*
      role - possibly the owner's - and a plain member was able to delete a shared note. The
      predicate does two jobs, and only one of them is obvious.
- [x] **Widening a policy cell is masked by the scoped query.** Letting admins delete private
      notes failed 7 unit and document tests and **no integration test**, because the query
      refuses the note before the policy is consulted. Defence in depth working as intended, and
      an honest limit on what the HTTP matrix can catch - the unit property tests are the control
      for the policy table.

**Not done, and recorded rather than left implicit:**
- [ ] **No global request-body ceiling.** Field bounds are enforced in three places, but a 50 MB
      body aimed at `POST /notes` is read and parsed before any of them apply. **Phase 4b**, and
      the honest limit of this phase's answer to T4.2.
- [ ] **No per-note sharing** (`shared_with`). A third access model beside membership and
      visibility; if it is ever wanted it should replace `visibility`, not join it.
- [ ] **No permission flags on the note response** (`can_edit` / `can_delete`). A client infers
      its rights from §2.3 or learns them from a 403. A per-row rendering would be a second
      implementation of the policy, free to disagree with it.
- [ ] **No note revision history.** Ordinary edits are unaudited by decision, so there is no
      record of what a note used to say - only of visibility changes and deletions.
- [x] **A third copy of the keyset cursor codec** existed (security-events, workspaces, notes).
      Knowingly added rather than extracted: unifying it would rewrite two already-tested services
      during the phase whose subject is object authorization. Flagged for the owner, and
      **extracted into `app/core/pagination.py` at the start of 3c-1** with the existing
      pagination tests unchanged. ✅
- [ ] **The audit inventory asserts the route has an audited path, not that every call audits
      one.** `PATCH /notes/{id}` writes a row for a visibility change and nothing for a text edit;
      the second half is a separate deliberate test rather than part of the inventory.
- [x] **Owner invariants, demotion, removal and the freshness gate** were **3c-1**, now done.
      Adding a note is not destructive, so 3b had nothing to hang
      `require_fresh_authentication` on. ✅
- [x] **The third copy of the keyset cursor codec** was extracted into `app/core/pagination.py`
      at the start of 3c-1, which is what the 3b item above asked the owner for. ✅

### Phase 3c-1 — Destructive membership and workspace actions ✅ Done (2026-12-07)

**Deliverable:** three endpoints — `PATCH /api/v1/workspaces/{id}/members/{user_id}`,
`DELETE /api/v1/workspaces/{id}/members/{user_id}`, `DELETE /api/v1/workspaces/{id}` — migration
`0011` for the grants and the three new audit event types, a **third** policy table
(`MANAGEABLE_ROLES`), a declared freshness policy, and the at-least-one-owner invariant enforced
under real concurrency.

**The three decisions that shaped it:**

1. **The authorization question has three inputs here, not two.** 3a's matrix is keyed
   *(role, action)* and that is still the right control for "may this caller call this endpoint".
   It is not sufficient for a role change: the answer also depends on **whose** membership is
   being acted on and **which** role is being granted. So there are three tables, and checks 3
   and 4 are both needed because neither implies the other — an admin demoting a peer admin
   passes the assignment check and must fail the management check, and an admin promoting a
   member to admin passes the management check and must fail the assignment check. The version
   somebody writes in a hurry, `if target_role == Role.OWNER: raise`, stops the takeover and lets
   an admin quietly demote every other admin.
2. **The invariant is "at least one owner", not "exactly one".** 3a's DoD asked for the second
   and it is not enforceable without making ownership untransferable. A visible correction, not
   a silent rewrite (D12): the old wording is struck through above and the reasoning is in
   `docs/DEVELOPMENT_LOG.md` 2026-12-07.
3. **A Python check cannot hold it, so the database arbitrates.** Two owners demoting each other
   each see two owners and conclude somebody will be left; under READ COMMITTED each pre-check
   runs against a snapshot taken before the other's uncommitted write exists. `SELECT … FOR
   UPDATE` on the owner membership rows, chosen over locking the `workspaces` row (it would have
   needed `UPDATE ON workspaces`, a privilege with no endpoint behind it, on the table whose
   `name` is what `confirm_name` compares against) and over a `CONSTRAINT TRIGGER` (same
   snapshot blindness, moved into the database and harder to read).

**Definition of done:**

- [x] **Migration `0011`**: `UPDATE, DELETE` on `workspace_memberships`, `DELETE` on `workspaces`,
      each grant named to the endpoint that needs it (D10), plus the audit vocabulary widened to
      `member_role_changed`, `member_removed`, `workspace_deleted`. `downgrade()` revokes and
      narrows back, and fails loudly on a database holding any of the three new events rather
      than leaving the constraint `NOT VALID`.
- [x] **The privilege probe ran before the design**, read-only, on the test database, every
      transaction rolled back, grants granted-then-revoked by the owner and the map verified
      unchanged. Two findings, one of which falsified a prior expectation:
      `SELECT … FOR UPDATE` needs the **`UPDATE`** privilege specifically (`SELECT` + `DELETE` is
      refused — the guess had been that `DELETE` would satisfy it), and **`ON DELETE CASCADE`
      needs no privilege on the child table at all**, so `DELETE ON workspaces` destroys every
      membership and note in the tenant while the role holds no `DELETE` on `notes`.
- [x] **`MANAGEABLE_ROLES`**, the third table: owner → anybody, admin → members only, member →
      nobody. Including `(owner, owner)`, without which a workspace could not be handed over, and
      excluding `(admin, admin)`, without which one admin could demote every other.
- [x] **The relational matrix over HTTP**: 27 *(actor role × target role × requested role)* cells
      plus a 9-cell removal grid, against an expectation written independently of
      `app/core/permissions.py`, every refusal asserting the membership row afterwards.
- [x] **`MEMBER_LEAVE` is its own action**, so any role may remove themselves. Routing a
      departure through `MANAGEABLE_ROLES` would trap every admin in every workspace.
- [x] **No transfer endpoint.** Promote a successor, then step down or leave. `owner` is granted
      in exactly one place, and the whole flow is tested end to end.
- [x] **The invariant, sequentially**: demoting or removing the last owner → **409** with a
      generic body carrying no owner count. 409 and not 403, because the caller's role permits
      this exactly and it is the workspace's *state* that refuses them. An admin aiming at the
      last owner gets **403 before** the invariant is consulted, so the status cannot be used to
      count owners.
- [x] **The invariant, concurrently**: `test_last_owner_concurrency.py`, `writes_committed`,
      barrier-synchronised, **20/20** runs of the mutual demotion on a freshly built workspace
      each time; the same race through `remove_member`; the mixed demote-vs-remove race that a
      per-endpoint lock would pass; a hand-sequenced proof with `lock_timeout` that the second
      transaction really **blocks** rather than being lucky; and the bound on the cost — the lock
      is per workspace, so two tenants never contend.
- [x] **Freshness reuses the 2c-4 gate**, wrapped as a callable rather than declared on the
      route, because the decision depends on the roles touched. Required for workspace deletion
      unconditionally, for any change granting or revoking `owner`, and for removing or leaving
      as an owner. **Not** required for member↔admin changes, removing a plain member, or a
      non-owner leaving. Both sides tested — the permitted side is what stops the gated side from
      passing for a policy that demands a password for everything.
- [x] **403 before the 401 challenge.** A caller whose role forbids the action is refused before
      being asked for a password. Asking somebody to re-enter their password and then refusing
      them anyway trains them to type it on request.
- [x] **`confirm_name` on workspace deletion** (OWASP API6): mismatch → **409** echoing neither
      the real name nor the submitted one, malformed → 422, whitespace trimmed, case **not**
      folded. Three independent controls on the endpoint, and a caller satisfying two of them is
      still refused — asserted, not assumed.
- [x] **Cross-tenant 404 + database unchanged for all three id-bearing routes, in both
      directions.** These are the first routes in the project with **two** path ids, which is a
      new shape of the same bug: a handler that authorizes against one and acts on the other.
- [x] **A non-member target is byte-identical to a user who does not exist**, compared with
      `X-Request-ID` pinned, and structurally so — one scoped query with both predicates in the
      `WHERE`, so at the point of refusal nothing knows whether the user exists.
- [x] **A removed member loses access immediately on a still-valid token**, and nothing is
      revoked to make that true: the membership row's absence *is* the revocation. Their token
      still passes `GET /users/me`, which is correct — eviction is not a logout.
- [x] **A removed member's notes are kept** — accepted risk **R10**, tested in both directions:
      the rows survive, their private ones are reachable by nobody (owner and admin included)
      while they are out, and re-adding restores them exactly.
- [x] **Workspace deletion cascades memberships and notes; the audit rows survive.** Measured
      against a surviving tenant, so "the notes are gone" cannot pass for "the notes of *that*
      workspace are gone".
- [x] **The three new routes are in both inventories** (`AUDITED_INVOCATIONS`, `BOLA_COVERAGE`),
      which are compared as equality in both directions.
- [x] **Audit content**: `from_role`, `by_self`, `role_at_removal` and the destroyed counts —
      each there because the row is the only surviving trace once its subject is gone. A no-op
      role change writes nothing; a refused action writes nothing (refusals go to the log, so an
      append-only table is not floodable by anybody with a token and a loop).
- [x] **Non-vacuity demonstrated, four probes**, each weakened / run / restored: `.with_for_update()`
      removed (**3** race tests fail in the first run of each, `['succeeded', 'succeeded']`), the
      freshness gate neutered (**6**), `ASSIGNABLE_ROLES[admin]` widened to include `owner`
      (**4** unit + **1** integration), `MANAGEABLE_ROLES[admin]` widened to everything (**5**
      unit + **3** integration).
- [x] `ruff`, full `pytest`, `alembic check` on both databases.

**Found by running it rather than reading it:**

- [x] **A 500 on a plausible concurrent request.** Racing "Alice demotes Bob" against "Bob
      leaves" left the loser flushing an `UPDATE` that matched zero rows — SQLAlchemy's
      `StaleDataError`, unhandled, which over HTTP is a 500 with a stack trace. The owner lock
      does not close this window and should not (it is taken only when the *target* is an owner).
      Both write paths now convert it to `MemberNotFoundError`, the 404 the caller would have got
      a millisecond later. Not a retry.
- [x] **An expectation of mine was wrong, and the test said so.** "Alice demotes Bob" racing "Bob
      removes himself" asserted one refusal and got two successes. The code was right: the
      invariant is *at least one owner*, not *no two requests may touch one membership*. The test
      now asserts only what the phase promised, and says why in its docstring.
- [x] **`test_every_audit_workspace_id_refers_to_a_real_workspace` was structurally wrong from
      this phase on.** It scanned the whole table and reasoned that "inside this test's
      transaction no workspace has been deleted" — true only while nothing *could* delete a
      committed workspace. An orphaned `workspace_id` is now the **designed** outcome of an
      authorised action, so it is scoped to its own fixture's actors, with the correction visible
      in the docstring and the opposite property asserted by a new test.
- [x] **The HTTP probe for `workspace:delete` reported the owner's permitted cell as denied.** It
      rebuilt the name as `f"Workspace {tenant.name.upper()}"` and got a 409 for every caller.
      Exactly how a confirmation control makes a permission look broken; the probe reads the name
      off the fixture now.
- [x] **A closure in a `for` loop captured the loop variable** in the first version of the
      concurrency races (Ruff `B023`). Every thread of every run would have read the last run's
      workspace id. One worker function with explicit parameters instead.
- [x] **The between-runs purge was refused `DELETE ON users`** — the D7 grant map working
      correctly. Only the cleanup escalates to the schema owner; everything the tests assert
      still runs as `apiguard_app`.

**Not done, and recorded rather than left implicit:**

- [ ] **No transfer-of-ownership endpoint**, by decision. The two-request flow leaves a window in
      which the workspace has two owners, which anybody reading the data must expect.
- [ ] **A workspace deletion writes one audit event, not one per evicted member.** So a member
      who asks "why did I lose access?" finds a `workspace_deleted` row and a count, not a row
      about themselves. The alternative lets one request write unboundedly many rows into an
      append-only table.
- [ ] **Nothing rate-limits destructive actions specifically.** An owner may demote, evict and
      delete as fast as the general write limiter allows.
- [ ] **No undo and no soft delete.** `confirm_name` is the whole of the protection against doing
      it by accident, and it stops a mistake rather than an attacker.
- [ ] **A thief with a live token can evict every plain member and demote every admin** without
      proving they know the password. That is where the freshness line was drawn; the cost is
      stated in the threat model (T6.4) and asserted as a test rather than left as prose.
- [ ] **Unreachable notes have no retention story.** A workspace that evicts somebody and never
      re-adds them keeps rows no endpoint will ever return (R10), the same gap R6 records for
      `audit_events`.
- [x] **`/api/v1/admin/*` and the promotion script** landed in **3c-2**, below. The **workspace
      audit-events endpoint did not** - it is a different decision, and the reason is recorded
      there rather than carried forward as an unexplained gap.

### Phase 3c-2 — The platform administrator ✅ Done (2026-12-07)

**Deliverable:** migration `0012` (column-level grants on `users`, the audit vocabulary, and a
keyset index), `require_platform_admin`, `GET /api/v1/admin/audit-events`,
`app/services/admin_service.py`, `app/schemas/admin.py`, a per-administrator rate limit,
`app/scripts/platform_admin.py`, and three new test modules.

**The decision that shaped it: D2 was a statement about schemas, and it is now a statement about
the database.** The task asked for a column-level grant, and the probe that preceded it is why the
scope is what it is rather than what was first written.

**DoD:**

- [x] **The privilege probe ran before the design**, on the **test** database only, every change
      made and reversed by the owner, with `RESTORED EXACTLY: True` verified. Five findings, two
      of which changed the plan:
      (a) table-level `UPDATE` today permits setting `is_platform_admin`, as expected;
      (b) **table-level `INSERT` also permits *creating* a ready-made platform admin** - refused
      today only incidentally, by the `NOT NULL` on `id` when `id` is omitted - so closing only
      `UPDATE` would have left D2 half made, and the migration revokes both;
      (c) with column grants both are refused as `permission denied for table users`, and the
      message does **not** name the column;
      (d) `RETURNING is_platform_admin` still works, because `SELECT` stays table-level (H3's read
      half); (e) **`updated_at` must be in the `UPDATE` list** because `onupdate=func.now()` puts
      it in every ORM `UPDATE` - the kind of thing a column grant surfaces and a table grant
      hides.
- [x] **Migration `0012`**: `REVOKE INSERT, UPDATE ON users`, then
      `GRANT INSERT (id, email, password_hash)` and
      `GRANT UPDATE (password_hash, is_active, updated_at)`, each column named to its call site in
      the migration's docstring; the audit vocabulary widened to `platform_admin_granted`,
      `platform_admin_revoked` and `admin_audit_read`; and `ix_audit_events_time`
      `(event_time DESC, id DESC)` for the keyset walk, which is the first audit query with no
      `actor_user_id` predicate and so could not use the existing index. `downgrade()` reverses
      all three and fails loudly on a database holding any of the three new event types.
- [x] **`is_active` is the one column in the `UPDATE` list with no application call site**, and it
      is named rather than quietly included. No application code writes it; **six rolled-back test
      arrangements do**, as the runtime role, under the 2026-12-02 rule that a test's *setup* may
      not escalate. They cannot escalate - a second connection cannot see an uncommitted row - so
      the alternative was rewriting six tests, including the headline byte-identical API2 tests,
      inside this phase. Recorded as a follow-up below rather than resolved by stealth.
- [x] **The grant map is asserted as an equality in both dimensions.** `information_schema.table_privileges`
      does **not** report column grants, so a column-level test needs `column_privileges` - and a
      test that checked only the first would have reported this phase's migration as having
      removed the privilege entirely. `EXPECTED_COLUMN_GRANTS` is compared as a set, so a widened
      column is as red as a missing one.
- [x] **The refusal is a permanent integration test**, parametrised over four columns
      (`is_platform_admin`, `email`, `created_at`, `id`) with a reason beside each, plus an
      `INSERT` attempting to create a platform admin directly, plus a positive control asserting
      that the three writes the application really makes are still permitted - without which a
      grant of nothing at all would pass every refusal test in the file.
- [x] **`GET /api/v1/admin/audit-events`**: `require_platform_admin` (read from the database per
      request, like `is_active`), then freshness through 3c-1's `FreshnessGate`, then the
      per-administrator rate limit, then keyset pagination (`limit` ≤ 50) with the four filters.
      The service is **its own module** rather than `list_security_events(..., all_tenants=True)`:
      a parameter that switches off a scoping predicate is one wrong default away from switching
      it off everywhere.
- [x] **404, not 403, for a non-administrator** - byte-identical to an unrouted path under the
      same prefix, compared body **and** headers with `X-Request-ID` pinned, with a test proving
      the comparison path really is unrouted. The guard runs **before** query-parameter
      validation, so six malformed-filter variants are also 404; a 422 there would prove the route
      exists. Justified in `docs/SECURITY_ARCHITECTURE.md` §10.3, including what it honestly does
      not buy.
- [x] **The gates are ordered: admin first, freshness second.** A caller who is both unauthorised
      and stale gets the 404 with **no** `WWW-Authenticate` header - 3c-1's rule, asserted from
      outside. The cost is named and pinned by that test: a stale *administrator* gets 401, so a
      thief with a live token learns whether the account they stole is an administrator.
- [x] **Every successful read writes one `admin_audit_read` row**; a refused read writes
      **nothing**. Asserted as a count **delta**, because a row left by the arrangement would
      satisfy an existence check and a handler writing two per call would satisfy it too. The row
      records the query (administrator, filters, `returned_count`) and **not** the page, which
      would copy a slice of the audit log into the audit log.
- [x] **Admin-route inventory, behavioural.** Every operation under `/api/v1/admin` enumerated
      from `app.openapi()` and really **called** with an ordinary user's credential; it must answer
      404. A declarative check (`Depends(require_platform_admin)` in the signature) would pass for
      a dependency that was overridden, unreachable or wrapped - the vacuity trap 3b's route
      inventory fell into on FastAPI 0.165.
- [x] **The promotion script**, `grant`/`revoke --email`, on the **owner's** credential, with the
      address retyped to confirm (`--yes` for scripted use), one audit event with a **NULL actor**,
      a no-op that writes nothing, exit 1 on an unknown address, and no secret or connection string
      on either stream. Asserted through the **real entry point** with no injected session, and
      asserted to **fail** when handed the application's credential.
- [x] **The cross-tenant claim, over HTTP, with two disjoint tenants**: the administrator is a
      member of neither and sees the events of both, including events whose actor is somebody else.
      A single workspace cannot distinguish "sees everything" from "sees the one workspace it was
      pointed at".
- [x] **Revocation takes effect on the next request**, on a token that is still perfectly valid -
      and the positive half too: the administrator's token was minted **before** they were
      promoted, so a design that put the flag in a claim would fail one of the two.
- [x] **A platform administrator has no workspace privileges** (T5.5): 404 from both workspaces,
      empty workspace list, while reading both tenants' audit rows in the same test.
- [x] **Non-vacuity demonstrated, two probes**, each weakened / run / restored:
      the admin dependency replaced with `CurrentCaller` → **9** tests fail
      (`6` in `test_admin_surface.py`, `3` in `test_admin_audit_events.py`), including the
      inventory test and its own non-vacuity test; `GRANT UPDATE ON users` handed back at table
      level → **6** tests fail in `test_database_privileges.py`, including both grant-map equality
      tests and all four column refusals. Restored and re-verified green both times.
- [x] `ruff`, full `pytest`, `alembic check` on both databases.

**Found by running it rather than reading it:**

- [x] **The test database's `audit_events` holds every row this suite has ever written**, and the
      first version of the cross-tenant module did not account for it. "Two workspaces were
      created" asserted 2 and measured **20**, and a paged walk never terminated within 50 pages.
      Both assertions were about the whole history of the database rather than about the test.
      Fixed by bracketing each arrangement with two instants read from the **database's** clock
      (not Python's - in CI they are different containers) and passing them as `since`/`until`.
      The lesson generalises past this phase: in a table nothing can delete from, a test that
      counts rows has to say *which* rows, and the only honest way to name them is the window it
      created them in.
- [x] **A bug in the script, found by the test that was written to prove its error path.**
      `_owner_engine` was called **outside** `main()`'s `try`, so a missing
      `MIGRATION_DATABASE_URL` raised `InsecureConfigurationError` as a traceback instead of
      returning 1 - against the module's own rule that a management command reports and does not
      raise, and the one kind of output most likely to carry a connection string.
- [x] **Ruff `S608` fired on an assertion *message*.** The refusal test's failure message began
      `"UPDATE users SET ..."` as an f-string, and the rule was right to object: the fix was to
      make every probe statement a **literal** in the parametrise data rather than to add a
      `noqa`. A lint rule that is suppressed where it is inconvenient is a lint rule nobody can
      cite.
- [x] **One pre-existing test was broken by the new grant, by design.**
      `test_me_never_exposes_the_hash_or_the_platform_admin_flag` set the flag on its own session,
      which is now `permission denied`. It **moved** to the committed module, with a pointer left
      in `test_login.py` - the same move the three deleted-subject tests made on 2026-12-02, and
      for the same rule: escalate the setup step, not the test.
- [x] **`test_no_generated_table_claims_a_platform_admin_bypass` was over-broad.** It scanned every
      table row in the **whole** security document for the word "platform", so the new §10 table
      *describing* the four controls failed it. The test was wrong about its own subject - its
      docstring says "a permission table" - and its scope is now the two generated regions, with
      the correction visible in the docstring (D12).

**Not done, and recorded rather than left implicit:**

- [ ] **The workspace audit-events endpoint was not built**, though 3c's original scoping listed
      it here. A workspace owner still cannot see their own tenant's trail. It is not a smaller
      version of the admin endpoint: returning audit rows to a *workspace* role needs its own
      decision about which event types and which metadata fields a member may see - a
      `member_removed` row names who removed whom, and a `note_visibility_changed` row is about a
      note the reader may not be allowed to see. "The same page with a predicate added" is how
      that decision gets made by accident. Recorded as a candidate for a later phase.
- [ ] **`UPDATE (is_active)` is granted for six test arrangements, not for application code.**
      The follow-up is to give the deactivation path a real home - either an operator script like
      the promotion one, in which case the grant moves to the owner and those six arrangements
      move with it, or an endpoint, in which case the column gains a call site. Until then the
      grant is wider than the application needs and that is written down here rather than only in
      a code comment.
- [ ] **Nothing constrains *why* an administrator reads the trail**: no reason field, no
      second-administrator approval, no notification to the tenants whose events were read, and
      nobody obliged to read the `admin_audit_read` rows. Accepted risk **R11**. Each mitigation is
      a process control that needs more than one person, and there is one person.
- [ ] **The promotion events name no operator** (`actor_user_id` is NULL, by design). Part of R11.
- [ ] **No free-text search of `metadata` and no actor filter** on the admin endpoint. Both were
      deliberately not built: a `LIKE` over a JSONB column is an unindexed scan of an
      ever-growing table behind an authenticated endpoint, and an actor filter is one `WHERE`
      clause away from being the most useful tool a hostile administrator could ask for -
      "everything this one person has ever done". `workspace_id` plus a time window answers the
      investigative question without either.
- [ ] **`SELECT` on `users` is still table-level**, so the runtime role can read `password_hash`
      for every user - H3's read half, and the original objection to narrowing it still stands.
      This phase changed the blast radius of an injection with **write** access, not of a
      read-only one.

## Phase 4 — Security controls ✅ Done (2026-12-09)

**Deliverable:** Request size limits, security headers, security-relevant HTTP hardening, and
the two items carried forward from the 2c-2 report as the owner's decisions (2026-12-01). Rate
limiting on the auth routes, the generic error handler, log redaction and append-only audit
events have **already landed** (2c-2 and 2c-3); what remains here is listed explicitly so the
phase is not a vague "security controls" bucket.

**4c (least-privilege database roles) is no longer here.** The owner moved it to **Phase 2e**,
before Phase 3, on 2026-12-01 - it is the enforcing half of 2c-3's audit trail, and Phase 3 is
where that trail starts carrying authorization decisions.

**Renumbering, 2026-12-08 (owner's call).** 4a and 4b were originally "the Argon2 semaphore" and
"request body limits" as two sub-phases. They were merged into **one** sub-phase, 4a, together
with database timeouts and the pagination inventory, and the headers/CORS/TrustedHost work that
had no number of its own became **4b**. The reason is that the three merged items are one
subject - *what may one request, and the set of requests in flight at one instant, cost this
process* - and they share one `Settings` block and one error module, so splitting them would have
split hunks rather than logical changes. The original 4a and 4b DoD items are all below, none
dropped; what follows the renumbering is recorded rather than quietly reorganised, because the
old numbers appear in the 2c-2 and 3b reports and in `docs/THREAT_MODEL.md`.

### 4a — Resource-consumption controls ✅ Done (2026-12-08)

**Deliverable:** `app/core/body_limit.py`, a bounded semaphore in `app/core/security.py`,
`statement_timeout`/`lock_timeout` on the runtime engine, two 503 handlers in
`app/core/errors.py`, five new `Settings` values, and a pagination inventory test. Closes the
T4.2 gap 3b named and the concurrency gap the 2c-2 report named.

**The gaps this closes.** The rate limiter bounds requests **per key per window**. It does not
bound the cost of *one* request, and it cannot see ten permitted logins arriving in the same
millisecond from ten different source addresses as one event - which it is, because each one
really allocates `ARGON2_MEMORY_KIB`: ~190 MiB at ten, ~950 MiB at fifty, and past the machine's
memory the failure mode is the OOM killer, which takes the whole process. Neither of those is a
rate-limiting problem and no rate limit solves either.

**DoD — the request-body ceiling (was 4b):**
- [x] A ceiling enforced **before the body is buffered**, not after: `MAX_REQUEST_BODY_BYTES`
      (128 KiB default, bounded 1 KiB–10 MiB) in pure ASGI middleware. The body is read **in the
      middleware** and replayed, so the route function and every dependency - token decode,
      database session, user lookup, membership check - **never run**. With a wrapped `receive`
      the refusal lands only after all of that has been paid for; `calls == 0` on a recording
      endpoint is the assertion
- [x] `Content-Length` is not trusted on its own. Two checks: the declared size, refused without
      reading a byte, and the bytes counted as they arrive. Tested on a *generator* body, so
      httpx really sends `Transfer-Encoding: chunked` and the no-header condition is **produced
      rather than simulated**, and on a `Content-Length: 10` followed by 2 KB
- [x] The arithmetic is written down and **re-derived by a test** from `NOTE_CONTENT_MAX_LENGTH`:
      20 000 content characters × up to 6 bytes when `\uXXXX`-escaped + a 200-character title +
      the envelope ≈ 121 000 bytes → 128 KiB. Raising the schema bound is now a red test. What it
      deliberately does not cover: 20 000 *astral* characters escaped as surrogate pairs (12
      bytes each), which gets a 413
- [x] The 413 carries the same `{detail, request_id}` shape and `X-Request-ID` as every other
      error, asserted field by field, and echoes neither the body nor the limit
- [x] The inclusive boundary tested **at** the limit on both paths, not near it: an off-by-one
      would 413 the largest legitimate note, the one body the number was sized for
- [x] **Starlette 1.10's `RequestBodyLimitMiddleware` / FastAPI 0.165's `max_body_size=` were
      tried first and rejected on measured behaviour**, recorded in the module docstring rather
      than as a preference: for an oversized `Content-Length`,
      `RequestBodyLimitResponder.send_with_limit` discards the application's response and
      substitutes a plain-text 413 with no `request_id` and no `X-Request-ID`. Defensible for a
      framework; not compatible with "every error has the same shape"
- [x] A decision, recorded with its reasoning, on whether the per-IP limit moves into middleware
      so 422s are counted: **no** — accepted risk **R12**, with the three reasons and the revisit
      condition in `docs/THREAT_MODEL.md`. The short version: the body is now size-bounded so the
      unmetered path costs one bounded parse, moving the check would cost the visible call-site
      ordering that protects the *expensive* path, and counting malformed bodies against the
      shared per-IP login bucket would let junk requests lock an office out of signing in
- [x] Noted in the README that production should enforce the same bound at the reverse proxy

**DoD — the concurrent-hashing cap (was 4a):**
- [x] A cap on **concurrent in-flight password hashes**, applied in one place - the module the
      hasher lives in - configurable with a validated bound
      (`MAX_CONCURRENT_PASSWORD_HASHES`, 1–256)
- [x] Requests beyond the cap **wait**, up to `PASSWORD_HASH_WAIT_TIMEOUT_MS` (250 ms ≈ 10
      verify-times), and are then refused. **Never an unbounded queue:** two bounds, the timeout
      and the ASGI threadpool, since a request can only be waiting if it already occupies one of
      its threads
- [x] The refusal status decided deliberately: **503, not 429**. 429 says the *caller* sent too
      many, which is false here and tells an honest client to back off while somebody else
      saturates the hasher; 503 says the *server* has no capacity, which is exactly true. They
      are also the two signals an operator must tell apart in an incident - "this caller is
      throttled" versus "the server is busy" - and one status for both would blur them. The
      residual (a 503 *is* distinguishable from a 429) is accepted risk **R13**
- [x] **The interaction with the login timing equaliser analysed before it was built, and the
      analysis changed the design.** A naive cap on the real verify only would mean that under
      saturation an unknown address answers fast with a 401 while a real one waits and 503s - the
      account-existence oracle rebuilt out of the mitigation for an account-existence oracle, and
      sharper than the original, because the signal is hundreds of milliseconds and the attacker
      can create the condition themselves. So the slot is taken **inside `hash_password` and
      `verify_password`**: the dummy verify is capped by construction, not by a caller
      remembering, and a route added in Phase 7 inherits the cap without knowing it exists
- [x] The cap derived from `ARGON2_MEMORY_KIB` and an explicit budget, arithmetic written down:
      8 × 19 456 KiB = **152 MiB** worst case. A test asserts the **product**, because the cap
      alone bounds nothing — raising the memory cost without lowering the cap is how a "stronger"
      parameter becomes a self-inflicted denial of service
- [x] The cap proved under real threads, synchronised on a `Barrier`/`Event` with **no sleeps**:
      `peak_in_flight == N`, the N+1th refused, a waiter *served* rather than refused, a slot
      released even when the hasher raises, and a reconfiguration that does not strand an
      in-flight hash
- [x] A queued request is indistinguishable from a non-queued one *by its response*: both the
      unknown-email and the known-email path take the slot, and
      `test_the_unknown_email_path_is_capped_too` spies the dummy verify, so it fails if that
      placement is ever lost
- [x] The rate-limit check still runs **before** the semaphore, asserted on the **spy** rather
      than on the status code: a 429 could be produced by a route that acquired a slot, hashed,
      and then noticed the limit

**DoD — database timeouts:**
- [x] `statement_timeout` (5 s) and `lock_timeout` (2 s) on the runtime role's connections, with
      the mechanism chosen explicitly: **connect options on the engine**, not `ALTER ROLE`. The
      reasoning is D10's about table grants - a setting living only inside the database is
      invisible in review and absent from a fresh volume - and the cost is named rather than
      hidden: a connection made as `apiguard_app` by anything that is not this engine has no
      timeout. Recorded as hardening **H4**, not scheduled
- [x] `lock_timeout` configured **below** `statement_timeout`, which is the control and not a
      coincidence: reversed, a request blocked on 3c-1's `SELECT ... FOR UPDATE` would hit the
      statement limit first and be logged as a slow query. Asserted by contending a
      really-committed row and requiring **55P03 and not 57014**
- [x] The values read back **from PostgreSQL** (`SHOW statement_timeout`), for the tiny test
      values *and* the shipped 5 s / 2 s. A test reading `connect_args` would prove we built a
      string, not that libpq sent it or the backend accepted it
- [x] A timed-out statement or lock wait → a clean **503**, never a raw 500 and never a leaked
      SQL message. Matched on **SQLSTATE** rather than on a psycopg class, because the code is
      part of the PostgreSQL protocol while the class belongs to a pin we will one day bump. The
      body is asserted to contain none of `select`, `users`, `statement`, `timeout`, `psycopg`,
      `sqlstate`, `57014`
- [x] Any **other** `DBAPIError` is still a 500 with its traceback logged. A handler generous
      enough to 503 everything would hide a missing migration, a real bug and an outage behind a
      status that invites the client to retry forever

**DoD — the pagination inventory:**
- [x] Every list endpoint's `limit` has a declared maximum ≤ 50, enumerated from `app.openapi()`
      with **two nets** (returns a collection, or declares a `limit`), so a new endpoint has to
      evade both to go uncapped. Each cap asserted against its own service's `MAX_LIMIT` rather
      than a literal 50, and the set of endpoints asserted as an **equality** so a route
      disappearing is also a failure

**DoD — non-vacuity, as tests rather than as a probe somebody ran once:**
- [x] Remove the middleware → the 413 tests fail (`test_the_control_is_not_vacuous` sends the
      same two bodies to an app with no middleware and asserts they are **served**)
- [x] A cap larger than the load refuses nothing (`test_the_cap_is_not_vacuous`,
      `test_the_503_is_not_vacuous`), so the refusals are caused by the cap being reached and not
      by concurrency as such
- [x] A connection without the connect options reports `0` for both settings - which in
      PostgreSQL means **no limit** - so no test here is passing because of a cluster-wide setting
- [x] With `lock_timeout` absent the waiter is cancelled as a slow **statement** (57014) instead,
      with `statement_timeout` as the test-level guard that stops the probe hanging CI
- [x] The inventory's checker, pointed at three deliberately broken endpoints (no maximum, a
      maximum above the ceiling, no `limit` at all), reports all three
- [x] `ruff check .` clean, `alembic check` clean (no migration in this phase), the full suite
      green. Real output in the Phase 4a report and in `docs/DEVELOPMENT_LOG.md`

**Accepted and recorded, not closed:**
- [ ] **R12** — a malformed body is still not counted by the limiter. Decided keep, with the
      reasoning and the revisit condition written down
- [ ] **R13** — the hashing cap is global, so sustained saturation can 503 an honest login. The
      trade is deliberate: unbounded *memory* becomes bounded *availability*, which is the better
      failure mode, and it is not a closed gap
- [ ] **H4** — the database timeouts cover one engine, not the role
- [ ] **A reverse-proxy body limit is a deployment requirement**, stated in the README. Nothing
      in this repository can enforce it
- [x] **No per-route streaming exemption** - the report's open question, answered by the owner on
      2026-12-08 as decision **D16**: no endpoint streams a body, and an exemption mechanism with
      no user is attack surface. Recorded in the README's limitations and in
      `docs/THREAT_MODEL.md` T4.2; revisit only with a real streaming endpoint

### 4b — HTTP hardening and the operator deactivation script ✅ Done (2026-12-09)

**Deliverable:** `app/core/headers.py` (a frozen `SecurityHeaderPolicy` plus pure-ASGI
middleware), `app/core/host_check.py`, the CORS block in `app/main.py` reviewed rather than
assumed, `app/scripts/user_status.py`, migration `0013`, four new `Settings` values with three
validators, and four test modules.

**Three of the four controls are properties of every *response*, not of any route.** That is the
shape of the whole sub-phase and it is why the headline evidence is an inventory over response
**types** and not over endpoints: a header applied by middleware is a claim about the
middleware's *reach*, and what differs between responses is the producer, not the path.

**DoD — security response headers:**
- [x] Headers on **every** response, each justified for an **API** rather than copied from a
      web-app checklist. Five sent: `X-Content-Type-Options: nosniff`, `Referrer-Policy:
      no-referrer`, a `default-src 'none'` CSP with `frame-ancestors`/`base-uri`/`form-action`
      explicitly at `'none'` (none of the three falls back to `default-src`), `Cache-Control:
      no-store`, and `Strict-Transport-Security` only when configured. `Server` stripped
- [x] **Four headers deliberately not sent, with a reason each in the module** rather than a
      silence: `X-Frame-Options` (superseded by `frame-ancestors`, which the CSP sets),
      `X-XSS-Protection` (removed from browsers, and the value that is not `0` reintroduced
      vulnerabilities), `Permissions-Policy` and COOP/COEP (this API serves no documents and has
      no cross-origin isolation surface). The DoD asked for the cargo-cult question to be
      answered, and the answer is a list of absences, not a longer list of headers
- [x] **The 500 bypassed every middleware, and it was found by probing rather than by reading.**
      Starlette builds the stack as `ServerErrorMiddleware` → user middleware →
      `ExceptionMiddleware` → router, and a handler registered for `Exception` is installed on
      the **outermost** of those, so a raising route produced a response the header middleware
      never saw: present on the 200 and the 404, absent on the 500. One `SecurityHeaderPolicy`
      object now serves both call sites, with `test_headers_for_is_the_single_source_both_call_sites_use`
      and `test_the_policy_is_frozen` to stop them drifting apart again
- [x] The inventory is over **nine response types from four distinct producers** (a route return,
      an `HTTPException`, Starlette's own 404/405, and the 500 handler), parametrised in
      `tests/unit/test_security_headers.py::test_every_response_type_carries_the_headers`
- [x] Four of the nine re-asserted over **real HTTP against the real routes** in
      `tests/integration/test_security_headers_over_http.py`: a genuine 409 from a duplicate
      registration, a genuine 429 from the limiter (with `Retry-After` still intact), a genuine
      401 and 404 from the tenant routes, and a genuine 413 from 4a's body ceiling
- [x] `Cache-Control: no-store` on every response rather than the authenticated ones, and the
      predicate it replaces shown to be **already wrong twice** - `POST /auth/login` carries no
      `Authorization` header and returns two tokens, `POST /auth/register` carries none and
      returns an email address. The exemption list would be empty, so there is none: **decision
      D16**, an exemption mechanism with no user is attack surface. The deployment consequence is
      in the README rather than implied - this API cannot be put behind a cache for performance
- [x] **The relaxed `/docs` CSP is absent in production, not merely unreachable.** The wider
      policy is *built* only when `ENVIRONMENT != production`;
      `test_the_relaxed_policy_does_not_exist_in_production` asserts the object is `None`, not
      that the path is a 404. Absent and unreachable fail differently: an unreachable branch
      becomes reachable the day somebody changes a path comparison.
      `test_the_docs_policy_names_every_origin_the_docs_html_loads_from` parses FastAPI's own
      HTML, so a future FastAPI that changes CDN is a red test rather than a blank page
- [x] **HSTS is opt-in, and the reason is not caution.** The application cannot tell whether it
      is served over TLS - behind a terminating proxy it sees plain HTTP, and `X-Forwarded-Proto`
      is a claim by whoever sent it, the same reason `X-Forwarded-For` is ignored without
      `TRUSTED_PROXIES` - so "send it when the request is secure" would key a control on
      attacker-controlled input. `0` sends **no header** rather than `max-age=0`, a non-zero value
      below one day refuses to start (a short max-age is protection the browser forgets),
      `includeSubDomains` is separately opt-in, and `preload` is **never generated at any
      setting**: the preload list is a one-way door whose removal takes months and depends on
      browser vendors shipping a new list. Accepted risk **R14**
- [x] Non-vacuity asserted **twice**, once per call site:
      `test_removing_the_middleware_removes_the_headers` and
      `test_removing_the_policy_removes_the_headers_from_the_500`. Without them every assertion
      above would still pass if the headers came from somewhere else entirely

**DoD — CORS reviewed rather than assumed:**
- [x] `allow_credentials` is a **literal `False`**, not an omission, so the day somebody needs
      cookies the diff says so. The reasoning is recorded: the same-origin policy stops another
      origin from **reading** a response, never from **sending** the request, so what stops a
      hostile page *acting* is that it holds no credential to attach - which is exactly what this
      setting preserves. This API has no cookie, so allowing credentials would buy nothing and
      cost that
- [x] No wildcard anywhere: methods enumerated (`GET`, `POST`, `PATCH`, `DELETE` - no `PUT`,
      because no route takes one), headers enumerated, and `expose_headers` naming only
      `X-Request-ID` and `Retry-After`, the two a browser client has a reason to read
- [x] The middleware is **not installed at all** when no origin is configured, which is the
      shipped default - so the default state is "no CORS", not "CORS with an empty list"
- [x] Production refuses `"*"` and refuses an `http://` origin (a cleartext origin cannot be a
      trusted one). **Every** environment refuses an entry that is not a bare origin, because a
      trailing slash silently matches nothing: it **fails safe, which is what makes it
      dangerous** - the operator believes the client is allow-listed and the browser disagrees
- [x] **The honest limit measured and pinned instead of asserted away:** a *refused* preflight
      still carries `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers`. Starlette
      omits `Allow-Origin`, which is what makes the browser refuse, so this is **disclosure and
      not access** - no response body becomes readable, and the same two facts are obtainable by
      sending the requests directly. Recorded in the threat model under T8.3 and held by a test,
      so a future Starlette that changes it is a visible change

**DoD — the Host allow-list:**
- [x] **The attack class named before the middleware was written**, which is what the DoD asked
      for. Password-reset poisoning **does not apply**: this API builds no absolute URL, sends no
      email, and returns no `Location` header anywhere in the codebase. What is real is three
      things - **cache poisoning** (a shared cache keys on the path and on whatever `Vary` names,
      not on `Host`, so a response served for a foreign host can be returned to other clients -
      the independent half of `no-store`), **routing confusion** (`Host` is how a proxy picks a
      backend, so answering one this deployment does not serve makes this process the default
      backend for any name that resolves to it), and **reflection** (`Host` is the one request
      field that names *us*, and it lands in log lines, metric labels and any future webhook
      URL). Threat **T8.7**. *The honest statement: this control closes no hole the API has
      today; it stops a future feature opening one, for one header comparison per request*
- [x] Written as `app/core/host_check.py` rather than configured as Starlette's
      `TrustedHostMiddleware`, and the four measured differences are the reason, not preference:
      the refusal is **this API's own `{detail, request_id}` envelope** with `X-Request-ID` rather
      than plain text, it **carries the security headers**, it **issues no redirect** (Starlette
      307s a bare host to the `www` form, which would make an unrecognised `Host` a *reflected
      redirect*), and **wildcard patterns are refused in every environment** - a wildcard makes a
      subdomain nobody remembers creating, including a dangling DNS record pointing at a provider
      somebody else can claim, a valid `Host` here
- [x] The refusal **names no host this deployment serves**, does **not write the rejected value
      to the log** (it is attacker-controlled and would land in a log line), and happens **before
      the body is read**. Two `Host` headers are refused rather than resolved
- [x] Production refuses `"*"` **and** an empty list, because they are the same mistake -
      deploying without setting the variable - failing in opposite directions
- [x] The shipped default `["*"]` switches the check **off**, recorded as accepted risk **R14**
      rather than hidden: no fixed default can be right, because the correct list is a fact about
      a deployment's DNS, and *a default that breaks local development is a control a developer
      deletes rather than configures*. `test_the_suite_itself_runs_with_the_check_enabled` is the
      non-vacuity guard - without it the shipped default would make all twenty tests pass against
      no control at all

**DoD — deactivation as an operator act (decision D13):**
- [x] `python -m app.scripts.user_status deactivate|reactivate --email <address>` - the same
      shape as `platform_admin.py`: the schema owner's credential (`MIGRATION_DATABASE_URL`,
      refused by name when absent), a **retyped confirmation** of the address, `--yes` to skip it,
      and an audit event with a `NULL` actor. *Named `user_status` rather than `deactivate_user`,
      because the script also reactivates and a name that describes one direction of a two-way
      switch is a name somebody will trust and be wrong about*
- [x] **The runtime role's column-level `UPDATE (is_active)` on `users` is gone** - migration
      `0013`, which also widens the audit-event CHECK to seventeen types. The full set of writes
      the runtime role may make to that table is now `INSERT (id, email, password_hash)` and
      `UPDATE (password_hash, updated_at)`, **with no exception beside them**
- [x] The revoke is a **tested control, not a migration nobody checked**:
      `test_the_runtime_role_cannot_switch_an_account_off` asserts `permission denied` as the
      application's own role. The two columns deciding whether an account may act at all,
      `is_active` and `is_platform_admin`, are now both outside the application's reach
- [x] What the revoke buys stated in **both** directions, the second being the one that is easy to
      miss: a compromised process can no longer **reactivate** an account an operator switched off
      (deactivation is the containment step, so a credential that can undo it makes containment
      only as strong as the web process - the thing that was compromised), and it can no longer
      **deactivate every account** with one `WHERE`-less statement, a denial of service needing no
      volume at all that the application writes no audit event for, because it was never supposed
      to make the write
- [x] **Deactivation revokes every live refresh-token family, and the test says why that is not
      redundant.** `is_active = false` already refuses every request, since the flag is read from
      the database on each one; the revocation is what makes **reactivation** safe, because
      surviving families would mean switching the account back on - what an operator does after a
      password reset - silently restores every session that existed at the moment of
      deactivation, *including the attacker's*, with nothing saying so.
      `test_deactivation_revokes_every_live_session` (three families) and
      `test_reactivation_does_not_bring_the_old_sessions_back` are the pair. Access tokens are
      covered by the same act, because each carries its family's `fid` (2c-3)
- [x] Reactivation revokes nothing and records `revoked_session_count: 0`, asserted as a
      **present** key rather than an absent one: the zero is the trail stating that nothing was
      revived
- [x] The flag, the revocation and the audit event are **one transaction** -
      `test_the_flag_and_the_revocation_and_the_event_are_one_transaction`. The three fail in
      different directions: the flag without the revocation is the bug above, the revocation
      without the flag logs everybody out of an account that can log straight back in, and either
      without the event is a security-relevant act with no record of it
- [x] A no-op (deactivating an already-inactive account) succeeds and **writes nothing**, so the
      append-only table cannot be inflated by re-running the command
- [x] The output carries no secret and no connection string, and the command refuses to do its job
      when handed the application role's credential
- [x] **The six test arrangements moved, and the rule was followed rather than bent.** The six
      that flipped `is_active` through the application's own connection are now `writes_committed`
      tests in `tests/integration/test_deactivated_subject.py`, where the **arrangement** commits
      through the owner's engine and the **request under test** runs as `apiguard_app`:
      *escalate the setup step, not the test*. The `db_owner` marker was the wrong tool, because
      it swaps the whole connection and would have moved the request under test to the owner too.
      Two of the six are this project's headline API2 evidence -
      `test_the_three_login_failure_responses_are_byte_identical` and
      `test_every_refresh_failure_returns_a_byte_identical_body` (**D6**) - and until this phase
      they were the only tests of their kind never exercising the runtime role's grants

**DoD — the three items carried from the original Phase 4 scope:**
- [x] Each control has at least one test that fails if the control is removed: headers (two
      non-vacuity tests, one per call site), CORS (the middleware absent when no origin is
      configured), the Host list (the suite runs with the check enabled), and the revoke
      (`permission denied` as the runtime role)
- [x] A forced 500 shows **no traceback in the response body** -
      `test_the_500_body_still_carries_no_traceback`, which is the same forced exception that
      exposed the middleware-bypass above, so one probe closed a Phase 1 claim and opened a
      Phase 4b bug
- [x] Login test logs contain no password or token substrings - re-asserted in 4b on the Host
      refusal too (`test_the_rejected_host_is_not_written_to_the_log`), because the rejected
      value is attacker-controlled

**What 4b deliberately did not build:**
- **No `Permissions-Policy`, COOP or COEP**, and no `X-Frame-Options`/`X-XSS-Protection`. A header
  sent because a scanner asks for it is cargo cult; the scanner's opinion is not a threat model.
- **No HSTS by default, and no `preload` at any setting.** R14, above.
- **No per-route exemption from `no-store`**, and none from the body ceiling either (**D16**).
- **No `X-Forwarded-Proto` handling.** It is a claim by whoever sent it. `TRUSTED_PROXIES` stays
  empty by default and `X-Forwarded-For` stays ignored without an allow-list.
- **No tenant-visible deactivation**, no self-service deactivation and no `is_active` in any
  response schema. The flag is an operator's, and its subject learns about it by being logged out.
- **No `NOLOGIN` owner role** - that is **D11**, recorded and not scheduled, and it is the
  unfinished business this phase's revoke does *not* address: a compromised **owner** credential
  can still write `is_active`.
- **No deployment checklist verified from outside.** HSTS, the host list and the reverse proxy's
  own body limit are one piece of work with one owner, and the artifact that could check them is a
  Phase 6 CLI check, not a unit test. R14's revisit condition.

### Carried over from the original Phase 4 scope ✅ all closed

**DoD:**
- [x] Request size limits ✅ 4a
- [x] Security headers ✅ 4b
- [x] Each control has at least one test that fails if the control is removed ✅ 4a and 4b, and
      in 4b the non-vacuity guard is asserted **once per call site** rather than once per control,
      because the headers have two producers
- [x] Forced 500 shows no traceback in the response body ✅ 4b. The same forced exception is what
      exposed the middleware bypass, so one probe confirmed a Phase 1 claim and opened a 4b bug
- [x] Login test logs contain no password or token substrings ✅ 4b, extended to the Host refusal,
      whose rejected value is attacker-controlled

### Phase 4 — complete (2026-12-10)

**The evidence, pasted rather than summarised, and taken from the commit that was actually
merged.** Both databases confirmed at `0013 (head)` as `apiguard_owner` first, because a suite run
against a stale schema fails in ways that look like code faults:

```
.venv\Scripts\alembic.exe current               ->  0013 (head)
.venv\Scripts\alembic.exe -x db=test current    ->  0013 (head)
.venv\Scripts\alembic.exe check                 ->  No new upgrade operations detected.
.venv\Scripts\ruff.exe check .                  ->  All checks passed!

.venv\Scripts\python.exe -m pytest -v --durations=25
1177 passed in 452.71s (0:07:32)
[exited with code 0]
```

No failures, no errors, no skips, no `xfail`. **1177** tests, against **1032** at the end of 4a.

**Why this block was rewritten once, said rather than smoothed over.** Its first version recorded
a run on `b15b710` (`388.29s`), and CI then failed that exact commit twice over: a Phase 4a test
was passing on timing and the runner was fast enough to break it, and the secrets job flagged the
log entry that *quotes* a gitleaks false positive. Both are fixed (`43d897f`, `d79dd0b`) and both
are written up in DEVELOPMENT_LOG 2026-12-09; the numbers above come from the re-run on the fixed
tree. The earlier figure was a real run of a tree that did not pass CI, which is exactly the
distinction this phase-is-done rule exists to make: **a green local suite is not the gate. The
gate is CI on the commit that merges.**

**What Phase 4 did not do, stated so the phase is not read as more than it is.** It bounded what
one request may cost this process (4a) and it fixed the shape of every response (4b). It did not
test the controls adversarially - that is Phase 5, and until then the honest claim about all of
them is the project's standing one: *the specific checks we ran did not find the specific issues
they look for*. Three of 4b's controls are also only as strong as a deployment's configuration
(**R14**), and nothing in this repository can observe that configuration.

## Phase 5 — Security test suite ✅ Done (2026-12-10), at a deliberately narrowed scope

**Owner's decision, 2026-12-10: Phase 5 is MINIMAL — speed over breadth.** The original scope
(`tests/security/` reorganised by API Top 10 ID, mutation testing, a single command against the
lab) was cut to three deliverables, because the remaining value in this project is in Phases 6–8
and a reorganisation of 1200 passing tests by directory moves files without testing anything new.
What was *dropped* is recorded below with its reason, not quietly removed.

**Deliverable, as shipped:** the secret-leak guard (`tests/secret_leak_guard.py`),
`docs/TESTING_METHODOLOGY.md`, one new route-inventory non-vacuity test, and a mechanical check
that the evidence table cites tests that exist.

**DoD — what holds, and the one item that does not:**
- [x] **Secret-leak guard: pytest fails if any live secret value appears in captured output.**
      Closes the detection gap behind the Phase 1 password leak, which was found by a human
      reading a terminal and by no automated check. It scans every test phase's captured
      stdout/stderr/log sections **and** its failure report for the current value of
      `SECRET_KEY`, every database password and every database URL, taking the union of `.env`
      and the process environment (CI has no `.env` at all). It reports the secret's **name**,
      never its value, and it **suppresses the output it found the value in** — including the
      test's own failure report, which costs a real traceback and is meant to.
      Non-vacuity is a test rather than a probe: three cases drive a real pytest subprocess over
      a generated test that prints a throwaway secret and assert the run **fails**, that the name
      appears and that the value does not. 24 tests, and `watching 12 value(s)` on every run so a
      vacuous guard is visible rather than inferred.
- [x] **Inventory test fails when an undocumented route is added.** It did for the admin surface
      (`test_the_inventory_fails_for_an_unguarded_admin_route`, Phase 3c-2) and it did **not** for
      the general route inventory, which had three guards against vacuity and none that performed
      the actual mistake. `test_workspaces.py::test_the_inventory_reports_a_route_that_ships_without_authentication`
      now adds an unauthenticated route to a throwaway application and asserts the inventory
      reports exactly it — running the *same* probe the real test asserts is empty, not a copy.
- [ ] **Every in-scope row in `OWASP_MAPPING.md` links to at least one passing test.** **Not met,
      and the number is the point.** Measured on 2026-12-10: **122** rows marked ✅, of which
      **53** name at least one test function and **69** describe their evidence in prose instead
      (`"6 parametrised mass-assignment tests"`, `"27 tests"`, a module, a mechanism). Rewriting
      sixty-nine rows is a larger job than this narrowed phase, so the item stays **unticked**
      with its measurement rather than being reworded into something it does satisfy.
      (The first count said 52/70. It was taken with a script that read only the third cell of
      each row, and two rows carry a `|` inside their evidence text, so part of the evidence was
      being dropped. The corrected script joins every cell after the status. Recorded because a
      number in a definition of done is only worth as much as the thing that produced it.)
      What *was* closed is the narrower and fully-true half, and it caught a real bug while being
      written: `tests/unit/test_owasp_mapping_doc.py` asserts **every test name the document
      cites is a test that exists**, and the first run found a row citing
      `test_the_three_failure_responses_are_byte_identical`, which had not existed since Phase 4b
      (moved and renamed). Nothing had gone red, because a document is not executed — and a stale
      citation is worse than a missing one, because a row naming a test that does not exist
      *reads as proof*.
- [ ] **Suite runs with a single command against the lab.** **Not done, and deferred to Phase
      6b**, where the lab actually comes into existence. `pytest -v` is the single command against
      the real database today; the lab-targeted form belongs with the lab.
- [ ] **Mutation testing — deferred to post-MVP (owner's decision, 2026-12-10).** Not dropped:
      the gap is real, and it is the one named in the Phase 2b and 2c-1 entries. Most non-vacuity
      evidence in this repository is a hand-run probe recorded in the log — the right check by the
      wrong mechanism, because it ran on one afternoon and nothing re-runs it.
      **Scope if and when it happens, four modules rather than the repository:**
      `app/core/security.py` (the hashing and token-verification primitives, where a passing
      suite is most likely to be lying), `app/services/token_service.py` (the conditional `UPDATE`
      that makes rotation atomic, and reuse detection), `app/core/permissions.py` (the matrices —
      a mutated cell is exactly the bug a matrix exists to prevent), and
      `app/services/note_service.py` (`visible_notes_statement`, the one predicate standing
      between tenants). Scoped deliberately: mutation testing is slow, this suite pays real Argon2
      cost (**D3**), and **a run nobody waits for is a run nobody does.**
- [ ] **`tests/security/` organised by API Top 10 ID — dropped, not deferred.** The suite is
      organised by *subject* (`test_notes.py` is the API1 suite, `test_rate_limit.py` the API4
      one), and `OWASP_MAPPING.md` is the index from Top 10 ID to evidence. A second organisation
      by the same taxonomy would be a directory rename that tests nothing and a second place for
      the mapping to disagree with itself.
- [x] **`pip-audit` in the test workflow** — already done in Phase 2d, as its own CI job, on
      every push, every PR **and weekly**, against both locks from an isolated environment. The
      schedule is the part that matters: an advisory is published without a commit of ours.

### Phase 5 — the evidence

```
.venv\Scripts\ruff.exe check .                  ->  All checks passed!

.venv\Scripts\python.exe -m pytest tests/unit/test_secret_leak_guard.py -q
24 passed in 5.42s

.venv\Scripts\python.exe -m pytest -q
1201 passed in 434.90s (0:07:14)        [exit 0; "SECRET LEAK" appears 0 times]
secret-leak guard: watching 12 value(s) under 12 name(s)
```

The real output of a guarded run that *does* leak, with a throwaway value:

```
FAILED <tmp>/test_leaky.py::test_a_careless_test_prints_the_signing_key
SECRET LEAK - the value of SECRET_KEY appears in the Captured stdout call of this test's call
---------------------------- Captured stdout call -----------------------------
[suppressed by the secret-leak guard: this text contained the value of SECRET_KEY. ...]
1 failed in 0.08s
```

**A bug in the guard's own first version, recorded because it was a near-miss.** It hooked
`pytest_runtest_logreport`, which fires when a report is *published* — too late to change what
the terminal had already counted. The run printed `SECRET LEAKS` above a cheerful `1 passed`, and
its own test went green anyway, because the non-zero exit came from the `pytest_sessionfinish`
safety net: **the belt passed while the braces did nothing.** It is now a
`pytest_runtest_makereport` wrapper, where the report is built. This is the argument for the
measured, per-mechanism non-vacuity counts the methodology document insists on — "the run failed"
was true and was not enough.

**What Phase 5 did not do.** It did not test any control adversarially; nothing in this phase
attacks the API. That is Phase 6, and until then the standing claim applies to every control in
the project: *the specific checks we ran did not find the specific issues they look for.*

## Phase 6 — API Guard CLI ✅ Done (6a, 6b, 6c)

Split into three sub-phases, and the split is the risk decision: **6a is the safety core and
ships no checks at all.** A tool that can find something before it can be stopped from pointing
somewhere is a tool whose first version is the dangerous one.

~~**Open decision:** Choose the HTTP client for the API Guard CLI (httpx vs httpx2).~~
**CLOSED 2026-12-11 as decision D17 — and the framing was wrong.** `httpx` is not installed in
this project at all: nothing requires it outside extras we do not install (`dnspython[doh]`,
`starlette[full]`, `fastapi[standard]`). So the choice was never httpx-or-httpx2, it was **one
HTTP stack or two**. httpx2 became a runtime dependency; it added three packages to the runtime
set and **zero** to `requirements.lock`, which already carried all three. Full reasoning,
including why the standard library was rejected (`urllib.request` follows redirects by *default*),
in `CLAUDE.md` D17 and `docs/DEVELOPMENT_LOG.md` 2026-12-11.

### Phase 6a — The safety core and the CLI skeleton ✅ Done (2026-12-11)

**Deliverable, as shipped:** `api_guard/target_scope.py` (the scope control),
`api_guard/http_client.py` (the only way the package opens a socket, and the only place the
budget is enforced), `api_guard/cli.py` (four subcommands, `argparse` only), the `api-guard`
console script, `lab/scope.example.toml`, and 159 tests across the three modules.

**DoD:**
- [x] **Hard target allow-list**, with tests proving it: every address a name resolves to must be
      loopback, not merely one of them; `localhost` is resolved rather than trusted; userinfo,
      non-http(s) schemes, paths, queries, CIDR ranges, wildcards and lists are each refused by
      shape with a message naming the actual problem
- [x] **A request budget and a rate cap enforced inside the client**, so a check cannot exceed
      them — 300 requests per run, 5/second, 5s per request, with low hard ceilings on the flags
      because the flags exist to make a run *smaller*
- [x] **Redirects are never followed**, and the client refuses an absolute URL as a path
- [x] **A scope file that authorises a target without exempting one**: `base_url`,
      `authorized_by`, `purpose` and `expires` all required, an expired entry refused, and the
      loopback rule still applied to every entry
- [x] One profile, with no flag that turns the loopback rule off
- [x] Report header carries the tool version, target, authorising scope entry, timestamps and the
      request count against the budget, plus one paragraph saying what the report is **not** —
      with no flag to suppress it, and a test asserting no report can claim the system is secure
- [x] Exit codes distinguish "refused by the scope control" and "the target did not answer" from
      "a Confirmed finding"
- [ ] **No checks, so no findings and no evidence requirement yet.** The two DoD items about
      findings carrying evidence belong to 6b and are left unticked rather than reworded.

**The DoD was narrowed, not met as written (decision D18).** The original line said the allow-list
refuses any host other than ``localhost``/``127.0.0.1``/``::1``/**the lab's Docker service
names**. Docker service names are **not** in the allow-list and cannot usefully be: a compose
service name resolves only *inside* the compose network, and this tool runs on the host, where
the lab is reached at `127.0.0.1:<published port>`. A name in the list that resolves nowhere would
be a line nobody could test.

**What 6a deliberately did not build:** any check. `api-guard test-local` sends exactly one
request — a reachability probe against `/api/v1/health` — and the ten planned checks appear in
its own output under **Not tested**, by name, because a report whose "not tested" section is empty
reads as a report in which everything was tested.

### Phase 6b — The checks, and the deliberately vulnerable lab ✅ Done

**Deliverable:** module A `openapi_inspector.py` (offline, with a committed `openapi.json`
snapshot and a CI currency check), module B `authorization_checks.py` (BOLA and BFLA replay with
~~two supplied test accounts~~ **accounts the tool seeds itself** — see the narrowing below —
asserting the **side effect** as well as the status), module C `config_checks.py` (headers, CORS
preflight, error disclosure, page caps, the body ceiling, transport), module D dependency checks
wrapping `pip-audit`, and `lab/vulnerable_app/` with exactly three planted bugs, clearly
labelled.

**A narrowing of the deliverable, recorded rather than silently satisfied.** The wording said
"two **supplied** test accounts". The tool seeds its own instead, through the public registration
endpoint: supplied accounts would mean credentials in a config file or on a command line, which
is a secret-handling problem this project does not need, and it would make the tool unusable
against a fresh lab until somebody created users by hand. The cost is named — **the live checks
write to the target** — and is stated before the first write, in the report header, and in
`README.md`. See D20.

**The lab was built twice, and the second one is what shipped (owner's call, 2026-12-11).** The
first `lab/vulnerable_app/` was the reference API with three controls replaced, which made it
depend on `Settings`, which reads `.env` — so the run command this repository documented pointed a
knowingly vulnerable application at the **development** database. The owner rejected the obvious
repair (one more line in the command) on the grounds that **an instruction is a control whose
enforcement is somebody remembering it**, and required the fix by construction: the lab now
imports nothing from `app`, has no database, no `Settings` and no `.env`, refuses any request
whose peer is not loopback, and is held to all of that by tests including an AST check over every
file under `lab/`. Decisions D19 (superseded, struck through rather than deleted) and D22.

**DoD:**
- [x] Every finding includes evidence (a real request/response excerpt) and is reproducible. No
  findings without evidence. — `Evidence` has required `what_was_examined`, `excerpt` and
  `how_to_reproduce` fields with no defaults, so a finding cannot be constructed without them.
- [x] Each planted bug is **Confirmed** against the lab and **Passed** against the reference API —
  true positives and no false positives, proved by integration tests rather than argued.
  `tests/integration/test_cli_checks_against_the_lab.py`, parametrised over `PLANTED_BUGS`:
  `13 passed in 2.61s`. The four checks with no planted bug Pass against **both** targets. The lab
  half of that file needs no database at all now, which is why it runs in seconds.
- [x] Report states what was checked and what was **not** checked. Never says "secure".
  Every check reports a status including `Passed`; `Not tested` always carries a reason; the
  zero-finding note is per command and says a clean result is not a clean bill of health.
- [x] The suite runs with a single command against the lab (carried over from the Phase 5 DoD,
  where it was deferred because the lab did not exist):
  `api-guard test-local --target http://127.0.0.1:8001` → 6 findings, exit 1.

**Measured, both directions, over real sockets on the final code** (full output in
`docs/DEVELOPMENT_LOG.md`):

| | reference API `:8000` | the lab `:8001` |
|---|---|---|
| cross-tenant-authorization | Passed | **Confirmed** (LAB-1, both directions) |
| mass-assignment | Passed | **Confirmed** (LAB-2, accepted *and* applied) |
| security-headers | Passed | **Confirmed** (LAB-3, one header × 3 sampled responses) |
| cors-preflight · error-disclosure · page-caps · body-ceiling | Passed | Passed |
| transport · dependencies | Not tested, with reasons | Not tested, with reasons |
| | 22 requests, 0 findings, **exit 0** | 23 requests, 6 findings, **exit 1** |

### Phase 6c — Reporting and the CI self-check ✅ Done

**Deliverable:** `report_generator.py` with one finding model, Markdown and JSON output, the JSON
validated against a committed JSON Schema, redaction with a non-vacuity proof, two sample reports
committed, and a CI job that runs the tool against the lab.

**DoD:**
- [x] **One document model for both commands.** `test-local` and `audit-dependencies` built two
  overlapping dictionaries inline in `cli.py`; there is now one `ResultsDocument` with `run_kind`
  saying which produced it, and the target-only fields **absent** rather than zeroed on a
  dependency audit - a zero request count on a run that never had a target is a true number that
  reads as a false claim.
- [x] **The JSON Schema is committed and asserted current.** `docs/report.schema.json` is
  *generated* from the model, and `tests/unit/test_report_schema.py` compares the committed bytes
  with what the model produces, so editing the model without regenerating is a red test. The same
  arrangement as `docs/openapi.json` and the permission matrix.
  **The honest limit is written into the module and the test:** the tool validates against the
  *model*, and the file is true of the model because a test says so. That is not the same claim as
  a validator reading the file at runtime, and a `jsonschema` dependency was rejected - it would
  add a runtime dependency to a tool whose argument for being safe to own is a small surface, and
  it would make the file a second authority. See **D23**.
- [x] **Redaction over the whole document, with a non-vacuity proof.** `redact_document` walks
  every string at any depth; pattern rules run before literal values, because the leak this
  exists for is the one where nobody knew the value to look for. The proof is parametrised over
  **every string leaf a document can hold** (46 cases, enumerated at import from a real document)
  rather than over the fields a test author would think of. Probed twice: breaking the walker so
  it skips lists turns 24 cases red, and deleting the `authorization header` rule turns exactly
  one red - which it did **not** before this phase, a gap the probe found.
- [x] **The report header carries version, target, scope entry, timestamps, request count against
  the budget, the write record and the redaction state**, plus the limitation paragraph with no
  flag to suppress it. The renderer falls back to the canonical sentence, so no document and no
  caller can produce a report without it.
- [x] **Two sample reports committed**, as real output: `docs/samples/`, the reference API
  (7 Passed, 0 findings, exit 0) and the lab (3 Confirmed, 6 findings, exit 1). Three properties
  keep them honest - each validates against the model, each Markdown file is byte-for-byte what
  the renderer produces from its own JSON (so a hand edit is a red test), and the pair still shows
  the control group Passing against both targets.
- [x] **CI job `api-guard self-check`**, the only job that runs the installed binary over a real
  socket, with `actions/upload-artifact` pinned by commit SHA. **Exit 1 is the pass condition**:
  a green run is one in which the tool found the three planted bugs, and exit 0 would mean it had
  gone blind. It asserts the saved *document* rather than the terminal output, and the scope
  control's refusal of an external target (exit 3) before any target exists.
  **It IS a required status check, from 2026-12-13** - the owner's call, bounded: add it only
  after a green run proved the context name resolves, because a required check whose name never
  arrives blocks every merge and reads as a stuck PR rather than a typo. It resolved green on
  `4b0f755` and `e676cd4` first. Branch protection on `main` now requires **four** checks; D8 is
  amended with the reasoning and the cost. The line this replaces said a red self-check did not
  block a merge, which was true when it was written and is no longer.

## Phase 7 — Security review ✅

**Deliverable:** Supply-chain hardening: add `--hash` pins to `requirements.lock` and install with `pip --require-hashes` (deferred from Phase 1). **`pip-audit` is already in use from Phase 2a** (isolated in `.venv-audit`, pinned in `requirements-audit.lock`), so it is not introduced here; what Phase 7 adds is the hash pinning that makes an audit meaningful against a *tampered* artifact rather than only against a *known-vulnerable version*. pip-audit itself warns about this on every `--no-deps` run. Self-review against the threat model and the selected ASVS chapters. Run the CLI against intentionally weakened lab variants to prove it detects them. Evaluate PostgreSQL Row-Level Security as defence in depth.

**DoD:**
- [x] `requirements.lock` carries hashes, and a clean install with `--require-hashes` succeeds -
      **both** locks: 45 pins / 1036 hashes and 27 pins / 376 hashes. Clean-venv installs exit 0;
      all three CI install sites use the flag and the `test` job passed on Linux, which is the
      case a locally-generated hash set gets wrong. Tamper-proved: both hashes of one pin
      corrupted gives `ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE`,
      exit 1
- [x] ~~`docs/SECURITY_REVIEW.md`~~ lists each control, its evidence, and remaining gaps -
      **delivered as TWO documents under different names, which is a change worth stating rather
      than silently satisfying.** `docs/ASVS_REVIEW.md` is the per-requirement review (110
      requirements of ASVS 5.0: 63 Met, 10 Partial, 9 Not met, 26 N/A, 2 Deployment) and
      `docs/FINDINGS.md` is the gathered gap list (F1-F11, R1-R17, the hardening items, and what
      nobody has looked for). Split because they answer different questions and have different
      readers: one is a checklist walked in order, the other is "what is wrong with this?" in one
      page. A single file doing both would bury eleven findings inside a hundred rows of
      compliance table
- [x] CLI detects each planted weakness in the lab (true positives) and flags nothing on the
      hardened app for those checks (no false positives) - re-run on 2026-12-13 at `ee6316f`:
      the lab **3 Confirmed, 4 Passed, 2 Not tested, 6 findings, 23 requests, exit 1**; the
      reference API **7 Passed, 2 Not tested, 0 findings, 22 requests, exit 0**, reproducing the
      committed samples request for request. The four checks with no planted bug pass against
      **both**, which is the control group
- [x] Threat model updated with findings - section 8 carries the two Level 1 failures (F1, F3)
      and points at `docs/FINDINGS.md` for the rest
- [x] **PostgreSQL Row-Level Security evaluated** (it is in the deliverable, not the DoD list, so
      it is ticked here explicitly): **not adopted**, with the reason recorded in the threat
      model's section 8 and `docs/FINDINGS.md` §4 - a second authorization authority for the same
      decision, in a different language, is the arrangement this project refuses everywhere else

**One DoD line was NOT met as written and is narrowed rather than reworded.** The deliverable
says "run the CLI against intentionally weakened lab **variants** (plural) to prove it detects
them". There is **one** lab with three planted bugs, not several variants. The pairing it does
support is the one that matters - every planted bug is asserted Confirmed against the lab and
Passed against the reference API, so a lab that stopped resembling the real API would show up as
a control group that no longer passes - but "variants" implied a matrix of weakened builds and
there is not one. Building more variants is post-MVP; what exists is recorded accurately here.

## Phase 8 — Documentation ✅ Done (2026-12-13)

**Deliverable:** Final README (setup, architecture, security design decisions), `docs/ENDPOINTS.md`, `docs/ARCHITECTURE.md`, interview-ready "design decisions" write-up.

**DoD:**
- [x] A new developer can clone the repo, run the lab, and run all tests by following the README
      alone - and the shortest useful path is now its own section, **"Demo in 2 minutes"**, which
      needs **no Docker and no database**: install, prove the scope control refuses an external
      target (exit 3), start the lab, point the checker at it, see `3 Confirmed ... exit 1`. The
      full setup (Docker, three database roles, both migrations) remains below it for the
      reference API. One stale instruction was fixed in passing: step 1 installed **without**
      `--require-hashes`, so the README was telling a new developer to skip the verification CI
      performs
- [x] Each security decision is explained with the threat it addresses and its trade-off -
      **`docs/STUDY_GUIDE.md`**, 28 entries, each naming a `file:function`, the threat, and what
      the control cost. `tests/unit/test_study_guide_doc.py` (33 tests) resolves every reference
      against the tree, so an entry cannot rot into a pointer to renamed code
- [x] Known limitations and residual risks are stated plainly - **`docs/FINDINGS.md`** (Phase 7)
      is the single list: 11 review findings, 17 accepted risks, the recorded-but-unscheduled
      hardening, and a "what nobody has looked for" section. The README's Status section now
      **leads** with the fact that the ASVS review did not pass, and its known-limitations list
      names the two Level 1 failures
- [x] Architecture diagram updated for the CLI and the lab - **three** diagrams rather than one:
      the request path including the ASGI middleware that runs *before* the application is
      entered, the checker and the lab with the scope gate that refuses everything else, and the
      four required CI checks

**Two DoD items from the deliverable were NOT built, and are dropped rather than quietly
reinterpreted.** `docs/ENDPOINTS.md` and `docs/ARCHITECTURE.md` do not exist. The endpoint
inventory is already generated and asserted current in `docs/openapi.json` (with
`tests/unit/test_openapi_snapshot.py` comparing the committed bytes against what the application
renders), and the architecture is in `README.md` and `docs/SECURITY_ARCHITECTURE.md`, whose
permission matrix is generated from the code and checked back against it byte-for-byte. A
hand-written `ENDPOINTS.md` would be a third description of the routes with nothing asserting it,
which is the shape of every stale document this project has had to correct. The "interview-ready
design decisions write-up" **was** built, as `docs/STUDY_GUIDE.md`.

## Phase 9 — Extensions, not scheduled ⚪

Features the owner has looked at, wanted, and deliberately put **after** the MVP. They are listed
as a phase rather than in the hardening section of `docs/THREAT_MODEL.md` because each is a new
*surface* with its own authorization decisions — not a change to an existing control.

### A tenant audit-events endpoint (decision D14, 2026-12-08)

Today a workspace owner cannot read their own tenant's audit trail; only a platform administrator
can, through the cross-tenant `/api/v1/admin/audit-events`. That is a real gap in the product: the
person accountable for a workspace cannot see who was added to it, by whom, or when.

**Why it is not "the admin page with a `workspace_id` predicate added."** It needs its own
decision about which event types and which metadata fields a *workspace* role may see, and the
decision is not obvious in either direction. A `login_failed` row names an account and says why
the login failed — "wrong password" is a fact about a colleague's behaviour, not about the
workspace. A `member_added` row names an email address that may belong to somebody who never
joined. `admin_audit_read` rows record a platform administrator's activity and have no business in
a tenant's view at all. Bolting a predicate onto the cross-tenant page is how that decision gets
made by accident, by whoever is in a hurry.

**It also needs a second permission matrix row** (`audit:read`, workspace-scoped) and a second
answer to the question 3c-2 answered for the platform admin: is the read itself audited? For a
cross-tenant read the answer was yes, because it discloses other people's data to somebody with no
relationship to it. Within a tenant the argument is weaker and the volume is higher (R6).

**Revisit** when the product has a user who has asked for it, which is the condition under which
the event-type question has a real answer rather than a guessed one.
