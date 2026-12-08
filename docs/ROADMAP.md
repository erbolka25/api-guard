# Roadmap — API Guard

Each phase ends with a commit, an updated [DEVELOPMENT_LOG.md](DEVELOPMENT_LOG.md) entry, and the definition of done (DoD) checked off. A phase is not done because the code "works". It is done when the DoD holds.

| Status legend | |
|---|---|
| 🟡 | In progress |
| ⚪ | Not started |
| ✅ | Done |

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

## Phase 3 — Authorization 🟡 (3a, 3b and 3c-1 done; 3c-2 open)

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
  - **3c-2 — the platform-admin endpoint and the promotion script.** ⚪ `/api/v1/admin/*` behind
    `require_platform_admin`, and the local script that sets `is_platform_admin` and writes an
    audit event (decision D2). Also the workspace audit-events endpoint.

**Phase-wide DoD (the original list; 3c-2 is what remains of it):**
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
- [ ] **`/api/v1/admin/*`, the promotion script and the workspace audit-events endpoint** are
      **3c-2**.

## Phase 4 — Security controls ⚪

**Deliverable:** Request size limits, security headers, security-relevant HTTP hardening, and
the two items below, carried forward from the 2c-2 report as the owner's decisions
(2026-12-01). Rate limiting on the auth routes, the generic error handler, log redaction and
append-only audit events have **already landed** (2c-2 and 2c-3); what remains here is listed
explicitly so the phase is not a vague "security controls" bucket.

**4c (least-privilege database roles) is no longer here.** The owner moved it to **Phase 2e**,
before Phase 3, on 2026-12-01 - it is the enforcing half of 2c-3's audit trail, and Phase 3 is
where that trail starts carrying authorization decisions. 4a and 4b are unchanged.

### 4a — Bounded semaphore around Argon2 hashing (API4, T4.3)

**The gap this closes.** The rate limiter bounds requests *per key per window*. It does not
bound **simultaneous** work. Ten permitted logins arriving in the same millisecond from ten
different source addresses are ten separate per-IP buckets, each perfectly happy, and each one
allocates `ARGON2_MEMORY_KIB` for real — ~190 MiB at once with the current parameters, and
~1 GiB at fifty. The limiter cannot see that as one event, because from its point of view it is
not one event. This is the largest remaining hole in T4.3 and it is **not** a rate-limiting
problem.

**DoD:**
- A cap on **concurrent in-flight password verifications**, applied in one place (the same place
  the hasher lives), configurable with a validated bound
- Requests beyond the cap **wait**, up to a ceiling, and then are refused — the refusal status
  is a decision to make deliberately: 503 says "come back", 429 reuses the limiter's shape, and
  the wrong choice tells an attacker how to distinguish "throttled" from "busy"
- The interaction with the **login timing equaliser** is analysed before it is built. Queueing
  changes response time, and the unknown-email path and the real path must still be
  indistinguishable *while queued* — a naive semaphore acquired only on the real path would
  reintroduce the timing oracle D4 exists to close
- The cap is derived from `ARGON2_MEMORY_KIB` and an explicit memory budget, not picked by
  feel, and the arithmetic is written down
- A test proves the cap holds under real threads, and a test proves a queued request still
  cannot be distinguished from a non-queued one by its response

### 4b — Request body size limits and the unlimited 422 path (API4, T4.2)

**The gap this closes.** Two related holes. First, there is no global request-body ceiling: the
per-field `max_length` bounds in the schemas protect the fields that exist, and a 50 MB body
aimed at a route that parses JSON is read before any of them apply. Second — recorded in the
2c-2 report — **a malformed body is rejected by validation before the handler runs, so it never
reaches the rate limiter.** Those requests hash nothing and write nothing, so the resource
argument is weak, but it is an unmetered path that an attacker can generate at will.

**DoD:**
- A body-size ceiling enforced **before** the body is buffered, not after (a limit checked after
  reading 50 MB has already paid for it), with a test sending an oversized body
- A decision, recorded with its reasoning, on whether the per-IP limit moves into middleware so
  that 422s are counted. The trade-off is explicit: middleware counts every request, and it
  costs the *visible call-site ordering* that was the whole reason 2c-2 put the check at the top
  of each handler rather than in a dependency
- `Content-Length` is not trusted on its own (it can lie, and a chunked request has none)
- The 413/422 body carries the same minimal error shape as everything else

### Carried over from the original Phase 4 scope

**DoD:**
- Request size limits and security headers (the remaining items from the original deliverable)
- Each control has at least one test that fails if the control is removed
- Forced 500 shows no traceback in the response body
- Login test logs contain no password or token substrings

## Phase 5 — Security test suite ⚪

**Deliverable:** `tests/security/` organised by API Top 10 ID. Route inventory test. `pip-audit` in the test workflow.

**DoD:**
- Every in-scope row in `OWASP_MAPPING.md` links to at least one passing test
- Inventory test fails when an undocumented route is added
- Suite runs with a single command against the lab
- **Mutation testing**, scoped to `app/core/security.py` and `app/services/token_service.py`
  only (owner's decision, 2026-12-01). These two modules hold the controls where a passing test
  suite is most likely to be lying: the hashing and token-verification primitives, and the
  conditional `UPDATE` that makes rotation atomic. Phases 2b and 2c-1 each verified non-vacuity
  **by hand**, once, by deliberately breaking the code and watching tests fail — which is the
  right check and the wrong mechanism, because it ran on one afternoon and nothing re-runs it.
  Scoped rather than whole-repo deliberately: mutation testing is slow (this suite pays real
  Argon2 cost, D3), and a run nobody waits for is a run nobody does.
- **Secret-leak guard: pytest fails if any `.env` secret value appears in captured output.** Closes the detection gap behind the Phase 1 password leak, which was found by reading output by hand and not by any automated check (see the security note in DEVELOPMENT_LOG.md).

## Phase 6 — API Guard CLI ⚪

**Open decision:** Choose the HTTP client for the API Guard CLI (httpx vs httpx2). Decide then, not now. (`httpx2` is currently a dev/test-only dependency for Starlette's TestClient. Shipping it in the CLI would make it a runtime dependency, which is a separate risk decision.)

**Deliverable:** `api_guard` CLI with bounded, read-mostly checks (BOLA replay with two supplied test accounts, BFLA replay, headers, CORS, docs exposure, token handling). Report output to `reports/` (JSON + Markdown).

**DoD:**
- **Hard target allow-list:** refuses any host other than `localhost`/`127.0.0.1`/`::1`/the lab's Docker service names, with a test proving it
- Hard request budget per run and a fixed delay between requests. No brute-force, no wordlists, no fuzzing at volume.
- Every finding includes evidence (request/response excerpt) and is reproducible. No findings without evidence.
- Report states what was checked and what was **not** checked. Never says "secure".

## Phase 7 — Security review ⚪

**Deliverable:** Supply-chain hardening: add `--hash` pins to `requirements.lock` and install with `pip --require-hashes` (deferred from Phase 1). **`pip-audit` is already in use from Phase 2a** (isolated in `.venv-audit`, pinned in `requirements-audit.lock`), so it is not introduced here; what Phase 7 adds is the hash pinning that makes an audit meaningful against a *tampered* artifact rather than only against a *known-vulnerable version*. pip-audit itself warns about this on every `--no-deps` run. Self-review against the threat model and the selected ASVS chapters. Run the CLI against intentionally weakened lab variants to prove it detects them. Evaluate PostgreSQL Row-Level Security as defence in depth.

**DoD:**
- `requirements.lock` carries hashes, and a clean install with `--require-hashes` succeeds
- `docs/SECURITY_REVIEW.md` lists each control, its evidence, and remaining gaps
- CLI detects each planted weakness in the lab (true positives) and flags nothing on the hardened app for those checks (no false positives)
- Threat model updated with findings

## Phase 8 — Documentation ⚪

**Deliverable:** Final README (setup, architecture, security design decisions), `docs/ENDPOINTS.md`, `docs/ARCHITECTURE.md`, interview-ready "design decisions" write-up.

**DoD:**
- A new developer can clone the repo, run the lab, and run all tests by following the README alone
- Each security decision is explained with the threat it addresses and its trade-off
- Known limitations and residual risks are stated plainly
