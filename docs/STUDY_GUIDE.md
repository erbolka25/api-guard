# Study guide — API Guard

**What this is.** Twenty-eight controls in this repository, each with the threat it addresses, the
trade-off it cost, and **where to read it**. It is written to be defended out loud: in an
interview, in a code review, or to the version of yourself that comes back to this in six months
having forgotten why anything is the way it is.

**How to use it.** Each entry is self-contained and names a `file:function`. Read the code, not
the summary - the summary exists so you know which function is worth opening. The entries are
ordered so that reading them top to bottom builds the argument the project makes; the **Threat**
and **Trade-off** lines are the two that matter in an interview, because "what does it cost?" is
the question that separates someone who implemented a control from someone who chose it.

**One warning before you rely on this.** Nothing here claims the application is secure. Two
Level 1 ASVS requirements are **not met** and nine of the eleven review findings are controls
that were never built - see [FINDINGS.md](FINDINGS.md), which is the honest companion to this
document. A study guide that lists only what works teaches the wrong lesson about security work.

`tests/unit/test_study_guide_doc.py` asserts every `file:function` named below really exists, so
an entry cannot rot into a reference to code that has been renamed or deleted.

---

## Part 1 — Authentication

### 1. Argon2id, with a floor that refuses to start below it

- **Where:** `app/core/security.py:build_password_hasher`, `app/core/security.py:argon2_parameter_problems`
- **Threat:** Offline cracking of a stolen password database. A fast hash (MD5, SHA-256, even
  bcrypt at a low cost) turns one database leak into every user's password.
- **How:** Argon2id via the reference binding, parameters from ASVS 5.0 Appendix C
  (t=2, m=19456 KiB, p=1). The parameters are configurable **upward only**: a configuration below
  the floor is refused at startup, not warned about.
- **Trade-off, and the decision worth defending (D3):** the floor applies **in the test suite
  too**. No fast-hashing flag for tests. The suite therefore pays ~24 ms per verify and takes
  minutes longer. The argument: an escape hatch for tests is the same escape hatch somebody
  reaches for in production, and a floor with a documented bypass is a suggestion.

### 2. Login failures are byte-identical, and the log is not

- **Where:** `app/services/auth_service.py:authenticate_user`, decision **D6**
- **Threat:** An oracle. If "unknown email" and "wrong password" differ in body, headers or
  status, an attacker enumerates accounts for free.
- **How:** One response for every failure reason, compared **byte-for-byte including headers** in
  the tests, with `X-Request-ID` pinned so the one field designed to differ is held constant.
  Internally the log distinguishes all six reasons.
- **Trade-off:** support debugging gets harder - "why can't I log in?" has one answer over the
  wire. That is the correct side to err on, and it is why the *log* keeps the detail.

### 3. `is_active` is checked **after** the password

- **Where:** `app/services/auth_service.py:authenticate_user`
- **Threat:** A timing oracle inside the generic failure. Checking `is_active` first lets a
  deactivated account answer measurably faster, re-creating the oracle entry 2 closed.
- **Trade-off:** a pointless Argon2 verify for accounts that cannot log in. ~24 ms of CPU to
  avoid leaking account state - a good trade, and a good interview answer because it shows the
  control was reasoned about at the level of *when*, not just *whether*.

### 4. The timing equaliser is a dummy hash of a random secret

- **Where:** `app/core/security.py:dummy_password_hash`, `app/core/security.py:_rebuild_dummy_hash`, decision **D4**
- **Threat:** Unknown emails answering faster than known ones because no hash was computed.
- **How:** A per-process dummy hash with current parameters, verified against on the
  unknown-email path. Proved by **spying on `verify_password`**, not with a stopwatch.
- **The decision:** the dummy is built from a **random secret**, never derived from `SECRET_KEY`.
  Deriving it would give the signing key a second job, run it through a different algorithm, and
  make the dummy hash a weak oracle on the key.
- **Honest limit:** it equalises the dominant cost, not the database lookup. Rate limiting is the
  complement, which is why this is `🟡` and not `✅` in the mapping.

### 5. Two rate-limit rules on different axes, before the hash

- **Where:** `app/core/rate_limit.py:InMemoryRateLimiter`, `app/core/rate_limit.py:ip_key`, `app/core/rate_limit.py:email_key`
- **Threat:** Credential stuffing and brute force.
- **How:** Per IP on **every** attempt catches one origin trying many accounts; per email on
  **failures only** is the only rule that still works when attempts arrive from a thousand
  addresses. `test_the_two_login_rules_fire_independently` asserts they trip at *different*
  attempt counts, so one rule cannot be wearing both names. The limit is enforced **before** the
  Argon2 verify, asserted on the mechanism.
- **Trade-offs, both named:** **R4** the state is per process, so it is one uvicorn worker's view;
  **R5** the per-email rule lets an attacker slow a victim down.
- **Why never lockout:** lockout hands an attacker a persistent denial of service for one request
  per victim, plus an unlock flow to abuse. `test_the_throttle_never_disables_the_account` reads
  `is_active` off the row rather than inferring it from a 200.

### 6. `X-Forwarded-For` is ignored unless the peer is a trusted proxy

- **Where:** `app/core/rate_limit.py:is_ip_address`, and `TRUSTED_PROXIES` in `app/core/config.py:Settings`
- **Threat:** A spoofed header makes per-IP limiting free to evade - one header per request and
  every attempt looks new.
- **How:** Empty allow-list by default; the header is read **right-to-left** so the
  client-supplied prefix is never believed, and a non-IP candidate is discarded.
- **Trade-off:** behind a real proxy this must be configured or every client shares one bucket.
  An unparseable entry is refused in **every** environment, because that typo fails safe into
  attributing the whole internet to one key.

## Part 2 — Tokens and sessions

### 7. Access tokens: signature first, algorithm pinned, seven claims required

- **Where:** `app/core/security.py:decode_access_token`, `app/core/security.py:create_access_token`
- **Threat:** `alg:none`, algorithm confusion, and claim-trust-before-verify.
- **How:** PyJWT with `algorithms=["HS256"]`; the signature is verified before any claim is read.
  Required claims are enforced by **two** independent mechanisms - PyJWT's `options["require"]`
  **and** an explicit presence check - added after a probe showed a missing `jti` became a
  `KeyError`, i.e. a 500.
- **The library choice is part of the control:** PyJWT, not `python-jose`, which has an unfixed
  algorithm-confusion advisory in its current release.
- **Non-vacuity:** `verify_signature: False` fails 6 tests.

### 8. Refresh tokens are opaque, stored only as a digest

- **Where:** `app/core/security.py:generate_refresh_token`, `app/core/security.py:hash_refresh_token`, decision **D5**
- **Threat:** A stolen database giving up usable long-lived credentials.
- **How:** 32 bytes of CSPRNG output (**256 bits**, against ASVS's 128-bit floor), stored as a
  SHA-256 digest only. `test_login_stores_only_a_digest_of_the_refresh_token` scans **every
  column** of the row for the plaintext.
- **Why not a JWT:** a self-contained refresh token cannot be revoked without the server state
  that makes it not self-contained. Choosing opacity here is choosing revocability.

### 9. Single-use rotation, atomic in SQL rather than in Python

- **Where:** `app/services/token_service.py`, via `UPDATE ... WHERE revoked_at IS NULL RETURNING`
- **Threat:** A replayed refresh token.
- **How, and this is the entry to read twice:** the check and the write are **one statement**. A
  Python `if token.revoked_at is None:` cannot see the conflict it exists to prevent - under READ
  COMMITTED each transaction reads a snapshot taken before the other's uncommitted write exists,
  so two concurrent refreshes both conclude they are first.
- **Evidence:** 20/20 clean concurrency runs; dropping the `WHERE` condition lets **both** racing
  threads succeed.

### 10. Reuse detection revokes the whole family

- **Where:** `app/services/token_service.py`, `refresh_token_families`
- **Threat:** A thief holding a copied refresh token.
- **How:** Presenting an already-rotated token revokes the entire family, including the newest
  token - the one the thief holds. The test asserts the database **and** that the newest token
  stops working.
- **Trade-off, accepted as R2:** two browser tabs refreshing at once look exactly like theft and
  lose the family. The alternative is a grace window in which a replayed token is honoured, which
  is the thing being defended against.

### 11. The `fid` claim: revocation that is immediate rather than eventual

- **Where:** `app/core/security.py:AccessTokenClaims`, `app/api/deps.py:get_current_caller`
- **Threat:** The gap between revoking a session and the access token expiring.
- **How:** Every access token carries its session's family id, checked per request. Logout, reuse
  detection and deactivation take effect **now** instead of within fifteen minutes.
- **Why it exists at all:** the Phase 2c-1 log claimed reuse detection "kills the attacker's
  refresh token as well" - true of the refresh token, false of the access token minted beside it.
  **This threat was initially missed**, and the correction is left visible in the threat model.
  Worth telling as a story: it is the project's clearest example of a control that looked complete.

### 12. Step-up freshness read from the database, never from a claim

- **Where:** `app/api/deps.py:require_fresh_authentication`, `app/core/permissions.py:requires_fresh_authentication`
- **Threat:** A stolen access token used for the most sensitive actions - reading one's own
  security history, deleting a workspace, granting `owner`.
- **How:** Those actions need a **password verification within 10 minutes**, read from
  `refresh_token_families.auth_time` **in the database**. RFC 9470: 401 with
  `WWW-Authenticate: ... error="insufficient_user_authentication", max_age="600"`.
- **The part that is easy to get wrong:** rotation must not renew freshness. Pinned behaviourally
  (30 rotations over 30 minutes stay stale) **and** structurally -
  `tests/unit/test_auth_time_invariant.py` proves there is exactly **one** writer of `auth_time`
  in the whole application.
- **Trade-off:** a stale caller must still pass `GET /users/me` and must still be able to rotate.
  Asserted - because if staleness logged people out, this setting would silently become the
  maximum session length and the first operator to meet it would raise it to 60.

## Part 3 — Authorization, the core of the project

### 13. One permission matrix, enforced in the service layer

- **Where:** `app/core/permissions.py:authorize`, `app/core/permissions.py:Action`
- **Threat:** OWASP API5, broken function-level authorization - which is a bug of *omission*.
- **How:** One table, 26 unit tests enumerating every role × action against an **independently
  written** expectation, re-asserted over HTTP. Both completeness directions are tested:
  `test_every_action_has_a_declared_policy` and `test_every_action_has_an_http_probe`, so neither
  a policy with no endpoint nor an endpoint with no policy can land.
- **Interview answer:** the control is not the `if` statement, it is that **there is nowhere to
  forget one**.

### 14. Three tables, because three different questions

- **Where:** `app/core/permissions.py:authorize`, `:may_assign`, `:may_manage`
- **Threat:** Privilege escalation through role assignment.
- **How:** `authorize` answers "may this role do this action?", `may_assign` answers "may it grant
  *this* role?", `may_manage` answers "whose membership may it act on?". **None implies another,
  which is the whole point:** an admin demoting a peer admin passes the assignment check (admin
  may grant `member`) and must fail the management check; an admin promoting a member to admin
  passes the management check and must fail the assignment check.
- **The cell to look at twice:** an admin may not act on a peer admin. Without it, one admin could
  demote every other admin and be the only administrator left - the quiet version of a takeover.
  **The cost is named and tested:** an admin cannot demote *themselves* either.

### 15. Tenant isolation lives in the `WHERE` clause

- **Where:** `app/services/workspace_service.py` (via `get_membership_or_404`), `app/services/note_service.py:visible_notes_statement`
- **Threat:** OWASP API1, BOLA - the single most common serious API bug.
- **How, and this is the design idea the project is built on:** the membership predicate is part
  of the query, via an inner join. **At the point of refusal the function does not know whether
  the workspace exists**, so a cross-tenant reference is a 404 *structurally* - there is no
  intermediate value holding another tenant's row to leak. There is no `db.get(Note, ...)`
  anywhere.
- **Evidence:** removing the visibility predicate fails **13** tests; removing the membership
  predicate fails **11**; the cross-tenant 404 is compared byte-for-byte against a nonexistent
  workspace's, with both tenants holding data so a filter returning nothing cannot pass.

### 16. A private note is unreachable by the workspace's own owner

- **Where:** `app/core/permissions.py:authorize_note`, `app/services/note_service.py:get_visible_note_or_404`
- **Threat:** Over-privileged roles reading personal content; and 403-versus-404 disclosure.
- **How:** `NOTE_PERMISSIONS` is keyed on `(action, visibility)` - visibility is **half the
  lookup**, not a filter applied afterwards. Refusal is 404, again structurally.
- **Trade-off, accepted as R10:** a removed member's private notes become reachable by **nobody**
  until they are re-added. Deleting on removal was rejected: it would make eviction a
  content-destruction tool available to any admin in one request.

### 17. Mass assignment is prevented by absence, not by a check

- **Where:** `app/schemas/` (every input model), decision **D2**
- **Threat:** OWASP API3/API6 - `{"is_platform_admin": true}` in a registration body.
- **How:** `extra="forbid"` everywhere, and the dangerous fields (`workspace_id`,
  `owner_user_id`, `is_platform_admin`) are **not fields on any input schema**, so the refusal is
  a 422 from validation rather than a check somebody has to remember to write.
- **Why absence beats validation:** a check protects the paths it is on. An absent field protects
  every `model_dump()` path, present and future.

### 18. The database refuses what the application refuses

- **Where:** migration `0012`, `tests/integration/test_database_privileges.py`, decision **D7**
- **Threat:** A **compromised process**, not a misused API. `extra="forbid"` is a property of
  input schemas and does nothing about arbitrary SQL through the application's own connection.
- **How:** the runtime role's table-level `INSERT`/`UPDATE` on `users` was replaced with
  **column-level** grants, so `UPDATE users SET is_platform_admin = true` as `apiguard_app` is
  `permission denied for table users`. The grant map is asserted as an **equality** in both the
  table and column dimensions.
- **This is the entry that best shows the project's thesis:** the same rule enforced twice, at
  two layers, with different failure modes. Non-vacuity: `GRANT UPDATE ON users` fails 6 tests.

### 19. The audit trail is append-only, enforced by the database

- **Where:** migrations `0004`/`0005`, `app/services/audit_service.py`
- **Threat:** An attacker - or a bug - erasing the record.
- **How, two independent mechanisms:** (1) a **statement-level** trigger refusing `UPDATE`,
  `DELETE` **and `TRUNCATE`** - statement-level because `TRUNCATE` does not fire row-level
  triggers at all; (2) the application's role holds `INSERT`/`SELECT` only and **does not own the
  table**, so it can neither reach the trigger nor disable it.
- **Written in the same transaction as the action**, so the system fails closed: if the audit
  insert raises, the action rolls back and the caller gets a 500 rather than a 200 with no record.
- **What it does NOT claim:** `apiguard_owner` and the bootstrap superuser can still disable the
  trigger. Erasing the trail requires the *migration* credential, which the application process
  does not hold.

### 20. The admin surface answers a non-administrator with 404

- **Where:** `app/api/deps.py:require_platform_admin`
- **Threat:** Disclosing that an administrative surface exists.
- **How:** byte-identical to a path that does not exist, and the guard runs **before**
  query-parameter validation, so a malformed filter is also 404 rather than a 422 that would
  prove the route exists. Enumerated from `app.openapi()` and asserted **behaviourally** - every
  admin operation is really called with an ordinary credential.
- **The rule is not "403 for authorization failures":** a workspace *member* gets 403 because they
  already know the workspace exists; a *non-member* gets 404; a non-administrator has no
  relationship with the admin surface at all.
- **Honest limit:** against a reader of this public repository it conceals nothing.

### 21. The platform-admin flag confers no workspace access

- **Where:** `app/core/permissions.py` - **by absence**, decision **D2**
- **Threat:** The god-mode flag that quietly becomes a tenant bypass.
- **How:** `is_platform_admin` appears **nowhere** in the permissions module and `authorize()` has
  no branch for it, so there is no short-circuit to disable. Asserted over HTTP with a real
  committed administrator who reads every audit row in the deployment and still gets the ordinary
  non-member 404 from both workspaces.
- **Read per request**, so revoking an administrator takes effect now - tested on a token that is
  still perfectly valid and stops working the instant the flag clears.

## Part 4 — Resource consumption and configuration

### 22. The body ceiling runs before the application is entered

- **Where:** `app/core/body_limit.py:RequestBodySizeLimitMiddleware`
- **Threat:** OWASP API4. Pydantic field bounds are enforced *after* the body is read and parsed,
  so they bound what is **stored** and nothing about what is **spent**.
- **How:** ASGI middleware, so the route function and its dependencies - token decode, session,
  membership check - never run. **Two** checks: the declared `Content-Length`, refused without
  reading a byte, and the actual bytes as they arrive, which is the one that cannot be evaded by
  omitting the header.
- **Trade-off, decision D16:** the middleware reads and replays every body, so **no endpoint can
  stream one**. A per-route exemption was explicitly refused: an exemption mechanism with no user
  is attack surface. The cost is that a streaming endpoint cannot be added without touching this
  middleware - which is the correct amount of friction.
- **The refusal discloses neither the limit nor the body.** The test that asserts this is also
  the one whose 1.5% flakiness Phase 7 fixed; see the development log for why a three-digit
  needle and a random hex request id do not mix.

### 23. Settings fail closed

- **Where:** `app/core/config.py:Settings`, `app/core/config.py:InsecureConfigurationError`
- **Threat:** OWASP API8. A correct application deployed insecurely.
- **How:** production **refuses to start** with the rate limiter disabled, with Argon2 parameters
  below the floor, with docs enabled, or with an unparseable proxy list. Secrets are `SecretStr`
  so a repr or a fixture dump cannot leak them.
- **Interview answer:** a warning in a log nobody reads is not a control. Refusing to boot is.

### 24. The application refuses to run as the schema owner

- **Where:** `app/db/privileges.py:verify_connection_privileges`, `:privilege_problems`
- **Threat:** The vertical privilege split (D7) silently collapsing because somebody pointed
  `DATABASE_URL` at the migration credential - which works perfectly and disables every
  database-layer control at once.
- **How:** a startup check reads the connection's actual role attributes and refuses in
  production. It also refuses `rolbypassrls`, which would make any future row-level policy
  silently ineffective.

## Part 5 — The tool, and testing

### 25. The CLI's target allow-list is three names, not "anything loopback"

- **Where:** `api_guard/target_scope.py:built_in_entry`, `:_require_every_address_is_loopback`, decision **D18**
- **Threat:** A security-testing tool pointed at something it was not authorised to touch.
- **How:** two independent gates with the **narrow one first**: an equality-asserted list of
  three names (`127.0.0.1`, `localhost`, `::1`), then a rule that every resolved address must be
  loopback. `127.0.0.2` is loopback, satisfies the resolution rule, and is **still refused**.
- **Why equality:** the failure that matters is a host being **added**. That breaks nothing else,
  and it is exactly how a localhost-only tool stops being one.
- **Honest limit, R15:** the scope control resolves, then the HTTP client resolves again - a
  check-then-connect DNS window.

### 26. The lab is a stand-alone application, because the alternative fix was an instruction

- **Where:** `lab/vulnerable_app/`, `tests/unit/test_lab_isolation.py`, decision **D22**
- **Threat:** A deliberately vulnerable application in the repository (**R17**).
- **The story worth telling:** the first version shared `create_app()` with the real API so it
  could not drift - a good argument. But sharing dragged in `Settings`, therefore `.env`,
  therefore a **development database**, and the lab's own documented run command was *measured*
  resolving to the dev database. The first repair drafted was one more line in the documented
  command. **The owner rejected it:** an instruction is a control whose enforcement is somebody
  remembering, and the person it protects against is the one who copies three lines out of four.
- **How instead:** no database, no `Settings`, no import from `app`; an **AST test** over every
  file under `lab/` fails on a forbidden import, with its own non-vacuity probe; and the app
  **refuses every request whose peer is not loopback**. "Do not expose it" became a property.
- **The accepted cost:** the lab can now drift from the real API. What keeps that honest is the
  pairing - every planted bug is asserted Confirmed against the lab **and Passed against the
  reference API**, so a lab that stopped resembling the real thing shows up as a control group
  that no longer passes.

### 27. Exit 1 is the pass condition

- **Where:** `.github/workflows/ci.yml`, job `self-check`
- **Threat:** The one failure a suite full of passing checks cannot see - **the checker going
  blind.** A security tool that reports nothing and a broken security tool produce identical
  output.
- **How:** CI runs the installed binary against the lab over a real socket and **requires exit
  1**. A green run is one in which the tool found the three planted bugs. It also requires exit
  **3** from `scope show --target https://example.com`, before any target exists.
- **Required on `main` since 2026-12-13** (D8), so a checker that stopped detecting anything can
  no longer merge.

### 28. Non-vacuity probes, and the rule that a probe can be wrong

- **Where:** the practice; see `docs/TESTING_METHODOLOGY.md`
- **Threat:** A test that cannot fail. The most dangerous artifact in a security codebase, because
  it produces confidence and nothing else.
- **How:** for each important control, break it deliberately, **one mechanism at a time**, and
  record which tests go red and how many. Those counts are in the mapping document and the commit
  messages: removing the membership predicate fails 11, the visibility predicate 13, widening
  `ASSIGNABLE_ROLES` 7, `GRANT UPDATE ON users` 6.
- **The Phase 7 refinement, and the best lesson in this document:** two probes *passed* when they
  should have failed - and both times the **probe** was wrong, not the test (a `sed` hit the wrong
  table; a regex missed a dagger). A probe that fails to fire looks exactly like a vacuous test.
  The temptation in that moment is to rewrite the test. **Check the probe first.**

---

## If you only read five

For an interview, these five carry the project's whole argument:

1. **#15** - authorization in the `WHERE` clause, so a refusal has nothing to leak.
2. **#18** - the same rule enforced at the application *and* the database, with different failure
   modes.
3. **#9** - check-and-write as one SQL statement, because a Python check cannot see the race it
   exists to prevent.
4. **#27** - exit 1 as the pass condition, because a silent checker and a clean result look alike.
5. **#28** - every control broken on purpose to see which tests notice.

And then read [FINDINGS.md](FINDINGS.md), because being able to say what is *wrong* with your own
project is the part most people cannot do.
