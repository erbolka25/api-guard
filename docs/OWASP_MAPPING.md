# OWASP Mapping — API Guard Notes API

- **Version:** 0.5 (Phase 2c-1: refresh rotation, reuse detection, logout, revocation)
- **Date:** 2026-11-30
- **Sources:** OWASP API Security Top 10 (2023), OWASP ASVS 5.0

Threat IDs (T1.1 etc.) refer to [THREAT_MODEL.md](THREAT_MODEL.md). "Planned" means planned.

**Status column key:** ⚪ not started · 🟡 partly implemented, with the gap named · ✅ implemented *and* covered by a passing test. Nothing is marked ✅ on the strength of code alone.

## Implementation status after Phase 2c-1 (2026-11-30)

| Control | Status | Evidence |
|---|---|---|
| Argon2id password hashing, parameters from ASVS 5.0 Appendix C (t=2, m=19456 KiB, p=1) | ✅ | `app/core/security.py`; `tests/unit/test_security.py` (20 tests), incl. salt-uniqueness and malformed-hash handling |
| `needs_rehash()` upgrade path for raising parameters later | ✅ | `tests/unit/test_security.py::test_needs_rehash_is_true_when_parameters_are_raised` |
| `password_hash` never in a response | ✅ | `UserRead` allow-list + `test_register_returns_201_with_exactly_the_allowed_fields` asserts the exact field set |
| `is_platform_admin` not settable via the API (D2 / T3.4) | ✅ | `extra="forbid"` + no `model_dump()` into the ORM; 6 parametrised mass-assignment tests assert 422 **and** no row created |
| Password length bounds (12–128) | ✅ | `tests/integration/test_register.py::test_password_length_bounds_are_enforced` and `test_boundary_passwords_are_accepted` |
| Email uniqueness enforced by the database, not check-then-insert | ✅ | `uq_users_email` + `IntegrityError` handling; `test_duplicate_email_in_a_different_case_is_rejected_with_409_and_creates_one_row` |
| No password or PII in logs (TX.3) | ✅ | `test_logs_during_registration_contain_neither_the_password_nor_the_email` |
| 422 body does not echo the submitted password | ✅ | `test_422_response_body_never_echoes_the_submitted_password` (3 cases) |
| Argon2 cost parameters configurable, with a floor that refuses to start below the OWASP/ASVS curve | ✅ | `app/core/config.py::_refuse_weak_password_hashing`; `tests/unit/test_argon2_config.py` (26 tests) |
| Breached-password check (ASVS 6.2.4 L1 / 6.2.12 L2) | ⚪ | **Open gap.** Not implemented, not scheduled. See DEVELOPMENT_LOG 2026-11-30. |
| Login issues an HS256 access token with `exp`/`iat`/`sub`/`jti`/`iss`/`aud`/`type` | ✅ | `app/core/security.py::create_access_token`; `tests/unit/test_tokens.py` asserts the **exact** claim set and that no PII is in the payload |
| Algorithm pinned explicitly on decode (`alg:none`, algorithm confusion) | ✅ | `algorithms=["HS256"]`; hand-crafted `alg:none` token → 401 in both the unit and the route test. Non-vacuity: `verify_signature: False` → 6 tests fail |
| Tampered / expired / foreign-key / wrong-`iss` / wrong-`aud` / `type=refresh` / missing-claim tokens rejected | ✅ | `tests/unit/test_tokens.py` + `tests/integration/test_login.py`; missing-claim coverage is parametrised over `REQUIRED_CLAIMS` itself |
| Required claims enforced by **two** independent mechanisms | ✅ | PyJWT `options["require"]` **and** an explicit presence check. Added after a non-vacuity probe showed a missing `jti` became a `KeyError` → 500 |
| Login failures are indistinguishable (unknown email / wrong password / inactive) | ✅ | `test_the_three_failure_responses_are_byte_identical` compares `response.content` **and** all headers, with a shared `X-Request-ID` so the one field meant to differ is held constant |
| Login timing equalised on the unknown-email path (T2.4) | 🟡 | Dummy Argon2id verify with current parameters, proved by spying on `verify_password` (`test_the_unknown_email_path_still_performs_a_password_verification`). **Partial by construction:** equalises the dominant cost, not the DB lookup. Rate limiting (2c) is the complement. |
| `is_active` checked **after** the password, so a deactivated account does not answer faster | ✅ | `app/services/auth_service.py::authenticate_user`; reasoning in the docstring |
| Stored hash upgraded on successful login when parameters were raised | ✅ | `test_login_upgrades_a_hash_made_with_weaker_parameters` (DB hash changes, carries new parameters, original password still verifies); `test_login_does_not_rewrite_a_hash_that_is_already_current` |
| Authenticated identity resolved in exactly one place | ✅ | `app/api/deps.py::get_current_user`. 401 + `WWW-Authenticate: Bearer`, one generic body for every failure; RFC 6750 error codes deliberately omitted |
| Deactivation and deletion take effect immediately, not at token expiry | ✅ | DB read on every request (`get_active_user`); `test_a_token_stops_working_the_moment_the_user_is_deactivated`, `test_a_token_for_a_deleted_user_is_refused` |
| `GET /users/me` returns the 3-field allow-list only | ✅ | `test_me_returns_exactly_the_allowed_fields`; `test_me_never_exposes_the_hash_or_the_platform_admin_flag` runs against a user with `is_platform_admin=True` |
| No token and no password in logs (TX.3) | ✅ | `test_logs_from_a_successful_login_contain_no_credential` checks each token **segment**; `test_a_rejected_token_logs_only_its_error_type` |
| Access-token revocation before expiry (T2.7) | ✅ | `jti` deny-list checked by `get_current_user` on every request; `test_logout_revokes_both_the_access_token_and_the_refresh_family`. Non-vacuity: removing the check fails 3 tests. |
| Refresh tokens, opaque and stored only as a SHA-256 digest (T2.8) | ✅ | `app/models/token.py`; `test_login_stores_only_a_digest_of_the_refresh_token` scans **every** column of the row for the plaintext |
| Single-use rotation, atomic in SQL (not in application code) | ✅ | `UPDATE ... WHERE revoked_at IS NULL RETURNING`; `tests/integration/test_refresh_concurrency.py`, **20/20 clean runs**. Non-vacuity: dropping the condition makes **both** racing threads succeed. |
| Reuse detection revokes the whole family (T2.6) | ✅ | `test_reusing_a_rotated_token_revokes_the_entire_family` asserts the DB **and** that the family's newest token — the one a thief holds — also stops working |
| Refresh failures are indistinguishable (unknown / reused / expired / inactive) | ✅ | `test_every_refresh_failure_returns_a_byte_identical_body` compares content **and** headers. Matters more here than on login: "already used" vs "never existed" tells a thief whether the victim has refreshed since the theft. |
| One user cannot revoke another's session (API1-shaped) | ✅ | Ownership is in the `WHERE` clause, so another user's token is never *found*; `test_logout_with_another_users_refresh_token_changes_nothing` asserts the victim's client still works |
| Absolute session lifetime (rotation does not extend expiry) | ✅ | `test_rotation_does_not_extend_the_family_expiry`. A sliding window would mean a stolen family kept alive never faces an expiry at all. |
| Session/credential data minimisation | ✅ | No IP or user-agent column, asserted by `test_no_ip_or_user_agent_is_recorded` rather than left as an intention |
| Expired token cleanup | 🟡 | `purge_expired_tokens()` exists and is tested in both directions, but **is not scheduled** — no scheduler exists in this project. Both tables grow with use. **Accepted risk R3.** |
| Concurrent legitimate refresh is treated as theft | 🟡 | **Accepted risk R2** (THREAT_MODEL). Two tabs refreshing with one token lose the family. The alternative is a grace window in which a replayed token is honoured. |
| Rate limiting on auth routes (T2.5 / T4.3) | ⚪ | Phase 2c-2 — now including `/auth/refresh`, an unauthenticated endpoint that writes to the database on every call. Also the planned mitigation for R1. |
| Account enumeration on register (T2.4) | 🟡 | **Accepted risk R1** (THREAT_MODEL §8). Generic 409 body; rate limiting still to come. Login and refresh now close this leak properly, so register is the remaining route. |
| Brute force / credential stuffing on login | ⚪ | **No control yet.** Nothing limits login attempts, so the identical-response and timing work above resists *enumeration*, not *guessing*. Phase 2c-2. |
| Audit events for auth actions | ⚪ | Phase 2c-2. 2c-1 emits structured log events (`refresh_token_rotated`, `refresh_token_reuse_detected`, `logout`, …) but they are **logs, not an append-only audit table**. |

---

## 1. OWASP API Security Top 10 (2023)

| Risk ID | Name | How it could appear in THIS app | Planned control | How we will test it | MVP phase |
|---|---|---|---|---|---|
| **API1:2023** | Broken Object Level Authorization | User in workspace A fetches/edits/deletes a note or audit event of workspace B by changing `note_id` or `workspace_id` in the path (T1.1–T1.4). | Service layer resolves the caller's **membership** for the workspace first, then queries notes with `WHERE id = :id AND workspace_id = :ws`. Returns **404** (not 403) for objects outside the caller's tenants, so their existence isn't leaked. UUID primary keys as defence in depth (not as the control). | Integration tests with two users in two workspaces: every note/audit endpoint × every method, cross-tenant → 404 and DB unchanged. CLI check: authenticated as user B, replay user A's object URLs. | P3 (control), P5 (tests), P6 (CLI) |
| **API2:2023** | Broken Authentication | Weak password hashing; JWTs accepted unsigned/expired/with the wrong `alg`; long-lived tokens; login responses that reveal whether an email exists (T2.1–T2.5). | Argon2id via a maintained library (no custom crypto). JWT verified with a **pinned algorithm** (HS256) and required `exp`/`sub`/`iat` claims. 15-min access tokens. Identical error body + status for unknown user and bad password. Rate limit on `/auth/login`. | Unit: hash is not plaintext and is verifiable. Tests: token with `alg:none`, tampered signature, expired, missing `exp` → 401. Login unknown-user vs wrong-password responses byte-identical. N+1th login attempt in a window → 429. | P2 (control), P4 (rate limit), P5 (tests). **Status: Argon2id hashing ✅ done in P2a (20 unit tests), parameters now configurable with a start-up floor (26 tests). Login + HS256 access tokens + `get_current_user` ✅ done in P2b (75 tests): algorithm pinned explicitly, all seven claims required by two independent mechanisms, `iss`/`aud`/`type` verified, and the three login failures byte-identical in body *and* headers. Refresh tokens, rotation with reuse detection, logout and access-token revocation ✅ done in P2c-1 (43 tests): refresh tokens are opaque and stored as SHA-256 digests, rotation is atomic in one conditional `UPDATE` (20/20 concurrency runs), a replayed token revokes the whole family, and logout denies the current `jti` immediately rather than in 15 minutes. Rate limiting ⚪ P2c-2 — so the auth endpoints resist *enumeration* and *replay*, but nothing yet limits *guessing*. Breached-password check ⚪ open gap. Accepted: R2 (concurrent refresh reads as theft), R3 (cleanup unscheduled).** |
| **API3:2023** | Broken Object Property Level Authorization | `PATCH` note body includes `workspace_id`/`author_id`; member sends `{"role":"owner"}`; signup or `PATCH /users/me` sends `{"is_platform_admin": true}`; responses include `password_hash` or other members' emails (T3.1–T3.4). | **Separate Pydantic schemas** per direction and role (`NoteCreate`, `NoteUpdate`, `NoteRead`). Input models use `extra="forbid"`, so unknown fields → 422. Output models allow-list fields. Role changes only via a dedicated endpoint with its own check. **`is_platform_admin` appears in no input schema and is set only by a local management script (decision D2).** | Send forbidden fields → 422 and DB unchanged. Snapshot-test response schemas to confirm `password_hash` never appears. Member `PATCH` with `role` → rejected. **Signup and every user-update endpoint with `is_platform_admin: true` → 422 and flag still `false` in DB. Schema-introspection test: no model in `app/schemas` that is used as request input declares `is_platform_admin`.** | P1 (schemas), P2 (D2), P3, P5. **Status: for signup ✅ done in P2a — `UserCreate` uses `extra="forbid"`, `UserRead` is a 3-field allow-list, and 7 tests assert 422 plus no row/no flag change. Note the service also never does `model_dump()` into the ORM, so these are two independent controls. Schema-introspection test ⚪ P5. Other endpoints ⚪ P3.** |
| **API4:2023** | Unrestricted Resource Consumption | `?limit=1000000` on list endpoints; 50 MB note bodies; unthrottled signup/login (T4.1–T4.3). | Pagination with server-side max (e.g. `limit ≤ 100`, default 20). `max_length` on note title/body in schemas. Request body size limit. Per-IP rate limit on auth endpoints. | `limit=101` → 422. Oversized body → 413/422. Rate-limit test as for API2. *(No load or DoS testing. Project rule.)* | P1 (pagination/length), P4 (limits), P5 |
| **API5:2023** | Broken Function Level Authorization | Member calls admin-only endpoints (remove member, read audit log). Admin calls owner-only endpoints (transfer ownership, delete workspace, promote to owner). Admin demotes owner. Non-platform-admin (even a workspace owner) calls `/api/v1/admin/*`. Platform admin reaches tenant notes via normal routes (T5.1–T5.5). | Explicit **permission matrix** (action → minimum role) in one module, enforced in the service layer. Invariant: exactly one owner per workspace. Owner can't be removed or demoted except via ownership transfer. **`/api/v1/admin/*` router guarded by a dedicated `require_platform_admin` dependency that checks only `is_platform_admin`, never a workspace role. Workspace services ignore `is_platform_admin` entirely (D2).** | Parametrised test over the full matrix: every role × every privileged action → expected allow/deny. Invariant tests for owner removal/demotion. **Every `/admin/*` route × {anonymous, member, workspace owner} → 401/403. Platform admin with no membership → 404 on another workspace's notes.** Inventory test: every `/admin/*` route has the platform-admin dependency. CLI check: replay privileged calls with lower-role token. | P3, P5, P6 |
| **API6:2023** | Unrestricted Access to Sensitive Business Flows | Scripted mass signup; invite spam (T6.1–T6.2). | MVP: rate limits on signup. Invites out of scope until designed. Documented as a residual risk. | Signup rate-limit test only. | P4 (partial). Mostly **out of scope** |
| **API7:2023** | Server-Side Request Forgery | No URL-fetching features exist. A future "import from URL" or link preview would add this (T7.1). | **Control: don't build URL fetching in the MVP.** Any future proposal must update the threat model first (allow-list, block private/link-local ranges, no redirects). | Inventory test (API9) fails if a route accepting a URL field is added without review. | **Out of scope** (no surface) |
| **API8:2023** | Security Misconfiguration | `/docs` exposed in prod; stack traces in 500s; `CORS *` with credentials; placeholder `SECRET_KEY`; DB port on `0.0.0.0` (T8.1–T8.6). | `pydantic-settings` config with validation: app **refuses to start** in `production` if `SECRET_KEY` is missing, short or a placeholder. Docs disabled when `ENVIRONMENT=production`. Generic error handler (no traces). Explicit CORS allow-list. Security headers middleware. Compose binds `127.0.0.1` only. | Unit test: settings raise on a bad `SECRET_KEY` in production. Test: forced exception → 500 body has no traceback. Header assertions. CLI check: `/docs` reachable, headers present, CORS behaviour. | P1 (config), P4 (headers/CORS), P5, P6 |
| **API9:2023** | Improper Inventory Management | Unversioned or legacy routes; debug endpoints (`/seed`, `/reset`) shipped outside dev; no record of which role each route needs (T9.1–T9.3). | Single `/api/v1` prefix. Dev-only routers mounted only when `ENVIRONMENT=development`. `docs/ENDPOINTS.md` lists route → method → min role. | Test enumerates `app.routes` and fails if any route is missing from the inventory, sits outside `/api/v1` (except health), or a dev route exists in production config. | P1 (prefix), P5 (inventory test) |
| **API10:2023** | Unsafe Consumption of APIs | No third-party APIs consumed in the MVP. A future email provider or OAuth IdP would add this (T10.1). | Not applicable in MVP. Future: validate and schema-check all upstream responses, timeouts, TLS verification on. | N/A in MVP. | **Out of scope** (no surface) |

### Cross-cutting

| Item | Planned control | Test | Phase |
|---|---|---|---|
| SQL injection (TX.1) | SQLAlchemy ORM / `select()` with bound params only. No f-string SQL (enforced by review and a lint rule such as Ruff's `S608`). | Injection payloads in search/filter params return normal results or 422 and never a DB error. | P1, P5 |
| Audit integrity (TX.2) | Audit events are append-only at the API level (no update/delete routes). Written in the same DB transaction as the action. | Inventory test asserts no `PUT/PATCH/DELETE` on audit routes. Action + audit atomicity test. | P4, P5 |
| Sensitive data in logs (TX.3) | Structured JSON logging. Never log request bodies on auth routes or `Authorization` headers. Redaction filter. | Capture logs during the login test and assert no password/token substrings. | P1, P4, P5 |

---

## 2. OWASP ASVS 5.0 — relevant chapters only

> **Numbering note.** ASVS 5.0 (2025) **renumbered its chapters** compared with 4.0.3. Many tutorials still use the old numbers (V2 Authentication, V4 Access Control, V5 Validation, V14 Configuration). This project uses **5.0** numbering. Crosswalk at the bottom.

We aim for **Level 1** across the board and selected **Level 2** items in V6, V8 and V9, where this app carries the most risk. We don't claim compliance. ASVS is used as a checklist to guide design and review.

| ASVS 5.0 chapter | What we'll implement | Why it applies (one line) |
|---|---|---|
| **V1 Encoding and Sanitization** | Parameterised queries only. JSON-only responses. No HTML rendering of note content server-side. | Notes are free text supplied by users and reach both the DB and other users. |
| **V2 Validation and Business Logic** | Pydantic v2 schemas with types, lengths and `extra="forbid"`. Business invariants (one owner per workspace, no self-promotion). | Most of API3/API5 is really about enforcing business rules on validated input. |
| **V4 API and Web Service** | Strict `Content-Type` handling, versioned routes, consistent HTTP status semantics, CORS allow-list. | The whole product is an HTTP JSON API. |
| **V6 Authentication** | Argon2id password hashing via a vetted library. Generic login errors. Rate-limited login. Minimum password length, no composition rules (modern guidance). | Every authorization decision rests on knowing who the caller is. |
| **V8 Authorization** | Deny-by-default. Object-level and function-level checks in the service layer. Tenant scoping on every query. Central permission matrix. | This is the core of the project (API1/API3/API5). |
| **V9 Self-contained Tokens** | JWT access tokens with a pinned algorithm, all seven claims required, signature verified before any claim is trusted, short lifetime, and a `jti` deny-list for revocation. | We use JWTs as bearer access tokens, so token validation is security-critical. |
| **V7 Session Management** | Opaque, single-use refresh tokens stored as digests, rotated on every use, with reuse detection, family revocation, an absolute session lifetime and a logout that ends the session server-side. | Added in Phase 2c-1: once a long-lived credential exists, the API has *sessions*, and session lifecycle becomes its own chapter rather than a footnote to token validation. |
| **V13 Configuration** | Secrets only from environment. Fail-closed settings validation. Docs/debug disabled in production. Dependencies pinned and checked with `pip-audit`. | Misconfiguration (API8) is the most common way a correct app gets deployed insecurely. |
| **V16 Security Logging and Error Handling** | Structured logs. Audit events for auth and role changes. No secrets in logs. Generic 500 responses without stack traces. | We need to detect abuse without leaking internals to the attacker. |

Not selected (and why): V3 Web Frontend (no frontend), V5 File Handling (no uploads), V10 OAuth/OIDC (no IdP in MVP), V11 Cryptography (no app-level crypto beyond library-provided hashing and JWT), V12 Secure Communication (TLS is handled at the deployment layer, see threat model §6), V14 Data Protection (partially covered by V8. Revisit for PII handling), V17 WebRTC (N/A).

### Crosswalk: ASVS 4.0.3 → 5.0 (for chapters we use)

| Topic | 4.0.3 | 5.0 |
|---|---|---|
| Authentication | V2 | V6 |
| Session / tokens | V3 | V7 / V9 |
| Access control | V4 | V8 |
| Validation / encoding | V5 | V1 / V2 |
| Error handling & logging | V7 | V16 |
| API & web service | V13 | V4 |
| Configuration | V14 | V13 |
