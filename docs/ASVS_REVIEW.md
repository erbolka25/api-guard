# ASVS 5.0 review — API Guard

**What this document is.** A requirement-by-requirement self-review of this repository against
**OWASP ASVS 5.0.0**, covering 110 requirements across the nine chapters the project selected in
`docs/OWASP_MAPPING.md` §2. Each row carries a status and the evidence for it: a file, a function,
a test name, a migration, or a named accepted risk.

**What it is not, and the distinction matters most here of all.**

- It is **not a certification, an attestation, or a claim of compliance.** ASVS is used here as a
  checklist to structure a review, which is how the standard itself describes Level 1 use by a
  party reviewing its own code.
- It is **a self-review.** The person who wrote the controls wrote the assessment. No second
  reader has checked it, which is the condition R11 already names as this project's weakest link,
  and it applies to this document too.
- A status of **Met** means *this requirement's subject exists in this repository and there is
  evidence it behaves as the requirement asks.* It does not mean the application is secure, and
  it never means more than the evidence cited beside it.
- **It is a review of code, not of a deployment.** Nine requirements are marked *Deployment* -
  they are true or false of how the application is run, and this repository cannot make them true.
  That is accepted risk **R14**, not a gap this document can close.

## Counts

<!-- COUNTS:BEGIN - generated; see tests/unit/test_asvs_review_doc.py -->

**110 requirements reviewed** (42 at Level 1, 68 at Level 2; 70 within the project's stated target, 40 beyond it).

| Status | Count | Share |
|---|---|---|
| Met | 63 | 57% |
| Partial | 10 | 9% |
| Not met | 9 | 8% |
| N/A | 26 | 24% |
| Deployment | 2 | 2% |
| **Total** | **110** | |

**Level 1 requirements not met: 2** — V6.2.2, V6.2.4. The project aims at Level 1 across the board, so this number is the one that matters most, and it is not zero.

<!-- COUNTS:END -->

## Status vocabulary

Five statuses, and the two that do real work here are the last two.

| Status | Meaning |
|---|---|
| **Met** | The control exists and there is evidence - a named test, function or migration - that it behaves as the requirement asks. |
| **Partial** | The control exists but does not cover everything the requirement asks. **What is missing is named in the row.** Never used to mean "mostly met". |
| **Not met** | Not implemented. Either an **open gap** or an **accepted risk** with its `R` number. A row that says "Not met" is a finding, and every one of them is repeated in `docs/FINDINGS.md`. |
| **N/A** | The feature the requirement governs **does not exist in this application** - no frontend, no MFA, no identity provider, no file upload, no XML. The row says which. N/A is not a pass; it is a statement that the requirement has no subject here, and it becomes applicable the day the feature lands. |
| **Deployment** | True or false of the deployment, not of this repository (TLS, log shipping, a secrets vault). Recorded, not claimed. See **R14**. |

**Why N/A is the largest single group**, and why that is honest rather than convenient: the
selection includes all of V6 Authentication at Level 2, and most of V6 at Level 2 is about
multi-factor authentication, out-of-band codes, PSTN delivery and identity providers. This
application has a single authentication factor and no IdP. Marking those 16 rows N/A is correct,
but it would be misleading to let the count read as coverage - so **V6.3.3 (MFA) is recorded
`Not met`, not N/A**, because a single-factor application has not satisfied it; it has chosen not
to. The same distinction separates V6.2.6/V6.2.7 (N/A: there is no frontend to mask a field or
permit a paste) from V6.2.2 (Not met: an API can perfectly well let a user change a password, and
this one does not).

## Source and provenance

The requirement list is not retyped. `docs/asvs_scope.json` holds the 110 requirement ids,
levels, chapters and sections, extracted from the standard's own machine-readable export:

| | |
|---|---|
| Standard | OWASP Application Security Verification Standard **5.0.0** (en) |
| Repository | `https://github.com/OWASP/ASVS` |
| File | `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json` |
| Repository commit | `55c2dab2cbfc9b80c8e838c114febf3b9dea733d` (2026-12-08) |
| Blob SHA | `f7ae2926598c4648ff7614a6968e4c8fd89524bd` |
| SHA-256 of the bytes used | `8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311` |
| Retrieved | 2026-12-13 |
| Requirements in the standard | 345 |

**Selection rule:** every **Level 1** requirement in V1, V2, V4, V6, V7, V8, V9, V13 and V16,
plus every **Level 2** requirement in V6, V7, V8, V9, V13 and V16. That is 42 L1 and 68 L2.

Two notes on the selection, because both are places where the project's stated aim and the
standard did not line up:

1. `OWASP_MAPPING.md` §2 says the aim is "Level 1 across the board and selected Level 2 items in
   V6, V8 and V9". **V16 Security Logging and Error Handling has no Level 1 requirements at all** -
   all 17 are L2 or L3 - so "Level 1 in V16" was a vacuous aim, and a review honouring it
   literally would have said nothing about logging, which is one of this project's most developed
   areas. V16's L2 requirements are therefore in scope. The same argument, less starkly, applies
   to V7 (6 of 19 at L1) and V13 (1 of 21 at L1), so their L2 requirements are in scope too.
2. The widening means **40 of the 110 rows are beyond the project's stated L1/L2 target.** They
   are reviewed and reported, not quietly folded in: the `Beyond target` column marks them, so a
   `Not met` on a requirement the project never aimed at cannot be read as a missed commitment.
   `docs/OWASP_MAPPING.md` §2 has been corrected to describe the scope actually reviewed.

`tests/unit/test_asvs_review_doc.py` parses this document and asserts that its rows are **exactly**
the requirements in `docs/asvs_scope.json` - both directions, so neither an invented requirement
id nor a silently dropped one can survive - that every status is from the vocabulary above, and
that the Counts block matches the rows it summarises.

---

Throughout the tables: **†** marks a row reviewed *beyond* the project's stated target (a Level 2
requirement in V7, V13 or V16). There are 40 of them.

## V1 — Encoding and Sanitization

The chapter is mostly about rendering, and this application renders nothing: it is a JSON API
with no server-side HTML, no templates and no frontend. That makes five of the eight rows true
by construction rather than by a control, which is worth stating plainly - *absence of a feature
is a stronger guarantee than a filter on it*, and it is also why these rows would all have to be
re-reviewed the day a template is added.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V1.2.1 | 1 | **Met** | JSON only. Every response body is serialised by Starlette's `JSONResponse` (`json.dumps`), so note content cannot change the document's structure. **On the `charset` parameter the requirement asks for:** responses are `application/json` with no `charset`, which is correct rather than missing - RFC 8259 §8.1 requires JSON to be UTF-8 and the `application/json` media-type registration defines **no** `charset` parameter, so adding one would be meaningless. The requirement's own examples scope `charset` to `text/*`, `*/+xml` and `*/xml`, none of which this API returns. Verified by reading the live header: `Content-Type: application/json`. |
| V1.2.2 | 1 | **Met** | The application builds **no absolute URLs**: no `Location` header, no `RedirectResponse`, no reset link, no email. Documented and relied upon in `app/core/host_check.py`, whose whole subject is that a `Location` built from the request's own `Host` is the attack class this API does not have. |
| V1.2.3 | 1 | **Met** | Same mechanism as V1.2.1: `json.dumps`, never string concatenation into a JSON document. No JavaScript is generated anywhere. |
| V1.2.4 | 1 | **Met** | SQLAlchemy `select()` with bound parameters throughout; **no raw SQL string building anywhere**, enforced rather than reviewed - ruff rule `S608` (string-built SQL) is enabled in `pyproject.toml` and the whole `S` (flake8-bandit) set with it, so a reintroduction fails `ruff check .` in CI. |
| V1.2.5 | 1 | **Met** | The application makes no OS calls. The project's **one** `subprocess` call is in the CLI (`api_guard/dependency_checks.py:107`), and it passes a **fixed argument list** with no shell: `[executable, "-r", str(lock), "--format", "json", ...]`. `shell=` is never set. Ruff flagged it as `S603` and the suppression carries its reason inline, so the decision is recorded at the call site rather than in a reviewer's memory. |
| V1.3.1 | 1 | **N/A** | No WYSIWYG editor and no HTML input. Note content is stored and returned as a JSON string and is never rendered server-side. Becomes applicable the day a client renders it - which is a property of that client, and is named as such in the threat model. |
| V1.3.2 | 1 | **Met** | No `eval`, `exec` or `__import__` in `app/`, `api_guard/` or `lab/` - verified by search, not assumed. |
| V1.5.1 | 1 | **N/A** | No XML is parsed anywhere in the project. There is no XML parser to configure, so XXE has no entry point. |

## V2 — Validation and Business Logic

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V2.1.1 | 1 | **Met** | Validation rules are documented *and* generated from the code rather than described beside it: `docs/SECURITY_ARCHITECTURE.md` carries the field bounds and the permission matrix, and §2 is rendered by `app/scripts/render_permissions.py` with `tests/unit/test_security_architecture_doc.py` asserting the document matches the code cell-by-cell **and** byte-for-byte. A document that drifts from the rules is a red test. |
| V2.2.1 | 1 | **Met** | Pydantic v2 schemas with explicit types, lengths and ranges, positively validated: password 12-128, note content bounded by `NOTE_CONTENT_MAX_LENGTH`, `limit` 1-50 (51 → 422), cursors length-bounded, roles constrained to the `Role` enum **and** to a database `CHECK` constraint (migration `0009`), with `test_the_role_check_constraint_matches_the_role_enum` loading the migration by path and comparing its literal list against the enum. |
| V2.2.2 | 1 | **Met** | There is no client to validate in: every rule runs in the service layer. `test_routes_do_not_query_workspace_tables_directly` reads the route modules' source to assert the routes contain nothing to omit, and the permission matrix is re-asserted over HTTP by `test_the_permission_matrix_is_enforced_over_http`. |
| V2.3.1 | 1 | **Partial** | Sequencing is enforced where it is security-relevant and **not** as a general property. Enforced: a refresh token is single-use, with rotation done atomically in SQL (`UPDATE ... WHERE revoked_at IS NULL RETURNING`) and reuse revoking the whole family; step-up freshness requires a password verification within 10 minutes, read from the database and never from a token claim, and rotation cannot renew it (`tests/unit/test_auth_time_invariant.py` asserts exactly one writer of `auth_time` in the application). **Not** enforced: there is no multi-step business flow (no checkout, no wizard, no onboarding sequence) to order, so the general form of this requirement has no subject here. Marked Partial rather than Met because the requirement is broader than the cases covered. |

## V4 — API and Web Service

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V4.1.1 | 1 | **Met** | See V1.2.1 for the `charset` reasoning, which is the whole substance of this requirement for a JSON API. Content types are consistent across success and error paths because every error goes through one envelope - `app/core/errors.py::error_payload`, one literal `{"detail": ..., "request_id": ...}` in the codebase - and `test_the_refusal_carries_the_same_error_shape_as_every_other_error` asserts the 413 is `application/json` with exactly that field set. |
| V4.4.1 | 1 | **N/A** | No WebSocket endpoints. The application serves 15 HTTP operations and no `ws://` or `wss://` route; `uvicorn[standard]` carries `websockets` as a transitive dependency but nothing in `app/` opens one. |

## V6 — Authentication

35 rows, and the shape of the result is the most useful thing in this document. Password
*storage* and *anti-automation* are the project's strongest areas and are Met with real evidence.
**Credential lifecycle does not exist at all:** there is no password change, no password reset,
no email change. That makes **V6.2.2 a Level 1 failure** - not a deployment concern, not an
accepted risk anybody had written down, and not a frontend question. It is the most significant
finding of this review and it is recorded as **F1** in `docs/FINDINGS.md`.

Sixteen rows are N/A because the application is single-factor with no identity provider. That is
a true statement about scope and a poor statement about strength, so V6.3.3 is deliberately
**Not met** rather than N/A.

### V6.1 Authentication Documentation

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.1.1 | 1 | **Met** | `docs/THREAT_MODEL.md` T2.5/T4.3 and `docs/OWASP_MAPPING.md` document the limiter: two rules on different axes (per IP on every attempt, per email on failures only), the configuration in one `Settings` block, and the **anti-lockout** property the requirement explicitly asks about - `test_the_throttle_never_disables_the_account` reads `is_active` off the row rather than inferring it from a 200, and proves the allowance returns on its own. Accepted costs are named: **R4** (per-process state) and **R5** (a per-email throttle can slow a victim). |
| V6.1.2 | 2 | **Not met** | No context-specific denylist is documented or implemented. Open gap, recorded as **F2**. Small to add and deliberately not added blind: a denylist that rejects "apiguard" teaches an attacker the product name is worth trying, and its value is low beside the breached-password check (V6.2.4/V6.2.12) that is the real missing control. Paired with V6.2.11. |
| V6.1.3 | 2 | **N/A** | One authentication pathway: password → access token + refresh token. No IdP, no social login, no API keys, no alternate path. Asserted rather than assumed by `test_every_published_operation_requires_authentication_or_is_explicitly_public`, which enumerates every operation from `app.openapi()` and calls it with no credential. |

### V6.2 Password Security

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.2.1 | 1 | **Met** | Minimum 12 characters, maximum 128, enforced by the schema: `test_password_length_bounds_are_enforced` and `test_boundary_passwords_are_accepted`. The requirement's floor is 8; its *recommendation* is 15, which this does not meet - recorded as a residual note in `docs/FINDINGS.md` rather than as a pass or a failure. |
| V6.2.2 | 1 | **Not met** | **There is no password-change endpoint.** The API exposes 21 operations and none of them changes a credential; a user who believes their password is compromised cannot rotate it. This is a Level 1 requirement and a genuine product gap, not a deployment question. Finding **F1**. |
| V6.2.3 | 1 | **N/A** | Requires the current and the new password *at password change*, and there is no password change (V6.2.2). Marked N/A because the requirement has no subject, **not** because it is satisfied - it becomes applicable, and must be built into the first version of, whatever closes F1. |
| V6.2.4 | 1 | **Not met** | No check against common or top-3000 passwords. Already recorded as an open gap in `docs/OWASP_MAPPING.md` (reasoning in `docs/DEVELOPMENT_LOG.md` 2026-11-30) and carried here as **F3**, paired with V6.2.12. |
| V6.2.5 | 1 | **Met** | No composition rules at all: length is the only constraint. No requirement for case, digits or symbols, which is current NIST/OWASP guidance. Evidenced by the schema (`app/schemas/`) having no pattern on the password field, and by `test_boundary_passwords_are_accepted`. |
| V6.2.6 | 1 | **N/A** | `type=password` masking is a property of an HTML form. This is a JSON API with no frontend and no form. |
| V6.2.7 | 1 | **N/A** | Paste and password-manager behaviour is likewise a frontend property. Nothing server-side can prevent either, and nothing here tries. |
| V6.2.8 | 1 | **Met** | The password is hashed exactly as received - no truncation, no case folding, no Unicode normalisation. Argon2id has no bcrypt-style 72-byte limit, and `tests/unit/test_security.py::test_long_password_at_the_schema_maximum_is_hashable` proves it at 128 characters with the assertion that matters: *a different password sharing a prefix must not verify*, which is what silent truncation would break. |
| V6.2.9 | 2 | **Met** | The maximum is 128, so 64 is permitted with margin. `test_boundary_passwords_are_accepted` registers at exactly 128; `("p" * 129, ...)` is refused. |
| V6.2.10 | 2 | **Met** | By absence, and by decision: nothing expires a password or forces rotation. No `password_changed_at` column, no maximum age, no "your password expires in N days" path. |
| V6.2.11 | 2 | **Not met** | Consequent on V6.1.2 - there is no documented word list, so nothing uses one. Same finding, **F2**. |
| V6.2.12 | 2 | **Not met** | No breached-password check. The honest form of F3: this is the control that would do the most for password quality here, it requires either a large local dataset or a k-anonymity API call to a third party, and the second conflicts with this project's rule that the application reaches no external host. Recorded with that tension stated, not resolved. |

### V6.3 General Authentication Security

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.3.1 | 1 | **Met** | The documented controls are implemented and tested: `app/core/rate_limit.py`, 22 tests in `tests/integration/test_rate_limit.py`. Non-vacuity is recorded for both rules - removing the per-IP check fails 7 tests, the per-email check 3 - and `test_the_two_login_rules_fire_independently` asserts they trip at **different** attempt counts, so one rule cannot be wearing both names. The limit is enforced **before** the Argon2 verify, asserted on the mechanism by spying on `verify_password` rather than with a stopwatch. |
| V6.3.2 | 1 | **Met** | No default accounts, no seeded users, no fixture user in a migration. The only privileged flag, `is_platform_admin`, defaults to `false`, appears in no input schema, and is settable only by `python -m app.scripts.platform_admin` using the **schema owner's** credential - which the application process does not hold (D2, D7). A fresh database has no account at all until somebody registers. |
| V6.3.3 | 2 | **Not met** | Single factor only. No TOTP, no WebAuthn, no out-of-band code. Recorded as **F4** and deliberately **not** marked N/A: the requirement's subject is "access to the application", which exists here. The project's compensating controls are real but do not satisfy it - step-up re-authentication (V7.3/RFC 9470) re-checks the *same* factor, and that is the distinction this row exists to keep visible. |
| V6.3.4 | 2 | **Met** | There is exactly one pathway and it is asserted behaviourally rather than declared: `test_every_published_operation_requires_authentication_or_is_explicitly_public` calls every operation in `app.openapi()` with no credential and requires 401, with three supporting tests ensuring the public allowlist is non-stale, its entries are genuinely reachable, and no route is hidden from the schema. Verified by adding an unprotected route and watching it fail. |

### V6.4 Authentication Factor Lifecycle and Recovery

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.4.1 | 1 | **N/A** | No system-generated initial passwords and no activation codes. Registration is self-service with a user-chosen password, so there is no initial secret that could outlive its purpose. |
| V6.4.2 | 1 | **Met** | By absence: no password hints, no "secret questions", no knowledge-based recovery. There is no recovery flow at all, which satisfies this requirement and fails V6.4.3. |
| V6.4.3 | 2 | **Not met** | No forgotten-password reset. A user who forgets their password has no route back to the account. The same missing subsystem as F1, and recorded with it: a reset flow is the harder half, because it is an unauthenticated state-changing path with an emailed secret, which is new attack surface this project has deliberately not opened without designing it. |
| V6.4.4 | 2 | **N/A** | No multi-factor mechanism exists to lose (V6.3.3). |

### V6.5 General Multi-factor Authentication Requirements

All five are **N/A**: the application has no lookup secrets, no out-of-band authentication, and no
TOTP. There is no stored second-factor material of any kind, so there is nothing to hash, to seed
from a CSPRNG, to bound the entropy of, or to expire. Each becomes applicable the day F4 is
closed, and the row is kept rather than dropped for exactly that reason.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.5.1 | 2 | **N/A** | No lookup secrets, OOB codes or TOTPs exist, so single-use enforcement has no subject. |
| V6.5.2 | 2 | **N/A** | No lookup secrets are stored. (The analogous control that *does* exist: refresh tokens are stored only as a SHA-256 digest, and carry 256 bits of CSPRNG output - see V7.2.3.) |
| V6.5.3 | 2 | **N/A** | No second-factor seeds are generated. The project's CSPRNG use is `secrets.token_urlsafe` for refresh tokens. |
| V6.5.4 | 2 | **N/A** | No lookup secrets or OOB codes, so no entropy floor applies. |
| V6.5.5 | 2 | **N/A** | No OOB requests or TOTPs, so no lifetime applies. Token lifetimes that *do* exist live in one "token policy" block in `Settings` (D5). |

### V6.6 Out-of-Band Authentication Mechanisms

All three are **N/A**: no PSTN, SMS or phone-based authentication exists, and no phone number is
collected or stored anywhere in the schema.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.6.1 | 2 | **N/A** | No PSTN/SMS OTP delivery. No phone-number column exists in any model. |
| V6.6.2 | 2 | **N/A** | No OOB requests to bind to an originating authentication request. |
| V6.6.3 | 2 | **N/A** | No code-based OOB mechanism to rate limit. (Rate limiting itself is implemented and tested - see V6.3.1.) |

### V6.8 Authentication with an Identity Provider

Three of the four are **N/A** - there is no IdP, no OIDC and no SAML. **V6.8.2 is not**, and
treating the whole section as N/A would have been the easy error: its subject is the signature on
a JWT, and this application issues and verifies JWTs.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V6.8.1 | 2 | **N/A** | No identity providers, so no cross-IdP identity spoofing. Identity is a local `users` row keyed by a unique email (`uq_users_email`). |
| V6.8.2 | 2 | **Met** | The signature is verified **before any claim is trusted**, with the algorithm pinned to `HS256` on decode. A hand-crafted `alg:none` token is refused with 401 in both the unit and the route test, and non-vacuity is recorded: setting `verify_signature: False` fails 6 tests. Overlaps V9.1.1 and V9.1.2, where the same evidence is cited. |
| V6.8.3 | 2 | **N/A** | No SAML assertions are processed. (The analogous replay control that exists: refresh tokens are single-use with reuse detection revoking the family - V7.4.1.) |
| V6.8.4 | 2 | **N/A** | No IdP to report authentication strength or recentness. The project's equivalent is stronger than the fallback this requirement would permit: freshness is read from `refresh_token_families.auth_time` in the **database**, never from a token claim. |

## V7 — Session Management

The project's second-strongest chapter. Sessions here are a first-class subsystem (D5): opaque
refresh tokens stored only as digests, single-use rotation done atomically in SQL, reuse detection
that revokes a whole family, an absolute lifetime that rotation cannot extend, and a `fid` claim
binding every access token to its session so that revocation is immediate rather than "within
fifteen minutes". The gaps are all in the same place: **a user cannot see or manage their other
sessions**, and an administrator cannot terminate one.

### V7.1 Session Management Documentation

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.1.1 † | 2 | **Partial** | Lifetimes are documented and centralised - one "token policy" block in `Settings` (D5), with the absolute family lifetime, the access-token lifetime and the 10-minute step-up window, and `docs/THREAT_MODEL.md` carries the reasoning. **Missing:** there is no *inactivity* timeout to document (V7.3.1), and no written justification for the deviation from NIST SP 800-63B re-authentication intervals that this requirement specifically asks for. The deviation is real and now named in `docs/FINDINGS.md` (**F5**). |
| V7.1.2 † | 2 | **Not met** | Concurrent sessions are **unlimited and undocumented**. Nothing caps how many refresh-token families one account may hold, and no document states the intended behaviour at a maximum, because there is no maximum. Finding **F6**. The design is deliberate as far as it goes - families are independent so that revoking one does not disturb another - but "unlimited" was never written down as a decision, which is what this requirement is for. |
| V7.1.3 † | 2 | **N/A** | No federated identity management and no SSO, so there are no session lifetimes to coordinate across systems. |

### V7.2 Fundamental Session Management Security

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.2.1 | 1 | **Met** | All verification is server-side, in one place: `app/api/deps.py::get_current_user` resolves identity, and `get_active_user` re-reads the user row on **every** request, so deactivation and deletion take effect immediately (`test_a_token_stops_working_the_moment_the_user_is_deactivated`, `test_a_token_for_a_deleted_user_is_refused`). |
| V7.2.2 | 1 | **Met** | Both token types are dynamically generated per session. No static API keys or shared secrets exist as credentials anywhere - the only long-lived secret is `SECRET_KEY`, which signs tokens and is never itself accepted as one. |
| V7.2.3 | 1 | **Met** | Refresh tokens are reference tokens: `secrets.token_urlsafe(REFRESH_TOKEN_BYTES)` with `REFRESH_TOKEN_BYTES = 32`, i.e. **256 bits** of CSPRNG output against the 128-bit floor this requirement sets. Stored only as a SHA-256 digest, and `test_login_stores_only_a_digest_of_the_refresh_token` scans **every column** of the row for the plaintext. |
| V7.2.4 | 1 | **Met** | `start_session()` mints a new family on every password authentication, and rotation issues a new token and revokes the presented one in a single atomic SQL statement (`UPDATE ... WHERE revoked_at IS NULL RETURNING`), proven over 20/20 clean concurrency runs with the non-vacuity result recorded: dropping the `WHERE` condition lets **both** racing threads succeed. |

### V7.3 Session Timeout

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.3.1 † | 2 | **Not met** | **There is no inactivity timeout.** A refresh family stays usable until its absolute expiry regardless of whether it has been idle for the whole period. Finding **F5**, with the trade-off named: an idle timeout on a refresh family is the control that most directly limits the value of a stolen refresh token, and the project has rotation and reuse detection instead - which catch a thief who *uses* the token beside the victim, and do nothing about one who waits. |
| V7.3.2 † | 2 | **Met** | An absolute maximum family lifetime exists and **rotation does not extend it**, which is the half that is usually got wrong: `test_rotation_does_not_extend_the_family_expiry`. A sliding window would mean a stolen family kept alive never faces an expiry at all. |

### V7.4 Session Termination

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.4.1 | 1 | **Met** | **Two independent mechanisms**, both tested, because this application uses self-contained access tokens beside reference refresh tokens. (1) A `jti` deny-list checked on every request. (2) The `fid` claim plus a family-revocation check, which closed a hole the deny-list never saw - logout denied only the `jti` of the token used to log out, leaving an *earlier* token of the same family valid. Non-vacuity recorded for both: 3 tests and 6 tests. |
| V7.4.2 | 1 | **Met** | Disabling or deleting an account terminates every session immediately, because the user row is read on every request rather than trusted from the token: `test_a_token_stops_working_the_moment_the_user_is_deactivated` and `test_a_token_for_a_deleted_user_is_refused`. Deactivation is an operator act (D13), not an API one. |
| V7.4.3 † | 2 | **N/A** | "After a successful change or removal of any authentication factor" - there is no password change and no MFA (F1, F4), so the trigger does not exist. Must be built together with whatever closes F1: a password change that leaves other sessions alive is the defect this requirement exists to prevent. |
| V7.4.4 † | 2 | **N/A** | "All pages ... have easy and visible access to logout" is a UI requirement. `POST /api/v1/auth/logout` exists and ends the session server-side; there are no pages. |
| V7.4.5 † | 2 | **Partial** | An operator can terminate all of one user's sessions, but not through an API and not selectively: `python -m app.scripts.user_status` deactivates an account (D13), which immediately invalidates every session (V7.4.2). **Missing:** no administrator-facing way to terminate a *single* session, and no way to do it without disabling the account - a blunt instrument where the requirement asks for a scalpel. Finding **F7**. |

### V7.5 Defenses Against Session Abuse

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.5.1 † | 2 | **N/A** | No sensitive account attribute can be modified: there is no endpoint to change an email address, a password or an MFA setting. The requirement's subject does not exist - and the step-up gate that *would* serve it is already built and in use on the destructive workspace actions and the audit read, so closing F1 can reuse it rather than invent one. |
| V7.5.2 † | 2 | **Partial** | Users can **view** their security history - `GET /api/v1/users/me/security-events`, 21 tests, behind a 10-minute step-up gate - and can terminate the *current* session by logging out. **Missing:** they cannot enumerate their active sessions, nor terminate a specific other one. So a user who sees a login they do not recognise has no self-service way to end it. Finding **F7**, with V7.4.5. |

### V7.6 Federated Re-authentication

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V7.6.1 † | 2 | **N/A** | No relying-party / identity-provider relationship exists. |
| V7.6.2 † | 2 | **Met** | A session is created only by an explicit password authentication: `start_session()` runs only after `verify_password` succeeds, and nothing else writes a family. Asserted structurally by `tests/unit/test_auth_time_invariant.py`, which proves there is exactly **one** writer of `auth_time` in the whole application and no `UPDATE` that sets it. |

## V8 — Authorization

The core of the project, and the chapter with the most evidence behind it: a single permission
matrix, three separate tables for three separate questions, enforcement in the service layer, and
tenant scoping that lives in the `WHERE` clause so a refusal never has the data to leak.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V8.1.1 | 1 | **Met** | `docs/SECURITY_ARCHITECTURE.md` §2 is the authorization documentation and it is **generated from the code** by `app/scripts/render_permissions.py`, with `tests/unit/test_security_architecture_doc.py` asserting it matches cell-by-cell **and** byte-for-byte. Documentation that can drift from the rules it documents is the normal failure of this requirement; here it is a red test. |
| V8.1.2 | 2 | **Met** | Field-level rules are documented where they exist, and they exist in both directions. **Read:** response schemas are allow-lists (`UserRead` is three fields; the security-events response is type, time and a server-rendered sentence, with **no** raw metadata, so a field added to a metadata schema cannot surface in an API response). **Write:** `extra="forbid"` on every input schema, and the fields that must never be writable (`workspace_id`, `owner_user_id`, `is_platform_admin`) are **absent from the schema** rather than checked. Status depends on the object's state as the requirement notes: `NOTE_PERMISSIONS` is keyed on `(action, visibility)`. |
| V8.2.1 | 1 | **Met** | Function-level access is a matrix lookup in the service layer: `app/core/permissions.py`, 26 unit tests enumerating every role × action against an **independently written** expectation, re-asserted over HTTP. Both completeness directions are tested - `test_every_action_has_a_declared_policy` and `test_every_action_has_an_http_probe` - so neither a policy with no endpoint nor an endpoint with no policy can land. |
| V8.2.2 | 1 | **Met** | The project's central control. Object-level access is enforced **in the query**, not after it: `visible_notes_statement` carries the membership join and the visibility predicate, all four note endpoints start from it, and there is **no `db.get(Note, ...)` anywhere**. Matrix of 3 operations × 8 callers × 2 visibilities, every denied write asserting the row afterwards. Non-vacuity: removing the visibility predicate fails **13** tests, removing the membership predicate **11**. A cross-tenant reference is 404, structurally - the scoped query never loads the row. |
| V8.2.3 | 2 | **Met** | BOPLA is addressed by the same allow-list/absence design as V8.1.2, plus a database layer the application's own credential cannot cross: migration `0012` replaced table-level `INSERT`/`UPDATE` on `users` with **column-level** grants, so `UPDATE users SET is_platform_admin = true` as `apiguard_app` is `permission denied for table users`. Stronger than `extra="forbid"` alone, which is a property of every present and future *schema*; this holds for any `model_dump()` path, any `setattr` loop and arbitrary SQL through the application's connection. Non-vacuity: `GRANT UPDATE ON users` fails 6 tests. |
| V8.3.1 | 1 | **Met** | Every decision is server-side; there is no client. `test_routes_do_not_query_workspace_tables_directly` asserts the routes contain nothing to omit, since API1/API5 failures are bugs of omission. |
| V8.4.1 | 2 | **Met** | Multi-tenancy is the application's primary boundary. `get_membership_or_404` puts the predicate in the `WHERE` clause via an inner join, so **at the point of refusal the function does not know whether the workspace exists** - and `test_a_user_from_another_tenant_gets_404_identical_to_a_nonexistent_workspace` compares body **and** headers byte-for-byte. Both tenants hold data in every such test, so a filter returning nothing cannot pass. Non-vacuity: removing the predicate fails **14** tests. Workspace-scoped roles mean `admin` in workspace A has no privilege in workspace B (D1). |

## V9 — Self-contained Tokens

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V9.1.1 | 1 | **Met** | The signature is verified before any claim is read. PyJWT with `algorithms=["HS256"]`; a tampered token is 401 in both the unit and the route tests. Non-vacuity: `verify_signature: False` fails 6 tests. |
| V9.1.2 | 1 | **Met** | The algorithm allowlist is a single pinned symmetric algorithm, `["HS256"]`, so `none` is impossible and there is no symmetric/asymmetric mix to confuse. A hand-crafted `alg:none` token is refused. The library choice is part of this control: **PyJWT, not `python-jose`**, which has an unfixed algorithm-confusion advisory in its current release (reasoning and sources in `docs/DEVELOPMENT_LOG.md` 2026-11-30). |
| V9.1.3 | 1 | **Met** | Key material comes from one pre-configured source, `SECRET_KEY` in `Settings`, held as a `SecretStr`. The `jku`, `x5u` and `jwk` headers this requirement names are never consulted: PyJWT does not fetch them, and nothing in `app/` reads a token header to locate a key. There is no remote JWKS, so there is no untrusted source to allowlist. |
| V9.2.1 | 1 | **Met** | `exp` and `iat` are required claims and validity is enforced on decode; an expired token is 401. Required claims are enforced by **two** independent mechanisms - PyJWT's `options["require"]` **and** an explicit presence check - added after a non-vacuity probe showed a missing `jti` became a `KeyError` and therefore a 500. Missing-claim coverage is parametrised over `REQUIRED_CLAIMS` itself, so a new claim is covered by construction. |
| V9.2.2 | 2 | **Met** | A `type` claim distinguishes access from refresh and is checked: a `type=refresh` token presented as a bearer credential is refused. This is not theoretical here - refresh tokens are opaque strings (D5), so the only JWT in the system is the access token, and the `type` check is what keeps that true if a second type is ever added. |
| V9.2.3 | 2 | **Met** | `aud` is a required claim and is validated against the configured audience; a wrong-`aud` token is 401. `iss` likewise. |
| V9.2.4 | 2 | **N/A** | One issuer, one audience, one key. There is no multi-audience issuance, so there is no audience-restriction or impersonation case. Becomes applicable if a second service ever shares the signing key - which is the thing this row is here to make somebody think about first. |

## V13 — Configuration

13 rows, 12 of them beyond the project's stated target, and the chapter where this repository's
engineering is strongest and its *operational* story is weakest. The database privilege design
(D7, D10, D12) is the most carefully built thing in the project. There is no secrets-management
solution at all, and credentials are unchanging passwords - which is recorded here and already
half-recorded as **D11**.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V13.1.1 † | 2 | **Met** | `docs/THREAT_MODEL.md` §6 documents the application's communication needs, and they are unusually short: the API talks to **PostgreSQL and nothing else** - no email, no webhooks, no third-party API, no outbound HTTP of any kind. The requirement's second clause, *cases where an end user might supply an external location the application then connects to*, is the SSRF surface, and there are none: no URL field exists in any input schema. The project's only outbound HTTP lives in the CLI, is loopback-only and not configurable (D18), plus the one named advisory lookup (D21). |
| V13.2.1 † | 2 | **Partial** | **Met:** three separate database roles for three separate jobs, with individual accounts rather than a shared privileged one - `apiguard_app` (runtime, owns nothing, no DDL), `apiguard_owner` (schema owner, used only by alembic), and the image's superuser, used **only** for container bootstrap (D7). **Missing:** they authenticate with **unchanging passwords**, which is exactly what this requirement asks applications not to use; it wants short-term tokens or certificate-based authentication. No rotation story exists. Finding **F9**, and the first half of the fix is already designed as **D11** (a `NOLOGIN` owner with a thin login role that must `SET ROLE`), recorded as deliberately not scheduled. |
| V13.2.2 † | 2 | **Met** | The project's strongest configuration control. Privileges are derived from what the code actually does, table by table, and **asserted as an equality in both the table and column dimensions**, so a widened grant is a red test rather than a silent change: `test_the_runtime_role_holds_exactly_the_expected_grants`, with `test_every_table_in_the_schema_is_accounted_for` as the backstop for a table nobody decided about. `audit_events` is `INSERT` + `SELECT` only, which is what makes the append-only trigger enforced rather than advisory. Each migration grants on its own tables (D10), so a grant is versioned with the schema and visible in the PR diff that adds it. Non-vacuity recorded: `GRANT UPDATE ON users` fails 6 tests. |
| V13.2.3 † | 2 | **Met** | No default credentials. The roles are `apiguard_app` and `apiguard_owner`, each with its own generated password, and **three URLs / three passwords** are structurally separate in `Settings` (D7). `app/db/privileges.py` refuses to start in production if the application is connected as the schema owner, so the strongest credential cannot be used by accident as the weakest one's. |
| V13.2.4 † | 2 | **Met** | An allowlist exists at the application layer, where this requirement permits it. For the API the set is empty by construction - it originates no outbound request. For the CLI it is the project's most deliberately narrow control: **three names** (`127.0.0.1`, `localhost`, `::1`), asserted as an equality, with `127.0.0.2` refused although it is loopback and satisfies the resolution rule (D18). Two independent gates with the narrow one first. |
| V13.2.5 † | 2 | **Deployment** | The requirement is specifically about the *web or application server* being configured with an egress allowlist. Nothing here restricts egress at the server, container or network layer - a compromised process could open a socket anywhere the host can reach. The application-layer half is Met (V13.2.4); this half this repository cannot make true. **R14**-shaped, and named in `docs/FINDINGS.md` with the deployment items. |
| V13.3.1 † | 2 | **Partial** | **Met, and tested:** no secret is in source or in a build artifact. `.env` is gitignored, secret-bearing settings are `SecretStr` so a printed repr or a pytest fixture dump cannot leak them, **gitleaks scans the full history on every push** as a required check, and Phase 5 added a pytest plugin that scans each test's captured output *and* its failure report for every live secret value. **Missing:** there is no secrets-management solution - no vault, no KMS, no hardware backing. Secrets are environment variables read from a file on disk. Finding **F10**; a vault is a deployment choice this repository cannot make alone, but "we have none" is the honest status rather than Deployment, because the *design* currently assumes a file. |
| V13.3.2 † | 2 | **Partial** | Least privilege applies to what each secret can *do* - three roles, three passwords, the runtime credential unable to perform DDL or to write `is_platform_admin` even with arbitrary SQL (migration `0012`). It does **not** apply to *access to the secrets themselves*: every value sits in one `.env` readable by the user running the process, with no per-secret access control. Same finding as F10. |
| V13.4.1 | 1 | **Met** | The application serves **no static files and mounts nothing** - verified by search, not assumed - so there is no path through it to `.git` or any other source-control metadata. Nothing in `app/` can read or serve the repository directory. (Whether a *reverse proxy* exposes `.git` is a deployment property, and the application cannot cause it.) |
| V13.4.2 † | 2 | **Met** | Debug surfaces are off in production and this is enforced by configuration validation rather than by convention: `/docs`, `/redoc` and `/openapi.json` are all `None` unless docs are enabled, asserted by `test_docs_return_404_in_production` and the complementary `test_docs_available_in_development` so the control cannot pass by being broken everywhere. Settings validation is fail-closed: production **refuses to start** with the rate limiter disabled, and an unparseable `TRUSTED_PROXIES` entry is refused in every environment. |
| V13.4.3 † | 2 | **Met** | No directory listing is possible: no `StaticFiles`, no mounts, no filesystem path is routed. |
| V13.4.4 † | 2 | **Met** | Measured rather than reasoned: `TRACE /api/v1/auth/login` answers **405** with `Allow: POST`. Starlette routes only the methods a route declares, so TRACE is unroutable everywhere by construction, not by a denylist. |
| V13.4.5 † | 2 | **Met** | Documentation endpoints are off in production (V13.4.2). The two monitoring endpoints are intentional and minimal: `/api/v1/health` and `/api/v1/health/ready`, and the readiness probe is specifically tested not to disclose internals - `tests/integration/test_readiness.py` asserts a database failure's details do not reach the response body while still answering 503. |

## V16 — Security Logging and Error Handling

All 16 rows are Level 2 and therefore all beyond the stated target - and they are in scope
precisely because **V16 has no Level 1 requirements**, so honouring the original aim literally
would have meant reviewing none of this. Error handling and secret redaction are Met with strong
evidence. The gaps are all one shape: **logs are written well and then go nowhere** - no
inventory, no shipping, no retention.

| Req | L | Status | Evidence / reasoning |
|---|---|---|---|
| V16.1.1 † | 2 | **Partial** | The *audit* layer is thoroughly documented: every event type has its own Pydantic metadata model with `extra="forbid"` and `frozen=True`, the schema is a migration, and `docs/OWASP_MAPPING.md` lists what is audited and what deliberately is not. **Missing:** there is no single log inventory covering the *application* log - its format, where it is stored, how access to it is controlled, and for how long it is kept - and for `audit_events` the retention answer is "nothing removes a row, ever" (**R6**). Finding **F8**. |
| V16.2.1 † | 2 | **Met** | Every line carries when, who, where and what: `app/core/logging.py` emits `ts`, `level`, `logger`, `msg` and a `request_id` on every record, with structured `extra` fields per event. The audit row carries actor, workspace, event type, `event_time` and a typed metadata object. |
| V16.2.2 † | 2 | **Met** | Timestamps are UTC with an explicit offset - measured: `"ts": "2026-12-13T07:20:08.145650+00:00"`. Audit rows use `clock_timestamp()` rather than `now()` (migration `0006`), because `now()` is `transaction_timestamp()` and two events in one transaction would share an instant, leaving their displayed order to a random UUID tiebreak. *Time-source synchronisation across components* is an NTP concern and belongs to the deployment. |
| V16.2.3 † | 2 | **Partial** | Behaviour is correct and narrow - logs go to stdout and nowhere else; nothing is broadcast to a third party, and `app/core/logging.py` configures exactly one handler. But the requirement is about conformance to a documented inventory, and the inventory is what F8 says is missing. |
| V16.2.4 † | 2 | **Met** | One JSON object per line via `json.dumps`, which every log processor reads, and a `request_id` on every record so a request's lines can be correlated across modules - `test_request_id_is_attached`. |
| V16.2.5 † | 2 | **Met** | Among the project's best-evidenced controls, at three independent layers. (1) The formatter redacts live secret values: `test_redacts_secrets_in_message_text_and_args`, `test_redacts_structured_extra_fields`. (2) Audit metadata **cannot carry** a credential or an address - per-event-type models with `extra="forbid"`, parametrised over every event type × nine forbidden field names, plus a full-flow test that scans **every column of every row** for both addresses, both passwords, every token and every JWT *segment*. (3) Phase 5's pytest plugin fails the run if any test's captured output or failure report contains a live secret, naming only the secret's *name*. Specific tests exist for the cases that matter most: `test_logs_during_registration_contain_neither_the_password_nor_the_email`, `test_logs_from_a_successful_login_contain_no_credential` (checking each token **segment**), `test_a_rejected_token_logs_only_its_error_type`. |
| V16.3.1 † | 2 | **Met** | Every authentication operation is logged, success and failure, and the **reason** is recorded internally while the response stays byte-identical to the caller (D6): unknown email, bad password, inactive, deleted subject, deactivated subject, reuse detected. `app/services/auth_service.py` logs `login_failed` with its `reason`. **One deliberate narrowing, stated because it is a real limit:** the *audit table* records `login_failed` for **existing accounts only** - an unknown address writes no row - because an attacker would otherwise inflate an append-only table with no cleanup path (R6). The application log still records it, which is what this requirement asks for. |
| V16.3.2 † | 2 | **Met** | Failed authorization is logged, and the interesting part is that it is logged *differently* by intent. An ordinary permission refusal is logged; a **privilege-escalation shape** is logged at WARNING under its own message, `role_assignment_denied`, with the code's comment saying why: "an admin trying to create an admin is not a user bumping into a permission boundary; it is the shape of a privilege-escalation attempt, and it should be findable as one." `last_owner_refused` and `membership_vanished_under_write` are likewise distinct. The L3 clause (log *all* authorization decisions, including sensitive-data access) is **not** met and is not claimed - the one audited *read* is the cross-tenant admin one, deliberately (R6). |
| V16.3.3 † | 2 | **Met** | Attempts to bypass the controls this project names are all logged: `request_body_too_large` with the reason (`content_length` vs the bytes actually sent), rate-limit refusals in `app/api/rate_limit.py`, a rejected `Host` header in `app/core/host_check.py`, `token_rejected` with its error type, and `password_hashing_capacity_exceeded`. **Rate-limit events are logged but not audited**, deliberately and for the same R6 reason as V16.3.1. |
| V16.3.4 † | 2 | **Met** | Unexpected errors and control failures are logged: the unhandled-exception handler, `database_timeout`, `readiness check failed`, and `app/db/privileges.py` logging a privilege check it could not complete. The audit insert runs in the **same transaction** as the action, so a logging failure is not silently swallowed - it rolls the action back and the caller gets a 500 (see V16.5.3). |
| V16.4.1 † | 2 | **Met** | `json.dumps` escapes `\r` and `\n`, so user input cannot forge a log line - and this is asserted, not inferred: `tests/unit/test_logging.py::test_newlines_cannot_forge_log_lines`. The comment at `app/core/logging.py:107` records the reason at the point where someone might replace the formatter. |
| V16.4.2 † | 2 | **Partial** | **The audit trail is strongly protected and the application log is not.** `audit_events` cannot be modified: a statement-level trigger refuses `UPDATE`, `DELETE` **and `TRUNCATE`** (row-level triggers do not fire on `TRUNCATE` at all), and - independently - the application's role holds `INSERT`/`SELECT` only and does not own the table, so it can neither reach the trigger nor disable it (`ALTER TABLE ... DISABLE TRIGGER ALL` → `must be owner of table audit_events`). Non-vacuity: dropping the triggers fails 5 tests; granting `DELETE` fails 2. The one permitted mutation is anonymising a deleted user's `actor_user_id`, constrained to exactly that. **What is not protected:** the application log on stdout, which has no access control in this repository, and `apiguard_owner` plus the bootstrap superuser can still disable the trigger - stated here as it is in the threat model (T2.10). |
| V16.4.3 † | 2 | **Deployment** | Nothing ships logs anywhere. There is no logically separate system, so a host compromise takes the logs with it. This repository cannot close it - stdout is the correct thing for a container to produce - but the gap is real and is recorded with the deployment items (**R14**, finding **F11**). |
| V16.5.1 † | 2 | **Met** | One error envelope for the whole API - `app/core/errors.py::error_payload`, deliberately the only literal `{"detail": ..., "request_id": ...}` in the codebase - returning a generic message with no stack trace, query or key. Asserted from several directions: `tests/unit/test_errors.py` and `tests/unit/test_security_headers.py` scan a 500 body for leak markers, `test_audit_events.py` asserts "the 500 body must not narrate the cause", the 422 handler strips pydantic's `input` field so a validation error cannot echo the submitted value, and the 413 names neither the limit nor the body (the test whose flakiness this phase fixed). |
| V16.5.2 † | 2 | **Met** | The application has exactly one external resource, the database, and degrades rather than breaks: `/api/v1/health/ready` answers **503** when it is unreachable (`test_readiness_503_when_database_unreachable`), connection and statement timeouts are configured (Phase 4a) so a hung database cannot hold a worker indefinitely, and the hashing cap answers 503 rather than queueing unboundedly. No circuit breaker, which would be the pattern for many downstreams; with one, a timeout plus a readiness probe is the proportionate form. |
| V16.5.3 † | 2 | **Met** | Failing closed is a design rule here, and the evidence is that it has *cost* something several times. The audit insert shares the action's transaction, so if it raises, the action rolls back and the caller gets a 500 rather than a 200 with no record. Settings validation refuses to start a misconfigured production process. The family-revocation predicate was **changed** because the original was fail-**open** for a purged family. A `StaleDataError` from a concurrent demotion is converted to the 404 the caller would have got a millisecond later, rather than retried. The rate limiter is checked **before** the Argon2 verify, asserted on the mechanism rather than with a stopwatch. |

---

## The gaps, gathered

Every `Not met`, `Partial` and `Deployment` row above, collected so they can be read without the
other 90. Each has an `F` number and a full entry in **`docs/FINDINGS.md`**, which is the single
list this document feeds.

| # | Gap | Requirements | Shape |
|---|---|---|---|
| **F1** | **No password change.** A user who believes their credential is compromised cannot rotate it. | V6.2.2 (**L1**), with V6.2.3 and V7.4.3 waiting on it | Open gap, product |
| **F2** | No context-specific password denylist. | V6.1.2, V6.2.11 | Open gap, minor |
| **F3** | No common-password or breached-password check. | V6.2.4 (**L1**), V6.2.12 | Open gap, known since Phase 2a |
| **F4** | Single authentication factor; no MFA. | V6.3.3 | Accepted scope limit |
| **F5** | No inactivity timeout, and no documented justification for the deviation. | V7.1.1, V7.3.1 | Open gap |
| **F6** | Concurrent sessions are unlimited **and undocumented**. | V7.1.2 | Open gap, documentation first |
| **F7** | Nobody can enumerate or terminate individual sessions - not the user, not an administrator. | V7.4.5, V7.5.2 | Open gap |
| **F8** | No log inventory; no retention answer for `audit_events` beyond "never". | V16.1.1, V16.2.3 | Open gap, overlaps **R6** |
| **F9** | Database credentials are unchanging passwords, with no rotation story. | V13.2.1 | Accepted, design recorded as **D11** |
| **F10** | No secrets-management solution; secrets are environment variables from a file. | V13.3.1, V13.3.2 | Accepted, deployment-shaped |
| **F11** | Logs are not shipped to a separate system, so a host compromise takes them. | V16.4.3, V13.2.5 | Deployment, **R14** |

**Two observations about that list, which are the point of having made it.**

1. **Nine of the eleven are absences, not defects.** Nothing in the list is a control that was
   built wrong; every one is a control that was never built. That is the expected shape for a
   project that chose depth over breadth, and it is also the shape that a test suite *cannot*
   find - 1625 passing tests say nothing about a password-change endpoint that does not exist.
   This review is the only artefact in the project that could have produced F1, and producing it
   is the argument for having written it.
2. **Two Level 1 requirements are not met** (V6.2.2, V6.2.4). Both are in V6, both are about
   credential lifecycle, and neither was previously tracked as a *standards* gap - V6.2.4 was
   recorded as an open gap in `docs/OWASP_MAPPING.md` since Phase 2a, and **V6.2.2 was not
   recorded anywhere at all** until this review. The project aimed at Level 1 across the board
   and does not reach it. That sentence is the honest summary of this document.

## What was NOT reviewed

Stated because a review's silence is otherwise read as a pass.

- **235 of the standard's 345 requirements.** Eight chapters are out of scope entirely: V3 Web
  Frontend (no frontend), V5 File Handling (no uploads), V10 OAuth/OIDC (no IdP), V11 Cryptography
  (no app-level crypto beyond library-provided hashing and JWT), V12 Secure Communication (TLS is
  a deployment layer - **R14**), V14 Data Protection (partly covered by V8; not reviewed for PII
  handling, and it should be), V15 Secure Coding and Architecture, V17 WebRTC. **V15 is the one
  that deserves a second look** and is not an obvious N/A - it is in scope for any application -
  and it was left out because the project's chapter selection predates it.
- **Every Level 3 requirement**, and the Level 2 requirements of V1, V2 and V4.
- **Penetration testing.** No adversarial testing was performed against this application by
  anybody. The CLI's checks (`docs/FINDINGS.md` §2) run ten specific checks for ten specific
  issues; that is not a penetration test and `docs/samples/` says so in the report itself.
- **Dependency source review.** Provenance was checked per dependency (publisher, PyPI
  attestation, repository) and the artifacts are now hash-pinned, but **no dependency's source
  code has been read.** 45 packages are trusted on provenance alone.
- **The deployment.** There is no deployment. Nine rows touching TLS, egress, log shipping and
  secret storage are assessments of *this repository*, and a real deployment would need its own
  review of all of them.
- **A second reader.** The most important omission. The author of the controls wrote this
  assessment of them, which is the condition **R11** names as the project's weakest control,
  applied here to the document that grades everything else.
