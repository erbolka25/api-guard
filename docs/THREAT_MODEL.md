# Threat Model — API Guard Notes API

- **Version:** 0.5 (Phase 6b: accepted risks R16 and R17 - the security-testing CLI writes to its target, and a deliberately vulnerable application lives in this repository)
- **Date:** 2026-12-11 (first written 2026-11-30)
- **Version history, because two bumps were missed and that is recorded rather than quietly fixed (D12):** R14 was added in Phase 4b and R15 in Phase 6a while this line still said 0.4. The *content* of both was dated in place and is accurate; it was this header that was not maintained, for the second time.
- **Status:** Draft. Revisit at the end of Phases 4 and 7.
- **Note on the version line:** it stood at "0.3 (Phase 2a)" until 2026-12-08 while phases 2b-3c-2
  were adding sections to this document, so it understated the file's age by six phases. Recorded
  rather than quietly corrected (decision D12): the *content* added in those phases was dated in
  place and is accurate; it was this header that was not maintained.

This document describes what we protect, who we protect it from, where the trust boundaries are, and which threats the MVP will address. It is a planning document. It does not show that any control works; the security test suite (Phase 5) has to show that.

---

## 1. System overview

A multi-tenant REST API (FastAPI + PostgreSQL). **Users** sign up and authenticate. They belong to **Workspaces** through **Memberships**, and each membership carries one role. **Notes** live inside exactly one workspace. Security-relevant actions write **Audit events**.

### Roles (per workspace, stored on the Membership)

| Role | Can do (planned) |
|---|---|
| `member` | Read notes in the workspace; create notes; edit/delete **own** notes |
| `admin` | Everything `member` can, plus edit/delete **any** note in the workspace, invite/remove `member`s, read the workspace audit log |
| `owner` | Everything `admin` can, plus change roles (including promoting to `admin`), transfer ownership, delete the workspace. Exactly one per workspace. |

> **Design decision D1 (confirmed 2026-11-24): workspace roles are workspace-scoped only.** `owner`, `admin` and `member` live on the Membership row. A user who is `admin` in workspace A has **no** privileges in workspace B.

> **Design decision D2 (confirmed 2026-11-24): platform administration is a separate boolean, `User.is_platform_admin`.**
> - Default `false`. It guards **only** routes under `/api/v1/admin/*`.
> - It is **never settable through any API request**. No create, update or PATCH schema contains the field, and input schemas use `extra="forbid"`, so sending it gives a 422 and does not silently drop the field.
> - It can be set **only by a local management script** run on the server (e.g. `python -m app.cli.grant_platform_admin <email>`), which writes an audit event.
> - It does **not** grant workspace roles. A platform admin is not a member of a workspace and gets no access to its notes through `/api/v1/workspaces/*`. Any future platform-admin capability over tenant data must be an explicit `/api/v1/admin/*` route with its own audit event.
> - Why: privilege escalation needs a path from the API to the flag. Keeping it out of every API schema and every service method that handles request data removes that path entirely, instead of guarding it with a role check that someone could get wrong.

### Entities

```
User 1───* Membership *───1 Workspace 1───* Note
                │                  │
                └─ role            └───* AuditEvent (actor_user_id, action, target, ts)
```

---

## 2. Assets

Ordered by impact if compromised.

| # | Asset | Why it matters |
|---|---|---|
| A1 | **Note contents** of each workspace | The core tenant data. A leak across workspaces is the worst realistic failure for this app. |
| A2 | **Credentials**: password hashes, JWT signing key (`SECRET_KEY`), DB credentials | Whoever has these can impersonate any user or read the whole DB. |
| A3 | **Membership / role data** | Changing it is privilege escalation. Whoever controls roles controls access to A1. |
| A4 | **Access tokens** (JWT) in transit and in clients | A stolen token means a stolen session until it expires. |
| A5 | **Audit log integrity** | Needed to detect and investigate abuse. An attacker wants to erase or forge it. |
| A6 | **User PII**: email addresses | Privacy, and the ability to enumerate accounts. |
| A7 | **Service availability** (DB connections, CPU) | Unbounded queries or payloads can degrade the service for every tenant. |

---

## 3. Trust boundaries

```
  UNTRUSTED                       │ TB1: network edge / HTTP parsing
                                  │
  ┌──────────────┐   HTTPS (prod) │  ┌───────────────────────────────────────────────────┐
  │ Client       │ ─────────────────▶│  FastAPI process                                  │
  │ (browser,    │   JSON + Bearer│  │                                                   │
  │  curl, CLI,  │   JWT          │  │  Route layer   ── parses/validates input (Pydantic)│
  │  attacker)   │◀──────────────── │  │      │          authenticates token → current_user │
  └──────────────┘                │  │      │                                            │
                                  │  │ ═════╪══ TB2: identity → authorization ══════════ │
                                  │  │      ▼                                            │
                                  │  │  Service layer ── "may THIS user do THIS action    │
                                  │  │      │            on THIS object in THIS workspace?"│
                                  │  │      │                                            │
                                  │  │ ═════╪══ TB3: app → data store ══════════════════ │
                                  │  │      ▼                                            │
                                  │  │  Repository (SQLAlchemy, parameterised queries)   │
                                  │  └──────┼────────────────────────────────────────────┘
                                  │         │ TB3 (network, Docker-internal)
                                  │  ┌──────▼──────────┐       ┌──────────────────────┐
                                  │  │ PostgreSQL      │       │ Config / secrets     │
                                  │  │ (all tenants in │       │ (.env, env vars)     │
                                  │  │  shared tables) │       │ TB4: deploy-time     │
                                  │  └─────────────────┘       └──────────────────────┘
                                  │
  TB5 (logical, inside the DB): workspace_id separates tenants. Nothing physical
  enforces it. Every query has to carry it, and only application code ensures that.
```

| Boundary | What crosses it | What has to be true |
|---|---|---|
| **TB1** Network edge | Raw HTTP from anyone | Treat all input as hostile. Validate shape, size and types. Reject unknown fields. |
| **TB2** Identity → authorization | An authenticated `User` | "Authenticated" does **not** mean "authorised". Check every object access against membership + role. |
| **TB3** App → DB | Queries | Parameterised only. Least-privilege DB user. |
| **TB4** Deploy-time config | Secrets | Never in source. Fail closed if missing in production. |
| **TB5** Tenant isolation (logical) | Rows of different workspaces in one table | Scope every read and write by `workspace_id` derived from a verified membership, **never** taken from client input alone. |

TB5 is the boundary this project is mostly about. Shared-table multi-tenancy is common, cheap, and easy to get wrong.

---

## 4. Actors

| Actor | Has | Wants (if malicious) | Main threat to |
|---|---|---|---|
| **Anonymous** | Network access to the API | Account takeover, user enumeration, resource exhaustion, info leaks from errors/docs | A2, A4, A6, A7 |
| **Authenticated member** | Valid token, `member` role in ≥1 workspace | Edit/delete others' notes, self-promote, read the audit log | A1, A3, A5 |
| **Workspace owner** | `owner` role in their workspace | Usually benign. Risks: removing themselves leaving zero owners, or reaching beyond their own workspace | A3 (integrity) |
| **Workspace admin** | `admin` role | Promote self to owner, demote the owner, remove other admins, tamper with the audit log | A3, A5 |
| **Platform admin** | `is_platform_admin = true` (set only via local script) | Usually benign. Risks: a compromised platform-admin account. Assume `/admin/*` routes are the most attractive target. | A3, A5, A6 |
| **Attacker with a valid account** ⚠️ | Can sign up freely, **owns their own workspace**, valid token | Read/modify **another tenant's** notes by changing IDs (BOLA), mass-assign `role`/`workspace_id`/`author_id`, scrape at scale | **A1**, A3, A6, A7 |

The attacker with a valid account is the most important actor. Signup is open, so "authenticated" says almost nothing about trust. Nearly every serious API breach in OWASP's data comes from this actor, not from the anonymous one.

---

## 5. Threats mapped to OWASP API Security Top 10 (2023)

Each threat names the actor, the concrete attack on **this** app, and the asset hit.

### API1:2023 — Broken Object Level Authorization (BOLA)
- **T1.1** An attacker with a valid account calls `GET /api/v1/workspaces/{their_ws}/notes/{note_id}` with a `note_id` from another workspace. The handler loads the note by `id` only, so it returns another tenant's data. → A1
  *(**Addressed in Phase 3b**, and the route shape changed in a way that removes this threat's mechanism entirely. **The endpoint is `GET /api/v1/notes/{id}`, flat, with no workspace id in the path.** As written above, the attack works by supplying **two** identifiers - a workspace the attacker belongs to and a note they do not own - so that a handler checking membership of the *path* workspace while loading the note by id alone passes its check and returns the foreign row. That is the bug: two sources of truth for which tenant the object is in, and trusting the path over the row. A flat route has only one identifier, so there is nothing to mismatch; the note's own `workspace_id` is the only answer available, and `visible_notes_statement` joins the caller's membership to **it**. Non-vacuity: removing the membership predicate fails 11 tests.)*
- **T1.2** Same attack on `PATCH`/`DELETE` → integrity loss of A1.
  *(**Addressed in Phase 3b.** Same scoped query - `authorize_note_action` resolves the note through it before any permission question - so a write path cannot reach a row a read path could not. Every denied `PATCH` and `DELETE` in the test matrix asserts **the row afterwards**, not only the status: a handler that refused the response after the service had committed would pass a status-only test and have modified another tenant's data.)*
- **T1.6** **A workspace owner or admin reads, edits or deletes a member's `private` note.** The caller is a legitimate member of the right workspace with the most privileged role in it, so every tenant-boundary control passes; the only thing standing between them and the content is the object-level policy. A moderation branch written as `if is_author or role in (OWNER, ADMIN)` - which looks finished - grants exactly this, because it tests the role without re-testing the visibility. → A1
  *(**Addressed in Phase 3b.** `NOTE_PERMISSIONS` is keyed on `(action, visibility)`, so the visibility is half of the lookup and cannot be omitted from a decision. The refusal is a **404, not a 403**: the scoped query's visibility predicate means the note is never loaded, so the owner is not told it exists - otherwise they could enumerate ids and learn how many private notes a colleague keeps and when they were written. Non-vacuity: removing the visibility predicate fails 13 tests; widening the private-delete cell fails 7.)*
- **T1.7** **A note is moved into the attacker's workspace by `PATCH`.** A cross-tenant *write* that reads nothing, so no read-side predicate can stop it: `PATCH /notes/{id}` with `{"workspace_id": "<mine>"}` would relocate another tenant's content - carrying its text - with no read ever authorized. The mirror attack is `{"owner_user_id": "<me>"}`, which transfers the authorship that edit and delete are granted on. → A1, A2
  *(**Addressed in Phase 3b**, and **not by a check**: neither field exists on `NoteUpdate`, so `extra="forbid"` refuses the request during validation with a **422** before a handler runs. The distinction matters - a refusal is a line of code that can be deleted, inverted or forgotten on the next endpoint, and an absent field cannot be. The service signature matches: `update_note` has no parameter for a workspace or an owner, so a field that somehow got past the schema would have nowhere to go.)*
- **T1.3** The attacker calls `GET /api/v1/workspaces/{victim_ws}/notes` without being a member. *(The workspace half is **addressed in Phase 3a**: `get_membership_or_404` resolves the caller's membership of that specific workspace with the predicate in the query's WHERE clause, and a non-member gets a **404 byte-identical** to a workspace that never existed - 403 would be an existence oracle. Both tenants have data in the tests, so a filter returning nothing cannot pass. Non-vacuity: removing the membership predicate fails 14 tests. **The notes half is addressed in Phase 3b**: the endpoint is `GET /api/v1/notes?workspace_id=`, which resolves membership of the named workspace first - so a non-member gets the workspace 404 and cannot use it to discover which workspace ids exist - and then filters per row through the same predicate the single-note endpoint uses. Two independent reasons another tenant's note cannot appear: the gate, which is a check, and the join, which is the shape of the query.)* → A1
- **T1.4** `GET /api/v1/workspaces/{ws}/audit-events/{id}` across workspaces. → A5
- **T1.5** `GET /api/v1/users/me/security-events` returns another user's audit rows, because the handler filters after loading rather than in the `WHERE` clause, or because a `user_id` parameter is added later "for admin convenience". *(Addressed in 2c-3: the route takes NO user identifier at all - asserted against the OpenAPI schema - and the scoping predicate is in the query. Non-vacuity: removing `actor_user_id` from the `WHERE` clause fails 8 tests.)* → A5
- *Why sequential integer IDs make it worse:* they are guessable. UUIDs **reduce** guessability but are **not** an access control. The fix is the authorization check.

### API2:2023 — Broken Authentication
- **T2.1** Weak password storage (fast hash, no salt) → offline cracking after a DB leak. → A2
- **T2.2** JWT accepted with `alg: none`, with the wrong algorithm, expired, or signed with a weak/default key. → A4
- **T2.3** Long-lived tokens with no expiry → a stolen token works indefinitely. → A4
- **T2.4** Login errors that differ between "no such user" and "wrong password" (in message or timing) → user enumeration. → A6
- **T2.5** No throttling on `/auth/login` → online password guessing by others. *(We defend against this. We never build it.)* *(Addressed in 2c-2: per-IP and per-email sliding-window limits, throttling and never lockout. Accepted costs R4 and R5.)* → A2
- **T2.6** A stolen **refresh token** is replayed indefinitely and undetectably, because nothing distinguishes the thief's use from the owner's → a permanent shadow session. *(Addressed in 2c-1: single-use rotation + reuse detection revoking the family. See R2 for the accepted cost.)* → A4
- **T2.7** "Log out" does not log out: the access token keeps working until it expires, or the refresh token mints a replacement immediately. *(Addressed in 2c-1 for the token used to log out, and in 2c-3 for an EARLIER token of the same family, whose `jti` the deny-list never saw - see the CORRECTION follow-up.)* → A4
- **T2.8** Refresh tokens stored in plaintext, so a database leak (backup, read-only SQLi, over-broad grant) yields directly replayable long-lived credentials. *(Addressed: only a SHA-256 digest is stored.)* → A2/A4
- **T2.9** Revocation cannot reach an access token: it names no session, so revoking a refresh family stops the holder minting new access tokens and leaves the one they hold working for its remaining lifetime. Reuse detection then ends a thief's ability to *renew* access rather than their access. *(Addressed in 2c-3 by the `fid` claim and a family-revocation check on every request. This threat was initially MISSED - see the CORRECTION in §8.)* → A4
- **T2.10** The audit trail is editable by the process that writes it, so a compromise can erase its own traces. *(**Addressed as scoped, in Phase 2e** - see "What remains of T2.10" in section 8. Two independent mechanisms: a trigger refusing `UPDATE`/`DELETE`/`TRUNCATE`, and a runtime role holding `INSERT`+`SELECT` only which does not own the table, so it cannot disable the trigger either. Re-run as that role rather than reasoned about: `ALTER TABLE audit_events DISABLE TRIGGER ALL` → `must be owner of table audit_events`. **Not** addressed against the migration credential or the bootstrap superuser, which the application process does not hold.)* → A5

### API3:2023 — Broken Object Property Level Authorization
- **T3.1 Mass assignment:** `PATCH /notes/{id}` with body `{"workspace_id": "...", "author_id": "..."}` moves a note into another tenant or forges authorship. → A1, A3
  *(**Addressed in Phase 3b.** Neither field exists on `NoteUpdate`, and `NoteCreate` has no `owner_user_id`, `id`, `created_at` or `updated_at` - so each is a **422 from validation with nothing written**, asserted per field with the row compared before and after. Full reasoning under T1.7: absence rather than refusal. `NoteUpdate` also refuses an explicit `null` on all three of its real fields, because `{"title": null}` and an omitted `title` are indistinguishable by the time a normal validator runs, and they mean opposite things.)*
- **T3.2** `PATCH /memberships/{id}` by a `member` with `{"role": "owner"}`. *(No such endpoint exists yet - 3c - and 3a's create/add schemas use `extra="forbid"`, so `role` and `workspace_id` in a body are a 422 with nothing written. Note also that the runtime role has no UPDATE grant on `workspace_memberships`, so a role change is not expressible by the application at all.)* → A3
- **T3.4 Platform-admin escalation by mass assignment:** signup (`POST /auth/signup`) or profile update (`PATCH /users/me`) with `{"is_platform_admin": true}`. If any input schema or `model_dump()` → ORM update path accepts it, any user becomes a platform admin. → A3 (all tenants). Prevented by decision D2.
  *(**Addressed in Phase 3c-2, in two layers that fail independently.** Layer one is the schema:
  the flag appears in **no** input schema in the application - asserted by sweeping every schema
  in `app.openapi()`, not by checking the four that exist today - and every input schema uses
  `extra="forbid"`, so the field in a body is a **422 with nothing written**. Layer two is the
  database: migration `0012` replaced the runtime role's table-level `INSERT`/`UPDATE` on `users`
  with **column-level** grants that do not include `is_platform_admin`, so
  `UPDATE users SET is_platform_admin = true` as `apiguard_app` is `permission denied for table
  users`.*

  *Why both. Layer one depends on a property of every present and future schema, and the
  threat as written is not only about a schema - it is about any `model_dump()` → ORM path. A
  future endpoint that passed a validated dict into an ORM update, or any `setattr` loop over
  caller-controlled keys, would be inside layer one and stopped by layer two anyway. Layer two is
  also the layer that holds if the process is compromised rather than merely misused: an attacker
  with arbitrary SQL through the application's own connection still cannot grant themselves the
  flag. What layer two does **not** stop is the owner or superuser credential, which no API
  request holds (and see H3).*

  *The measured baseline, before the migration, is recorded in the migration's docstring: both
  `UPDATE users SET is_platform_admin = true` **and** an `INSERT` creating a ready-made platform
  admin were permitted for `apiguard_app` - so closing only `UPDATE` would have left D2 half
  made.)*
- **T3.3 Excessive data exposure:** `GET /users/me` or the member list returns `password_hash`, internal flags, or other members' emails to people who should not see them. → A2, A6
  *(**Narrowed in Phase 3b** for notes: `NoteRead` is a seven-field allow-list. It exposes `owner_user_id` - a UUID, deliberately not an email address or display name, so a shared note says who wrote it without handing out contact details - and carries no workspace name, no author profile, and no `can_edit`/`can_delete` flags. The flags are omitted on purpose: they would be a second rendering of §2.4 computed per row, free to disagree with `NOTE_PERMISSIONS` the day somebody writes it with one conjunct missing.)*
- **T3.5** **A list endpoint discloses by redaction.** A note list that returned another member's private note as `{"id": ..., "title": "[redacted]"}` would leak its existence, its id and its creation time - defeating the 404 on the single-note endpoint, which exists precisely so that a workspace admin cannot learn how many private notes a colleague keeps. → A1
  *(**Addressed in Phase 3b**: the list and the single-note endpoint are **the same predicate** (`visible_notes_statement`), so a row the caller could not fetch is absent rather than redacted. `test_the_list_shows_shared_notes_and_the_callers_own_private_ones` asserts the private note is absent by id, and `test_an_owner_sees_no_more_of_the_list_than_a_member_does` asserts the owner's view equals a plain member's - stated as a relationship between two callers rather than against a literal, so it cannot pass with both lists wrong.)*

### API4:2023 — Unrestricted Resource Consumption
- **T4.1** `GET /notes?limit=1000000` → huge query and response. → A7
  *(**Addressed in Phase 3b**: `limit` is `Query(ge=1, le=50)`, so anything outside that is a 422 from the framework before a query runs, and pagination is keyset rather than `OFFSET` - so page *k* costs what page 1 costs instead of making the database produce and discard *k* x 20 rows. The cursor is capped at 256 characters.)*
- **T4.2** A note body of 50 MB → memory pressure. → A7
  *(**Addressed in Phase 4a.** The field bounds from 3b still stand - `title` at 200 characters and `content` at 20 000, in the schema, in the column type and in a `CHECK` constraint using `char_length` rather than `octet_length`, because the schema counts characters and a byte-based database check would refuse content the schema accepted the moment somebody writes in Cyrillic - and 3b recorded honestly that they were not an answer to this threat: they are enforced by pydantic, which runs **after** the body has been read in full and handed to a JSON parser, so they bounded what was stored and nothing about what was spent.*
  *4a adds the ceiling that was missing: `MAX_REQUEST_BODY_BYTES`, 128 KiB by default, enforced in ASGI middleware **before the application is entered**. Two checks, and the second is the one that cannot be evaded: an oversized `Content-Length` is refused without reading a byte, and the bytes are then counted as they arrive, so a request with no `Content-Length` at all (`Transfer-Encoding: chunked`, or HTTP/2) and one whose header lies low are both refused on what was actually sent. A limiter that trusted the header would refuse the honest client declaring 50 MB and accept the attacker declaring nothing.*
  *The middleware reads the body itself and replays it, rather than wrapping `receive` and aborting mid-read, because by the time a route calls `await request.body()` FastAPI has already resolved every dependency - for `POST /notes` that is a token decode, a database session, a user lookup and a membership check. Refusing earlier means **the route function never runs**, which is the difference between bounding consumption and reporting on it. The cost: no endpoint can stream a request body, which nothing here does - and there is **no per-route exemption**, which is decision **D16** rather than an oversight: an opt-out with no user today would be a documented, tested way to switch the ceiling off, so adding a streaming endpoint has to mean changing this middleware on purpose.*
  *The number is derived, not chosen: 20 000 content characters at up to 6 bytes each when a client `\uXXXX`-escapes them, plus a 200-character title, plus the envelope, is ~121 000 bytes. `tests/unit/test_resource_limits_config.py` re-derives it from `NOTE_CONTENT_MAX_LENGTH`, so raising the schema bound is a failing test rather than a silent mismatch. What it deliberately does not cover: 20 000 *astral* characters escaped as surrogate pairs, 12 bytes each - that body gets a 413, and no real client sends it.*
  *The writes-per-caller limit from 3b (120/hour, ~2.4 MB/hour per account) is unchanged and is the other half: this ceiling bounds one request, that one bounds one account.*
  *Still open, and stated in the README rather than implied: **this is one process's ceiling, not an edge control.** A reverse proxy should enforce the same bound in front, because nginx or an ALB refuses before a Python process is involved at all.)*
- **T4.3** Unthrottled signup/login/refresh → resource use plus enabling T2.5. Each login costs a real Argon2id verify (~24 ms, a 19 MiB allocation) and pays it even for addresses that do not exist, because of the timing equaliser; each refresh is a database write on an unauthenticated endpoint. → A7
  *(**Addressed in 2c-2 for request rate, and in 4a for the two things a rate limit cannot bound.** 2c-2's ordering is still the control - the limit is checked BEFORE the hash, or a refused request would have paid for it in full - and 2c-2's own report named what it did not do.*
  ***Concurrency.** A rate limit bounds requests *per key per window*. Ten permitted logins arriving in the same millisecond from ten different source addresses are ten separate per-IP buckets, each perfectly happy, and each one really allocates `ARGON2_MEMORY_KIB`: ~190 MiB at ten, ~950 MiB at fifty, and past the machine's memory the failure mode is the OOM killer, which takes the whole process rather than one request. The limiter cannot see that as one event, because from its point of view it is not one. 4a caps concurrent in-flight hashes at `MAX_CONCURRENT_PASSWORD_HASHES` (8 by default: 8 x 19 456 KiB = **152 MiB** worst case), waits `PASSWORD_HASH_WAIT_TIMEOUT_MS` (250 ms) for a slot, then answers 503 with `Retry-After`. Never an unbounded queue: the timeout is one bound and the ASGI threadpool is the other, since a request can only be waiting if it already occupies one of its threads.*
  *The cap is taken **inside `hash_password` and `verify_password`**, not at the call sites, and that placement is the whole control rather than a tidiness choice. `authenticate_user` pays a dummy Argon2 verify on the unknown-address path so that response time does not reveal whether an account exists (decision D4). A cap around the *real* verify alone - the obvious place, since that is the one that "matters" - would mean that under saturation an unknown address answers fast with a 401 while a real one waits and then 503s: **an account-existence oracle rebuilt out of the mitigation for an account-existence oracle**, and a far sharper one than the original, because the signal is hundreds of milliseconds instead of microseconds and an attacker can create the condition themselves. Capping the primitive means the dummy verify is capped by construction, and a route added later that hashes a password inherits the cap without knowing it exists.*
  ***Unbounded waiting in the database.** 4a sets `statement_timeout` (5 s) and `lock_timeout` (2 s) as connect options on the application's engine. `lock_timeout` is the one that matters for 3c-1: its `SELECT ... FOR UPDATE` makes the second of two racing requests *block*, which is the mechanism and is correct, but a waiter with no ceiling waits for as long as the holder is stuck while holding a connection, a worker thread and an open transaction. It is configured **below** `statement_timeout` so a lock wait always loses first and is always reported as itself (SQLSTATE 55P03, not 57014) - "a query is too slow" and "a lock is held too long" have different causes and different fixes, and they would otherwise be indistinguishable in the log precisely when the difference matters. Both become a clean 503, never a raw 500 and never a driver message, which would carry the statement, the table and column names, and for a connection failure the host and the username.)*
- **T4.4** A rate limiter keyed on a **spoofable** value is no limiter: if `X-Forwarded-For` is believed unconditionally, an attacker increments it per request, lands in a fresh bucket every time, and the control reports healthy while counting nothing. The same header also lets them attribute their traffic to an address of their choosing and throttle a third party. *(Addressed in 2c-2: the header is ignored unless the direct peer is in `TRUSTED_PROXIES`, which is empty by default, and the list is then read right-to-left so the client-supplied prefix is never believed.)* → A7
- **T4.5** The limiter's own keyspace is attacker-controlled (a source address, an email in a request body), so an uncapped table makes the control that prevents resource exhaustion the cheapest way to exhaust memory. *(Addressed: the entry count is capped, expired entries are swept and the rest evicted LRU. See R4 for what eviction costs.)* → A7

### API5:2023 — Broken Function Level Authorization (BFLA)
- **T5.1** A `member` calls admin-only functions: `DELETE /workspaces/{ws}/members/{id}`, `GET /workspaces/{ws}/audit-events`. *(**Addressed for the removal endpoint in 3c-1**, which now exists: a `member` is refused `member:remove` by the matrix, asserted over HTTP for every role x action pair, and the refusal leaves the row in place - a 403 and a write are different claims and the test asserts both. The audit-events endpoint is still 3c-2. **What changed against this threat's favour:** the 3a note here said member removal was “not reachable even by a compromised process” because the runtime role held no UPDATE or DELETE on `workspace_memberships`. It holds both now - the endpoint cannot work without them - so that second line of defence is gone and the application's own check is the only one. Named rather than quietly dropped.)* → A3, A5
- **T5.2** An `admin` calls owner-only functions: `DELETE /workspaces/{ws}`, or promotes someone to `owner`. *(**Addressed in 3c-1**, and it took three tables rather than one. `PERMISSIONS` says an admin may change roles at all; `MANAGEABLE_ROLES` says whose membership they may act on (members only); `ASSIGNABLE_ROLES` says which role they may grant (`member` only). Checks 3 and 4 are both needed and neither implies the other: an admin demoting an admin passes the assignment check and must fail the management check, and an admin promoting a member to admin passes the management check and must fail the assignment check. The point worth keeping: this attack arrives through an endpoint the admin IS allowed to call, so no check on the endpoint could catch it. `workspace:delete` is `owner` alone, and an admin sending the **correct** `confirm_name` is still refused - the confirmation is a deliberation control, not an authorization factor. There is deliberately no transfer-ownership endpoint: the flow is promote-then-step-down, so `owner` is granted in exactly one place.)* → A3
- **T5.3** An `admin` demotes or removes the `owner`. *(**Addressed in 3c-1.** Refused by `MANAGEABLE_ROLES`, which gives the admin row `{member}` and nothing else - so an admin may not act on an owner **or on a peer admin**. The peer cell is the one a reader should look at twice: without it, one admin could demote every other admin and be the only administrator left, which is the quiet version of this same takeover. The refusal is **403, not 409**, even when the owner they aimed at is the last one, so the status cannot be used to count the workspace's owners.)* → A3
- **T5.4** A non-platform-admin (including a workspace `owner`) calls `/api/v1/admin/*`. Also: a workspace role check gets reused for `/admin/*` by mistake, so a workspace owner passes as a platform admin. → A3, A6
- **T5.5** A platform admin reaches tenant notes through ordinary `/api/v1/workspaces/*` routes because the service layer short-circuits on `is_platform_admin`. → A1
  *(**Addressed in Phase 3c-2 by absence, which is the only way this one can be addressed.**
  `is_platform_admin` appears nowhere in `app/core/permissions.py` and `authorize()` has no
  branch for it, so there is no short-circuit to disable. Asserted over HTTP rather than by
  reading the code: a real committed platform administrator who can read **every** audit row in
  the deployment - including the rows recording what happens inside workspace A - gets the
  ordinary non-member **404** from workspace A itself, and their own workspace list is empty.
  The 404 and not a 403: a platform administrator is a non-member like any other and must not be
  able to learn that a workspace exists from a status code.)*

### API6:2023 — Unrestricted Access to Sensitive Business Flows
- **T6.1** Automated mass signup to create many workspaces/accounts (spam, enumeration staging). *(Bounded in 2c-2: 5 registrations per hour per source address.)* → A6, A7
- **T6.2** Invite-flow abuse: spamming invites to arbitrary emails. → A6, A7
- **T6.3** **Workspace deletion is this product's one irreversible flow.** One request destroys a tenant: the cascade takes every membership and every note with it, there is no undo and no soft delete, and the only survivor is the audit trail. The ways it gets sent without deliberation are the threat - a mis-wired client, a double-clicked button, a retried script, a request forged from another origin, or a stolen token used by somebody who never has to prove they know the password. *(Addressed in 3c-1 with three independent controls, and the independence is the design: `owner`-only authorization, a **step-up freshness gate** so a live stolen token is not enough, and a **typed confirmation** of the workspace's exact name so the request cannot be sent by accident. Each is tested on its own, and a caller who satisfies two of the three is still refused.)* → A3, A6
- **T6.4** **Mass eviction.** An owner or admin with a live token can remove every member of a workspace, one request each, bounded only by the general write limiter. *(Partly addressed: every removal is audited with the target, the role they held and whether they left voluntarily, and removal destroys no content (R10) so the damage is undone by re-adding. **Not addressed:** nothing rate-limits destructive actions specifically, and a thief with a live token needs no freshness to evict a plain member or demote an admin - that line is drawn at `owner` deliberately, and the cost is stated in §4 of SECURITY_ARCHITECTURE.md and tested as `test_a_stale_caller_may_still_remove_a_plain_member`.)* → A3, A6
- **T6.5** **Zero-owner workspace.** Not an abuse of a flow so much as a way to brick a tenant: two owners demoting each other at the same instant, each seeing the other and concluding somebody will be left. The result is a workspace nobody can administer and nobody can delete. *(Addressed in 3c-1 by a row lock on the owner memberships, because a Python check cannot see the conflict it exists to prevent - the other transaction's write is invisible until it commits. Demonstrated over 20 consecutive runs, and the blocking path proved separately with a `lock_timeout`.)* → A3, A6
- *Otherwise lower relevance for a notes app.* There is no purchase or reservation flow to abuse.

### API7:2023 — Server-Side Request Forgery (SSRF)
- **Current design: no feature fetches user-supplied URLs**, so there is no SSRF surface in the MVP.
- **T7.1 (future)** A "link preview" or "import note from URL" feature would make the server fetch `http://169.254.169.254/` or `http://db:5432`. → A2
- Recorded so that adding such a feature triggers a threat-model update.

### API8:2023 — Security Misconfiguration
- **T8.1** `/docs`, `/redoc` and `/openapi.json` exposed in production → free attack-surface map. *(Addressed in Phase 1: the three URLs are `None` when `ENVIRONMENT=production`. Phase 4b adds the consequence that matters for T8.4 - the relaxed `Content-Security-Policy` those pages need is **not built** in production, so it is absent rather than unreachable.)*
- **T8.2** Debug mode or stack traces in 500 responses leak file paths, SQL and versions. → A2 *(Addressed in Phase 1 by the generic error handler; re-asserted in 4b on the forced 500, which is the one response that bypasses every middleware - see T8.4.)*
- **T8.3** `CORS allow_origins=["*"]` combined with credentials. *(Addressed in Phase 4b. `allow_credentials` is a literal `False`, methods and headers are enumerated with no wildcard, the middleware is **not installed** when no origin is configured, and production refuses `"*"`. Every entry must be a bare origin in every environment, because a trailing slash silently matches nothing - it fails safe, which is what makes it dangerous: the operator believes the client is allow-listed. Production additionally refuses an `http://` origin, because a cleartext origin cannot be a trusted one.)*

  **The honest limit, measured 2026-12-08:** a refused preflight still carries `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers`. Starlette omits `Allow-Origin`, which is what makes the browser refuse, so this is **disclosure and not access** - a cross-origin page learns which methods and request headers this API accepts and cannot read a single response body. The same two facts are obtainable by sending the requests directly. Pinned by a test rather than asserted away.
- **T8.4** Missing security headers (`X-Content-Type-Options`, `Cache-Control: no-store` on authenticated responses). *(Addressed in Phase 4b. Five headers on **every** response - `nosniff`, `Referrer-Policy: no-referrer`, a `default-src 'none'` CSP with `frame-ancestors`/`base-uri`/`form-action` explicitly at `'none'` because none of the three falls back, `Cache-Control: no-store`, and `Strict-Transport-Security` only when configured. `X-Frame-Options`, `X-XSS-Protection`, `Permissions-Policy` and COOP/COEP are deliberately **not** sent, with a reason each in `app/core/headers.py`.*

  *`no-store` goes on every response rather than on the authenticated ones, because the predicate it replaces is already wrong twice - login returns two tokens without an `Authorization` header and register returns an email address - and because no response here wants caching, so the exemption list would be empty (**D16**). The shared-cache risk it answers has two shapes: a cache that keyed `GET /users/me` on the URL alone serves one user's profile to another, and a refresh token written to a proxy's disk cache outlives the session by days.*

  ***The 500 bypassed all of it, and that was found by probing rather than by reading.*** *Starlette installs a handler registered for `Exception` on `ServerErrorMiddleware`, outside every middleware the application adds, so a raising route produced a response the header middleware never saw - present on the 200 and the 404, absent on the 500. One policy object now serves the middleware and the 500 handler. `tests/unit/test_security_headers.py` asserts nine response types.)*
- **T8.5** Default/placeholder `SECRET_KEY` used at runtime. → A2, A4
- **T8.6** DB or app port published on `0.0.0.0` in Docker Compose. → A2
- **T8.7 (added 2026-12-08, Phase 4b)** **An unrecognised `Host` header served normally.** Not password-reset poisoning - this API builds no absolute URLs, sends no email and returns no `Location` header, so that version of the attack is absent by construction. What is real: **cache poisoning** (a shared cache keys on the path, not on `Host`, so a response served for a foreign host can be returned to other clients - the independent half of `no-store`); **routing confusion** (`Host` is how a proxy picks a backend, so answering one this deployment does not serve makes this process the default backend for any name that resolves to it); and **reflection** (`Host` is the one request field that names *us*, and it lands in log lines, metric labels and any future webhook URL). *(Addressed in Phase 4b by `ALLOWED_HOSTS`, refused in this API's own error envelope rather than Starlette's plain text, with no redirect path and no wildcard patterns. The control closes no hole the API has today; it stops a future feature opening one. Honest limit: the default is `["*"]`, which switches it off - see accepted risk **R14**.)*

### API9:2023 — Improper Inventory Management
- **T9.1** Old/unversioned routes (e.g. `/notes` alongside `/api/v1/...`) that lack the newer checks.
- **T9.2** Debug/test-only endpoints (e.g. `/seed`, `/reset-db`) shipped into a non-dev environment.
- **T9.3** No documented list of endpoints and their required roles, which makes BFLA gaps invisible.

### API10:2023 — Unsafe Consumption of APIs
- **MVP: we consume no third-party APIs.** No surface yet.
- **T10.1 (future)** An email provider or OAuth IdP response trusted without validation. Recorded for later.

### Cross-cutting (not a Top-10 item but relevant)
- **TX.1 Injection:** SQL injection through note search or filters. Mitigated by using the ORM / bound parameters only (the project rule: no string-built SQL). → A1, A2
- **TX.2 Audit tampering:** any API route that can `UPDATE`/`DELETE` audit events. → A5
- **TX.3 Log injection / sensitive data in logs:** passwords or tokens written to logs; CRLF in user input forging log lines. → A2, A4

---

## 6. Scope

### In scope for the MVP

| Threats | Why in scope |
|---|---|
| **API1** (T1.1–T1.4) | Core purpose of the project. Tenant isolation is the highest-impact risk. |
| **API2** (T2.1–T2.4) | Can't do authorization without trustworthy authentication. |
| **API3** (T3.1–T3.4) | Mass assignment of `role`/`workspace_id`/`is_platform_admin` is a direct path to escalation and cross-tenant writes. |
| **API4** (T4.1, T4.2) | Cheap to fix with pagination caps and body-size limits. Easy to test. |
| **API5** (T5.1–T5.5) | Three workspace roles plus a platform flag means a real role matrix to enforce and test. |
| **API8** (T8.1–T8.6) | Config is code here. Easy to get wrong, easy to check automatically. |
| **API9** (T9.1–T9.3) | Single versioned prefix + a route/role inventory doc and test. |
| **T2.5 / T4.3** basic rate limiting on auth endpoints | Defensive control. Implemented as a simple in-process limiter for the MVP (see out-of-scope note on distributed limiting). |
| **TX.1, TX.2, TX.3** | Injection safety and audit integrity are cheap given our rules, and they're needed for the audit feature to mean anything. |

### Explicitly out of scope (and why)

| Item | Why out of scope |
|---|---|
| **API6** business-flow abuse (CAPTCHA, bot detection, invite quotas) | No high-value business flow. Basic rate limiting covers the MVP. Revisit if invites ship. |
| **API7** SSRF | No feature fetches URLs. Becomes in scope the moment one is proposed. |
| **API10** Unsafe consumption | No third-party API integrations in the MVP. |
| Platform admin with implicit access to all tenant data ("god mode") | `is_platform_admin` (D2) guards `/api/v1/admin/*` only and does not bypass workspace authorization (T5.5). Granting it via the API, self-service, or any UI is permanently out of scope. |
| Distributed / Redis-backed rate limiting, WAF, DDoS protection | Infrastructure concerns. A single-process limiter is enough to learn and test the control. Volumetric DoS is not something we test (project rule: no DoS). |
| TLS termination, certificates, HSTS preload | Deployment concern. The lab is localhost only. Documented as a production requirement, not implemented. |
| MFA, OAuth/OIDC login, password reset via email | Valuable, but each is a project in itself. Password reset in particular needs an email channel. |
| Refresh tokens / token revocation lists | MVP uses short-lived access tokens only. Revocation is a known gap (a stolen token is valid until expiry) and is accepted and documented. |
| Encryption at rest of note contents | Relies on DB/disk encryption at the infra level. App-level crypto is excluded by the "no custom crypto" rule and adds key management we can't do properly yet. |
| Supply-chain security beyond pinned deps + `pip-audit` | SBOM, signing and provenance are beyond the MVP. |
| Physical/host compromise, malicious insiders with DB access | If the attacker owns the host or DB, app-layer controls don't apply. |

---

## 7. Assumptions

1. The lab runs on loopback only. As of Phase 6b this is no longer purely an assumption for the deliberately vulnerable half of it: that application refuses any request whose peer is not a loopback address, and its runner takes no host argument (R17, D22).
2. In any real deployment, a reverse proxy terminates TLS. The app never accepts plaintext over a real network.
3. The PostgreSQL account the app uses is not a superuser.
4. Clients are untrusted, including our own CLI.

## 8. Known residual risks (accepted for MVP)

- ~~Access tokens can't be revoked before expiry.~~ **Closed in Phase 2c-1:** logout adds the
  token's `jti` to a deny-list that `get_current_user` checks on every request, so revocation
  is immediate. Short expiry (15 min) is still what bounds a token that is leaked *without* a
  logout, since nothing tells us to deny a token nobody reported.
- In-process rate limiting resets on restart and doesn't share state across workers.
- Tenant isolation depends on application code applying the workspace filter (no PostgreSQL Row-Level Security). **Phase 2e removed the blocker:** the runtime role no longer has `rolbypassrls`, so a policy would actually apply to the application's connection instead of being silently ineffective, and the start-up check refuses to run in production with that attribute set.
  **EVALUATED IN PHASE 7 AND NOT ADOPTED** (2026-12-13). RLS would be genuine defence in depth against the one failure this project's design is most exposed to - a query that forgets its predicate - and the blocker really was gone. It was rejected on the ground that it would be a **second authorization authority for the same decision, in a different language**, which is the arrangement this project refuses everywhere else: two declarations of one fact are two things that can disagree, and the permission matrix is deliberately one table. The predicate is also not currently a thing that can be forgotten quietly - it lives in `visible_notes_statement` and `get_membership_or_404`, every note and workspace route starts from one of them, `test_routes_do_not_query_workspace_tables_directly` asserts the routes contain nothing to omit, and removing a predicate fails 11-14 tests. RLS would also not help the table where the stakes are highest: `audit_events` is already protected by something stronger than a policy, since the application's role holds `INSERT`/`SELECT` only and does not own the table. **Revisit if the query layer ever stops being the single path to data** - a reporting endpoint with hand-written SQL, a second service sharing the database, or an ORM-free bulk path would each change the answer. Recorded in `docs/FINDINGS.md` §4.

### The Phase 7 standards review added eleven findings, and two are Level 1

The risks below (R1-R17) are the ones found while *building* each control: each was decided at the phase that built it. **Phase 7 reviewed this application against ASVS 5.0 requirement by requirement** (`docs/ASVS_REVIEW.md`, 110 requirements) and found a different class of gap - **not controls built wrong, but controls never built**, which is the class no test suite and no threat-modelling-by-feature can surface. All eleven are in `docs/FINDINGS.md` as F1-F11; the two that belong in a threat model are:

- **F1 — there is no password change (ASVS 5.0 V6.2.2, Level 1).** A user who believes their credential is compromised cannot rotate it, and there is no reset flow either, so a forgotten password is a permanently inaccessible account. **This threat was not recorded anywhere in this document before 2026-12-13.** It does not weaken any existing control, and it means the response to a suspected credential compromise is "ask an operator to deactivate the account", which also ends every session the legitimate user has.
- **F3 — no common-password or breached-password check (V6.2.4, Level 1).** Tracked since Phase 2a as an open gap; what the review added is that it is a *Level 1* failure. The tension that keeps it open is real and is stated in `docs/FINDINGS.md`: the standard implementation is a per-request call to an external breach API, and this application deliberately reaches no external host. A bundled top-3000 list satisfies Level 1 with no network and is blocked on nothing but work.

The other nine (F2, F4-F11) are session-management, logging-inventory, credential-rotation and deployment-layer gaps; F9 and F11 overlap H1/D11 and R14 respectively.

### R1 — Account enumeration via the registration endpoint (ACCEPTED, Phase 2a)

**The risk.** `POST /api/v1/auth/register` returns **409 Conflict** when the email is already
registered, and 201 when it is not. An unauthenticated caller can therefore test any address
and learn whether it has an account here. With a list of addresses this yields a membership
list, which is a privacy harm on its own (A6) and useful staging for credential stuffing and
phishing, because the attacker can target only addresses known to exist. Relates to **T2.4**.

**Why we are accepting it rather than fixing it now.** Properly removing the signal means
making the response *identical* in both cases: return the same `202 Accepted` to every
registration, and move the "this address is already taken" decision out of the HTTP response
and into an email that only the real mailbox owner receives. That requires an email delivery
channel, a token-bearing confirmation flow, and expiry/replay handling for those tokens — none
of which exist in the MVP, and email delivery is explicitly out of scope (section 6). A fake
201 with no account created would be worse than the honest 409: the user believes they have an
account, cannot log in, and has no way to find out why.

Partial measures were considered and rejected as security theatre: returning 201 for duplicates
while silently doing nothing still leaks through timing (the duplicate path skips the ~24 ms
Argon2 hash), and a uniform delay that hides it is a guess we could not verify without the
timing test infrastructure of a later phase.

**What we did do.** The 409 body is generic (`{"detail": "Registration failed"}`). It does not
say "email already registered", so the response text adds nothing to the status code, and the
same wording can later cover other registration failures.

**Planned mitigation (Phase 2c):** per-IP rate limiting on `/auth/register` and `/auth/login`.
This does not remove the leak — it bounds its *rate*, turning "enumerate a million addresses in
an afternoon" into something slow and visible in logs. The residual risk after that is targeted
enumeration of a handful of specific addresses, which we accept for a learning project.

**Revisit when:** an email channel is added (then implement the 202 + confirmation flow), or
the project moves beyond a localhost lab.

**What 2c-2 changed, and what it did not.** `/auth/register` is now limited to 5 attempts per
hour per source address. The leak is **unchanged** — every one of those five still answers 409
for an address that exists — so R1 is **bounded, not closed**. The difference is between an
oracle that can be asked indefinitely (enumerate a leaked address list at HTTP speed) and one
that can be asked five times an hour from each address an attacker controls. That is a real
reduction and it is not a fix: an attacker with a thousand addresses still gets five thousand
answers an hour, and the proper close is still 202-to-everything plus out-of-band email
confirmation.

### Refresh-token transport, and what a browser frontend would change (Phase 2c-1)

**Today: the JSON response body.** `POST /auth/login` and `POST /auth/refresh` return the
refresh token in the body, and the client sends it back in the body of the next refresh. The
API has no browser frontend — the clients are `curl`, the test suite and (from Phase 6) the
local CLI — so there is no JavaScript context to protect it from and no ambient-credential
problem to solve. The body is the simplest thing that works and adds no attack surface of its
own.

What this already avoids, and deliberately:

- **Never in a URL.** A token in a query string lands in web-server access logs, browser
  history, `Referer` headers sent to third parties, and bookmarks the user shares. Neither
  endpoint accepts a token as a query parameter, and none is ever placed in a redirect.
- **Never in a cookie, today.** A cookie is sent *automatically* by the browser, which is
  exactly what makes CSRF possible — see below.
- **Never logged.** Asserted by tests over both the plaintexts and the SHA-256 digests.

**If a browser frontend is ever added, the refresh token should move to a cookie.** The reason
is that body/`localStorage` transport has one weakness a cookie does not: any JavaScript running
on the page can read it. A single XSS — in our code, in a dependency, in an ad tag, in a browser
extension — hands the attacker the long-lived half of the credential pair, and with it a session
they can keep alive by rotating it. The cookie attributes that matter:

| Attribute | What it buys |
|---|---|
| `HttpOnly` | JavaScript cannot read the cookie at all, so XSS can no longer **exfiltrate** the refresh token. It can still *use* the session while the page is open, but it cannot steal a credential that outlives the tab. |
| `Secure` | The cookie is only sent over HTTPS, so it is not readable by a network observer on a plaintext hop. |
| `SameSite=Strict` (or `Lax`) | The browser withholds the cookie on cross-site requests, which is the primary CSRF defence. |
| `Path=/api/v1/auth/refresh` | The cookie is not attached to any other endpoint, so the number of requests that carry it at all is minimised. |

**And that change brings CSRF into scope, which it currently is not.** CSRF exists precisely
because cookies are *ambient*: the browser attaches them to a request regardless of which site
caused it. Today an attacker's page cannot make a victim's browser refresh our tokens, because
the refresh token is not attached automatically — the attacker would have to *know* it, and if
they know it they do not need the victim's browser. A cookie removes that property. An
attacker's page could then POST to `/auth/refresh`, the browser would attach the cookie, and
the rotation would happen without the user's involvement.

Note what that does and does not achieve, because the answer is unusual here: the attacker
**cannot read the response** (the same-origin policy stops that), so they do not learn the new
tokens. What they can do is force a rotation. Combined with our reuse detection, that is a
**denial-of-service primitive**: the victim's client still holds the pre-rotation token, so its
next refresh looks like reuse, the family is revoked, and the user is logged out. An attacker
who can log a user out on demand from any page they visit is a real, if unglamorous, problem.

So moving to cookies would require, in the same change:

1. `SameSite=Strict` on the cookie (the main defence; most CSRF simply stops working);
2. an anti-CSRF token for the refresh endpoint — double-submit cookie or a synchroniser token —
   because `SameSite` is a browser behaviour and not a server-enforced check, and older or
   unusual clients may not honour it;
3. an `Origin`/`Sec-Fetch-Site` check on state-changing requests, as a server-side backstop
   that does not depend on the browser volunteering anything;
4. a tightened CORS allow-list (already explicit, never `*` in production) — and note CORS is
   **not** a CSRF defence: it governs who may *read* a response, not who may *cause* a request.

**Decision: not now.** Adding cookie transport without a browser frontend would add the CSRF
attack surface and the three mitigations above while protecting against an XSS risk that cannot
exist, because there is no page. The access token stays in the `Authorization` header in either
design — it is not ambient, so it is not a CSRF vector, and a 15-minute lifetime bounds its
theft.

**Revisit when:** a browser frontend is proposed. The threat model is to be updated *before*
that frontend ships, not after.

### R2 — Concurrent refresh by a legitimate client logs it out (ACCEPTED, Phase 2c-1)

**The risk.** Refresh tokens are single-use and rotated, and presenting an already-rotated
token revokes the whole family (see `app/services/token_service.py`). A legitimate client that
refreshes **twice with the same token** — two browser tabs waking at once, a retry after a
timeout whose response was in fact delivered, an app resuming on two threads — is byte-for-byte
indistinguishable from a thief replaying a stolen token. Its family is revoked and the user is
logged out.

**Why we accept it.** Distinguishing "racing client" from "replaying attacker" requires a grace
window in which a replayed token is honoured, and that window is exactly what an attacker wants:
it is the interval in which a stolen token works *and* the theft goes unreported. Any heuristic
narrowing it (same IP, same user agent, within N seconds) is both bypassable by an attacker who
controls those signals and a false-negative generator against mobile clients that change IP
routinely. The OAuth 2.0 Security BCP recommends revoking the family for the same reason.

**The trade-off in one line:** we prefer an occasional unexpected logout to an interval in which
a stolen refresh token is silently valid.

**What we did do.** The failure mode is benign and recoverable — the user logs in again — and
the event is logged as `refresh_token_reuse_detected` with the user and family ids, so a
*pattern* of these is visible and distinguishable from a one-off. The fix belongs in the client:
serialise refreshes behind a single in-flight promise or lock. That is documented here rather
than left for someone to discover from a support ticket.

**Revisit when:** the logs show these firing routinely rather than rarely, which would mean a
client is racing by design and should be fixed — or, if a client genuinely cannot serialise,
when we are willing to design a *bounded, audited* grace window with its own threat analysis.

### Making reuse detection visible to the user — the Phase 2c-3 design (decided 2026-12-01)

**The gap this closes.** Reuse detection (T2.6) revokes the family and writes a log line. Nobody
tells the user. What they experience is an unexplained logout — which is *also* exactly what R2's
false positive looks like. A genuine theft and a benign double-refresh are indistinguishable to
the only person who could act on the difference.

**Rejected: a reason code in the API response.** The obvious fix is to say why — a code on the
401, or on the next login. It was rejected, and the reason is worth stating because the fix looks
free:

- Every auth failure body in this API is byte-identical by construction (D6, T2.4). A reason code
  is a deliberate hole in that property.
- **The party holding a revoked token is at least as likely to be the attacker as the victim.**
  Reuse detection fires precisely when two parties hold the same token; whichever presents it
  second gets the 401. Telling that caller "this family was revoked because a token was reused"
  is telling the thief that they were *detected*, which is the one fact that converts a silent
  control into a prompt: act now, or fall back to the credentials still working.
- Detection is only useful while it is quiet. A control that announces itself to whoever triggers
  it has told the attacker how to avoid triggering it next time.

**Chosen (Phase 2c-3): an append-only `audit_events` table and `GET /api/v1/users/me/security-events`,
readable only after a *fresh password login*.**

> **SUPERSEDED — see the CORRECTION below.** The paragraph that follows was wrong: it
> overlooked the access token the thief already holds, which outlives reuse detection by up to
> 15 minutes. It is kept because the way it was wrong is instructive.

The design turns on who can read the channel, not on what it says. A thief in the T2.6 scenario
holds **refresh tokens**. They do not hold the password — if they did, the refresh family would be
redundant to them. So a channel gated on *recent proof of the password* is readable by the account
owner and not by the holder of a stolen token family, and the same message can therefore be as
specific as the user needs without being a disclosure to the attacker.

**What "fresh" has to mean, named now so it gets designed rather than improvised.** Not "this
caller is authenticated" — every access token in the system traces back to a login, so that gate
is no gate at all. It has to be the time of the **password verification** that produced this
token's family, carried as a claim (an `auth_time`-shaped value) and required by the endpoint to
be within a short window. A token obtained by *rotation* inherits its family's original
verification time, so a thief refreshing continuously never becomes fresh. That is the property
the whole design rests on, and it is the one a careless implementation would break by stamping
`auth_time` at rotation.

**What this does NOT solve, recorded before it is built:**

- **It is pull-only.** There is no push channel — no email, no device notification — so a user who
  never opens the page learns nothing, and the window between theft and discovery is bounded by
  the user's curiosity rather than by anything we control.
- **It does nothing against an attacker who has the password.** They can pass the freshness gate
  and read the same page. This control bounds a stolen-*token* attacker only; a stolen-*password*
  attacker is a different problem addressed by throttling (2c-2) and the breached-password check
  that is still an open gap.
- **It does not make R2 go away.** The user is told their session was ended because a token was
  reused. Whether that was a thief or their own second browser tab is still not something we can
  determine — the event is reported honestly as what we observed, not as a verdict.

**Why an append-only table and not the existing log lines.** The 2c-1 events are *logs*. A log can
be rotated away, filtered, or never shipped off the box, and the redaction filter that protects it
is deliberately broad enough to eat fields it was not aimed at (it already redacted a revocation
*count* once, see DEVELOPMENT_LOG). A security-events view is meant to be **evidence a user acts
on**, and evidence whose retention is a logging configuration is not evidence. The table records
what happened — event type, time, user, family id — and never a token, never a digest, never a
password.

### CORRECTION (2026-12-01, same day) — the freshness gate above did not hold

The design recorded earlier today claimed that a thief cannot read the security-events page
because the gate requires a *fresh password login* and the thief holds only refresh tokens.
**That reasoning was wrong, and the error is worth keeping rather than editing away, because it
was wrong about a mechanism this project had already documented twice.**

**The flaw.** An access token is **self-contained**. It carries `sub`, `jti`, `exp`, `iat`,
`iss`, `aud` and `type` — and *nothing that ties it to the refresh-token family it came from*.
Reuse detection revokes the family: every `refresh_tokens` row for it gets a `revoked_at`. That
stops the thief **minting new** access tokens. It does nothing to the access token they were
handed by the rotation that triggered detection in the first place, which remains
cryptographically valid, unexpired, and absent from the `jti` deny-list (only logout writes to
that). So for up to `ACCESS_TOKEN_EXPIRE_MINUTES` — 15 by default — the thief still holds a
working credential.

**This also corrects a stronger claim in the Phase 2c-1 log**, which said that revoking the
family "kills the attacker's `R2` as well". That is true of `R2` *the refresh token* and false
of the access token minted beside it. Reuse detection did not end the thief's access; it ended
their ability to **renew** it. The distinction was invisible because every test asked whether a
*refresh* still worked.

**Why the freshness gate did not save it.** Two ways past it, and the first is the plain one:

1. A thief who stole the **login response** — both tokens arrive in the same JSON body, so a
   leaked log, a crash dump or a compromised device yields both — holds an access token whose
   family *was* produced by a genuine password verification. Under the recorded design,
   `auth_time` is inherited unchanged through rotation, so that token is *fresh* by
   construction. The gate would have admitted them.
2. Even without that, the gate was about to be implemented as a claim on a token whose validity
   nothing re-checked against server state. A gate that reads an attacker-held token's claim
   and trusts it is the same mistake as trusting `sub` without verifying the signature, one
   level up.

**The fix, implemented in 2c-3:** every access token carries a `fid` claim naming its refresh
family; `fid` is added to the required claims **and** to the independent presence check; and
`get_current_user` refuses a token whose family has no live row left. Reuse detection, logout
and a deactivated subject therefore kill the access token **immediately** rather than within 15
minutes, and the access token stops being the one credential in this system that revocation
could not reach without an explicit deny-list entry.

**What the fix does NOT do, stated plainly because the first attempt at this overclaimed:**

- **Before detection, the thief can read the page.** They hold a valid access token from a live
  family, so they are indistinguishable from the owner. The `fid` check acts the moment
  detection happens — not before it. The window is "from theft until the owner's next refresh",
  which is exactly R2's window and is not shortened by anything here.
- **A thief who stole the password reads everything regardless**, with or without any gate.
- Tokens minted **before** this change carry no `fid` and are therefore refused. They expire
  within 15 minutes anyway, so the effect is a short burst of 401s on deploy rather than a
  migration problem — noted here so it is a known consequence and not a surprise.

**The freshness gate itself is therefore not implemented in 2c-3**, and it is not merely
dropped: the `fid` check closes the specific hole the gate was aimed at, and closes it against
*server state* rather than against a claim the attacker is holding. What a freshness gate would
*still* add is a second factor-in-time for reading one's own security history — useful against a
thief operating inside the pre-detection window above. It is deferred, with the honest reason
that it is a weaker control than the one that replaced it and its cost is a new claim whose
inheritance rule is easy to get wrong.

**Follow-up (same day, after implementation).** The `fid` fix landed and behaves as described.
Two things the correction did not anticipate, both found by running it:

1. **The check's position matters for the log, not for security.** Placed before
   `get_active_user`, a *deleted* user's token is refused by the family check — deleting a user
   cascades away their refresh rows, so the family has no live row — and the log says
   `token_family_revoked` instead of `token_subject_not_servable / deleted`. That collapses two
   of the six reasons decision D6 requires the log to distinguish. The check now runs after the
   user lookup. Both are index probes and every outcome is the same 401, so nothing but log
   fidelity depended on the order — and log fidelity is the whole point of D6.
2. **Logout had a second, separate hole of the same shape.** Logout denies the `jti` of *the
   access token used to make the logout request*. A client that had refreshed first holds an
   **earlier** access token, unexpired, whose `jti` nobody ever wrote down — and it kept working
   after "log out". 2c-1 closed the obvious version of "logged out is a lie" and left this one.
   The family check closes it, and both mechanisms are kept: the deny-list still works if
   cleanup has purged the family's rows, and the family check still works if the deny-list row
   is missing.

The residual window that remains is written up as accepted risk **R7**.

**The generalisable lesson, recorded because it is the point of writing designs down before
building them:** the original reasoning asked "what does the attacker not have?" (the password)
and stopped there. The question that would have caught it is **"what does the attacker still
hold that we have not looked at?"** — and the answer was a credential this project had already
described, in its own docstrings, as impossible to un-issue.

### R3 — Token cleanup is not scheduled (ACCEPTED, Phase 2c-1)

**The risk.** `purge_expired_tokens()` exists and is tested, but nothing calls it on a timer:
this project has no scheduler (no cron, no Celery, no APScheduler), and introducing one is a
deployment decision rather than a code one. Until it is scheduled, `refresh_tokens` and
`revoked_access_tokens` grow monotonically with use.

**Why this is a performance risk and not a security one.** Neither table growing changes any
*answer*: an expired refresh token is refused by the expiry check whether or not its row
exists, and a deny-list row past its `expires_at` names a token that ordinary `exp` verification
already rejects. Nothing becomes *permitted* by the absence of cleanup.

**The part that does matter.** `revoked_access_tokens` is read on **every authenticated
request**. It is a primary-key lookup, so it degrades slowly, but it is unbounded growth on the
hot path, and the table is only written on logout — so the growth rate is "one row per logout,
forever". `refresh_tokens` grows once per login and once per refresh, which is considerably
faster, and is the one that would be noticed first.

**Also a small, honest consequence:** a very old replayed refresh token whose row has been
purged reports as `refresh_token_unknown` rather than `refresh_token_reuse_detected`. Both are a
401, and keeping rows forever to improve a log message is not a trade worth making — but it does
mean reuse detection has a horizon, and the horizon is the retention period.

**The chosen shape, decided 2026-12-01: a management command, run by the deployment's scheduler.**
`python -m app.scripts.purge_tokens` **(built in 2c-2, 4 tests)** calls the existing function,
prints counts, and exits 0 or 1. Scheduling it belongs to cron, a systemd timer or a Kubernetes CronJob — to the
environment, not to this repository.

**Why not an in-process scheduler thread**, which is the convenient answer and was rejected:

- The API runs behind **N uvicorn workers**, and each would start its own timer. "Purge hourly"
  in the code silently becomes "N purges per hour" in production, overlapping, each issuing the
  same `DELETE` against the same rows — a number nobody wrote down and nobody would find in the
  source, because the source says one.
- It ties data retention to the lifetime of the **web** process. Scale the deployment to zero
  overnight, or restart-loop on a bad config, and cleanup stops without anything reporting that
  it has — a control that fails silently when the system is already unhealthy.
- It would mean a new dependency (APScheduler or similar) for behaviour that every deployment
  platform already provides, enlarging the supply-chain surface to re-implement cron.

**R3 is still ACCEPTED, not closed.** A command is not a schedule. What changes is that cleanup
moves from "nothing in existence can run this" to "one line in the deployment's crontab", and the
line is written out in the README so it is a copy, not a design exercise. The residual risk is
now precisely: *a deployment that does not add that line still grows both tables forever*, and
nothing in this repository can detect that from the inside.

**Revisit when:** the deployment story is decided (Phase 7/8), or either table passes a size
worth measuring. Scheduling it is a one-line change wherever the scheduler lives.

### R4 — The rate limiter's state is per process (ACCEPTED, Phase 2c-2)

**The risk.** `InMemoryRateLimiter` keeps its counters in a Python dict inside one process.
Three consequences follow, and all three are real:

- **It resets on restart.** A deploy, a crash, an OOM kill or a `docker compose restart` clears
  every counter. An attacker who can provoke a restart — or who simply waits for one — gets a
  fresh allowance, and a rolling deploy hands them one on a schedule.
- **It is multiplied by the worker count.** With *N* uvicorn workers there are *N* independent
  tables, and a request is counted in whichever one happens to serve it. "5 failures per 15
  minutes" becomes "up to 5*N", and nothing in the configuration says *N*.
- **It does not see sibling instances at all.** Two containers behind a load balancer are two
  separate limiters.

**Why we accept it for the MVP.** The alternative is a shared store — Redis — and that is a new
runtime dependency, a new network hop in the authentication path, a new failure mode (what does
login do when the limiter is unreachable? fail open and lose the control, or fail closed and
lose the service?), and a new thing to secure and back up. None of that is wrong; all of it is
Phase 7/8 work and none of it belongs in the commit that introduces throttling. A per-process
limiter with a documented multiplier is strictly better than no limiter, and it is honest about
what it is.

**The mitigation, and it is the operational kind.** *The MVP runs with a single uvicorn worker.*
With one worker the multiplier is 1 and the configured numbers are the enforced numbers. This is
written in the README next to the command, because it is the sort of constraint that is silently
violated the first time somebody adds `--workers 4` to make a benchmark look better.

**The interface is already in place.** `RateLimiter` is an abstract base with three methods and
one return type; `InMemoryRateLimiter` is one implementation. A Redis-backed one is the same
sliding window (`ZREMRANGEBYSCORE`, `ZCARD`, `ZADD` per key) and no route changes. The point of
doing that work now, before it was needed, is that it is the difference between a substitution
and a rewrite — and a rewrite under load is what turns "we should move to Redis" into "we
removed the limiter for now".

**A second, smaller consequence of in-memory state:** eviction. The table is capped, so under a
flood of distinct keys something is discarded, and an attacker who floods distinct email
addresses can evict the per-email counter for an address they are targeting. LRU eviction is
what keeps this survivable — their own per-IP key is touched on every request they send, so it
is always the most recently used entry and the last thing eviction reaches; they would have to
evict their own counter to clear a victim's. Degraded, not defeated, and the shared store is the
real fix rather than a cleverer eviction policy for state a restart erases anyway.

**Revisit when:** more than one worker or more than one instance is deployed — whichever comes
first — or when the logs show counters resetting often enough to matter.

### R5 — The per-email throttle can be used to slow a victim down (ACCEPTED, Phase 2c-2)

**The risk.** `/auth/login` is limited per normalised email address on **failed** attempts.
Anyone who knows somebody's address — and addresses are discoverable by design; people publish
them — can spend that address's allowance with deliberately wrong passwords and make the owner's
next login attempt return 429 until the window rolls off. With the current defaults that is five
failures buying up to fifteen minutes, renewable.

**Why there is a per-email rule at all.** Because the per-IP rule cannot see the attack it
exists for. An attacker with a botnet, a proxy pool or a cloud account sends one attempt per
address from each of a thousand sources; every per-IP counter sees one request and is perfectly
happy. The only counter that sees a thousand attempts against one account is the one keyed on
the account. Dropping the per-email rule to avoid R5 would mean distributed online guessing is
unbounded, which is the attack the whole phase is for.

**Why this is not account lockout, and why that distinction is the entire design.** Lockout
disables the account after N failures and requires something — an admin, a timer, an email link
— to re-enable it. That hands an attacker a *persistent* denial of service for one request per
victim, and it creates an unlock flow, which becomes its own attack surface: a helpdesk to
socially engineer, or an "unlock" link that is a password reset wearing a different name.
Throttling sets no state on the account. `is_active` is never touched (asserted by
`test_the_throttle_never_disables_the_account`), nothing has to be un-done, and the allowance
returns on its own. The failure mode degrades and self-heals instead of latching.

**What bounds the damage today:**

- The window is **15 minutes**, not an hour, and the choice is specifically a concession to R5:
  a longer window is better against guessing and worse here, and this is where that trade is
  made.
- The attacker's own attempts are counted against **their** per-IP allowance too, so sustaining
  the attack against many victims from one origin trips a limit they cannot evict.
- It costs the victim access, not security. No credential is exposed, nothing is changed, and
  the account works again without intervention.

**What does not bound it:** an attacker distributed across many addresses can keep one victim's
email counter saturated indefinitely while never tripping any per-IP rule. That is the honest
worst case, and it is the mirror image of why the per-email rule exists. There is no
configuration of these two rules that resists both distributed guessing *and* distributed
targeted throttling; they pull in opposite directions, and we have chosen the side where the
failure is lost availability rather than a cracked password.

**Also unmitigated, and worth stating because it is the part a user would notice:** the victim
is told nothing. They see a 429 with no explanation, which is indistinguishable from the service
being busy. Phase 2c-3's security-events view is where "somebody has been failing logins against
your address" becomes visible to the person it concerns.

**Revisit when:** 2c-3 lands (the events make the attack observable rather than merely
possible), or if the logs show per-email refusals clustering on particular addresses — which is
what this attack looks like from the inside.

### R6 — Audit events have no retention or deletion policy (ACCEPTED, Phase 2c-3)

**The risk.** `audit_events` is append-only and nothing ever removes a row. The table grows
monotonically for the lifetime of the deployment, and unlike `refresh_tokens` and
`revoked_access_tokens` (accepted risk R3) there is no cleanup function waiting to be scheduled
— because deleting rows is precisely what the trigger exists to refuse.

**The conflict, which is the actual content of this risk.** Two principles this project holds
both point the opposite way here, and they cannot both be satisfied:

- **Evidence.** An audit trail is only evidence if it survives. Anything that can delete rows
  can be used by an attacker who has reached the database to delete the rows describing how
  they got there — so "we keep a 90-day window" also means "an attacker needs only to wait, or
  to forge a timestamp, to have the record expire".
- **Data minimisation** (GDPR Article 5(1)(e), storage limitation; ASVS V8). Personal data must
  not be kept longer than the purpose requires. These rows are personal data: they record when
  an identified person signed in, from which account, and when they failed. Keeping them
  forever is not a defensible answer to "how long do you keep this?".

There is no configuration that resolves this. A retention period weakens the evidence by
exactly the amount it satisfies minimisation, and the choice between them is a **policy**
decision about a real deployment with real obligations — not something to settle by picking a
number in a learning project.

**What we did instead of choosing.** Reduced what a row contains, so the retention question is
as small as possible. No IP address, no user agent, no email, no token, no digest, no password.
A row says: an identified account did a named thing at a time. That is close to the minimum
that is still evidence, and it means "keep forever" is a far smaller imposition than it would be
for a row carrying a location and a device fingerprint.

**What is genuinely unmitigated:**

- The table grows without bound. One row per login, failed login, logout and reuse detection,
  for every user, forever. That is a capacity problem long before it is a security one, but
  nothing measures it and nothing alerts on it.
- There is no erasure path for a user who asks for one. Deleting the user **anonymises** their
  rows (the one mutation the trigger permits, and only once the user is really gone), so the
  attribution goes and the events stay. Whether that satisfies an erasure request is a legal
  question, not an engineering one — it is recorded here as the behaviour, not as a compliance
  claim.
- A row cannot be corrected. If a bug writes a wrong event, the wrong event is permanent and
  the only remedy is a second row saying so — which nothing currently writes.

**Decided 2026-12-01 (owner): deferred to Phase 7/8, and no partitioning now.** The reasoning
is that retention is a **deployment** decision, and this project does not yet have the thing a
retention period is an answer to: an owner who can say how long the evidence must survive, and a
deployment whose storage it has to fit. Partitioning the table today would be the opposite of
cheap — it changes the schema, the migration story and every query plan, in exchange for an
operational capability (dropping a partition) that nothing is scheduled to use. Building the
mechanism before the policy exists would also quietly *make* the policy: whatever partition
boundary was chosen would become the retention period by default.

So the risk stays accepted and visible. What that costs, stated rather than softened: the table
grows by one row per login, failed login, logout and reuse detection, forever, and nothing
measures or alerts on it. The project will meet this as a capacity problem before it meets it as
a security one.

**Revisit when:** Phase 7 (security review) or Phase 8 (documentation/deployment), whichever
first has a deployment owner to answer the question. The likely shape of the answer is still a
*partitioned* table with a documented retention period per partition and an explicit, audited,
privileged job that drops old partitions — which keeps the application's role unable to delete
anything while still having a policy. Phase 2e matters here first: until the runtime role cannot
delete from this table, a retention job and an attacker use the same privilege.

### R7 — A thief can read the security-events page until detection fires (ACCEPTED, Phase 2c-3)

**The risk.** `GET /users/me/security-events` requires only a valid access token. A thief who
has stolen a refresh token, rotated it, and holds the resulting access token is — until reuse
detection fires — **indistinguishable from the owner**, and can read the page. What they learn
is the owner's sign-in history and, crucially, whether anything has been detected yet.

**What bounds it.** The `fid` claim and the family-revocation check: the moment the owner's next
refresh triggers detection, the family dies and the thief's access token is refused everywhere,
including here, immediately rather than within its remaining 15 minutes. So the window is
**from the theft until the owner's next refresh**, which is exactly R2's window. Nothing in this
phase shortens it, and the phase does not claim to.

**Why the obvious mitigation was dropped — and what was built instead (2c-4).** The original
design (recorded and corrected earlier in this document) gated the endpoint on a *fresh password
login*, reasoning that a thief holds tokens and not the password. That reasoning was wrong in two
ways: a thief who stole the login *response* holds both tokens, and the access token's family
came from a genuine password verification — so under an inherited `auth_time` it would be "fresh"
by construction. And more basically, it was a gate reading a claim out of a token the attacker is
holding, rather than checking server state.

**Phase 2c-4 implemented the gate anyway, differently**, and it is written up in full in the next
section. The short version: the freshness fact lives in the **database** (`auth_time` on the
family row), not in a claim; it is read on every request to this endpoint; and it is written by
exactly one function, which runs only after a password verifies. That addresses the second
objection completely and the first one partially — a thief who steals the login response is still
fresh until the window passes, which is the residual below.

**What is left of R7 after 2c-4**, and the risk stays **accepted** rather than closed:

- **The window is narrowed, not removed.** It was "from the theft until the owner's next
  refresh". It is now "from the theft until `SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES` after the
  login that produced the stolen session" — 10 minutes by default. A token stolen *inside* that
  window is fresh by construction, because it belongs to a session whose password really was
  verified moments ago. Freshness cannot distinguish the thief from the owner there; what covers
  that case is the `fid` check plus reuse detection, which end the session the moment the owner
  refreshes.
- **A thief who steals the password passes every gate**, now and under any future design. That
  is not a gap in this endpoint; it is what a stolen password means.
- **It is still pull-only.** Nothing notifies the owner, so the time to discovery is bounded by
  their curiosity.

**Revisit when:** a re-authentication requirement is needed on a destructive action. That is no
longer a maybe: **Phase 3's DoD requires its first destructive action** (workspace deletion or a
member role change) to gate on this same `auth_time`, through the same dependency, rather than
growing a second notion of "recently authenticated" that is free to drift from this one.

### Step-up authentication freshness — the Phase 2c-4 design (decided and built 2026-12-01)

**What it is.** `GET /api/v1/users/me/security-events` now requires two things, not one:

1. a valid access token whose family is not revoked — the `fid` check, on every request;
2. a **password verification within the last `SECURITY_EVENTS_MAX_AUTH_AGE_MINUTES`** (default
   10, bounded 1–60), read from `refresh_token_families.auth_time` **in the database**.

**Why it was built after being rejected.** The CORRECTION above rejected a freshness gate for two
reasons. The first — that it would be a claim the attacker is holding — is a reason to build it
differently, not a reason not to build it. The second — that the `fid` check closes the hole the
gate was aimed at — is still true, and this gate is not aimed at the same hole. It is aimed at
what R7 has left: the window *before* detection, where the `fid` check sees nothing because the
family is genuinely alive.

**The property the whole thing rests on, and the one way to break it.** `auth_time` must mean
"when the password was verified" and must survive rotation untouched. If a refresh could stamp a
new `auth_time`, the holder of a stolen refresh token would renew their own freshness forever —
the gate would be permanently open for precisely the attacker it exists to refuse, and it would
fail **silently**, with every endpoint still answering 200. So the design is arranged to make
that write hard to add rather than merely absent:

- a family is a row (`refresh_token_families`, migration 0007), so the value has one home;
- `start_session()` is the only function that writes it, and it is called from exactly one place
  — the login route, after `authenticate_user()` has returned;
- rotation receives the family by **reference** and has no parameter, keyword or clock that could
  reach `auth_time`;
- the read side selects the **column, not the row**, so no caller holds an object it could assign
  to;
- the request's clock is one dependency, so the instant written at login and the instant compared
  against it come from the same reading.

**Why 401 and not 403.** The deficiency is in the *authentication*, not in the caller's
permissions. 403 says "I know who you are and you still may not", which tells a correct client
there is nothing to retry; here there is exactly one thing to retry — the password — and a `401`
with a `WWW-Authenticate` challenge is how HTTP says that (RFC 9110). RFC 9470 standardises this
exact case as a 401 with `error="insufficient_user_authentication"`, while RFC 6750 reserves 403
for `insufficient_scope`, where re-authenticating cannot help. There is a practical half too: a
client that cannot tell "stale" from "invalid" will try to refresh, which can never restore
freshness, and then retry — an infinite loop. The error code is what breaks it.

**The cost of that header, stated plainly.** Everywhere else this project refuses RFC 6750 error
codes, so that expiry, a bad signature, a wrong audience and a revoked family are
indistinguishable. This response is distinguishable: it tells the caller their token is otherwise
*good*. That is a real disclosure and it is not a new one — `GET /users/me` already answers 200
for a live token and 401 for a dead one, so the same fact is available from any endpoint. The
body stays byte-identical to every other 401; only the machine-readable challenge differs.

**What it is not.** Not an expiry: a stale caller still passes every other route and can still
rotate. If staleness logged people out, this setting would silently become the maximum session
length, and the first operator to notice would raise it to 60 minutes and take the control with
it.

**WHAT WAS NOT CHECKED / what this does not protect.**

- **Freshness does nothing in the first N minutes after a genuine login.** A token stolen inside
  that window belongs to a session whose password was verified moments ago, so it *is* fresh, and
  this gate admits it. What covers that case is the `fid` check plus reuse detection: the moment
  the owner refreshes, the family dies and every access token minted from it stops working
  everywhere. Freshness and `fid` cover adjacent windows and neither covers the other's.
- **A stolen password defeats it entirely.** The holder logs in and is fresh.
- **No push notification exists**, so the owner still learns nothing until they look.
- **Not load- or concurrency-tested** beyond the existing suite: the gate adds one primary-key
  lookup on one endpoint, and no measurement of its cost under load was taken (load testing is
  out of scope by project rule).
- **The clock is this deployment's own.** A backwards clock step makes recent sessions read as
  fresh for the length of the step (a negative age is deliberately not refused, see
  `require_fresh_authentication`), and a forwards step makes live sessions stale early. Nothing
  here detects clock tampering by someone who already controls the host.




### What remains of T2.10 after Phase 2e (2026-12-02)

T2.10 is now **addressed for the threat it names** - "the process that writes the trail can erase
it" - and the honest statement of what is left needs saying in the same breath, because the
remaining holder of that power is a credential that exists in this project.

**What is closed.** The application process connects as `apiguard_app`. On `audit_events` that
role holds `INSERT` and `SELECT`, owns nothing, and cannot create anything. So a SQL injection in
the application, or remote code execution in the web process, inherits a connection that cannot
`UPDATE`, `DELETE` or `TRUNCATE` the table, and - because `ALTER TABLE ... DISABLE TRIGGER ALL`
requires *ownership* rather than any DML privilege - cannot remove the trigger that would stop it
either. Two mechanisms, and neither is reachable from the other: a grant cannot be edited by
someone who only has grants, and ownership is not something DML can confer.

**What is not closed, and cannot be by this mechanism.**

1. **`apiguard_owner` can still do it.** It owns the table, so it can disable the trigger and
   rewrite history. That is not a flaw in the split - it is what the split is *for*. The
   privilege has been moved onto a credential that the running application never loads: nothing
   under `app/` reads `MIGRATION_DATABASE_URL`, and in production the app refuses to start if the
   role it *did* load owns any table. Compromising the web process is no longer enough; an
   attacker needs the migration credential, which lives wherever migrations are run from.
2. **The bootstrap superuser can still do it**, and nothing short of not having one can change
   that. It is used by one script.
3. **`apiguard_app` can connect to both `apiguard` and `apiguard_test`.** One role, two
   databases - see **R8** below.
4. **Nothing detects an erasure.** The trail is append-only to the application, but there is no
   second copy, no off-host shipping and no hash chain, so an actor who *does* hold the owner's
   credential can edit it and leave no evidence of having done so. Tamper-evidence (shipping
   events off the host, or chaining rows) is a different control from tamper-resistance and is
   not in this project yet.

**The revisit condition.** If a deployment ever runs migrations from the same process that serves
traffic - an "auto-migrate on startup" convenience - then items 1 and 2 collapse back into the
application and T2.10 reopens in full. That is the specific thing to refuse.

### R8 - One runtime role reaches both the development and the test database (ACCEPTED, Phase 2e)

**The risk.** `apiguard_app` is a cluster-level role with `CONNECT` on both `apiguard` and
`apiguard_test`. So the credential the application runs with can also read and write the test
database, and the credential the test suite runs with can also read and write the development
one. The privilege split is *vertical* (runtime versus migration) and not *horizontal* (per
database).

**Why it is accepted rather than fixed.** The content on the other side is the thing to weigh,
and in both directions it is low: the test database holds fixtures and the development database
holds fake users on a port published to `127.0.0.1` only. Neither is production data. Against
that, a per-database pair of roles doubles the roles, doubles the generated passwords, doubles
the URLs in `.env`, and - the part that actually matters - makes the test suite run as a role
that production does not use, which is precisely the property Phase 2e was moved earlier to
obtain. The suite running as the *same* role production runs as is what turns a missing grant
into a red test.

**What bounds it today.** The test suite refuses to run unless `TEST_DATABASE_URL` names a
database whose name ends in `_test` and differs from the development one - asserted in
`tests/integration/conftest.py`, so a copy-paste that pointed the suite at the development
database fails before the first test rather than truncating it.

**Revisit when** there is a deployment whose database holds real user data on the same cluster as
anything else. At that point the roles become per-database, and the test suite keeps running as
*its* database's runtime role, which preserves the property above.

**Accepted as written by the owner, 2026-12-02.** The reasoning above stands: this is local
development only, and a production deployment has one database, at which point the risk does not
arise in this shape.

### R9 - The member-add endpoint reveals whether an email address is registered (ACCEPTED, Phase 3a)

**The risk.** `POST /api/v1/workspaces/{id}/members` takes an email address and answers **404**
if no registered user has it. So a caller can use it to test whether an address has an account on
this deployment. That is account enumeration (T2.4 / A6), the same class of leak as R1, arriving
through a different door.

**Who can exploit it, which is the part that bounds it.** Not a stranger. To reach the email
lookup at all a caller must be **an owner or admin of the workspace named in the path**, because
the membership check runs first and unconditionally - a non-member gets the workspace 404
whatever address they send, and cannot distinguish a registered address from an unregistered one.
That ordering is the control, and `test_a_non_member_cannot_probe_email_existence` asserts it.
What remains is: a workspace owner or admin can check addresses, 20 per hour.

**Why it is accepted rather than closed.** Both alternatives are worse:

- *Answer 201 regardless.* The caller is told they added somebody who then never appears. A
  workspace owner cannot distinguish "invited" from "typed the address wrong", which makes the
  feature unusable and generates exactly the support traffic an API should not create. It also
  does not remove the oracle so much as move it - the member list would still show whether
  anybody arrived.
- *Accept a user id instead of an address.* This removes the email oracle and creates a worse
  one: ids leak through logs, links, screenshots and support tickets in a way addresses do not,
  and a caller who had learned an id could add that account to a workspace they control without
  knowing anything else about its owner. An address is something the inviter has to actually
  know.

**The real fix, named rather than hinted at:** send an invitation **by email** and create the
membership when it is accepted. Then the endpoint's answer carries no information about whether
the address exists, because it is the same either way. It needs an email channel, which this
project does not have - so this is a gap with a known shape and no schedule, recorded in
`docs/ROADMAP.md`.

**What bounds it today.**
1. **Authentication and authorization.** The caller must hold a valid access token and be an
   owner or admin of that specific workspace.
2. **A rate limit keyed on the authenticated caller**, 20 per hour by default
   (`MEMBER_ADD_RATE_LIMIT_PER_USER`). **Per caller, not per IP**, and that choice is the
   substance of the mitigation: an attacker changes source address for free, so an IP limit would
   be no limit at all, while they cannot change which account a token belongs to without logging
   in again - and registering another account has its own per-IP limit. The number is literally
   *how many address-existence checks one account may make per hour*.
3. **Every refusal and every unknown address is logged** (`member_add_unknown_email`, with the
   actor and **not** the address), so an account working through a list produces a findable
   pattern. The count per actor is the useful signal; the addresses are not ours to keep.

**Why the limit is 20 and not 2.** Chosen against the legitimate activity, not against the
attacker. Setting up a team is a handful of invitations in one sitting, and 20 leaves room for a
busy day and for mistyped addresses. A limit tuned to the attacker would be about 2, which breaks
the real case on the first typo - and a control users route around is not a control. The honest
statement is that this bounds **bulk** enumeration and does nothing against somebody checking
three specific addresses, which is the use nobody can design away.

**Revisit when** an email channel exists. At that point the endpoint becomes an invitation
endpoint and R9 closes rather than narrows.

---

### Private notes are invisible to workspace owners, existence included (owner's decision, 2026-12-04)

Recorded here as a **deliberate privacy-by-design decision with an accepted cost**, not as a
residual risk and not as an open question. It was raised as one after Phase 3b - should a
workspace owner have *some* path to a member's private note, perhaps with the member's consent? -
and the answer is **no, and there is no consent path either**.

**What the decision is.** A note marked `private` is readable, editable and deletable by its
author and by nobody else. Not by the workspace's `owner`, not by its `admin`s. And the refusal is
a **404, not a 403**: the visibility predicate is inside the scoped query, so the row is never
loaded and the caller is not told it exists. Existence, creation time and count are as hidden as
the content. There is no override, no break-glass role, no "owner may request access" flow, and no
per-note sharing mechanism (see the Phase 3b roadmap entry: if sharing is ever wanted it should
*replace* `visibility`, not join it).

**Why.** Three reasons, in order of weight:

1. A privacy control with an administrative exception is not a privacy control. The user-facing
   promise "private means only you" has to be true in the only case where it matters - when
   somebody with authority over the workspace wants to read it.
2. **Roles are grantable** (section 2.2 of `SECURITY_ARCHITECTURE.md`: an owner may grant `owner`).
   So "owners may read private notes" does not mean "the owner may read them" - it means
   *becoming* an owner is the way to read them, and the escalation path is a legitimate API call.
3. A consent path is a worse control than it looks. It needs a request object, a notification
   channel this project does not have, an expiry, an audit trail of its own, and a revocation
   story - and under organisational pressure "please approve my access request" is not consent in
   any meaningful sense. The explicit, already-audited alternative is for the author to set
   `visibility=workspace`, which is one deliberate act with a recorded before-and-after.

**The cost, stated rather than implied.** A workspace owner cannot moderate, review, or even
*discover* content they may be nominally responsible for while it is private. A deployment with a
legal or regulatory duty to inspect everything in its workspaces **cannot meet that duty with
this design**. The answer for such a deployment is a declared, audited, user-visible access path -
a different product decision - and not a quiet exception in `NOTE_PERMISSIONS`. T1.6 above is the
threat this closes; this entry is the standing decision behind it.

**Revisit when** there is a real multi-organisation deployment with a compliance requirement that
names inspection. Until then the design does not change, and the cost is accepted.

---

### R10 - A removed member's notes are kept, and their private ones become unreachable (ACCEPTED, Phase 3c-1)

**The risk.** `DELETE /api/v1/workspaces/{id}/members/{user_id}` takes away a member's access and
**destroys none of their content**. Their notes stay in the workspace exactly as they were. For a
note with `visibility=workspace` that is plainly right - it is the team's working material and the
author leaving does not make it theirs to take. For a note with `visibility=private` the
consequence is sharper, and it is the risk being accepted here:

> While the member is out, their private notes are readable by **nobody**. The author has no
> membership, so every request of theirs is a 404; and no other role may read another member's
> private note, so the owner and the admins get a 404 too. The rows exist, are counted, and are
> backed up. No API caller can reach them.

**Why removal does not delete them.** Two reasons, and the second is the one that settles it.

1. *Removal is reversible; content destruction is not.* One request re-adds somebody, and
   everything they wrote is reachable again because nothing was deleted. A control whose misfire
   is unrecoverable needs a much better justification than one whose misfire is a re-invitation,
   and "we evicted the wrong person" is a mistake that really happens.
2. *Deleting on removal would make eviction a content-destruction tool.* Any admin could destroy a
   departing colleague's workspace-visible notes - the team's shared material - with a single
   request that reads as routine administration in every log and every review. An access-control
   action must not carry a content-deletion side effect, because the two get reviewed by different
   people for different reasons.

**Why the private notes are not handed to the owner instead.** That was the obvious third option
and it is refused for the reason recorded in the 2026-12-04 decision above: `visibility=private`
means private, and a rule that unlocked a note "once its author leaves" would mean every private
note in the product is one removal away from being readable by whoever can issue the removal. The
owner holding that power is precisely why they must not also hold that key.

**Owner's decision, 2026-12-07 (asked at the end of 3c-1, answered before 3c-2).** A read-only
"departed members" view for owners - a list of the people whose rows are still in the workspace -
was proposed and **declined**. It would turn the gap into a feature and so into something that has
to keep working, and the thing it would actually be useful for is deciding what to delete, which
is `audit_events`' R6 problem in a second place: there is no retention policy to act on, so the
view would answer a question nobody can yet do anything about. **R10 stays accepted until a
retention policy exists**, and a retention policy is the thing that closes it rather than a view.

**What this is not.** It is not data loss - nothing is deleted - and it is not a disclosure -
nobody gains access to anything. It is an *availability* cost, borne by the removed member and by
anybody who hoped to find their notes, and the honest description is "temporarily unreachable",
where "temporarily" is however long it takes somebody to re-add them.

**Mitigations in place.**

- The state is fully recoverable by one request, and the recovery is tested
  (`test_re_adding_the_member_restores_access_to_their_own_notes`).
- The removal is audited as `member_removed`, carrying the target, `by_self` and the role they
  held - so "who lost access to this workspace, and when" is answerable after the row is gone.
- Nothing silently reclassifies anything. A re-added member finds their private notes still
  private; no code path changes a note's visibility as a side effect of membership.
- A **workspace** deletion is the opposite case and really does destroy the notes, by cascade.
  That is not this risk - it is the irreversible flow T6.3 guards with three controls - but the
  two are worth reading together: leaving a tenant keeps your notes, deleting the tenant does not.

**The cost if this is wrong.** A workspace that evicts somebody and never re-adds them accumulates
rows no endpoint will ever return. They are invisible to the product and they count against
storage. There is no sweeper and no retention policy for them - the same gap R6 records for
`audit_events`, listed again rather than assumed covered, because these rows are *user content*
and deciding what to do with user content is a different decision from deciding what to do with
logs.

**Revisit when** either (a) a workspace wants a "departed members" view for an administrator, at
which point this becomes a product feature rather than a quiet state, or (b) a retention policy
exists at all, at which point unreachable notes are one of the things it has to name.

---

### R11 - A platform administrator reads the whole deployment, and one person is the whole control (ACCEPTED, Phase 3c-2)

**The risk.** `GET /api/v1/admin/audit-events` returns the audit trail of **every tenant** with no
workspace predicate. One account with `is_platform_admin` therefore sees, for every workspace in
the deployment: who its members are, who added and removed them, what roles they hold, when each
of them logged in, which notes were created and by whom, and when a workspace was deleted and how
much it contained. It does not return note *content* - no endpoint does, across tenants - but a
metadata view of that completeness is itself a serious disclosure, and it is exactly the view a
tenant has not consented to.

**What bounds it, honestly.** Four things, none of which is a second pair of eyes:

- The flag is **not grantable through the API** at all (T3.4, D2, migration `0012`): it takes the
  schema owner's credential and a deliberate command.
- The flag is read from the database **per request**, so revocation takes effect on the next
  request rather than when a token expires - tested on a still-valid token.
- The read demands **fresh authentication** (RFC 9470), so a stolen access token alone does not
  open it - the thief needs the password within the freshness window.
- Every successful read **writes an `admin_audit_read` row** naming the administrator, the filters
  and how many rows were disclosed, into a table that refuses `UPDATE` and `DELETE`. The read is
  therefore reproducible by somebody reviewing it later.

**What is not bounded, and is the risk being accepted.** Nothing requires a *reason* for a read,
nothing notifies the tenants whose events were read, nothing requires two administrators to agree,
and nobody is obliged to look at the `admin_audit_read` rows. A trail that records who looked is a
deterrent and an investigative aid; it is not an access control. In a deployment with one operator
- which is this project - the operator is also the person who would review their own reads, and
saying otherwise would be pretending.

**And the promotion itself has no API actor.** `platform_admin_granted` is written with
`actor_user_id = NULL`, because an operator at a terminal is not an authenticated caller and
inventing an id would put a false attribution in a table that can never be corrected. The row says
*what* happened and *to whom*, never *who did it*. What identifies the operator is outside the
database: who holds the `MIGRATION_DATABASE_URL` credential, and the shell history of the machine
the command ran on. That is a real limit of the audit trail and it is stated here rather than
papered over.

**Why accepted.** Every mitigation for the remaining part - a second-administrator approval, a
mandatory reason field, tenant notification - is a *process* control that needs more than one
person to be worth anything, and there is one person. Revisit at the first deployment with a
second operator; with Phase 7's row-level security the technical half changes too, because a
policy the application role cannot bypass would make "no workspace predicate" a statement the
database has to agree with rather than a query the service chose to write.

---

### R12 - A malformed body is still not counted by the rate limiter (ACCEPTED, Phase 4a)

**The risk.** A request whose body fails validation is rejected by FastAPI *before* the route
function runs, and the rate-limit checks live at the top of each route function (2c-2 put them
there deliberately, so the ordering "limit before Argon2" is the first thing a reviewer reads
rather than a property of the framework's dependency resolution). So a caller can send
`POST /auth/login` with `{"email": 1}` as fast as they like and **nothing counts it**. The 2c-2
report recorded this as gap 5, and Phase 4a was asked to decide keep-or-change now that the body
ceiling exists.

**Decision: keep it as it is.** Three reasons, and the third is the one that settles it.

*The cost per request is now a known, small constant.* That is what changed in 4a. Before the
ceiling, "an unmetered path" meant an unmetered path of **unbounded size** - a 50 MB malformed
body was read, buffered and parsed before being refused. Now the same request is capped at
128 KiB and costs one bounded JSON parse: no Argon2 hash, no database query, no write, no audit
row. The thing that made this gap worth worrying about was the size, and the size is bounded.

*Moving the check into middleware would trade a proven control for an unproven one.* To count
422s, the per-IP check has to run before validation, which means in middleware. That is exactly
the arrangement 2c-2 rejected: `app/api/rate_limit.py` records that a dependency (or a
middleware) makes the ordering invisible at the call site and verifiable only by someone who
already knows FastAPI's internals, while a call at the top of the handler makes it readable. The
ordering being readable is what protects the *expensive* path. Giving that up to meter the cheap
path is the wrong direction.

*It would invert the control.* A malformed body counted against the login bucket means a caller
can spend a bucket's allowance **without ever attempting a login**. Since the per-IP bucket is
shared by everyone behind one NAT address, an attacker sending junk could stop an office from
signing in - a denial of service built out of the rate limiter, delivered by requests that are
not even well-formed. Fixing that would mean a separate bucket for malformed requests, which is
a fourth rule, a fourth key namespace and a fourth number to defend, for a path that now costs a
parse.

**What actually belongs here instead, and why it is not in this repository.** A ceiling on the
*request rate* of garbage is an **edge** control. A reverse proxy (`limit_req` in nginx, a WAF
rate rule, an ALB) refuses before a Python process is involved at all, which is the only place
metering malformed traffic is genuinely cheap - in-process, the measurement costs more than the
thing measured. The README says so under accepted risk, so the gap is a named deployment
requirement rather than a silence.

**Revisit when** either (a) a route is added that does expensive work *during* validation - a
custom validator that hits the database or hashes something, which would make the pre-handler
path costly again - or (b) this is deployed without a proxy in front, which is the condition
under which the edge control does not exist and the argument above loses its third leg.

---

### R13 - The hashing cap is global, so one caller's volume can 503 another's login (ACCEPTED, Phase 4a)

**The risk.** `MAX_CONCURRENT_PASSWORD_HASHES` is a **process-wide** ceiling, which is what makes
it a memory bound at all. The consequence is that the resource is shared: a caller who keeps 8
hashes in flight makes the 9th request wait 250 ms and then receive a 503, and that 9th request
may be a legitimate user logging in. The rate limiter cannot prevent this, because the traffic
can arrive from many source addresses, each inside its own per-IP allowance - which is precisely
the hole the cap was added to close, seen from the other side.

So the cap converts an *unbounded memory* problem into a *bounded availability* one. That is a
deliberate trade and strictly the better failure mode: without the cap the same traffic
allocates until the OOM killer takes the whole process, and every user is logged out of a server
that is gone, rather than some users receiving a 503 from a server that is still running and
still serving every endpoint that does not hash. But it is not "closed", and calling it closed
would be the dishonest version.

**What bounds it.** The per-IP login limit (10 per 5 minutes) and the per-IP registration limit
(5 per hour) mean saturating the cap from one address is not possible for long; doing it from
many addresses is, and nothing in this project detects that - see also R4, the limiter's
per-process state. `PASSWORD_HASH_WAIT_TIMEOUT_MS` is what keeps the degradation graceful rather
than total: a burst that drains in 24 ms is absorbed and never seen by anybody, so the 503 is
reserved for sustained saturation.

**Why the 503 is still the right answer** rather than a longer wait: a request waiting holds a
connection, a worker thread and a database session for the duration, so a long queue converts a
bounded CPU problem into an unbounded connection problem and the queue becomes the attack. 503
with `Retry-After` sheds the load and tells an honest client when to come back.

**The residual leak, named.** A 503 is distinguishable from a 429, and deliberately so - they
mean different things and an operator needs to tell "the server is busy" from "this caller is
throttled" during an incident. The cost is that a caller can learn the server is saturated. That
is information about global load, which could be measured from response times anyway, and
**not** information about any account: the cap sits inside `verify_password`, so the unknown-email
and known-email paths saturate and refuse identically. That is the property that keeps this from
being an enumeration oracle, and `test_the_unknown_email_path_is_capped_too` is what would fail
if it were lost.

**Revisit when** either (a) the deployment runs more than one worker, at which point the cap is
per worker and the memory budget must be re-derived as `workers x cap x ARGON2_MEMORY_KIB` - the
same multiplication R4 describes for the limiter, with a much more expensive unit - or (b) login
latency under normal load is ever measured and found to be queueing, which would mean the cap is
below the real concurrency and the hardware, not the number, is the thing to change.

### R14 - The transport-layer controls are deployment requirements this repository cannot enforce (ACCEPTED, Phase 4b)

**What it is.** Three of Phase 4b's controls are only as strong as a deployment's configuration,
and nothing in this repository can check that configuration:

- **HSTS is off by default** (`HSTS_MAX_AGE_SECONDS=0`, so no header is sent). The application
  cannot tell whether it is being served over TLS: behind a terminating proxy it sees plain HTTP
  while the client sees HTTPS, and `X-Forwarded-Proto` is a *claim by whoever sent it* - the same
  reason `TRUSTED_PROXIES` is empty by default and `X-Forwarded-For` is ignored without an
  allow-list. So "send it when the request is secure" would be a control keyed on
  attacker-controlled input, and the honest alternative is an operator who knows the deployment
  sets the number.
- **`ALLOWED_HOSTS` defaults to `["*"]`**, which switches the Host check off. No fixed default can
  be right - the correct list is a fact about a deployment's DNS - and a default that breaks local
  development is a control a developer deletes rather than configures.
- **`CORS_ORIGINS` defaults to empty**, which is the *safe* direction, and is listed here for
  completeness because it is the same kind of value.

**Why it is accepted rather than fixed.** The first two are refused in production at start-up:
production will not boot with `ALLOWED_HOSTS` set to `"*"` or empty, nor with a `"*"` or `http://`
CORS origin. That is the strongest thing a codebase can do about a fact it cannot observe. What it
does **not** cover is HSTS, which is not refused in production - and deliberately, because a
deployment behind a proxy that sets the header itself would then be unable to start, and a
start-up refusal that fires on a correct configuration is one somebody routes around.

**What the exposure actually is.** Without HSTS, a user who types `http://` once is subject to a
downgrade on that first request - and this API's credentials travel in request bodies and headers,
so that one request can carry a password. HSTS is the only control that closes the *first* visit,
and TLS without it leaves exactly that gap. Nothing else in this phase touches it.

**Why enabling it blindly would be worse**, which is the asymmetry that makes opt-in correct: the
header's value is that the browser **remembers** it. A cached `max-age=31536000` means every
`http://` request to that host is rewritten locally and a certificate error has no "proceed
anyway", for a year, with no way to reach the browsers that already cached it. With
`includeSubDomains`, every subdomain is included - including ones created afterwards. A `preload`
directive is worse still and this project will not generate one at any setting: joining the
preload list is a one-way door whose removal takes months and depends on browser vendors shipping
a new list.

**The same shape as the reverse-proxy body limit (Phase 4a).** That is also a deployment
requirement stated in the README rather than a control claimed, and for the same reason: the
middleware bounds one process and the edge bounds the network. Writing it down is the whole
mitigation available.

**Revisit when** there is a real deployment. At that point HSTS, the host list and the proxy's own
body limit are one piece of work with one owner, and the right artifact is a deployment checklist
that a smoke test can verify from outside - which is something a Phase 6 CLI check could do and
no unit test can.

### R15 - The scope control resolves, and then the HTTP client resolves again (ACCEPTED, Phase 6a)

**What it is.** `api_guard/target_scope.py` resolves a target's host name and refuses unless
**every** address it answers with is loopback. It then hands the HTTP client a base URL, and the
client resolves the name a second time when it opens the connection. Between those two lookups
there is a window: a name whose DNS answer changes in that instant passes the check as loopback
and connects to something else. That is DNS rebinding, applied to this tool rather than to a
browser.

**Why it is not closed.** Closing it properly means pinning the address the check approved and
connecting to the **literal**, while still sending the original name in the `Host` header - a
custom transport, a second code path for TLS verification against a name that is not the one
being dialled, and a new way for the tool to be wrong about where it is pointing. That is a
larger and more delicate mechanism than the gap it closes, in a package whose whole argument is
that its surface is small enough to read.

**What makes the gap small rather than interesting**, which is the reason it is acceptable at all:

- **The ordinary path performs no DNS.** The built-in default target is `http://127.0.0.1:8000`,
  an IP literal, and `_addresses()` returns a literal as itself without calling the resolver. No
  lookup means no window. The same is true of `::1` and of every scope entry written as an
  address.
- **A *name* can only enter through a scope-file entry** that a person wrote down, signed, dated
  and gave a purpose, in a file that is `.gitignore`d and therefore local to one machine. An
  attacker who can add an entry to it already has write access to the operator's disk.
- **The profile still applies to that entry**, so even a signed name has to resolve entirely to
  loopback at check time. The window is between a passing check and the connection, not around
  the check.
- **The blast radius is one request from a localhost-only diagnostic tool with a 300-request
  budget and no credentials of the operator's.** It is not an unauthenticated server-side request
  forgery against an internal network.

**What would make it interesting**, and therefore the revisit condition: a scope entry naming a
host **somebody else** controls the DNS for. That is the first configuration in which the window
has an attacker who can time it, and under the one profile this tool has it cannot be authorised
anyway - which is the current mitigation stated as a rule rather than as a hope.

**Revisit when** the CLI is ever pointed at a target named rather than addressed, outside one
operator's machine. At that point the correct fix is address pinning in the transport, and it
should be written then, for that case, with its own tests - the same argument decision D16 makes
about an exemption mechanism with no user.

### R16 - The live checks write to the target they are pointed at (ACCEPTED, Phase 6b)

**What it is.** `api-guard test-local` does not only read. Before the first authorization check it
**registers two accounts** through the public `POST /api/v1/auth/register`, and each account gets a
workspace and one private note; a check that modifies a note creates another. Pointed at a database
somebody cares about, the tool leaves rows behind in `users`, `workspaces`, `memberships`, `notes`
and - because registration and login are audited - in `audit_events` too. It deletes nothing
afterwards.

**Why it is not closed.** There is no honest way to test a cross-tenant boundary from outside
without two genuinely unrelated tenants. A read-only mode could check headers, CORS, error bodies
and page caps, and would have to report `Not tested` for **API1 and API3** - the two items this
project exists to demonstrate, and the two whose checks are the only ones with a planted bug of
their own. A tool that refuses to write is a tool that cannot answer the question it was built for.

The other closure - **cleaning up after itself** - was considered and rejected as a *worse* risk
than the one it removes. Deleting the seeded rows means the tool holding a delete path, aimed by
the same target argument, and a bug in *that* code destroys data rather than adding it. The rows it
would need to remove include `audit_events`, which this project has spent two phases making
append-only against the application's own credential (T2.10, Phase 2e); a checker that erases its
own audit trail is the exact shape of the thing the trail exists to catch. So the tool adds and
never removes. Against the **lab** there is nothing to remove in the first place - since the
2026-12-11 rewrite its entire store is a few dictionaries in one process, so stopping the process
is the cleanup (R17, D22). Against a development database the operator resets it.

**What bounds it:**

- **The target allow-list is loopback-only and not configurable** (D18): three names, one profile,
  no `--allow-external`. The tool cannot write to a host that is not this machine.
- **It is stated before the first write**, not afterwards: in the `README`, in the command's own
  `--help`, and in the results document's header, which carries the write warning and the probe
  email domain interpolated from the constant rather than retyped (defect 6 of this phase).
- **The seeded identities are recognisable and undeliverable.** Every probe account is at
  `api-guard-probe.example.com` - RFC 2606 reserves `example.com` so that it can never be
  registered and accepts no mail - so a seeded row cannot be confused with a real user's, and no
  mail can ever leave for it.
- **Seeding is skipped when no selected check needs it.** `--check security-headers` writes
  nothing at all, so the read-only subset is reachable by selection rather than by a flag whose
  existence would have to be trusted.
- **Two registrations per run, not five.** Seeded once and shared (D20), which is also what keeps
  the tool from tripping the target's own registration rate limit.

**Revisit when** the tool is ever run against anything but the lab or a disposable development
database - at which point the correct answer is not cleanup but a target that is *built* for it,
and the write warning should become a refusal unless the operator names the target as disposable.

### R17 - A deliberately vulnerable application lives in this repository (ACCEPTED, Phase 6b)

**What it is.** `lab/vulnerable_app/` is an application with three controls deliberately missing:
no object-level authorization on `GET /api/v1/notes/{note_id}`, a note-update schema that accepts
and applies unknown fields, and one security header never sent. Anybody who clones this repository
has it. Run and exposed, it is a broken-object-level-authorization bug with a working login.

**Why it is here at all.** It is the only thing that answers the question a security tool cannot
answer about itself: *can it find anything?* Every check in `api_guard/` is otherwise run only
against an API built to resist it, and a clean result from that pairing is indistinguishable from
a broken checker - "it reported nothing" is what both produce. The lab makes the pairing
falsifiable: each planted bug names the check that must find it, and the suite asserts **Confirmed
against the lab and Passed against the reference API** for every entry, the second half being the
one that proves the check detects the bug rather than the application
(`tests/integration/test_cli_checks_against_the_lab.py`, 13 tests).

**How much smaller this risk became on 2026-12-11, and why that is the interesting part.** The
first version of the lab *was* the reference API with three replacements: it called
`app.main.create_app()`, so it built `Settings`, so it read `.env` - and the run command this
repository documented therefore pointed a knowingly vulnerable application at `DATABASE_URL`, the
**development** database. That was measured rather than reasoned about, by building it and asking
which database the configuration resolved to: `apiguard`.

The repair considered first was a better instruction - one more line in the documented command,
setting `DATABASE_URL` to the test database. The owner rejected it, and the reasoning generalises
past this file: **an instruction is a control whose enforcement is somebody remembering it**, and
the person it protects against is the one who copies three lines out of four. So the lab was
rewritten to share nothing (decision D22): no import from `app`, no `Settings`, no `.env`, no
database, no SQL driver. There is now no configuration for it to read and no instance for it to
reach the wrong one of. An instruction cannot be tested; an import can, and
`tests/unit/test_lab_isolation.py` parses every file under `lab/` and fails on a forbidden import,
name or URL literal - with its own non-vacuity probe, because a checker that cannot fail proves
nothing.

**What bounds it now** - seven containment properties, every one held by a test
(`tests/unit/test_lab_containment.py`, `tests/unit/test_lab_isolation.py`, and the table in
`lab/vulnerable_app/README.md`):

- **Not installed and not packaged.** `pyproject.toml` packages `app*` and `api_guard*` only, so
  nothing under `lab/` arrives via `pip install -e .` or ships in a wheel.
- **It refuses to build without an opt-in phrase**, exactly typed -
  `API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE` - and a phrase rather than a boolean for the
  reason the retyped confirmation in `app/scripts/platform_admin.py` is a phrase: `LAB=1` is one
  typo in a shell profile away from being set forever, and nobody reads a `1`.
- **It refuses to build when `ENVIRONMENT` names production**, whatever the opt-in says, and the
  environment is checked **first**. It reads the process environment and never a `.env` file.
- **It refuses every request whose peer is not a loopback address**, with HTTP 403, before any
  handler runs - and `python -m lab.vulnerable_app` accepts no `--host` argument at all. This is
  the control the rewrite made possible, and it is the one that changes the shape of the risk:
  exposing it does not work, rather than being discouraged.
- **Every response is marked** `X-Api-Guard-Lab: deliberately-vulnerable`, the two refusals that
  never reach a handler included, so a report's evidence identifies its own target instead of
  relying on the memory of whoever ran it.
- **It holds nothing durable and shares nothing.** No database, no file, no module-level state:
  two labs in one process cannot see each other's rows, stopping the process is the cleanup, and
  a hardened application built afterwards in the same process is unaffected - the property the
  first implementation of the plants violated, caught by experiment rather than by reading.
- **A plant that would do nothing refuses to build.** `_verify_plants` checks that both planted
  routes are served and that LAB-3's header really is absent from what the middleware sends,
  because a silent no-op plant turns "the check found nothing" into a result nobody can interpret.

**What is left, said plainly.** None of that stops somebody deliberately rewriting the loopback
guard, and the three bugs are still three bugs in a file a careless reader could lift code out of.
The containment is against *accident* and against *exposure*, not against an operator who means
it - a repository cannot be hardened against its own owner. What it no longer risks is the thing
that actually nearly happened: reaching real data through configuration it was never meant to
have.

**Revisit when** this repository is ever the base of a real deployment, where the correct answer is
that `lab/` does not exist in the deployed tree at all - a packaging exclusion is not the same as
absence, and today only the former is true.

## 9. Recorded hardening, not scheduled

Items the owner has looked at and deliberately deferred. They are here rather than in the roadmap
because none of them is a *phase* - each is a change to an existing control, and the reason it has
not happened is written next to it so the decision can be re-made rather than rediscovered.

### H1 - Both database roles can log in (recorded 2026-12-02, decision D11)

**The gap.** `apiguard_owner` has `LOGIN` and a password. So a leaked owner password is DDL on the
schema - `DROP TABLE`, `ALTER TABLE ... DISABLE TRIGGER ALL`, a new trigger of the attacker's
choosing - from anywhere that can reach port 5432. The vertical privilege split (D7) means the
*application* does not hold that credential, which is the point and is real; it does not mean the
credential is hard to use once it is out.

**The hardening.** Make `apiguard_owner` `NOLOGIN` and create a thin login role granted
membership in it. Using the privilege then requires an explicit `SET ROLE`, which is a visible act
in the session and in the log, and the login credential can be rotated without touching ownership
of a single table. The same shape applies to `apiguard_app`, where the benefit is smaller because
its privileges are already minimal.

**Why not now.** It doubles the roles and the generated passwords, and the benefit it actually
buys is mostly about *credential rotation* - which this project has no story for yet. A second
pair of roles whose rotation nobody performs is bookkeeping, not a control. `NOINHERIT` is already
set on both roles, so if membership is ever granted the privileges are not acquired silently.

**Revisit with** Phase 7, or the first deployment that holds real data.

### H2 - Tamper-evidence for the audit trail (recorded 2026-12-02, from the Phase 2e report)

Resistance is not evidence. Phase 2e made `audit_events` resistant to the *application* role -
two independent mechanisms, both verified - but an actor holding the owner or superuser credential
can still rewrite history, and nothing afterwards would show that they had. A hash chain over the
rows, or shipping events to an append-only store outside this database, would make a rewrite
*detectable* rather than merely difficult. Deferred because it is a different control from the one
2e built, with its own failure modes (a broken chain is an outage of the audit path), and because
the credential it defends against is one no API request ever holds.

**Added 2026-12-07 (owner's call, from the Phase 3c-1 report).** There is a second thing only this
item could restore, and it is not about the audit table at all. Since 3c-1 the application's own
credential can `DELETE` a `workspaces` row, and `ON DELETE CASCADE` needs no privilege on the
child tables - so a **compromised process**, not merely a misused API, can destroy a tenant's
memberships and notes with one statement, and the `workspace_deleted` event it leaves behind is
written by the same process. The surviving event is evidence only against an attacker who does
not know to stop writing it. Against a compromised process the layer that would have to come back
is **Phase 7's row-level security** (a policy the application role cannot bypass), not this item;
H2 would make the *rewriting of history* detectable, which is the other half. Both are recorded
so neither is mistaken for the other, and neither is scheduled before Phase 7.

### H3 - Column-level grants on `users` (recorded 2026-12-02; the WRITE half done 2026-12-07)

~~`users` is granted at table level, so the runtime role can read `password_hash` for every user -
which it genuinely needs, on exactly one code path (login). Column-level grants would narrow the
blast radius of a read-only SQL injection. Deferred: PostgreSQL column grants interact badly with
`SELECT *` and with ORM-generated queries that fetch whole entities, so this would be a change to
how every query is written for a benefit that the ORM's own column lists mostly already provide.~~

**Correction and partial completion, 2026-12-07 (D12: visible, not a silent rewrite).** The text
above treated this as one item. It is two, and they have opposite cost profiles:

- **Writes: done in Phase 3c-2.** `INSERT` and `UPDATE` on `users` are now column-level -
  `INSERT (id, email, password_hash)` and `UPDATE (password_hash, is_active, updated_at)` - which
  is what makes decision D2 enforced by the database rather than only by a Pydantic schema
  (T3.4). The objection quoted above does **not** apply to writes: an ORM `UPDATE` names exactly
  the columns that changed, so there is no `SELECT *` problem to have. One real cost was found by
  measuring rather than reasoning: `updated_at` has to be in the list because `onupdate` puts it
  in every ORM `UPDATE`, which is the kind of thing a column grant surfaces and a table grant
  hides.
- **Reads: still deferred, and the original objection stands.** `SELECT` remains table-level, so
  the runtime role can still read `password_hash` for every user. The ORM fetches whole entities,
  so narrowing `SELECT` really would mean changing how every query is written.

So the blast radius of a **read-only** injection is unchanged; what changed is that an injection
with write access can no longer promote anybody. Revisit the read half with Phase 7.

**Further narrowing, 2026-12-08 (Phase 4b, decision D13).** The write list above is now
`UPDATE (password_hash, updated_at)`: migration 0013 revoked `is_active`, which 0012 had named out
loud as the one column in the inventory **without an application call site** - granted only
because six test arrangements wrote it as the runtime role. Those arrangements moved to the
owner's engine as committing tests and the grant went away with them.

What that buys is in both directions, and the second is the one that is easy to miss: an injection
with write access can no longer deactivate every account in the database with one `WHERE`-less
statement, and it can no longer **reactivate** an account an operator switched off - so
containment of a compromised account is no longer only as strong as the web process. The two
columns that decide whether an account may act at all, `is_active` and `is_platform_admin`, are
now both outside the application's reach, and the write half of H3 has no exception left in it.

### H4 - The database timeouts cover one engine, not the role (recorded 2026-12-08, Phase 4a)

**The gap.** `statement_timeout` and `lock_timeout` are set as **connect options on the
application's engine** (`app/db/session.py::build_engine`). They therefore apply to exactly one
thing: connections this process opens. A connection made as `apiguard_app` by anything else - a
`psql` session someone opens with that credential during an incident, a future worker, a second
service - has PostgreSQL's default of `0`, which means **no limit at all**.

`ALTER ROLE apiguard_app SET statement_timeout = '5s'` would close that, because it attaches the
setting to the role rather than to a client, so every connection by that role inherits it however
it was made.

**Why the connect options were chosen anyway.** The same reason decision D10 gives about table
grants: a setting that lives only inside the database is **invisible in a code review and absent
from a fresh volume**. `ALTER ROLE` would have to be applied by `02-create-roles.sh` or by a
migration, so a developer who rebuilds their volume runs different timeouts from production until
a script is re-run - and nobody finds out until something hangs. The connect options are versioned
with the code, appear in the diff that introduced them, are configurable per deployment through
`Settings`, and are asserted by a test that connects and reads the values back **from PostgreSQL**
rather than from our own configuration.

**Why not both, today.** Nothing but the application holds the `apiguard_app` credential (alembic
connects as the owner, D7), so the uncovered set is currently empty, and a second mechanism would
be a second place for the number to live and to disagree. The day a worker or a cron job is added
the arithmetic changes: `ALTER ROLE` becomes the right *additional* layer, because it is the only
one that defends against a process that forgot.

**Neither mechanism is a boundary against our own code.** A connection can `SET statement_timeout
= 0` at any time. These are ceilings on how long the database will wait for a statement this
application issues - an availability control (T4.3), not an authorization one.

**Revisit when** a second process is given the runtime credential, or when the first real
deployment happens (alongside D11, which is the same shape of question about the role itself).
