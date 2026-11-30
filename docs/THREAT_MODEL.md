# Threat Model — API Guard Notes API

- **Version:** 0.3 (Phase 2a: added accepted risk R1, registration enumeration)
- **Date:** 2026-11-30
- **Status:** Draft. Revisit at the end of Phases 2, 3, 4 and 7.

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
- **T1.2** Same attack on `PATCH`/`DELETE` → integrity loss of A1.
- **T1.3** The attacker calls `GET /api/v1/workspaces/{victim_ws}/notes` without being a member. → A1
- **T1.4** `GET /api/v1/workspaces/{ws}/audit-events/{id}` across workspaces. → A5
- *Why sequential integer IDs make it worse:* they are guessable. UUIDs **reduce** guessability but are **not** an access control. The fix is the authorization check.

### API2:2023 — Broken Authentication
- **T2.1** Weak password storage (fast hash, no salt) → offline cracking after a DB leak. → A2
- **T2.2** JWT accepted with `alg: none`, with the wrong algorithm, expired, or signed with a weak/default key. → A4
- **T2.3** Long-lived tokens with no expiry → a stolen token works indefinitely. → A4
- **T2.4** Login errors that differ between "no such user" and "wrong password" (in message or timing) → user enumeration. → A6
- **T2.5** No throttling on `/auth/login` → online password guessing by others. *(We defend against this. We never build it.)* → A2

### API3:2023 — Broken Object Property Level Authorization
- **T3.1 Mass assignment:** `PATCH /notes/{id}` with body `{"workspace_id": "...", "author_id": "..."}` moves a note into another tenant or forges authorship. → A1, A3
- **T3.2** `PATCH /memberships/{id}` by a `member` with `{"role": "owner"}`. → A3
- **T3.4 Platform-admin escalation by mass assignment:** signup (`POST /auth/signup`) or profile update (`PATCH /users/me`) with `{"is_platform_admin": true}`. If any input schema or `model_dump()` → ORM update path accepts it, any user becomes a platform admin. → A3 (all tenants). Prevented by decision D2.
- **T3.3 Excessive data exposure:** `GET /users/me` or the member list returns `password_hash`, internal flags, or other members' emails to people who should not see them. → A2, A6

### API4:2023 — Unrestricted Resource Consumption
- **T4.1** `GET /notes?limit=1000000` → huge query and response. → A7
- **T4.2** A note body of 50 MB → memory pressure. → A7
- **T4.3** Unthrottled signup/login → resource use plus enabling T2.5. → A7

### API5:2023 — Broken Function Level Authorization (BFLA)
- **T5.1** A `member` calls admin-only functions: `DELETE /workspaces/{ws}/members/{id}`, `GET /workspaces/{ws}/audit-events`. → A3, A5
- **T5.2** An `admin` calls owner-only functions: `POST /workspaces/{ws}/transfer-ownership`, `DELETE /workspaces/{ws}`, or promotes someone to `owner`. → A3
- **T5.3** An `admin` demotes or removes the `owner`. → A3
- **T5.4** A non-platform-admin (including a workspace `owner`) calls `/api/v1/admin/*`. Also: a workspace role check gets reused for `/admin/*` by mistake, so a workspace owner passes as a platform admin. → A3, A6
- **T5.5** A platform admin reaches tenant notes through ordinary `/api/v1/workspaces/*` routes because the service layer short-circuits on `is_platform_admin`. → A1

### API6:2023 — Unrestricted Access to Sensitive Business Flows
- **T6.1** Automated mass signup to create many workspaces/accounts (spam, enumeration staging). → A6, A7
- **T6.2** Invite-flow abuse: spamming invites to arbitrary emails. → A6, A7
- *Lower relevance for a notes app.* There is no purchase or reservation flow to abuse.

### API7:2023 — Server-Side Request Forgery (SSRF)
- **Current design: no feature fetches user-supplied URLs**, so there is no SSRF surface in the MVP.
- **T7.1 (future)** A "link preview" or "import note from URL" feature would make the server fetch `http://169.254.169.254/` or `http://db:5432`. → A2
- Recorded so that adding such a feature triggers a threat-model update.

### API8:2023 — Security Misconfiguration
- **T8.1** `/docs`, `/redoc` and `/openapi.json` exposed in production → free attack-surface map.
- **T8.2** Debug mode or stack traces in 500 responses leak file paths, SQL and versions. → A2
- **T8.3** `CORS allow_origins=["*"]` combined with credentials.
- **T8.4** Missing security headers (`X-Content-Type-Options`, `Cache-Control: no-store` on authenticated responses).
- **T8.5** Default/placeholder `SECRET_KEY` used at runtime. → A2, A4
- **T8.6** DB or app port published on `0.0.0.0` in Docker Compose. → A2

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

1. The lab runs on localhost / an isolated Docker network only.
2. In any real deployment, a reverse proxy terminates TLS. The app never accepts plaintext over a real network.
3. The PostgreSQL account the app uses is not a superuser.
4. Clients are untrusted, including our own CLI.

## 8. Known residual risks (accepted for MVP)

- Access tokens can't be revoked before expiry. We limit this with short expiry (15 min default).
- In-process rate limiting resets on restart and doesn't share state across workers.
- Tenant isolation depends on application code applying the workspace filter (no PostgreSQL Row-Level Security yet). RLS is a candidate hardening item for Phase 7.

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
