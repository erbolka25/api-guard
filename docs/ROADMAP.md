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

## Phase 2 — Authentication ⚪

**Deliverable:** `User` model + migration, signup, login, Argon2id hashing, JWT access tokens, `get_current_user` dependency, `GET /api/v1/users/me`.

**DoD:**
- Tests: tampered, expired, `alg:none` and missing-claim tokens → 401
- Login error for unknown email and for wrong password is identical
- `password_hash` never appears in any response (schema test)
- `is_platform_admin` is in no input schema. Sending it on signup/profile update → 422, flag unchanged (decision D2). It's settable only via a local management script that writes an audit event.
- Audit event written on login success and failure

## Phase 3 — Authorization ⚪

**Deliverable:** `Workspace`, `Membership`, `Note` models. CRUD endpoints. Central permission matrix. Service-layer authorization. Tenant-scoped repositories.

**DoD:**
- Cross-tenant matrix test: every note/workspace endpoint × method returns 404 for non-members, and the DB is unchanged
- Role matrix test: every role × privileged action matches `docs/ENDPOINTS.md`
- Owner invariants enforced (exactly one owner, can't be demoted or removed except via transfer)
- Mass-assignment tests: forbidden fields → 422

## Phase 4 — Security controls ⚪

**Deliverable:** Rate limiting on auth routes, request size limits, security headers, CORS allow-list, generic error handler, log redaction, append-only audit events.

**DoD:**
- Each control has at least one test that fails if the control is removed
- Forced 500 shows no traceback in the response body
- Login test logs contain no password or token substrings

## Phase 5 — Security test suite ⚪

**Deliverable:** `tests/security/` organised by API Top 10 ID. Route inventory test. `pip-audit` in the test workflow.

**DoD:**
- Every in-scope row in `OWASP_MAPPING.md` links to at least one passing test
- Inventory test fails when an undocumented route is added
- Suite runs with a single command against the lab

## Phase 6 — API Guard CLI ⚪

**Open decision:** Choose the HTTP client for the API Guard CLI (httpx vs httpx2). Decide then, not now. (`httpx2` is currently a dev/test-only dependency for Starlette's TestClient. Shipping it in the CLI would make it a runtime dependency, which is a separate risk decision.)

**Deliverable:** `api_guard` CLI with bounded, read-mostly checks (BOLA replay with two supplied test accounts, BFLA replay, headers, CORS, docs exposure, token handling). Report output to `reports/` (JSON + Markdown).

**DoD:**
- **Hard target allow-list:** refuses any host other than `localhost`/`127.0.0.1`/`::1`/the lab's Docker service names, with a test proving it
- Hard request budget per run and a fixed delay between requests. No brute-force, no wordlists, no fuzzing at volume.
- Every finding includes evidence (request/response excerpt) and is reproducible. No findings without evidence.
- Report states what was checked and what was **not** checked. Never says "secure".

## Phase 7 — Security review ⚪

**Deliverable:** Supply-chain hardening: add `--hash` pins to `requirements.lock` and install with `pip --require-hashes` (deferred from Phase 1), plus `pip-audit`. Self-review against the threat model and the selected ASVS chapters. Run the CLI against intentionally weakened lab variants to prove it detects them. Evaluate PostgreSQL Row-Level Security as defence in depth.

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
