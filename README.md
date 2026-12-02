# API Guard

[![CI](https://github.com/erbolka25/api-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/erbolka25/api-guard/actions/workflows/ci.yml)

A secure-by-design FastAPI reference API (multi-tenant Notes) plus a small, bounded security-testing CLI that checks it for OWASP API Top 10 issues.

> **Nothing here is claimed to be "secure", and that wording is deliberate.** The only claim
> this project supports is narrower: *the specific checks in the test suite did not find the
> specific issues they look for.* Each phase's [development log](docs/DEVELOPMENT_LOG.md) entry
> ends with a "what was not checked" section, and the [known limitations](#known-limitations)
> below are the short version.

## Status

**Work in progress.** Phases 0–2c-4, 2d and 2e are done; Phase 3 (authorization) is next.
Full detail, including every definition-of-done checkbox, is in [docs/ROADMAP.md](docs/ROADMAP.md).

| Phase | | |
|---|---|---|
| 0 | Threat model and OWASP/ASVS mapping | ✅ |
| 1 | FastAPI foundation, config that refuses unsafe production settings, structured logging with redaction | ✅ |
| 2a | `User` model, Argon2id hashing with a start-up floor, registration | ✅ |
| 2b | Login, HS256 access tokens with a pinned algorithm, `get_current_user` | ✅ |
| 2c-1 | Refresh tokens: opaque, hashed, single-use rotation with reuse detection, logout, revocation | ✅ |
| 2c-2 | Sliding-window rate limiting on the auth routes, token cleanup command | ✅ |
| 2c-3 | Append-only audit events, family-bound access tokens (`fid`), `GET /users/me/security-events` | ✅ |
| 2c-4 | A row per login session carrying `auth_time`, and step-up freshness (RFC 9470) on that endpoint | ✅ |
| 2d | Full-history secret scan, first push, CI (test / audit / secrets) | ✅ |
| 2e | Least-privilege database roles: a runtime role that owns nothing, a migration role that owns the schema, and a start-up check | ✅ |
| 3 | Authorization: workspaces, memberships, notes, the permission matrix | ⚪ next |
| 4–8 | Remaining security controls, security test suite, the CLI, review, documentation | ⚪ |

### What works today

- `POST /api/v1/auth/register` — Argon2id, no mass assignment (input schemas are `extra="forbid"`, so `is_platform_admin` → 422)
- `POST /api/v1/auth/login` — one byte-identical 401 for unknown address, wrong password and deactivated account, with the timing of the unknown-address path equalised
- `POST /api/v1/auth/refresh` — single-use rotation, atomic in one conditional `UPDATE`; a replayed token revokes the whole family
- `POST /api/v1/auth/logout` — revokes the refresh family **and** the access token used to make the request
- `GET /api/v1/users/me` — a three-field allow-list, resolved from the token in exactly one place in the codebase
- `GET /api/v1/users/me/security-events` — the caller's own sign-ins, failed sign-ins, sign-outs and detected token reuse; keyset pagination, no user identifier anywhere in the route, and a **recent password verification** required (step-up, RFC 9470)
- `GET /api/v1/health` and the readiness probe
- The application connects to PostgreSQL as a role that **owns nothing and can create nothing**, holds `INSERT` and `SELECT` only on the audit table, and it **asks the database to confirm that at start-up** rather than trusting the setup script — refusing to serve in production if the answer is wrong
- 417 tests (180 unit, 237 integration), `ruff` clean, `alembic check` clean, `pip-audit` clean on both locks — all three re-run by CI on every push, every pull request, and weekly

Not built yet: workspaces, notes, anything multi-tenant, and the CLI. Phase 3 onwards.

### Security design, in one place each

- [Threat model](docs/THREAT_MODEL.md) — threats, trust boundaries, and every accepted risk with its revisit condition. It also keeps the **corrections**: designs that were wrong, why, and what replaced them.
- [OWASP API Top 10 / ASVS 5.0 mapping](docs/OWASP_MAPPING.md) — each control, its status, and the test that would fail if the control were removed.

## What this project is (and is not)

This is a **defensive learning project**. It exists to practise building an API that resists common API attacks, and to write tests that prove the controls work.

It is **not** a penetration-testing service or a general-purpose scanner:

- The CLI only targets `localhost` or the isolated Docker lab in [`lab/`](lab/README.md).
- It has no brute-force, password spraying, DoS, evasion, persistence or exfiltration features, and none will be added.
- Passing its checks does **not** mean an application is "secure". It means the specific checks it runs did not find the specific issues they look for.

## Setup (Windows PowerShell, from a clean clone)

Requirements: Python 3.13, Docker Desktop (running), Git.

```powershell
git clone <repo-url> api-guard
cd api-guard

# 1. Virtual environment. Calling the venv's python.exe directly means you don't need
#    Activate.ps1, so there's no need to change your PowerShell execution policy.
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.lock      # exact versions of everything
.venv\Scripts\python.exe -m pip install --no-deps -e .            # the project itself

# 2. Local config. Copy the template, then replace EVERY CHANGE_ME value.
Copy-Item .env.example .env
#    FOUR generated values, not one. The database has three roles with three jobs (decision
#    D7): a bootstrap superuser, a schema owner used only by alembic, and the runtime role the
#    application connects as. Separate passwords are the whole point — a leak of the
#    application's credential must not hand over the ability to run DDL.
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> POSTGRES_PASSWORD
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> APIGUARD_OWNER_PASSWORD (and both MIGRATION_*_URL lines)
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> APIGUARD_APP_PASSWORD   (and both *_DATABASE_URL lines)
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(64))"   # -> SECRET_KEY
notepad .env

# 3. Database (PostgreSQL on 127.0.0.1 only; also creates the separate *_test database)
docker compose up -d
docker compose ps        # wait until the db service shows "healthy"

# 4. Migrations (dev DB, then test DB). These run as the SCHEMA OWNER, via
#    MIGRATION_DATABASE_URL / TEST_MIGRATION_DATABASE_URL. There is deliberately no fallback
#    to DATABASE_URL: a fallback would let a machine that forgot the variable migrate as the
#    runtime role and leave every table owned by it, silently, reporting success.
.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\alembic.exe -x db=test upgrade head

# 5. Grant the runtime role its table privileges, now that the tables exist. The script ran
#    once automatically when the volume was created — before there was anything to grant on —
#    so it runs again here, and after any later migration that adds a table. Idempotent and
#    self-repairing: re-running it also REMOVES a privilege somebody granted by hand.
docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh

# 6. Run the API -> http://127.0.0.1:8000/api/v1/health  (docs at /docs in development only)
.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000

# 7. Tests and lint
.venv\Scripts\python.exe -m pytest -m "not integration"   # unit tests, no Docker needed
.venv\Scripts\python.exe -m pytest                         # everything (needs steps 3-5)
.venv\Scripts\ruff.exe check .
```

Dependencies:

- **`pyproject.toml`** lists the **direct** dependencies we chose, pinned exactly. It's the intent.
- **`requirements.lock`** lists **every** installed package, transitive ones included, at the exact versions we tested. It's the reproducible install.
- After changing a dependency, run `pip install -e ".[dev]"`, run the full test suite, then regenerate the lock with `.venv\Scripts\python.exe -m pip freeze --exclude-editable > requirements.lock` and keep its header comment.
- The lock does **not** yet pin hashes. Hash pinning (`--require-hashes`) is planned for Phase 7.

Notes:

- The test database is created by `docker/postgres/init/01-create-test-db.sh` **only when the volume is first created**. If you change `POSTGRES_TEST_DB` later, recreate the volume with `docker compose down -v`. That **deletes all dev data**.
- Integration tests refuse to run unless `TEST_DATABASE_URL` points to a database whose name ends in `_test` and differs from the dev database.
- **The test suite runs as the runtime role**, the same one production uses. That is deliberate: a grant the code needs and does not have is then a failing test rather than a 500 after deployment. Nine tests are marked `db_owner` and connect as the schema owner instead — six because their subject is a database trigger that only fires for a role that *holds* the privilege, three because deleting a user is an operator's act the application never performs. The reason is written next to each one.
- **After a migration that adds a table, re-run the role script** (step 5). Default privileges deliberately grant nothing on a new table, so `tests/integration/test_database_privileges.py` fails first and names it, and a forgotten grant shows up as a red test instead of a `permission denied` in production.
- `ENVIRONMENT=production` makes the app refuse to start with a weak `SECRET_KEY`, `DEBUG=true`, `CORS_ORIGINS` containing `*`, or `RATE_LIMIT_ENABLED=false`. It also refuses, in **every** environment, if a `TRUSTED_PROXIES` entry is not a valid IP address.
- The auth routes are rate limited per source address, and `/auth/login` additionally per email address (failed attempts only). `X-Forwarded-For` is **ignored** unless the direct peer is listed in `TRUSTED_PROXIES`, which is empty by default — so behind a reverse proxy you must set it, or every request will be attributed to the proxy and all your users will share one bucket. The limiter's state is **per process**, so the MVP runs with a single uvicorn worker (accepted risk R4).


## Scheduled maintenance: expired token cleanup

`refresh_tokens`, `revoked_access_tokens` and `refresh_token_families` accumulate rows that can
no longer affect any decision, and `revoked_access_tokens` is read on **every authenticated
request**. One command removes them:

```powershell
.venv\Scripts\python.exe -m app.scripts.purge_tokens
# purge_tokens: OK refresh_tokens_deleted=0 revoked_access_tokens_deleted=0 refresh_token_families_deleted=0
```

It prints three counts and exits `0`, or prints the exception **type** and exits `1`. The third
count is sessions that have fully aged out — a family is deleted once its last token row is gone,
which is also what keeps the family check **fail-closed**: an unknown family id reads as revoked,
so a parent row must never be left behind without its chain. No token,
digest or row content is ever printed: cron mails its output and schedulers ship it to log
aggregators, both of which have weaker access control than the database the rows came from.

**Nothing runs it for you.** Scheduling belongs to the deployment environment, not to this
repository — an in-process timer would start once per uvicorn worker, so "hourly" would
silently become N overlapping purges per hour, and it would stop without telling anyone the
moment the web process restart-looped (reasoning in [THREAT_MODEL.md](docs/THREAT_MODEL.md),
accepted risk R3). Add the line yourself:

```cron
# Hourly, on the box that already has the venv and the .env. Output to a log the
# database's own operators can read, since a cleanup that fails silently is the
# same as no cleanup at all.
17 * * * * cd /srv/api-guard && .venv/bin/python -m app.scripts.purge_tokens >> /var/log/api-guard/purge.log 2>&1
```

On Windows, the equivalent is a Scheduled Task running the same command. Minute 17 rather than
0 for the usual reason: everything in the world runs at the top of the hour.

**R3 remains an accepted risk, not a closed one.** A deployment that never adds this line still
grows both tables forever, and nothing inside the application can detect that.

## Known limitations

Written out rather than left in the threat model, because a reader deciding whether to trust this
code should not have to go looking. Each one links to its full write-up.

**Erasing the audit trail still only requires the migration credential — which the application
never loads.** Phase 2e closed the version of this that mattered: the application connects as
`apiguard_app`, which owns nothing and has `INSERT` and `SELECT` only on `audit_events`, so the
three statements that used to erase the history are now refused by privilege as well as by the
trigger (`must be owner of table audit_events`, `permission denied for table audit_events`).
What remains is that `apiguard_owner` owns the tables and can therefore disable the trigger, and
the bootstrap superuser can do anything. That is what the split is *for* — the power was moved
onto credentials the running process does not hold, and in production the app refuses to start if
the role it *did* load owns any table — but it is not the same as nobody being able to do it.
There is also **no tamper-evidence**: no second copy, no off-host shipping, no hash chain, so an
actor who does hold the owner's credential leaves no trace of the edit. Full statement in
[THREAT_MODEL](docs/THREAT_MODEL.md) under "What remains of T2.10".

**One runtime role reaches both the development and the test database** (accepted risk **R8**):
the split is runtime-versus-migration, not per-database. Both hold fixtures and fake users on a
port published to `127.0.0.1` only, and making it per-database would stop the test suite running
as the role production uses — which is the property the phase was moved earlier to get.

Accepted risks, one line each ([full text and revisit conditions](docs/THREAT_MODEL.md#8-known-residual-risks-accepted-for-mvp)):

- **R1** — `POST /auth/register` answers 409 for an address that already exists, which is account
  enumeration. Bounded to 5 attempts per hour per address, not closed; closing it needs an
  out-of-band email confirmation flow this project does not have.
- **R2** — a legitimate client that refreshes twice with the same token (two tabs, a retry whose
  response did arrive) is indistinguishable from a thief and loses its session. The alternative
  is a grace window in which a replayed token is honoured, which is the window an attacker wants.
- **R3** — expired token cleanup has a command but no schedule. A deployment that never adds the
  cron line grows three tables forever, and nothing inside the application can detect that.
- **R4** — the rate limiter's state is **per process**, so the effective limit is multiplied by
  the worker count. The MVP therefore runs **one** uvicorn worker. A shared store (Redis) is the
  real fix and is not in scope yet.
- **R5** — the per-email login throttle can be used to slow a specific victim's logins down by
  failing on their behalf. The window is 15 minutes rather than an hour as the concession.
- **R6** — audit events have **no retention or deletion policy**: one row per login, failed
  login, logout and reuse detection, forever, with nothing measuring it. Deferred to Phase 7/8,
  because retention is a deployment decision and building the mechanism first would quietly
  become the policy.
- **R8** — one runtime role has `CONNECT` on both the development and the test database. Per-database
  roles would double the credentials and stop the suite running as production's role; the suite
  refuses to start unless `TEST_DATABASE_URL` names a `*_test` database that differs from the dev one.
- **R7** — a thief holding a stolen access token can read the owner's security-events page until
  detection fires. Narrowed by 2c-4's freshness gate to roughly the first 10 minutes after the
  login that produced the stolen session, and **not closed**: a token stolen inside that window
  is fresh by construction. A thief who stole the *password* passes every gate.

Also true, and smaller:

- There is **no push channel** — no email, no device notification — so a user learns about a
  detected theft only by opening the page.
- The dependency lock does **not** pin hashes yet (`--require-hashes` is Phase 7), so the audit
  protects against known-vulnerable *versions* and not against a tampered artifact.
- No breached-password check (ASVS 6.2.4/6.2.12). Open gap, not scheduled.
- No load or denial-of-service testing, by project rule. The CLI will never gain brute-force,
  spraying, DoS, evasion, persistence or exfiltration features.

## Docs

- [Threat model](docs/THREAT_MODEL.md)
- [OWASP API Top 10 / ASVS mapping](docs/OWASP_MAPPING.md)
- [Roadmap](docs/ROADMAP.md)
- [Development log](docs/DEVELOPMENT_LOG.md)
- [CI workflow](.github/workflows/ci.yml) — three jobs (test, audit, secrets), every third-party action pinned by commit SHA
