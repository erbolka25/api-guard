# API Guard

A secure-by-design FastAPI reference API (multi-tenant Notes) plus a small, bounded security-testing CLI that checks it for OWASP API Top 10 issues.

> **Status: work in progress.** Phase 1 (secure foundation) is done. Phase 2 (authentication) is in progress: 2a (user model, Argon2id hashing, registration) is done; 2b (login + JWT) is next. See [docs/ROADMAP.md](docs/ROADMAP.md).
>
> Nothing here is claimed to be "secure". The only supported claim is that the specific checks in the test suite did not find the specific issues they look for; each phase's [development log](docs/DEVELOPMENT_LOG.md) entry records what was checked and what was not.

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
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"   # -> POSTGRES_PASSWORD (also put it in both *_DATABASE_URL lines)
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(64))"   # -> SECRET_KEY
notepad .env

# 3. Database (PostgreSQL on 127.0.0.1 only; also creates the separate *_test database)
docker compose up -d
docker compose ps        # wait until the db service shows "healthy"

# 4. Migrations (dev DB, then test DB)
.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\alembic.exe -x db=test upgrade head

# 5. Run the API -> http://127.0.0.1:8000/api/v1/health  (docs at /docs in development only)
.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000

# 6. Tests and lint
.venv\Scripts\python.exe -m pytest -m "not integration"   # unit tests, no Docker needed
.venv\Scripts\python.exe -m pytest                         # everything (needs step 3)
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

## Docs

- [Threat model](docs/THREAT_MODEL.md)
- [OWASP API Top 10 / ASVS mapping](docs/OWASP_MAPPING.md)
- [Roadmap](docs/ROADMAP.md)
- [Development log](docs/DEVELOPMENT_LOG.md)
