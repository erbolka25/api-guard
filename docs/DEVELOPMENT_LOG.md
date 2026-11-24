# Development Log

Newest entries at the top.

---

## 2026-11-24 — Phase 0: reconnaissance, skeleton, threat model

### Inspected

| Tool | Result |
|---|---|
| Python | `python` → **3.13.2**. The `py` launcher also has **3.14.7** (launcher default) |
| pip | 25.3 (bound to Python 3.13) |
| PostgreSQL | **Not installed natively.** `psql` not on PATH, no `postgres*` Windows service |
| Docker | CLI **29.9.2**, Compose **v5.6.1**. **Engine not running** (`dockerDesktopLinuxEngine` pipe not found), so Docker Desktop needs to be started |
| Git | 2.51.0.windows.1. Folder is a git repo on branch `master` with **no commits** and **no remote** |
| Existing project | None. Folder contained only `.git` |

### Created

- Folders: `app/`, `api_guard/`, `tests/{unit,integration,security}/`, `reports/`, `lab/`, `docs/` (`.gitkeep` where empty)
- `.gitignore`, `.env.example` (placeholders only), `README.md`, `lab/README.md`
- `docs/THREAT_MODEL.md`, `docs/OWASP_MAPPING.md`, `docs/ROADMAP.md`, this log

### Decisions made

- Modelled `admin` as a **workspace-scoped** role, with no platform superuser in the MVP (pending confirmation).
- Used **ASVS 5.0** chapter numbering (it differs from 4.0.3) and added a crosswalk table.
- Recommended PostgreSQL via Docker Compose (pending confirmation).

### Missing / to resolve

- Docker Desktop engine must be started before Phase 1 DB work.
- No native PostgreSQL. Not needed if the Docker path is chosen.
- Choose the Python version for the venv (recommend 3.13).
- Branch naming: local branch is `master`, but the expected main branch is `main`.

### Lessons

- "Authenticated" ≠ "trusted" when signup is open. The attacker with a valid account is the main threat actor.
- Tenant isolation in shared tables is a *logical* boundary that only application code enforces. That's why authorization belongs in one central layer.

### Next task

Phase 1, step 1: create a Python 3.13 virtualenv and a `pyproject.toml` with pinned core dependencies (fastapi, uvicorn, pydantic-settings, sqlalchemy, alembic, psycopg, pytest, ruff), then commit. No app code beyond that.
