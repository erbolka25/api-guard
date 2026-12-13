# CLAUDE.md — API Guard

## Project purpose

A secure-by-design FastAPI reference API (multi-tenant Notes) that resists the OWASP API
Security Top 10, with tests that prove each control works. Later phases add a small, bounded,
**localhost-only** security-testing CLI that checks that API. This is a **defensive learning
project** for a CS student: explain the security reasoning behind decisions, not just the code.

## Hard rules

**Scope of testing**
- Testing targets are **`localhost` / `127.0.0.1` / `::1` or the isolated Docker lab only**.
  Never scan, probe or send traffic to an external host — not even to "verify" something.
- Never add brute-force, password spraying, wordlist/credential stuffing, DoS or load-flooding,
  WAF/IDS evasion, persistence, or data-exfiltration features. These stay permanently out of
  scope. We *defend* against them; we do not build them. The CLI gets a hard target allow-list
  and a fixed request budget.

**Honesty**
- Never claim the app is "secure" or "fully secure". The only true statement is: *the specific
  checks we ran did not find the specific issues they look for.*
- Never invent, infer or extrapolate a finding. Every finding needs evidence (a real
  request/response excerpt) and must be reproducible.
- **Never mark a test, check or DoD item as passed without running it and showing the real
  output.** Paste the actual summary line. An environment failure is a failure, not a pass.
  "Not run" is an acceptable status; a fake pass is not.
- Reports must state what was checked **and what was not checked**.

**Code**
- No secrets in source, logs, test output, reports or commit messages. Use `SecretStr` for
  secret-bearing values so they can't leak through a printed repr or a pytest fixture dump.
  If a secret does get printed anywhere, rotate it and say so.
- No raw SQL string concatenation or f-string SQL. SQLAlchemy `select()` / bound parameters
  only (Ruff `S608` is enabled to catch this).
- No custom crypto. Use vetted libraries only (Argon2id for passwords, a maintained JWT library
  with a pinned algorithm).

**Before acting**
- Ask before destructive actions: `docker compose down -v`, dropping databases or volumes,
  `git reset --hard`, force-push, deleting files, rewriting history.
- Ask before installing anything not already in `pyproject.toml`, and before changing a pin.
  New dependencies get a provenance check first (who publishes it, PyPI attestation, repo).

## Decisions already made (do not re-litigate)

| # | Decision |
|---|---|
| Python | 3.13, venv at `.venv`. **Call `.venv\Scripts\python.exe` (and `alembic.exe`, `ruff.exe`) directly.** Do not use `Activate.ps1` and do not change the PowerShell execution policy. |
| Database | PostgreSQL via Docker Compose, `postgres:18-alpine`, published on **`127.0.0.1` only** (never `0.0.0.0`). Volume mounted at `/var/lib/postgresql` because PG 18+ images store data under `/var/lib/postgresql/<major>/docker`. |
| Test DB | A **separate** database (`*_test`), created by `docker/postgres/init/01-create-test-db.sh` on first volume creation. Integration tests refuse to run unless `TEST_DATABASE_URL` names a DB ending in `_test` that differs from the dev DB. |
| D1 | Roles `owner` / `admin` / `member` are **workspace-scoped only**, stored on the Membership row. `admin` in workspace A has no privileges in workspace B. |
| D2 | `User.is_platform_admin` is a DB column defaulting to `false`. It is **never settable via any API request** (it appears in no input schema; input schemas use `extra="forbid"`, so sending it → 422). It is set **only** by a local management script, which writes an audit event. It guards `/api/v1/admin/*` only and never bypasses workspace authorization. |
| Standards | OWASP API Security Top 10 (2023) + **ASVS 5.0** numbering (not 4.0.3 — a crosswalk is in `docs/OWASP_MAPPING.md`). |
| Test client | **`httpx2`**, preferred by Starlette's TestClient. Provenance checked. It is **no longer a dev/test extra**: see D17, which made it a runtime dependency in Phase 6a and closed the deferred question about the CLI's HTTP client. |
| Dependencies | Exact pins in `pyproject.toml` (intent) + `requirements.lock` from `pip freeze` (reproducible install). **Hash pinning (`--require-hashes`) is deferred to Phase 7.** |
| JWT library | **PyJWT** (pinned, provenance checked). **Not** `python-jose`: it has an unfixed algorithm-confusion advisory in its current release, no PyPI attestation, and a hard dependency on `ecdsa`. Reasoning and sources in `docs/DEVELOPMENT_LOG.md` 2026-11-30. |
| D3 | The **Argon2 floor applies in every environment, including the test suite.** No test-only escape hatch and no "fast hashing for tests" flag. The suite therefore pays real hashing cost (~24 ms per verify). Rationale: an escape hatch for tests is the same escape hatch someone reaches for in production, and a floor with a documented bypass is a suggestion. The cost is accepted, not minimised. |
| D4 | The login timing equaliser uses a **per-process dummy hash of a random secret**, rebuilt when parameters change. It is **never derived from `SECRET_KEY`** — deriving it would give the signing key a second job, put it through a different algorithm, and make the dummy hash a (weak) oracle on the key. Each worker building its own at startup is the accepted cost. |
| D5 | **Refresh tokens are opaque random strings, not JWTs**, stored only as a SHA-256 hash, with rotation and reuse detection. Token lifetimes live in one "token policy" block in `Settings`. Reasoning in `docs/DEVELOPMENT_LOG.md`. |
| D6 | An authentication failure is **byte-identical to the client** in every case, but the **internal log distinguishes every reason** (unknown email, bad password, inactive, deleted subject, deactivated subject, reuse detected). The response is for the caller; the log is for us. |
| D7 | **Three database roles, three URLs, three passwords.** `DATABASE_URL` -> `apiguard_app` (runtime, least privilege, owns nothing, no DDL). `MIGRATION_DATABASE_URL` -> `apiguard_owner` (schema owner, used **only** by alembic). The image's `POSTGRES_USER` superuser is used **only** for container bootstrap - creating the two roles and the test database - and by nothing else. Same split for the test database (`TEST_DATABASE_URL` / `TEST_MIGRATION_DATABASE_URL`). Grants are derived from what the code actually does, table by table; `audit_events` is `INSERT` + `SELECT` only, which is what makes 2c-3's append-only trigger enforced rather than advisory. |
| D8 | **Branch protection is ACTIVE on `main` since 2026-12-03.** The repository went public and the owner merged PR #1; protection was then enabled and *proved* rather than assumed - a direct push of an empty commit to `main` was refused with `GH006: Protected branch update failed` / `3 of 3 required status checks are expected`. Settings: the **four** CI checks (`test (py3.13 + postgres 18)`, `audit (pip-audit, both locks)`, `secrets (gitleaks, full history)`, `api-guard self-check (the tool against the lab)`) are **required**; `strict` (a branch must be up to date with `main` before merge); **`enforce_admins: true`**, so the owner is bound too - without it the protection is advice and the proof above would have succeeded; force-push and deletion blocked; **PR reviews NOT required**, because the owner is the only human and GitHub does not let an author approve their own PR, so requiring one review would make `main` unmergeable. The cost is named: nothing but CI reviews a change, so the checks *are* the review and weakening them weakens everything. **Each phase is now done on a branch and opened as a PR for the owner to merge.** (History: deferred until 2026-12-02 because protection was not purchasable on a private repo - `gh api .../protection` and `.../rulesets` both answered `403 Upgrade to GitHub Pro or make this repository public to enable this feature.`) **AMENDED 2026-12-13 (owner's call): the fourth check, `api-guard self-check (the tool against the lab)`, is now required, so there are four.** The owner bounded the change - add it *only* after PR #10 showed a green self-check run, because a required context whose name never arrives blocks every merge forever and the failure looks like a stuck PR rather than a typo. The name resolved green on two separate commits (`4b0f755`, `e676cd4`) before the setting was touched. **Why it belongs in the required set:** it is the only job that runs the installed binary over a real socket, and **exit 1 is its pass condition** - a green run is one where the tool found the three planted bugs, so exit 0 means the checker has gone blind. That is the one failure a suite full of passing checks cannot see, and leaving it advisory meant a tool that had stopped detecting anything could be merged. The cost is the same one D9 names for actions pinned by SHA: a fourth required check is a fourth way for an unrelated infrastructure flake to block a merge. Accepted, because this check needs no database and no network and runs in about 30 seconds. **Enforcement was not re-proved by a direct push**, because `enforce_admins` was already proved in 2026-12-03 and adding a context does not change it; the configuration was read back from the API instead, and the first PR to carry it (Phase 7) is the proof that the gate counts four. |
| D9 | **Dependabot for `github-actions` only**, weekly, grouped into a single PR. Not for `pip`: the lock files are ours to regenerate deliberately, and `pip-audit` already covers advisories on both locks (push, PR and weekly schedule). Actions are the opposite case - they are pinned by commit SHA, which is immutable and therefore *never* updates itself, so without Dependabot a pinned action keeps running the tree it was pinned to even after a fix lands upstream. |
| D10 | **Each migration grants on its own tables.** A grant is versioned with the schema and visible in the PR diff that adds the table. `docker/postgres/init/02-create-roles.sh` creates and repairs **roles, ownership, database- and schema-level privileges, and the "grant nothing by default" default privileges** — and no table grants at all. Migration `0008` carries the five tables that existed when the grants moved. **The cost:** the script used to `REVOKE ALL` and re-assert every privilege, so it *repaired* a hand-widened role; a migration runs once and cannot. Detection replaces repair — `test_the_runtime_role_holds_exactly_the_expected_grants` asserts the map as equality, and `test_every_table_in_the_schema_is_accounted_for` is the backstop for a table nobody decided about. A fresh volume is now **one** bootstrap pass, not two. |
| D11 | **Future hardening, recorded not scheduled (owner's call, 2026-12-02): `apiguard_owner` should be `NOLOGIN` with a separate login role granted into it, and the same for the app role.** Today both roles have `LOGIN` and a password, so a leaked owner password is DDL on the schema from anywhere that can reach the port. `NOLOGIN` owner + a thin login role that must `SET ROLE` makes using the privilege a visible, separable act and lets the login credential be rotated without touching ownership. Not done now: it doubles the roles and the passwords for a benefit that is mostly about credential rotation, which this project does not yet have a story for. Revisit with Phase 7 or the first real deployment. |
| D12 | **A correction to `docs/DEVELOPMENT_LOG.md` is visible, never a silent rewrite** (owner's call, 2026-12-03). A wrong number, date or claim is struck through or left in place and followed by a dated correction note saying what it said, what is true, and why it changed. **The log is evidence, and evidence is append-only** - the same principle that makes `audit_events` reject `UPDATE` and `DELETE`, applied to the document that records what we did. A log quietly edited to match today's belief cannot be used to answer "what did we actually know, and when?", which is the only question it exists to answer; and a rewrite is indistinguishable from a cover-up by anyone reading it later, including us. First applied to the 2026-12-02 entry, which claimed a pull request had been opened before one existed. |
| D13 | **`is_active` is set by an operator deactivation script, not by any API request** (owner's call, 2026-12-08). Same shape as `platform_admin.py`: the schema owner's credential, a retyped confirmation, an audit event with a `NULL` actor. Scheduled for **Phase 4b**. The consequence is recorded now because it has a deadline: the runtime role's column-level `UPDATE (is_active)` grant on `users` **goes away in 4b**, and the six test arrangements that flip `is_active` through the application's own connection move to the owner's engine at the same time (the escalate-the-setup rule). Until then the grant stays, so the deactivation paths tested since 2b keep being tested as they ship. |
| D14 | **No tenant audit-events endpoint in the MVP** (owner's call, 2026-12-08). A workspace owner cannot read their own tenant's audit trail; only a platform administrator can, through `/api/v1/admin/audit-events`. Deferred to a **Phase 9 extension**, not to Phase 4. The reason it is not "the admin page with a `workspace_id` predicate added": it needs its own decision about which event types and which metadata fields a *workspace* role may see - a `login_failed` row names an account, and `member_added` names an address that may not be in the workspace - and bolting a predicate onto the cross-tenant page is how that decision gets made by accident. |
| D15 | **No mandatory `reason` parameter on the admin audit read** (owner's call, 2026-12-08). R11 stays as written: the control on a platform administrator is that every read is itself audited, rate limited and step-up gated, not that they justify it. A required free-text `reason` is self-reported, unverifiable, and would read as accountability while adding none - the administrator writes whatever passes, and the field's presence invites a reader to believe the trail now says *why*. Revisit only if a second human ever reviews the trail, which is the condition under which a stated reason becomes checkable. |
| D16 | **No per-route streaming exemption from the body ceiling** (owner's call, 2026-12-08). The 4a middleware reads every request body itself and replays it, so no endpoint can stream one; the Phase 4a report asked whether to add a per-route opt-out for a future upload endpoint. **No.** No endpoint streams a body today, and **an exemption mechanism with no user is attack surface** - a documented, tested way to turn the ceiling off is what a hurried change reaches for and what an attacker looks for first, and it would need tests for a path nothing uses. The cost is named instead: a streaming endpoint cannot be added without touching this middleware, which is the correct amount of friction. Revisit **only** when a real streaming endpoint exists, and write the exemption then, for that endpoint, with its own ceiling. |
| D17 | **The CLI's HTTP client is `httpx2`, and it is a runtime dependency** (2026-12-11), closing the Phase 6 open decision recorded as "httpx vs httpx2". The framing was wrong: **httpx is not installed in this project at all** - nothing requires it outside extras we do not install - so the choice was never httpx-or-httpx2 but **one HTTP stack or two**. Promoting httpx2 adds three packages to the runtime set (`httpx2`, `httpcore2`, `truststore`) and **zero** to `requirements.lock`, which already carried all three; choosing httpx would have added `httpx` + `httpcore` *and* kept httpx2 for the tests, giving two advisory feeds and a reviewer who must know which file uses which. Provenance re-checked on the day rather than inherited, because dev-only -> runtime in a security tool is a new risk decision: PyPI attestation on **both** the httpx2 wheel and sdist -> GitHub `pydantic/httpx2`, `publish.yml`, environment `pypi`, attested subject digest matching the digest PyPI serves. **The standard library was considered and rejected**, and that is the load-bearing half: `urllib.request` **follows redirects by default**, so using it means hand-rolling the single safety behaviour this tool most needs to get right, in a library whose default is the wrong way round - `follow_redirects=False` as a constructor argument a test can read back is worth three packages. Residual risk named: httpx2 is young, and the whole use of it sits behind `BoundedClient`, so replacing it is one file. |
| D18 | **The CLI's built-in target allow-list is three NAMES, not "anything loopback"** (2026-12-11): `127.0.0.1`, `localhost`, `::1`, on any port. `127.0.0.2` is loopback, satisfies the profile's resolution rule, and is **still refused** until somebody writes it a scope entry. Two independent gates with the narrow one first, and the narrow one is an equality-asserted list, because the failure that matters is a host being **added** - which breaks nothing else and is how a localhost-only tool stops being one. The corollary is that the ROADMAP's original Phase 6 DoD wording - "refuses any host other than `localhost`/`127.0.0.1`/`::1`/**the lab's Docker service names**" - cannot be met as written and is not: a Docker service name resolves only *inside* the compose network, and this tool runs on the host, where the lab is reached at `127.0.0.1:<published port>`. Recorded as a narrowing of the DoD rather than silently satisfied. |
| D19 | ~~**The lab weakens the real application rather than reimplementing it** (2026-12-11).~~ **SUPERSEDED THE SAME DAY by D22, and left in place rather than deleted (D12).** The original decision was that `create_vulnerable_app()` should call `app.main.create_app()` and make three surgical replacements, so that the lab could not drift from the real API and so that the three bugs stayed visible as three short functions rather than three absences in a few thousand lines. Both arguments were real. What the decision did not weigh is what the sharing dragged in: `Settings`, and therefore `.env`, and therefore a **development database** that the lab's own documented run command resolved to - measured, not theorised. See D22 for what replaced it and which half of this reasoning survived. |
| D22 | **The lab is a stand-alone application: no database, no `Settings`, no `.env`, and no import from `app`** (owner's call, 2026-12-11, superseding D19). Its users, tokens, workspaces and notes are dictionaries on the application object; its tokens are opaque random strings in a dict rather than anything JWT-shaped; it serves only the endpoints the checks exercise, asserted as an equality so it cannot grow into an imitation. **The reason is that the alternative fix was an instruction.** The shared-configuration version pointed a knowingly vulnerable application at the dev database, and the first repair drafted was one more line in the documented command - which works for exactly as long as everybody copies four lines out of four, and the person it protects against is the one who copies three. An instruction cannot be tested; an import can, so `tests/unit/test_lab_isolation.py` parses every file under `lab/` and fails if it imports `app`, `sqlalchemy`, `psycopg` or `alembic`, or names `Settings`, `get_db` or a database URL - with its own non-vacuity probe, because a checker that cannot fail proves nothing. **D19's drift argument survives as an accepted cost, not as a refutation:** a route the reference API renames is a plant that must be rewritten here, and what keeps that honest is the pairing - every planted bug is asserted **Confirmed against the lab and Passed against the reference API**, so a lab that stopped resembling the real API would show up as a control group that no longer Passes. Three things got better rather than merely safer: the proof needs no Docker (4 seconds, no container), the plants no longer have to *shadow* routes to avoid damaging their own control group, and containment gained a control it could not have had before - the application **refuses every request whose peer is not loopback** (HTTP 403), which turns "do not expose it" from an instruction into a property. |
| D20 | **The live checks seed their own accounts, once per run, and this is stated before the first write** (2026-12-11). The ROADMAP said "two supplied test accounts"; supplied accounts mean credentials in a config file or on a command line — a secret-handling problem this project does not need — and a tool unusable against a fresh lab until somebody creates users by hand. So each run registers two throwaway accounts through the public endpoint, at `api-guard-probe.example.com` (RFC 2606: IANA holds it, it can never be registered, it accepts no mail). **The first choice was `.invalid`, and the reference API refused it** — `email-validator` rejects reserved names *precisely because* they cannot carry mail — which made the two most important checks report `Not tested` on every run. The API was right; the tool was wrong. **Seeded once per run and shared**, because per-check seeding meant five registrations and the fifth got HTTP 429 from the target's own registration limit (5/IP/hour), so a check reported `Not tested` in a full run and `Passed` alone — which reads as a property of the target. A security checker whose own housekeeping trips a rate limit cannot be run against anything that has one, **and rate limiting is a control this project tests for.** A check that modifies a note creates its own, so it cannot change what a later check tests. Seeding is skipped entirely when no selected check needs it, so `--check security-headers` creates no rows. |
| D21 | **Module D (`pip-audit`) is a separate command, never part of a target run** (2026-12-11). It is the only check that does not talk to the target and the only one that leaves the machine. An advisory lookup is not testing traffic — it is the same act as `pip install`, and CI already does it weekly — but folding it into `test-local` would mean a command documented as localhost-only quietly opening a connection to the internet, which would make the tool's own documentation false. So it has its own subcommand and `test-local` reports `dependencies` as `Not tested` **with that reason**, so the check's absence from a target report is visible rather than silent. The exception is allowed, named, and chosen by the operator each time. Corollary: every way the scan can fail to run is `Not tested`, never clean — a missing scanner, a missing lock, a timeout, an OSError, or output that will not parse, which is what a scanner that prints an error to stdout and exits non-zero looks like. |
| D23 | **The report's JSON Schema is generated from the model, and the tool validates against the model** (2026-12-12). `docs/report.schema.json` is produced by `ResultsDocument.model_json_schema()` and a test asserts the committed bytes are byte-for-byte what the model produces, so editing one without the other is a red test - the same arrangement as `docs/openapi.json` and the permission matrix. **The claim this deliberately does not make** is that a document on disk was checked against that *file*: pydantic validates against the model, and the file is true of the model because of the test. Stated in the module, the test and the ROADMAP, because "schema-validated" is exactly the phrase a reader rounds up to. The alternative - a `jsonschema` dependency loading the file at runtime - was rejected twice over: it adds a runtime dependency to a tool whose whole argument for being safe to own is a small reviewable surface (the same reasoning that refused a CLI framework), and it would make the file an authority while the model still decides what gets built, which is two authorities for one shape. A new dependency would also need the owner's approval under the rule above, and nothing here needed it: pydantic is already a runtime dependency. |

## Workflow

- **Small conventional commits** (`feat:`, `fix:`, `docs:`, `test:`, `build:`, `chore:`), one
  logical change each. Branch `main`.
- **One control per commit, even when several controls share a `Settings` block** (owner's call,
  2026-12-08). Phase 4a shipped three resource-consumption controls - the body ceiling, the
  hashing cap and the database timeouts - in one `feat(api4)` commit, on the argument that they
  are one subject and splitting them would split hunks rather than logical changes. **Accepted
  that once, and not again.** A commit holding three controls cannot be reverted, reviewed or
  bisected down to one of them, which is most of what a small commit is for; and sharing a
  settings block is a fact about one module, not about the change. The settings a control needs
  are added **in the commit that introduces the first control needing them**, and the next
  control adds only its own. This does not reopen the *phase* merge recorded in
  `docs/ROADMAP.md` - 4a is still one sub-phase; only its single commit was the error.
- **History may be rewritten only while it is local and unpushed, and only without losing
  content** (owner's call, 2026-12-09). A `git reset --soft`, a reword, a squash or a rebase is
  allowed on commits that exist nowhere but this machine, and only when every line of work
  survives the operation — the rewrite moves commit boundaries, never content. It must be
  **stated explicitly in the session report**: what was rewritten, why, and the evidence that
  nothing was lost. **Pushed history is never rewritten** — no force-push, no rebase of a branch
  that has a remote, no amend of a commit `origin` has seen. Once a commit is pushed it is
  somebody else's reference point and a CI run's subject; rewriting it makes every record that
  cites it a dangling pointer, which is the same objection D12 makes to silently editing the
  development log and the one that makes `audit_events` refuse `UPDATE`. A rewrite that loses
  content is not permitted even locally: that is not a tidier history, it is deleted work with no
  diff to recover it from. Still ask before any rewrite, under the destructive-actions rule above.
- **Commit after each logical step (model, service, route, tests, docs) — never leave a phase
  only in the working tree.** A session can end at any moment (usage limit, crash, closed
  terminal), and uncommitted work has no history, no diff to review and nothing to roll back to;
  the next session has to re-read and re-verify all of it before it can trust any of it. Commit
  as each piece becomes coherent, not once at the end.
- **`README.md` is updated in every phase PR.** It is the only document most readers will ever
  open, so a stale README is the project's most-read inaccuracy: it claimed "Phase 3 is next" and
  described a setup step that decision D10 had deleted while both phases were already merged or in
  review. The PR that changes behaviour is the only moment when the person changing it still knows
  what moved. What to check each time: the phase table and status line, the "what works today"
  endpoint list, the setup steps, the known-limitations and accepted-risk lists, and the links.
  **Never put a test count or any other number that drifts in `README.md`** — point at the CI
  badge, which is the live answer.
- **Update `docs/DEVELOPMENT_LOG.md` at the end of each session** with *real* results: the actual
  command output, decisions with their reasoning, problems found and how they were fixed, and
  the next task. Newest entry at the top, dated.
- Keep `docs/ROADMAP.md` DoD checkboxes honest. A phase is done when the DoD holds, not when
  the code "works".
- End each task with a **structured report**: what was run, real output, what passed, what
  failed, what was not run, open questions, next task.
- **`pip-audit` now runs in CI** (`.github/workflows/ci.yml`, job `audit`): on every push to
  `main`, on every pull request, and **weekly on a schedule**, against both locks from an
  isolated environment. The schedule is the important one — an advisory is published without a
  commit of ours, so a change-triggered scan reports "clean" for exactly as long as nobody
  touches the repository. This replaces the end-of-session item that used to live here, which
  was a stopgap by its own admission: a control that depends on a human remembering is the
  weakest kind.
  **Still run it by hand when you change dependencies** — adding a package, changing a pin,
  regenerating a lock — and paste the real output in the report, because that is the moment the
  answer changes and waiting for CI to tell you afterwards is the wrong order:
  `.venv-audit\Scripts\pip-audit.exe -r requirements.lock` and `-r requirements-audit.lock`.
- **Stop the database container at the end of every session: `docker compose stop`.** It is
  `restart: unless-stopped`, so otherwise it comes back on every boot and a dev database sits
  listening for weeks. Use `stop`, never `down -v` (that destroys the volume and the test DB).
- Teach as you go: for each security control, state the threat it addresses and its trade-off,
  so it can be defended in an interview.

## Useful commands

```powershell
.venv\Scripts\python.exe -m pytest -m "not integration"   # unit only, no Docker
.venv\Scripts\python.exe -m pytest -v                     # everything (needs Docker up)
.venv\Scripts\ruff.exe check .
# The permission matrix (Phase 3a) is the source for docs/SECURITY_ARCHITECTURE.md section 2.
# tests/unit/test_security_architecture_doc.py parses the document and asserts it matches the
# code cell-by-cell AND byte-for-byte, so editing the matrix without regenerating is a red test.
.venv\Scripts\python.exe -m app.scripts.render_permissions --write

.venv\Scripts\alembic.exe upgrade head                    # dev DB, as apiguard_owner
.venv\Scripts\alembic.exe -x db=test upgrade head         # test DB, as apiguard_owner
docker compose up -d; docker compose ps

# Database roles (D7). Creates/repairs ROLES, ownership and schema privileges. Idempotent.
# As of D10 it makes NO table grants: each migration grants on its own tables, so a fresh volume
# needs ONE pass of this and then `alembic upgrade head`. Re-run it only to repair a role,
# an ownership change or a schema privilege somebody altered by hand.
docker compose exec db /docker-entrypoint-initdb.d/02-create-roles.sh
docker compose stop                                       # end of every session

# The security-testing CLI (Phase 6a's safety core, Phase 6b's checks). Installed by
# `pip install --no-deps -e .` as a console
# script. LOCALHOST ONLY and that is not configurable: one profile, no --allow-external.
.venv\Scripts\api-guard.exe scope show                   # profile, built-in hosts, budget
.venv\Scripts\api-guard.exe scope show --target <url>     # the verdict, with NO request sent
.venv\Scripts\api-guard.exe inspect-openapi <path>        # offline; a path, never a URL
.venv\Scripts\api-guard.exe test-local --out reports\results.json
# test-local WRITES to its target (R16): it registers two throwaway accounts at
# api-guard-probe.example.com and gives each a workspace and a note. The lab or a dev DB only.
.venv\Scripts\api-guard.exe audit-dependencies          # the ONLY command that leaves the machine (D21)
.venv\Scripts\api-guard.exe report --input reports\results.json
# The document's shape, from the tool itself. The committed copy is docs\report.schema.json and
# a test asserts the two are byte-identical, so regenerate with this after changing the model:
.venv\Scripts\api-guard.exe report --schema --out docs\report.schema.json
# Exit codes: 0 no Confirmed finding, 1 a Confirmed finding, 2 usage, 3 refused by the scope
# control, 4 the target did not answer. Never collapse 3 or 4 into 1.

# The deliberately vulnerable lab (D22). No database, no .env, no --host, loopback peers only.
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m lab.vulnerable_app --port 8001
```

The integration suite connects as **`apiguard_app`**, the role production uses. **Seven** tests
carry `@pytest.mark.db_owner` and connect as the schema owner instead, and as of 2026-12-02 there
is only **one** acceptable reason, listed at the top of `tests/integration/conftest.py`: the
test's *subject* is a database mechanism that only becomes operative for a role holding the
privilege. "The test fails otherwise" is not a reason, and neither is "the *setup* needs a
privilege the app lacks" — that was reason 2, and it quietly moved the application's own
connection to the owner, so the three deleted-subject tests it covered were the only ones never
exercising the runtime role's grants. They are now `writes_committed` tests in
`tests/integration/test_deleted_subject.py`: **escalate the setup step, not the test.** A missing
grant on a table the code really uses is a finding about the grant.
