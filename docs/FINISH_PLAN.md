# FINISH PLAN — API Guard, Phase 4b closeout through Phase 8

**What this file is.** A resumable execution record for FINISH MODE (owner's instruction,
2026-12-10): complete the project from the Phase 4b closeout through Phase 8 in one continuous
run, across however many sessions that takes. It exists because a session can end at any moment
and the next one must be able to work out *where* it is without re-deriving it from the diff.

**How to resume.** A session that starts with "Resume from docs/FINISH_PLAN.md" does this, in
order, and does **not** trust a tick blindly:

1. Read `CLAUDE.md` (all standing rules, decisions D1–D16) and this file.
2. `git status` · `git branch --show-current` · `git log --oneline -10` · `gh pr list`.
3. Re-run the check for the **last ticked** milestone and confirm it really passes.
4. Continue from **CURRENT POSITION** below.

**What a tick means.** A milestone is ticked only when its check has been *run* and its real
output recorded — in `docs/DEVELOPMENT_LOG.md` for substantive work, or in SESSION NOTES below
for the short per-phase report. The project's standing honesty rule applies to this file too: a
fake tick is worse than no tick, and "Not run" is an acceptable status.

---

## CURRENT POSITION

**Milestone 2 — Phase 6a: code, tests and docs complete; the PR is the only step left (2.7).**
Milestone 1 closed: PR #7 merged as `61da9fc` after its P4 conditions were **re-verified on this
session's clock** rather than taken from the previous session's note (`1206 passed in 429.52s`,
exit 0; ruff clean; both databases `0013 (head)`; `alembic check` clean; all three CI checks green
on the exact HEAD `290c093`).

Phase 6a shipped the safety core and **no checks**. Its three modules were recovered from the
previous session's scratchpad — they had been written outside the repository and never committed —
read line by line, and committed **as found** in `a62b015` so that the recovery is a readable diff
rather than something folded into a feature commit. Three defects came out of reviewing and
testing them, all recorded in `docs/DEVELOPMENT_LOG.md` 2026-12-11: a null `limitation` printing
the word "None" in place of the honesty paragraph, a CIDR range refused with the wrong message,
and one vacuous test of the committed example scope file.

Local verification on this branch:

```
pytest -q --durations=10                  ->  1365 passed in 395.51s (0:06:35)
pytest (the three new modules only)       ->  159 passed in 5.35s
ruff check .                              ->  All checks passed!
alembic current / -x db=test current      ->  0013 (head) / 0013 (head)
alembic check                             ->  No new upgrade operations detected.
pip-audit -r requirements.lock            ->  No known vulnerabilities found
pip-audit -r requirements-audit.lock      ->  No known vulnerabilities found
api-guard against the live local API      ->  exit 0, 1 request, 10 checks Not tested
api-guard against a closed loopback port  ->  exit 4, a sentence, no traceback
api-guard --target http://example.com     ->  exit 3, refused with no lookup
```


## BLOCKED

Nothing. (A question for the owner is written here, at the top, and the run stops.)

---

## MERGE AUTHORITY (owner's grant, FINISH MODE only)

The owner has granted permission to merge a phase PR without waiting for them, **and bounded it**.
`gh pr merge --squash --delete-branch` is allowed only when **all** of these hold:

- all three required CI checks green on the PR's **exact** HEAD commit;
- the full local `pytest` passed on that same HEAD;
- `ruff check .` clean, and `alembic check` clean on **both** databases;
- the PR description contains the phase summary.

Then `git checkout main && git pull` before cutting the next branch. Every merge is recorded in
the MERGE RECORD below. Branch protection is never bypassed, nothing is force-pushed, and a red
PR is never merged. This grant covers merging only; it does not relax any rule in `CLAUDE.md`.

## STOP-AND-ASK conditions (P5)

Write the question under **BLOCKED** above and stop if: CI is red after two honest fix attempts;
anything would contact a host other than `localhost`, PyPI or GitHub; a destructive action on data
or history is needed; a secret appears anywhere; a decision would contradict `CLAUDE.md`.

---

## MILESTONES

### Milestone 0 — Phase 4b closeout (PR #6)
- [x] 0.1 `docs/FINISH_PLAN.md` created and committed (this file)
- [x] 0.2 The two red CI checks on PR #6 diagnosed and fixed, with the real output
- [x] 0.3 Full local `pytest`, `ruff`, `alembic check` (both DBs) on the fix commit
- [x] 0.4 Local gitleaks scan of full history: clean
- [x] 0.5 Pushed; all three CI checks green on the exact HEAD
- [x] 0.6 ROADMAP evidence block updated to the final run and commit
- [x] 0.7 PR #6 merged (P4); Phase 4 closed

### Milestone 1 — Phase 5 (minimal: owner chose speed over breadth)
- [x] 1.1 Branch `phase-5`
- [x] 1.2 Secret-leak guard: a pytest plugin scanning each test's captured output **and** its
      failure report for every live secret value, failing the run and naming the secret's
      **name** only
- [x] 1.3 Non-vacuity proof of the guard: a test that prints a secret makes the run fail, with
      the real output recorded, and a stated decision about what happens to that test
- [x] 1.4 `docs/TESTING_METHODOLOGY.md`, linked from `README.md`
- [x] 1.5 ROADMAP: mutation testing deferred to post-MVP with its scope, as the owner's decision;
      the rest of the original Phase 5 DoD reconciled honestly against the minimal scope
- [x] 1.6 Docs, CI green, merged

### Milestone 2 — Phase 6a: CLI skeleton and target scope (the safety core)
- [x] 2.1 Branch `phase-6a`
- [x] 2.2 HTTP client decision for the CLI (httpx vs httpx2) as a **runtime** dependency, with
      provenance and reasoning; locks regenerated without a BOM
- [x] 2.3 `api-guard` entry point, `argparse` only: `inspect-openapi`, `test-local`, `report`,
      `scope show`
- [x] 2.4 `api_guard/target_scope.py`: loopback-only resolution of **every** address, scope file
      with `authorized_by` / `purpose` / `expires`, no CIDR, no wildcards, redirects reported
      and never followed
- [x] 2.5 Request budget and rate cap enforced inside the client wrapper
- [x] 2.6 Tests for the tool itself (external host, private non-loopback, userinfo, scheme,
      expired scope, budget, rate with a fake clock, redirect, connection refused)
- [ ] 2.7 Docs, CI green, merged

### Milestone 3 — Phase 6b: the checks
- [ ] 3.1 Branch `phase-6b`
- [ ] 3.2 Module A `openapi_inspector.py` (offline) + committed `openapi.json` snapshot with a
      CI currency check
- [ ] 3.3 Module B `authorization_checks.py` (live, local lab): status **and** side-effect
- [ ] 3.4 Module C `config_checks.py` (live, bounded)
- [ ] 3.5 Module D dependency checks (wraps `pip-audit`, or "Not tested" with the command)
- [ ] 3.6 `lab/vulnerable_app/` with exactly three planted bugs, clearly labelled
- [ ] 3.7 Integration tests: each planted bug Confirmed against the lab, Passed against the
      reference API
- [ ] 3.8 Docs, CI green, merged

### Milestone 4 — Phase 6c: reporting and the CI self-check
- [ ] 4.1 Branch `phase-6c`
- [ ] 4.2 `report_generator.py`: one model, Markdown and JSON, JSON validated against a
      committed JSON Schema
- [ ] 4.3 Redaction, with a non-vacuity proof
- [ ] 4.4 Report header: version, target, scope entry, timestamp, request count, budget, and the
      honest-limitation paragraph
- [ ] 4.5 Two sample reports committed
- [ ] 4.6 CI job `api-guard self-check`, any new action pinned by SHA
- [ ] 4.7 Docs, CI green, merged

### Milestone 5 — Phase 7: security review and supply chain
- [ ] 5.1 Branch `phase-7`
- [ ] 5.2 `docs/ASVS_REVIEW.md` with per-requirement status and evidence, counts at the top
- [ ] 5.3 `docs/FINDINGS.md`: the CLI's run plus every accepted risk and hardening item
- [ ] 5.4 Hash-pinned locks, CI installing with `--require-hashes`, tamper proof
- [ ] 5.5 Docs, CI green, merged

### Milestone 6 — Phase 8: portfolio finish
- [ ] 6.1 Branch `phase-8`
- [ ] 6.2 README final pass, including "Demo in 2 minutes"
- [ ] 6.3 `docs/STUDY_GUIDE.md`, 20–30 entries, each with its `file:function`
- [ ] 6.4 Architecture diagram updated for the CLI and the lab
- [ ] 6.5 ROADMAP: final status on every phase, post-MVP list
- [ ] 6.6 Docs, CI green, merged; `v1.0.0` tagged and released

### Final
- [ ] F.1 The one full report (phases, tests, CI, CLI results, ASVS counts, dependencies, what
      was not checked, open questions, reading order)

---

## MERGE RECORD

| Phase | PR | HEAD merged | Merge commit | Date |
|---|---|---|---|---|
| 4b | #6 | `9c17486` | `f34aacd` | 2026-12-10 |
| 5 | #7 | `290c093` | `61da9fc` | 2026-12-11 |

---

## SESSION NOTES

Short per-phase reports (10–15 lines each). The full report comes once, at the end.

### 2026-12-10 — Milestone 0 closed: PR #6 merged, Phase 4 done

State found: branch `phase-4b`, PR #6 OPEN at `b15b710`, two uncommitted files
(`tests/integration/test_database_timeouts.py`, `docs/DEVELOPMENT_LOG.md`). CI run
`48257407605` on that exact commit: `audit` pass, `test` fail, `secrets` fail — both failures
real and both already diagnosed in the uncommitted log entry.

Work done, with the real output:

- **`test` failure** was a Phase 4a race, not a 4b regression: the statement-timeout test armed
  `statement_timeout = 1` and hoped the route's `SELECT` would be slower. On a fast runner it was
  not. Fixed by *producing* the slowness (`pg_sleep` on a `do_orm_execute` listener, timeout 1 ms
  → 50 ms, a 20x margin in both directions). `43d897f`.
- **`secrets` failure** was the log entry that quotes the gitleaks false positive. The previous
  session's elision could not work: `b15b710` is pushed and the scan reads history. A third
  narrow allowlist entry (value + file, `condition = "AND"`) was the only thing that could turn
  it green, and the paste is verbatim again. `d79dd0b`.
- `alembic current` → `0013 (head)` on both DBs · `alembic check` → no new operations ·
  `ruff check .` → All checks passed!
- gitleaks, same digest-pinned image and command as CI: `147 commits scanned … no leaks found`
  (exit 0).
- `pytest -v --durations=25` → **`1177 passed in 452.71s (0:07:32)`**, exit 0. No failures, no
  errors, no skips, no `xfail`.

One process note, because it is the second time it has cost real time in this project: the
previous session's three "hangs" were `pytest -q | tail`, which prints nothing when the process
is killed, so a diagnosis was built on the absence of output. Long runs here go to a file and the
tail is read from the file.

**Merged.** CI run `48564300414` on `9c17486`: `test` pass 4m07s, `audit` pass 29s, `secrets`
pass 9s. All four P4 conditions met, so PR #6 was squash-merged as `f34aacd` and `phase-4b`
deleted. Phase 4 is done.

### 2026-12-11 — Milestone 1 merged, Milestone 2 shipped (Phase 6a)

PR #7 merged as `61da9fc` after re-running every P4 condition rather than trusting the inherited
tick. `phase-6a` branched from it.

**The three Phase 6a modules were written outside the repository by the previous session** and
recovered from its scratchpad. Committed as found (`a62b015`) before any edit — the recovery is a
diff, not a claim. The lesson is recorded in the development log: work outside the repository has
no history, no diff and no CI, and nothing but a surviving temp directory saved it.

**D17** closed the ROADMAP's long-standing "httpx vs httpx2" question by first measuring it: httpx
is not installed here at all, so the choice was one HTTP stack or two. httpx2 became a runtime
dependency; `requirements.lock` did not change, checked with `pip freeze` and a diff. The standard
library was rejected because `urllib.request` follows redirects by **default**. The provenance
re-check caught its own vacuity first — PyPI's `/pypi/.../json` `provenance` field is `null` for
every file including PyJWT's, and only running PyJWT as a control revealed that the field is not
the attestation.

**D18** records that the built-in allow-list is three *names*, not "anything loopback", and that
the original DoD line naming "the lab's Docker service names" cannot be met as written — a compose
service name resolves only inside the compose network, and this tool runs on the host.

**Three defects, all from checking rather than reasoning**, each with its own commit and test: a
null `limitation` rendered as the string "None" where the only sentence that says the tool found
nothing rather than that there is nothing to find belongs; a CIDR range refused for "having a
path" because the host can never contain a slash and that branch was dead code; and a vacuous
test of the example scope file that an IP literal walked straight past.

**One rule broken and corrected visibly, not amended.** `76f11a5`'s message claims a README setup
step it does not contain: a multi-edit patch script half-applied, having written some edits before
an anchor failed. Fixed by `a5a6b46`, which says so, rather than by `git commit --amend` — D12's
argument about the development log applies to a commit message too. Patch scripts in this session
now assert every anchor before writing any.

**CI found a gap older than the phase.** The first run on PR #8 failed
`test_the_version_is_the_installed_distributions`: the workflow installed `requirements.lock` and
**never installed the project**, so no distribution metadata existed on the runner and nothing in
CI had ever exercised the packaging metadata, in any phase since 2d. Fixed with
`pip install --no-deps -e .`, plus the entry-point test the gap had allowed, probed twice — one
assertion at a time.

`1365 passed in 395.51s (0:06:35)`, ruff clean, both DBs at `0013 (head)`, `alembic check` clean, `pip-audit` clean on both
locks, and the tool run end to end against the live local API (exit 0), a closed loopback port
(exit 4) and an external host (exit 3, no lookup).

### 2026-12-10 — Milestone 1: Phase 5 at a narrowed scope

Shipped: the secret-leak guard (`tests/secret_leak_guard.py`, 24 tests),
`docs/TESTING_METHODOLOGY.md`, one route-inventory non-vacuity test, and
`tests/unit/test_owasp_mapping_doc.py`.

**Two findings, both from checking rather than reasoning.** (1) The guard's own first version
hooked `pytest_runtest_logreport`, which fires too late to change what the terminal counted: it
printed `SECRET LEAKS` above `1 passed`, and its own test went green because the non-zero exit
came from the `sessionfinish` safety net — the belt passed while the braces did nothing. Now a
`makereport` wrapper. (2) `OWASP_MAPPING.md` cited
`test_the_three_failure_responses_are_byte_identical`, which has not existed since Phase 4b; the
check for it is now a committed test.

**Three DoD items left unticked with their measurements** rather than reworded: 122 ✅ rows of
which only 53 name a test function; "one command against the lab" deferred to 6b where the lab
exists; mutation testing deferred post-MVP with its four-module scope. One item dropped outright
(`tests/security/` by Top 10 ID) with the reason.

**One rule broken and left in place:** `d7dca83` was made with `git add -A` and bundled three
subjects. Not rewritten — the rule about rewriting history is stricter than the rule it broke,
and the cost is a less useful history rather than lost work. Written up in the log.

`1206 passed in 762.62s` (exit 0), `ruff` clean, both DBs at `0013 (head)`, `alembic check`
clean, `SECRET LEAK` appears 0 times. `pip-audit` not re-run by hand: no dependency, pin or lock
changed on this branch.
