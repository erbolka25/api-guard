# Isolated Lab

The lab is what the API Guard CLI and the security test suite run against, so that every security
check targets a system we own and control, on loopback only. It is two things:

- **the reference API itself**, run locally on `127.0.0.1:8000` against the Docker Compose
  PostgreSQL database that is published on `127.0.0.1` only — the control group;
- **`lab/vulnerable_app/`**, a stand-alone application with exactly three planted bugs, run on
  `127.0.0.1:8001` with no database at all — the target that proves the checks find anything.

The lab **must never be exposed publicly**: do not publish ports on `0.0.0.0`, do not deploy it to
a cloud host, do not port-forward it, and do not reuse its credentials anywhere. The deliberately
vulnerable application exists only for learning and regression testing, and treating it as a real
service would be a security incident.

## What the CLI is allowed to point at

The `api-guard` CLI (Phase 6a) enforces this page's rule in code rather than trusting it. One
profile, `local-lab`, and it is not a flag: **every address a target's host name resolves to must
be loopback**, and there is no `--allow-external` and no second profile to switch to.

The built-in allow-list is three **names** — `127.0.0.1`, `localhost`, `::1` — on any port, so the
reference API on `:8000` and the lab on `:8001` need no configuration at all. `localhost` is still
*resolved* rather than trusted, because on a machine where somebody has repointed it in `hosts` the
tool must refuse rather than believe the one name it was taught to believe.

Three consequences worth knowing before you reach for a scope file:

- **A compose service name is not on the list and cannot usefully be.** A service name resolves
  only *inside* the compose network; the CLI runs on the host, where the lab is reached at
  `127.0.0.1:<published port>`. A name in an allow-list that resolves nowhere is a line nobody can
  test.
- **A loopback address that is not `127.0.0.1` still needs an entry.** `127.0.0.2` is loopback and
  would satisfy the resolution rule, and it is refused until somebody writes it one. Two
  independent gates, and the narrow one is first.
- **An entry authorises a target; it does not exempt one.** The loopback rule still applies to
  every entry, so no amount of signing and dating gets an external host approved.

### `scope.example.toml`

Copy it to `lab/scope.toml` — which `.gitignore` excludes, because an entry says *this person
authorised this machine until this date* and committing one would authorise it for everybody who
clones the repository. Each entry must carry `base_url`, `authorized_by`, `purpose` and `expires`;
an expired entry is **refused**, never renewed automatically, because the date is there so that
somebody has to look again. No CIDR ranges, no wildcards, no lists.

```powershell
.venv\Scripts\api-guard.exe scope show                              # the profile and the budget
.venv\Scripts\api-guard.exe scope show --scope-file lab\scope.toml   # plus your entries
.venv\Scripts\api-guard.exe scope show --target <url>                # a verdict, with NO request
```

`scope show --target` prints the verdict without contacting anything, which is the command to
reach for when the question is "would it talk to this?" rather than "what does it find?".

## The deliberately vulnerable application (Phase 6b, here now)

`lab/vulnerable_app/` is a **stand-alone** application with exactly three planted bugs, each
paired with the check that must find it. It is what turns "the checks found nothing" into a
statement about the target rather than about the tool: every check is otherwise run only against
an API built to resist it, and a clean result from that pairing is indistinguishable from a broken
check.

It imports nothing from `app`, has no database and reads no configuration (owner's call,
2026-12-11). The first version was the real application with three controls removed, which meant
it built `Settings`, which reads `.env` — so its own documented command pointed a knowingly
vulnerable application at the **development** database. That is fixed by construction rather than
by a better instruction: there is now no configuration for it to read and no database for it to
reach.

Read **[`lab/vulnerable_app/README.md`](vulnerable_app/README.md)** before running it: the three
bugs, the seven containment properties and the test that holds each one.

```powershell
# the lab, on a port of its own. No --host option exists, and no database is involved.
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m lab.vulnerable_app --port 8001
```

```powershell
# the same command against each target: the reference API on :8000, the lab on :8001
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8000   # exit 0, no findings
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8001   # exit 1, 6 findings
```

**The live checks write to whichever of those two they are pointed at** — two throwaway accounts
at a reserved domain, a workspace and a note each — which the tool states before the first write
and records in its results document. Against the lab that costs nothing (its database is a
dictionary in one process); against anything else, read accepted risk **R16** in
[`docs/THREAT_MODEL.md`](../docs/THREAT_MODEL.md) first.

The lab also refuses every request whose peer is not a loopback address, so the rule at the top of
this page is enforced by the application and not only by this page.
