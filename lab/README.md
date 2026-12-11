# Isolated Lab

The lab is a self-contained Docker Compose environment (the API, its PostgreSQL database and, later, deliberately weakened "training" variants of selected endpoints) that the API Guard CLI and the security test suite run against. It exists so that every security check targets a system we own and control, on an internal Docker network bound to `127.0.0.1` only. The lab **must never be exposed publicly**: do not publish its ports on `0.0.0.0`, do not deploy it to a cloud host, do not port-forward it, and do not reuse its credentials anywhere. Any intentionally vulnerable variant exists only for learning and regression testing, and treating it as a real service would be a security incident.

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

## What is not here yet

`lab/vulnerable_app/` — the deliberately weakened variant with exactly three planted bugs, clearly
labelled — arrives in **Phase 6b**, and it is what will prove the CLI's checks can find anything at
all. Until it exists the CLI has found nothing, because it looks for nothing: `api-guard test-local`
sends one reachability probe and lists all ten planned checks as **Not tested**.
