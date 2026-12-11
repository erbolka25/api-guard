"""Module D: the dependency check. A thin, honest wrapper around `pip-audit`.

**This is the one check in the tool that does not talk to the target, and the one that leaves
this machine.** It reads the committed lock files and asks PyPI's advisory service about them, so
it is deliberately **not** part of `test-local`: a run aimed at a loopback target should not
quietly open a connection to a different host on the internet. It has its own subcommand, and
`test-local` reports `dependencies` as `Not tested` with that reason, so a reader of a target
report can see the check exists and was not part of it.

That separation is not bureaucracy. This project's hard rule is that testing traffic goes to
loopback only; an advisory lookup is not testing traffic - it is the same act as `pip install` -
but folding it into a target run would make a tool that is documented as localhost-only open a
socket to the internet on a command whose name says otherwise. The exception is allowed, named,
and chosen by the operator each time.

WHY WRAP pip-audit INSTEAD OF QUERYING ADVISORIES DIRECTLY
----------------------------------------------------------
Because a vulnerability database client is a thing to get wrong quietly: version-range parsing,
yanked releases, aliases between advisory ids, and the difference between "no vulnerabilities"
and "the service did not answer". `pip-audit` is maintained for exactly that, already pinned in
this project, and already run in CI on a schedule. Re-implementing it would add a second,
worse answer to a question we already answer well.

So this module adds exactly two things pip-audit does not: findings in **this tool's** vocabulary
(so one report speaks one language), and the distinction this project cares about most - a scan
that could not run is `Not tested`, never a clean result.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from api_guard.findings import (
    CheckResult,
    Evidence,
    Finding,
    Subject,
    confirmed,
    not_tested,
    passed,
)

CHECK_DEPENDENCIES = "dependencies"

#: The locks this project maintains. Both are audited, because an advisory against the audit
#: environment's own tree is still an advisory about software on this machine.
DEFAULT_LOCKS: tuple[str, ...] = ("requirements.lock", "requirements-audit.lock")

#: How long to let pip-audit run before giving up. A timeout is `Not tested`, not a clean result.
AUDIT_TIMEOUT_SECONDS = 180


class AuditUnavailable(Exception):
    """`pip-audit` could not be run, or did not answer in a form this module can read.

    **Never a finding.** "The scanner is missing" is a fact about this machine, and reporting it
    as a vulnerability in the dependencies would be inventing one. It becomes `Not tested`.
    """


@dataclass(frozen=True)
class Vulnerability:
    package: str
    version: str
    advisory_id: str
    fix_versions: tuple[str, ...]
    aliases: tuple[str, ...]
    description: str
    lock: str


def find_pip_audit(explicit: str | None = None) -> str:
    """Locate `pip-audit`. Preferring the project's isolated audit environment, as the docs do.

    The isolated environment matters for the reason `docs/` gives for having one: auditing the
    runtime lock from inside the runtime environment means the scanner's own dependencies are part
    of what is being scanned, so a conflict is resolved by changing the thing under test.
    """
    if explicit:
        if not Path(explicit).exists():
            raise AuditUnavailable(f"{explicit} does not exist")
        return explicit
    for candidate in (
        Path(".venv-audit/Scripts/pip-audit.exe"),
        Path(".venv-audit/bin/pip-audit"),
    ):
        if candidate.exists():
            return str(candidate)
    found = shutil.which("pip-audit")
    if found:
        return found
    raise AuditUnavailable(
        "pip-audit was not found. This project keeps it in an isolated environment at "
        ".venv-audit; see docs/ for why it is not installed alongside the runtime dependencies"
    )


def _run_audit(executable: str, lock: Path) -> list[Vulnerability]:
    if not lock.exists():
        raise AuditUnavailable(f"{lock} does not exist, so there was nothing to audit")
    command = [executable, "-r", str(lock), "--format", "json", "--progress-spinner", "off"]
    try:
        completed = subprocess.run(  # noqa: S603 - a fixed argv, no shell, path from find_pip_audit
            command,
            capture_output=True,
            text=True,
            timeout=AUDIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AuditUnavailable(
            f"pip-audit did not finish within {AUDIT_TIMEOUT_SECONDS}s for {lock}; the advisory "
            "service may be unreachable. A timeout is not a clean result"
        ) from exc
    except OSError as exc:
        raise AuditUnavailable(f"pip-audit could not be started: {exc}") from exc

    # pip-audit exits 1 when it FINDS something, which is a successful run. Anything else, with
    # no parseable JSON, means it did not get to an answer.
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AuditUnavailable(
            f"pip-audit returned exit {completed.returncode} and no JSON this module could read "
            f"for {lock}: {(completed.stderr or completed.stdout or '').strip()[:300]}"
        ) from exc

    found: list[Vulnerability] = []
    for dependency in payload.get("dependencies", []):
        for vulnerability in dependency.get("vulns", []) or []:
            found.append(
                Vulnerability(
                    package=str(dependency.get("name", "?")),
                    version=str(dependency.get("version", "?")),
                    advisory_id=str(vulnerability.get("id", "?")),
                    fix_versions=tuple(vulnerability.get("fix_versions", []) or []),
                    aliases=tuple(vulnerability.get("aliases", []) or []),
                    description=str(vulnerability.get("description", "") or ""),
                    lock=lock.as_posix(),
                )
            )
    return found


def check_dependencies(
    *, locks: tuple[str, ...] = DEFAULT_LOCKS, executable: str | None = None
) -> CheckResult:
    """Audit the committed locks. `Not tested` whenever the scan could not actually run."""
    description = (
        "the committed lock files carry no dependency with a known published advisory, "
        f"as reported by pip-audit against {', '.join(locks)}"
    )
    try:
        tool = find_pip_audit(executable)
    except AuditUnavailable as exc:
        return not_tested(CHECK_DEPENDENCIES, description, str(exc))

    vulnerabilities: list[Vulnerability] = []
    for name in locks:
        try:
            vulnerabilities.extend(_run_audit(tool, Path(name)))
        except AuditUnavailable as exc:
            # One lock that could not be audited makes the whole answer Not tested. Reporting
            # "clean" for the locks that did scan would let a reader believe all of them did.
            return not_tested(CHECK_DEPENDENCIES, description, str(exc))

    if not vulnerabilities:
        return passed(CHECK_DEPENDENCIES, description)

    findings = [
        Finding(
            check=CHECK_DEPENDENCIES,
            title=(
                f"{item.package} {item.version} has a published advisory "
                f"({item.advisory_id})"
            ),
            subject=Subject.ENVIRONMENT,
            detail=(
                f"{item.lock} pins {item.package}=={item.version}, which "
                f"{item.advisory_id} names as affected."
                + (
                    f" Fixed in: {', '.join(item.fix_versions)}."
                    if item.fix_versions
                    else " No fixed version is published, so upgrading is not the remedy and the"
                    " decision is whether this project needs the package at all."
                )
                + (f" {item.description.strip()}" if item.description.strip() else "")
            ),
            evidence=Evidence(
                what_was_examined=f"{item.lock} -> {item.package}=={item.version}",
                excerpt=json.dumps(
                    {
                        "lock": item.lock,
                        "package": item.package,
                        "version": item.version,
                        "id": item.advisory_id,
                        "aliases": list(item.aliases),
                        "fix_versions": list(item.fix_versions),
                    },
                    indent=2,
                ),
                how_to_reproduce=f"pip-audit -r {item.lock}",
            ),
            does_not_establish=(
                "That this project reaches the vulnerable code. An advisory is about a package, "
                "not about how a caller uses it, so it names a dependency to decide about rather "
                "than a confirmed path into this application. It also does not establish that "
                "the installed environment matches the lock - the lock file was audited, not "
                "this machine's site-packages."
            ),
        )
        for item in vulnerabilities
    ]
    return confirmed(CHECK_DEPENDENCIES, description, findings)


def not_part_of_a_target_run() -> CheckResult:
    """What `test-local` reports for this check, so its absence is visible rather than silent."""
    return not_tested(
        CHECK_DEPENDENCIES,
        "the committed lock files carry no dependency with a known published advisory",
        (
            "this check asks PyPI's advisory service about the lock files rather than asking the "
            "target anything, so it is not part of a target run - a command aimed at a loopback "
            "target does not open a connection to a different host on the internet. Run "
            "`api-guard audit-dependencies` to perform it"
        ),
    )
