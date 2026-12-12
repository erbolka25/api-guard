"""Module D, the dependency check, with `pip-audit` faked.

**No test here reaches the network.** `subprocess.run` is replaced, so the suite does not depend
on PyPI's advisory service being up or on what it says today - a test whose result changes when
an advisory is published is a test that fails for reasons unrelated to this code.

The real scanner was run by hand instead, once, in both directions, and the output is in
`docs/DEVELOPMENT_LOG.md`: clean against this project's two locks, and 8 advisories against a
throwaway `jinja2==2.11.3`, which is the non-vacuity proof these mocked tests cannot provide.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from api_guard.dependency_checks import (
    AUDIT_TIMEOUT_SECONDS,
    CHECK_DEPENDENCIES,
    DEFAULT_LOCKS,
    AuditUnavailable,
    check_dependencies,
    find_pip_audit,
    not_part_of_a_target_run,
)
from api_guard.findings import Status, Subject


def audit_output(*vulns: dict) -> str:
    return json.dumps({
        "dependencies": [
            {"name": "somepkg", "version": "1.0.0", "vulns": list(vulns)},
            {"name": "cleanpkg", "version": "2.0.0", "vulns": []},
        ]
    })


@pytest.fixture
def fake_audit(monkeypatch: pytest.MonkeyPatch):
    """Replace `subprocess.run` and record the argv every call received."""
    calls: list[list[str]] = []
    state: dict[str, object] = {"stdout": audit_output(), "returncode": 0, "raise": None}

    def fake_run(command, **kwargs):
        calls.append(list(command))
        if state["raise"] is not None:
            raise state["raise"]
        return subprocess.CompletedProcess(
            command, int(state["returncode"]), str(state["stdout"]), ""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(
        "api_guard.dependency_checks.find_pip_audit", lambda explicit=None: "pip-audit"
    )
    return calls, state


@pytest.fixture
def locks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, ...]:
    monkeypatch.chdir(tmp_path)
    for name in DEFAULT_LOCKS:
        (tmp_path / name).write_text("somepkg==1.0.0\n", encoding="utf-8")
    return DEFAULT_LOCKS


# -------------------------------------------------------------------------- the clean answer


def test_no_advisory_is_passed(fake_audit, locks) -> None:
    result = check_dependencies()
    assert result.status is Status.PASSED
    assert result.findings == []
    for name in locks:
        assert name in result.description, "the description must name what was audited"


def test_both_locks_are_audited(fake_audit, locks) -> None:
    """One lock would be a check that reports clean while half the machine is unexamined."""
    calls, _ = fake_audit
    check_dependencies()
    audited = [call[call.index("-r") + 1] for call in calls]
    assert audited == list(locks)


def test_the_scanner_is_invoked_with_a_fixed_argv_and_no_shell(fake_audit, locks) -> None:
    calls, _ = fake_audit
    check_dependencies()
    for call in calls:
        assert call[0] == "pip-audit"
        assert "--format" in call and "json" in call
        assert not any(";" in part or "&&" in part for part in call)


# ------------------------------------------------------------------------------- a finding


def test_an_advisory_becomes_a_finding_about_the_environment(fake_audit, locks) -> None:
    _, state = fake_audit
    state["stdout"] = audit_output({
        "id": "PYSEC-2026-1473",
        "fix_versions": ["1.0.1"],
        "aliases": ["CVE-2026-0001"],
        "description": "A flaw in somepkg.",
    })
    state["returncode"] = 1  # pip-audit exits 1 when it FINDS something: a successful run

    result = check_dependencies()
    assert result.status is Status.CONFIRMED
    # Two locks, same fake output, so the same advisory is reported for each.
    assert len(result.findings) == 2
    finding = result.findings[0]
    assert finding.subject is Subject.ENVIRONMENT, (
        "an advisory is about this machine's dependencies, not about the target API"
    )
    assert "somepkg 1.0.0" in finding.title and "PYSEC-2026-1473" in finding.title
    assert "Fixed in: 1.0.1" in finding.detail
    assert "CVE-2026-0001" in finding.evidence.excerpt
    assert finding.evidence.how_to_reproduce.startswith("pip-audit -r")


def test_a_finding_says_an_advisory_is_not_a_confirmed_path_into_the_application(
    fake_audit, locks
) -> None:
    """The limit that matters most here, and the one a dependency scanner's output usually
    omits: an advisory is about a package, not about whether this caller reaches the code."""
    _, state = fake_audit
    state["stdout"] = audit_output({"id": "PYSEC-1", "fix_versions": [], "aliases": []})
    (finding, *_) = check_dependencies().findings
    assert "does not establish" not in finding.title
    assert "not about how a caller uses it" in finding.does_not_establish
    assert "the lock file was audited, not this machine's site-packages" in (
        finding.does_not_establish
    )


def test_an_advisory_with_no_fix_says_upgrading_is_not_the_remedy(fake_audit, locks) -> None:
    _, state = fake_audit
    state["stdout"] = audit_output({"id": "PYSEC-2", "fix_versions": [], "aliases": []})
    (finding, *_) = check_dependencies().findings
    assert "No fixed version is published" in finding.detail
    assert "whether this project needs the package at all" in finding.detail


# ------------------------------------------------------- every way the scan can fail to run


def test_a_missing_scanner_is_not_tested(monkeypatch: pytest.MonkeyPatch, locks) -> None:
    """"The scanner is missing" is a fact about this machine. Reporting it as a vulnerability in
    the dependencies would be inventing one."""
    monkeypatch.setattr(
        "api_guard.dependency_checks.find_pip_audit",
        lambda explicit=None: (_ for _ in ()).throw(AuditUnavailable("pip-audit was not found")),
    )
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert "not found" in (result.not_tested_because or "")
    assert result.findings == []


def test_a_missing_lock_file_is_not_tested(fake_audit, tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert "does not exist" in (result.not_tested_because or "")


def test_one_unauditable_lock_makes_the_whole_answer_not_tested(
    fake_audit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reporting "clean" for the locks that did scan would let a reader believe all of them did,
    which is the specific way a partial scan becomes a false assurance."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / DEFAULT_LOCKS[0]).write_text("somepkg==1.0.0\n", encoding="utf-8")
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert DEFAULT_LOCKS[1] in (result.not_tested_because or "")


def test_a_timeout_is_not_tested_rather_than_clean(fake_audit, locks) -> None:
    _, state = fake_audit
    state["raise"] = subprocess.TimeoutExpired(cmd="pip-audit", timeout=AUDIT_TIMEOUT_SECONDS)
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert "A timeout is not a clean result" in (result.not_tested_because or "")


def test_unparseable_output_is_not_tested(fake_audit, locks) -> None:
    """The most dangerous failure mode: a scanner that prints an error on stdout and exits
    non-zero would otherwise look like a run that found nothing."""
    _, state = fake_audit
    state["stdout"] = "ERROR: could not reach the advisory service"
    state["returncode"] = 2
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert "no JSON this module could read" in (result.not_tested_because or "")


def test_the_scanner_cannot_be_started_is_not_tested(fake_audit, locks) -> None:
    _, state = fake_audit
    state["raise"] = OSError("permission denied")
    result = check_dependencies()
    assert result.status is Status.NOT_TESTED
    assert "could not be started" in (result.not_tested_because or "")


# ---------------------------------------------------- the deliberate absence from test-local


def test_a_target_run_reports_this_check_as_not_tested_and_says_why() -> None:
    """The one check that leaves this machine is not folded into a loopback-only command.

    A tool documented as localhost-only must not open a connection to a different host on the
    internet under a command whose name says otherwise. The exception is allowed, named, and
    chosen by the operator each time - and a reader of a target report can see the check exists
    and was not part of it.
    """
    result = not_part_of_a_target_run()
    assert result.check == CHECK_DEPENDENCIES
    assert result.status is Status.NOT_TESTED
    reason = result.not_tested_because or ""
    assert "PyPI's advisory service" in reason
    assert "not part of a target run" in reason
    assert "api-guard audit-dependencies" in reason, "it must say how to run it"


def test_an_explicit_executable_that_does_not_exist_is_refused(tmp_path: Path) -> None:
    with pytest.raises(AuditUnavailable, match="does not exist"):
        find_pip_audit(str(tmp_path / "nope.exe"))
