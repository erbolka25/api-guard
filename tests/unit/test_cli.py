"""The command line: exit codes, the refusal path, and what the report always says.

`main()` returns an exit code and takes its streams as arguments, so every test here reads what
the command actually printed instead of capturing the process's stdout and hoping nothing else
wrote to it.

Two tests open a real socket, and both are **loopback only**: one serves a 200 from a throwaway
`http.server` on 127.0.0.1 so the whole path - scope resolution, the client, the JSON results -
runs once against a real connection, and one points the tool at a closed loopback port to prove
"nothing answered" exits cleanly. Nothing in this file resolves or contacts any other host.
"""

from __future__ import annotations

import io
import json
import socket
import threading
from datetime import UTC, date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata
from pathlib import Path

import pytest

from api_guard import __version__
from api_guard.cli import (
    ALL_CHECK_NAMES,
    DEFAULT_TARGET,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_OUT_OF_SCOPE,
    EXIT_SERVICE_UNAVAILABLE,
    EXIT_USAGE,
    LIMITATION,
    PLANNED_CHECKS,
    WRITE_NOTE,
    main,
    render_markdown,
)
from api_guard.cli import run as console_script_entry
from api_guard.findings import not_tested
from api_guard.probes import PROBE_EMAIL_DOMAIN
from api_guard.report_generator import (
    BudgetInfo,
    ReachabilityInfo,
    RunKind,
    ScopeEntryInfo,
    ToolInfo,
    build_document,
)


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


# ----------------------------------------------------------------------------- exit codes


def test_the_five_exit_codes_are_distinct() -> None:
    """Refusing a host, finding nothing listening, and finding something are three different
    facts, and a CI job that treated them alike would eventually read a refusal as a pass.
    Asserted as a set too, so collapsing two of them is a red test."""
    codes = [EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_OUT_OF_SCOPE, EXIT_SERVICE_UNAVAILABLE]
    assert codes == [0, 1, 2, 3, 4]
    assert len(set(codes)) == 5


def test_a_usage_error_is_argparses_own_exit_code() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["no-such-command"], stdout=io.StringIO(), stderr=io.StringIO())
    assert exit_info.value.code == EXIT_USAGE


def test_no_subcommand_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([], stdout=io.StringIO(), stderr=io.StringIO())
    assert exit_info.value.code == EXIT_USAGE


def test_the_console_script_entry_point_is_declared_and_resolves() -> None:
    """`pip install -e .` must put an `api-guard` command on the path, and this asserts the
    metadata that makes it one - not by shelling out, which would depend on PATH, but by reading
    the installed distribution's entry points and loading the target.

    This test exists because CI could not have caught a broken `[project.scripts]` before Phase
    6a: the workflow installed `requirements.lock` and never installed the project, so the suite
    ran against a source tree with no distribution metadata and `api_guard` imported only because
    pytest puts the rootdir on `sys.path`. A typo in the entry point, or a package missing from
    `packages.find`, would have gone green.

    `cli:run` and not `cli:main`, deliberately: `main()` RETURNS an exit code so a test can read
    it, and `run()` is the shim that turns it into a process exit status.
    """
    scripts = {
        entry.name: entry
        for entry in metadata.distribution("api-guard").entry_points
        if entry.group == "console_scripts"
    }
    assert set(scripts) == {"api-guard"}, f"the declared console scripts changed: {sorted(scripts)}"
    assert scripts["api-guard"].value == "api_guard.cli:run"
    assert scripts["api-guard"].load() is console_script_entry


def test_the_version_is_the_installed_distributions(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == EXIT_OK
    assert capsys.readouterr().out.strip() == f"api-guard {__version__}"
    assert __version__ != "0.0.0+unknown", "the package is not installed in this environment"


# ---------------------------------------------------------------------------- scope show


def test_scope_show_prints_the_profile_the_hosts_and_the_budget(tmp_path: Path) -> None:
    code, out, err = run("scope", "show", "--scope-file", str(tmp_path / "absent.toml"))
    assert code == EXIT_OK
    assert "profile: local-lab" in out
    assert "every resolved address must be loopback: True" in out
    assert "redirects are followed: False" in out
    assert "127.0.0.1" in out and "localhost" in out and "::1" in out
    assert "at most 300 requests, at most 5/second, 5s per request" in out
    assert "(absent, which is the normal state" in out
    assert err == ""


def test_scope_show_lists_the_entries_of_a_scope_file(tmp_path: Path) -> None:
    path = tmp_path / "scope.toml"
    path.write_text(
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the deliberately vulnerable lab app"
        expires = "2099-01-31"
        """,
        encoding="utf-8",
    )
    code, out, _ = run("scope", "show", "--scope-file", str(path))
    assert code == EXIT_OK
    assert "(1 entry)" in out
    assert "http://127.0.0.1:8001" in out
    assert "the repository owner" in out
    assert "the deliberately vulnerable lab app" in out


def test_scope_show_refuses_an_unusable_scope_file(tmp_path: Path) -> None:
    path = tmp_path / "scope.toml"
    path.write_text("not = = toml", encoding="utf-8")
    code, _, err = run("scope", "show", "--scope-file", str(path))
    assert code == EXIT_OUT_OF_SCOPE
    assert "refused:" in err


def test_scope_show_resolves_a_loopback_target_without_contacting_it(tmp_path: Path) -> None:
    code, out, _ = run(
        "scope", "show", "--scope-file", str(tmp_path / "absent.toml"), "--target", DEFAULT_TARGET
    )
    assert code == EXIT_OK
    assert f"{DEFAULT_TARGET} is IN SCOPE" in out


@pytest.mark.parametrize(
    "target",
    [
        "http://example.com",
        "http://10.0.0.5:8000",
        "http://169.254.169.254",
        "http://127.0.0.1@evil.example/",
        "file:///etc/passwd",
    ],
)
def test_scope_show_reports_an_out_of_scope_target_as_refused(tmp_path: Path, target: str) -> None:
    code, _, err = run(
        "scope", "show", "--scope-file", str(tmp_path / "absent.toml"), "--target", target
    )
    assert code == EXIT_OUT_OF_SCOPE
    assert "REFUSED" in err


# ------------------------------------------------------------------------- inspect-openapi


def openapi_document() -> dict[str, object]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "API Guard", "version": "0.1.0"},
        "paths": {
            "/api/v1/health": {"get": {"responses": {}}},
            "/api/v1/notes": {"get": {"responses": {}}, "post": {"responses": {}}},
            "/api/v1/notes/{note_id}": {
                "get": {"responses": {}},
                "patch": {"responses": {}},
                "delete": {"responses": {}},
                "parameters": [],
            },
        },
    }


def test_inspect_openapi_counts_the_operations_and_runs_module_as_checks(
    tmp_path: Path,
) -> None:
    """The counts, and the three module A checks reported by name with a status each.

    Every check appears, Passed ones included. A report that prints only what it found cannot be
    told apart from a report in which nothing ran.
    """
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(openapi_document()), encoding="utf-8")
    code, out, _ = run("inspect-openapi", str(path))
    assert code == EXIT_FINDINGS, "the fixture declares no security, so there are findings"
    assert "title:      API Guard" in out
    assert "paths:      3" in out
    assert "operations: 6" in out, "a non-method key such as 'parameters' was counted"
    for check in (
        "openapi-security-declared",
        "openapi-security-explicitly-disabled",
        "openapi-deprecated-operations",
    ):
        assert check in out, f"{check} is missing from the summary"
    assert "Passed" in out and "Confirmed" in out
    assert "DOES NOT ESTABLISH:" in out


def test_inspect_openapi_lists_each_operation_as_open_or_authenticated_with_inventory(
    tmp_path: Path,
) -> None:
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(openapi_document()), encoding="utf-8")
    code, out, _ = run("inspect-openapi", str(path), "--inventory")
    assert code == EXIT_FINDINGS
    assert "[OPEN] DELETE  /api/v1/notes/{note_id}" in out
    assert "security schemes: (none)" in out


def test_the_public_allow_list_turns_the_findings_into_a_clean_run(tmp_path: Path) -> None:
    """And the exit code goes with it: 1 while there is a Confirmed finding, 0 once the operations
    are named as public on purpose. A tool in a script is read by its exit code."""
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(openapi_document()), encoding="utf-8")
    public = [
        arg
        for name in (
            "GET /api/v1/health",
            "GET /api/v1/notes",
            "POST /api/v1/notes",
            "GET /api/v1/notes/{note_id}",
            "PATCH /api/v1/notes/{note_id}",
            "DELETE /api/v1/notes/{note_id}",
        )
        for arg in ("--public", name)
    ]
    code, out, _ = run("inspect-openapi", str(path), *public)
    assert code == EXIT_OK
    assert "No check produced a finding" in out
    assert "not a clean bill of health" in out, (
        "a zero-finding offline run must still say a document can be right about a wrong API"
    )


def test_a_run_with_findings_and_no_public_list_says_the_list_is_the_callers_to_curate(
    tmp_path: Path,
) -> None:
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(openapi_document()), encoding="utf-8")
    _, out, _ = run("inspect-openapi", str(path))
    assert "nothing was named public" in out
    assert "this tool cannot know it" in out


def test_inspect_openapi_reads_the_real_applications_schema(tmp_path: Path) -> None:
    """Run against this project's own OpenAPI document rather than a fixture only.

    A parser tested solely against a document the test wrote is a parser tested against the
    test's idea of OpenAPI. FastAPI's output is the shape it will actually meet.
    """
    from app.main import create_app

    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(create_app().openapi()), encoding="utf-8")
    code, out, _ = run("inspect-openapi", str(path), "--inventory")
    assert code == EXIT_FINDINGS, "five operations of this API are public, and none was named"
    assert "[OPEN] GET     /api/v1/health" in out
    assert "[OPEN] POST    /api/v1/auth/login" in out
    assert "[auth] GET     /api/v1/users/me" in out, (
        "an authenticated operation must be marked differently from a public one"
    )


def test_inspect_openapi_opens_no_socket_and_takes_no_url(tmp_path: Path) -> None:
    """A path only, deliberately: fetching a schema would be a request, and a request needs a
    resolved target and a budget."""
    code, _, err = run("inspect-openapi", "http://127.0.0.1:8000/openapi.json")
    assert code == EXIT_USAGE
    assert "cannot read" in err


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("not json at all", "not valid JSON"),
        ('{"info": {}}', "no 'paths' object"),
        ('{"paths": []}', "no 'paths' object"),
    ],
)
def test_inspect_openapi_refuses_a_document_it_cannot_use(
    tmp_path: Path, body: str, expected: str
) -> None:
    path = tmp_path / "doc.json"
    path.write_text(body, encoding="utf-8")
    code, _, err = run("inspect-openapi", str(path))
    assert code == EXIT_USAGE
    assert expected in err


# ------------------------------------------------------------------------------ test-local


@pytest.mark.parametrize(
    "target", ["http://example.com", "http://192.168.1.10:8000", "http://127.0.0.1:8000/api"]
)
def test_test_local_refuses_an_out_of_scope_target_before_opening_a_socket(
    tmp_path: Path, target: str
) -> None:
    code, out, err = run(
        "test-local",
        "--target",
        target,
        "--scope-file",
        str(tmp_path / "absent.toml"),
    )
    assert code == EXIT_OUT_OF_SCOPE
    assert err.startswith("refused:")
    assert out == "", "a refused run must produce no results document"


def test_test_local_refuses_a_budget_above_the_ceiling(tmp_path: Path) -> None:
    code, _, err = run(
        "test-local", "--max-requests", "100000", "--scope-file", str(tmp_path / "absent.toml")
    )
    assert code == EXIT_USAGE
    assert "usage error:" in err


def closed_loopback_port() -> int:
    """A port on 127.0.0.1 with nothing listening: bound to learn the number, then released."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_test_local_exits_cleanly_when_nothing_is_listening(tmp_path: Path) -> None:
    """Exit 4, a sentence, and no traceback. A stack trace here would make a fact about the
    operator's machine look like a bug in this tool."""
    port = closed_loopback_port()
    code, out, err = run(
        "test-local",
        "--target",
        f"http://127.0.0.1:{port}",
        "--scope-file",
        str(tmp_path / "absent.toml"),
    )
    assert code == EXIT_SERVICE_UNAVAILABLE
    assert "the target did not answer" in err
    assert "Nothing was checked" in err
    assert "Traceback" not in err and "Traceback" not in out
    assert out == ""


class HealthHandler(BaseHTTPRequestHandler):
    """Answers 200 on /api/v1/health and 404 elsewhere. Not the application: a stand-in whose
    only job is to be a real socket on 127.0.0.1."""

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's naming
        body = b'{"status":"ok"}'
        self.send_response(200 if self.path == "/api/v1/health" else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return  # keep the test's output clean


@pytest.fixture
def loopback_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_test_local_writes_a_results_document_against_a_real_loopback_target(
    tmp_path: Path, loopback_server: str
) -> None:
    out_path = tmp_path / "results.json"
    code, out, err = run(
        "test-local",
        "--target",
        loopback_server,
        "--scope-file",
        str(tmp_path / "absent.toml"),
        # `--check cors-preflight` narrows the run to the one check a bare stub server can
        # actually answer. Unnarrowed, this stub legitimately produces findings - it has no
        # security headers and no body ceiling - and asserting EXIT_OK there would have meant
        # weakening a check to keep an old test green.
        "--check",
        "cors-preflight",
        "--out",
        str(out_path),
    )
    assert code == EXIT_OK, err
    assert f"written to {out_path}" in out

    results = json.loads(out_path.read_text(encoding="utf-8"))
    assert results["tool"] == {"name": "api-guard", "version": __version__}
    assert results["profile"] == "local-lab"
    assert results["target"] == loopback_server
    assert results["scope_entry"]["source"] == "built-in"
    assert results["reachability"] == {
        "path": "/api/v1/health",
        "status_code": 200,
        "reachable": True,
    }
    # The reachability probe plus the one narrowed check. Asserted exactly, because the request
    # count is what the budget is spent from and a check that quietly made extra requests would
    # be a check whose cost nobody could predict from the report.
    assert results["requests_made"] == 2
    assert results["findings"] == []
    assert results["limitation"] == LIMITATION
    assert datetime.fromisoformat(results["started_at"]).tzinfo is not None


def test_a_results_document_names_every_check_that_did_not_run(
    tmp_path: Path, loopback_server: str
) -> None:
    """A report whose 'Not tested' section is empty reads as a report in which everything was
    tested, so every check reports a status and every skipped one carries a reason.

    The exit code here is EXIT_FINDINGS, not EXIT_OK: the stub server answers only
    `/api/v1/health`, so it genuinely has no security headers and no body ceiling, and those are
    real findings about it. Asserting EXIT_OK would mean weakening a check to keep a test green.
    """
    code, _, _ = run(
        "test-local",
        "--target",
        loopback_server,
        "--scope-file",
        str(tmp_path / "absent.toml"),
        "--out",
        str(tmp_path / "results.json"),
    )
    assert code == EXIT_FINDINGS, (
        "the stub server really has no security headers and no body ceiling; those are findings "
        "about it, and this test runs the whole suite on purpose"
    )
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    # Every check reports a status, and every Not tested one carries a reason. The stub server
    # answers only /api/v1/health, so most checks cannot complete against it - which is exactly
    # the shape this assertion is for: a reason per skipped check, never a silent omission.
    reported = {item["check"] for item in results["checks"]}
    assert reported == set(ALL_CHECK_NAMES), reported
    assert all(item["reason"] for item in results["not_tested"])
    not_tested = {item["check"] for item in results["not_tested"]}
    assert not_tested, "nothing was skipped against a stub server, so this proved nothing"
    assert PLANNED_CHECKS == (), (
        "every named check now exists; a planned-check list that outlives its checks claims a "
        "check did not run when it did, which is the same lie as the reverse and harder to notice"
    )
    # Module D is reported, never run, by a target command.
    assert "dependencies" in not_tested
    assert "PyPI" in next(
        item["reason"] for item in results["not_tested"] if item["check"] == "dependencies"
    )


def test_test_local_writes_to_stdout_when_no_out_is_given(
    tmp_path: Path, loopback_server: str
) -> None:
    code, out, _ = run(
        "test-local",
        "--target",
        loopback_server,
        "--scope-file",
        str(tmp_path / "absent.toml"),
        # `--check cors-preflight` narrows the run to the one check a bare stub server can
        # actually answer. Unnarrowed, this stub legitimately produces findings - it has no
        # security headers and no body ceiling - and asserting EXIT_OK there would have meant
        # weakening a check to keep an old test green.
        "--check",
        "cors-preflight",
    )
    assert code == EXIT_OK
    assert json.loads(out)["target"] == loopback_server


def test_a_read_only_selection_records_that_nothing_was_written(
    tmp_path: Path, loopback_server: str
) -> None:
    """`--check cors-preflight` needs no account, so the run must both stay silent about
    writing and *say in the document* that it wrote nothing.

    The pair matters: the terminal warning is seen once by one person, and the document is the
    only record anybody reading the report a week later has.
    """
    code, out, err = run(
        "test-local",
        "--target",
        loopback_server,
        "--scope-file",
        str(tmp_path / "absent.toml"),
        "--check",
        "cors-preflight",
    )
    assert code == EXIT_OK
    assert "WRITE" not in err
    record = json.loads(out)["wrote_to_target"]
    assert record["seeding_attempted"] is False
    assert record["seeding_succeeded"] is False
    assert record["probe_email_domain"] == PROBE_EMAIL_DOMAIN
    # The same string the operator would have been shown, not a second copy of the sentence.
    assert record["note"] == WRITE_NOTE


def test_a_run_that_needs_an_account_warns_before_it_writes_and_records_the_attempt(
    tmp_path: Path, loopback_server: str
) -> None:
    """The stub server cannot be registered against, so seeding is *attempted* and fails.

    That is the third state on purpose, and it is why the record is two fields rather than one
    boolean: a failed seed is not proof that nothing was created, because the registration can
    succeed and the step after it fail.
    """
    code, out, err = run(
        "test-local",
        "--target",
        loopback_server,
        "--scope-file",
        str(tmp_path / "absent.toml"),
        "--out",
        str(tmp_path / "results.json"),
    )
    assert code == EXIT_FINDINGS, err
    assert WRITE_NOTE in err
    assert PROBE_EMAIL_DOMAIN in err
    assert "no probe state could be created" in err
    record = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))[
        "wrote_to_target"
    ]
    assert record["seeding_attempted"] is True
    assert record["seeding_succeeded"] is False


def test_the_warning_and_the_document_cannot_disagree_about_the_probe_domain() -> None:
    """One sentence, named once. A second hardcoded copy of the domain already went stale."""
    assert PROBE_EMAIL_DOMAIN in WRITE_NOTE
    assert "WRITE" in WRITE_NOTE
    assert ".invalid" not in WRITE_NOTE


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (None, "not recorded"),
        ({"seeding_attempted": False, "seeding_succeeded": False}, "no -"),
        (
            {
                "seeding_attempted": True,
                "seeding_succeeded": True,
                "probe_email_domain": PROBE_EMAIL_DOMAIN,
            },
            "YES",
        ),
        ({"seeding_attempted": True, "seeding_succeeded": False}, "ATTEMPTED and failed"),
    ],
)
def test_the_markdown_header_says_whether_the_run_wrote_to_the_target(
    record: object, expected: str
) -> None:
    """Four states, and the first one is the point: a document from before this field existed
    renders as *not recorded*, never as "no". Rendering an absent record as "nothing was
    written" would invent the one reassurance a reader must not be given."""
    overrides = {} if record is None else {"wrote_to_target": record}
    rendered = render_markdown(results_fixture(**overrides))
    header = next(
        line for line in rendered.splitlines() if line.startswith("- **Wrote to the target:**")
    )
    assert expected in header, header


# ---------------------------------------------------------------------------------- report


def results_fixture(**overrides: object) -> dict[str, object]:
    """A results document of the shape Phase 6c publishes, built the way the tool builds one.

    Through `build_document` rather than as a literal dict, so these tests cannot pass against a
    shape the tool no longer writes - which is what a hand-written fixture guarantees eventually.
    `overrides` are applied afterwards, so a test can still ask what happens to a document with
    a field missing or wrong.
    """
    document = build_document(
        run_kind=RunKind.TARGET,
        tool=ToolInfo(name="api-guard", version="0.1.0"),
        started_at=datetime(2026, 12, 11, 9, 0, tzinfo=UTC).isoformat(),
        finished_at=datetime(2026, 12, 11, 9, 0, 3, tzinfo=UTC).isoformat(),
        limitation=LIMITATION,
        results=[
            not_tested("cors-preflight", "a preflight from an unapproved origin", "Phase 6b"),
        ],
        profile="local-lab",
        target="http://127.0.0.1:8000",
        scope_entry=ScopeEntryInfo(
            base_url="http://127.0.0.1:8000",
            authorized_by="built-in (loopback)",
            purpose="the local reference API or the local lab",
            expires=None,
            source="built-in",
        ),
        budget=BudgetInfo(max_requests=300, max_requests_per_second=5.0, timeout_seconds=5.0),
        requests_made=1,
        seconds_waiting=0.0,
        reachability=ReachabilityInfo(path="/api/v1/health", reachable=True, status_code=200),
    )
    document.update(overrides)
    return document


def write_results(tmp_path: Path, **overrides: object) -> Path:
    path = tmp_path / "results.json"
    path.write_text(json.dumps(results_fixture(**overrides)), encoding="utf-8")
    return path


def test_the_markdown_header_carries_everything_a_reader_needs_to_size_the_run() -> None:
    rendered = render_markdown(results_fixture())
    for required in (
        "api-guard 0.1.0",
        "local-lab",
        "http://127.0.0.1:8000",
        "built-in (loopback)",
        "2026-12-11T09:00:00+00:00",
        "1 of 300",
        "cap 5.0/s",
        "5.0s per request",
    ):
        assert required in rendered, f"the report header omits {required!r}"


def test_every_report_carries_the_limitation_paragraph() -> None:
    assert LIMITATION in render_markdown(results_fixture())


def test_the_limitation_paragraph_is_printed_even_if_the_results_omit_it() -> None:
    """There is no flag to suppress it and no input that drops it. A report that can be produced
    without the sentence saying what it is not is a report that will be."""
    assert LIMITATION in render_markdown(results_fixture(limitation=None))


def test_no_report_ever_claims_the_system_is_secure() -> None:
    """The project's standing honesty rule, mechanised. The only true statement is that the
    specific checks we ran did not find the specific issues they look for."""
    rendered = render_markdown(results_fixture()).lower()
    for forbidden in (
        "is secure",
        "fully secure",
        "no vulnerabilities",
        "passed the security",
    ):
        assert forbidden not in rendered, f"a report claimed {forbidden!r}"
    assert "not a clean bill of health" in rendered


def test_an_empty_findings_list_is_reported_as_nothing_found_and_not_as_nothing_wrong() -> None:
    rendered = render_markdown(results_fixture())
    assert "No check that ran produced a finding" in rendered
    assert "## Not tested" in rendered
    assert "cors-preflight" in rendered


def test_the_report_exits_one_when_there_is_a_finding(tmp_path: Path) -> None:
    """A finding is now a shape rather than a string, so the fixture carries a whole one."""
    finding = {
        "check": "cross-tenant-authorization",
        "title": "something was confirmed",
        "subject": "the running target",
        "detail": "a tenant read another tenant's private note by id",
        "evidence": {
            "what_was_examined": "GET /api/v1/notes/abc as tenant-b",
            "excerpt": "> GET /api/v1/notes/abc\n< HTTP 200",
            "how_to_reproduce": "api-guard test-local --check cross-tenant-authorization",
        },
        "does_not_establish": "That every note is exposed.",
    }
    path = write_results(tmp_path, findings=[finding])
    code, out, _ = run("report", "--input", str(path))
    assert code == EXIT_FINDINGS
    assert "something was confirmed" in out
    assert "> GET /api/v1/notes/abc" in out
    assert "That every note is exposed." in out


def test_the_report_exits_zero_when_there_is_none(tmp_path: Path) -> None:
    code, _, _ = run("report", "--input", str(write_results(tmp_path)))
    assert code == EXIT_OK


def test_the_report_can_be_written_as_json(tmp_path: Path) -> None:
    code, out, _ = run("report", "--input", str(write_results(tmp_path)), "--format", "json")
    assert code == EXIT_OK
    assert json.loads(out)["target"] == "http://127.0.0.1:8000"


def test_the_report_can_be_written_to_a_file(tmp_path: Path) -> None:
    destination = tmp_path / "nested" / "report.md"
    code, out, _ = run(
        "report", "--input", str(write_results(tmp_path)), "--out", str(destination)
    )
    assert code == EXIT_OK
    assert f"written to {destination}" in out
    assert LIMITATION in destination.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("not json", "not valid JSON"),
        ("[1, 2]", "is not an api-guard results document"),
        ('{"tool": {"name": "api-guard"}}', "is not an api-guard results document"),
    ],
)
def test_the_report_refuses_an_input_it_cannot_use(
    tmp_path: Path, body: str, expected: str
) -> None:
    path = tmp_path / "input.json"
    path.write_text(body, encoding="utf-8")
    code, _, err = run("report", "--input", str(path))
    assert code == EXIT_USAGE
    assert expected in err


def test_the_report_prints_the_schema_without_being_given_a_document() -> None:
    """`--schema` is how a consumer learns the shape without reading our code or our repository."""
    code, out, _ = run("report", "--schema")
    assert code == EXIT_OK
    schema = json.loads(out)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "redaction" in schema["required"]


def test_the_schema_the_command_prints_is_the_schema_that_is_committed() -> None:
    """One source. A consumer who reads the file and one who runs the command see one shape."""
    code, out, _ = run("report", "--schema")
    assert code == EXIT_OK
    committed = (Path(__file__).resolve().parents[2] / "docs/report.schema.json").read_text(
        encoding="utf-8"
    )
    assert out == committed


def test_the_report_refuses_to_render_a_document_that_does_not_validate(tmp_path: Path) -> None:
    """A half-understood document would render a half report, with the missing half invisible.

    So the refusal names the field and points at the schema, rather than rendering what it found.
    """
    path = tmp_path / "results.json"
    document = results_fixture()
    del document["redaction"]
    document["findings"] = [{"check": "x"}]
    path.write_text(json.dumps(document), encoding="utf-8")
    code, out, err = run("report", "--input", str(path))
    assert code == EXIT_USAGE
    assert out == ""
    assert "is not an api-guard results document" in err
    assert "redaction" in err
    assert "findings.0.title" in err
    assert "docs/report.schema.json" in err


def test_the_report_requires_an_input_unless_the_schema_was_asked_for() -> None:
    code, _, err = run("report")
    assert code == EXIT_USAGE
    assert "--input is required unless --schema" in err


def test_a_report_rendered_from_a_saved_document_carries_the_redaction_state(
    tmp_path: Path,
) -> None:
    """The reader of a saved report must be able to see that a sweep ran, and what it found."""
    code, out, _ = run("report", "--input", str(write_results(tmp_path)))
    assert code == EXIT_OK
    assert "**Redaction:** applied, 0 replacement(s) - nothing matched" in out


def test_the_report_refuses_a_missing_input(tmp_path: Path) -> None:
    code, _, err = run("report", "--input", str(tmp_path / "absent.json"))
    assert code == EXIT_USAGE
    assert "cannot read" in err


def test_an_expired_scope_entry_refuses_the_run_through_the_cli(tmp_path: Path) -> None:
    """The expiry is not advisory, and the path from a stale file to a refused run is tested
    end to end rather than only in the resolver."""
    yesterday = date(2000, 1, 1).isoformat()
    path = tmp_path / "scope.toml"
    path.write_text(
        f"""
        [[target]]
        base_url = "http://lab.test:8001"
        authorized_by = "the repository owner"
        purpose = "the lab, last year"
        expires = "{yesterday}"
        """,
        encoding="utf-8",
    )
    code, _, err = run(
        "test-local", "--target", "http://lab.test:8001", "--scope-file", str(path)
    )
    assert code == EXIT_OUT_OF_SCOPE
    assert "authorised until 2000-01-01" in err
