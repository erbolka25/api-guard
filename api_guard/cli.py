"""The `api-guard` command line. `argparse` only, and that is a decision rather than inertia.

WHY NO CLI FRAMEWORK
--------------------
A click/typer dependency would buy coloured help and shell completion, and would cost a runtime
dependency (plus its own) in a security tool whose entire argument for being safe to own is that
its surface is small and reviewable. `argparse` is in the standard library, it has done
subcommands since 2.7, and the thing this tool needs from its CLI is that `--target` cannot be
set to something the scope control never saw. None of that is easier with a framework.

EXIT CODES, BECAUSE A TOOL IN A SCRIPT IS READ BY ITS EXIT CODE
---------------------------------------------------------------
    0  the run completed and no Confirmed finding was produced
    1  the run completed and at least one Confirmed finding was produced
    2  usage error (argparse's own code; kept rather than remapped)
    3  refused by the scope control - the target is out of scope, or a scope file is unusable
    4  the target did not answer

3 and 4 are deliberately distinct, and distinct from 1. "I will not touch that host", "nothing
was listening" and "I found something" are three different facts, and a CI job that treats them
alike will eventually treat a refusal as a pass.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from api_guard import __version__
from api_guard.authorization_checks import LIVE_CHECKS, run_live_checks
from api_guard.config_checks import CHECK_TRANSPORT, CONFIG_CHECKS, run_config_checks
from api_guard.dependency_checks import (
    CHECK_DEPENDENCIES,
    check_dependencies,
    not_part_of_a_target_run,
)
from api_guard.findings import CheckResult, Status
from api_guard.http_client import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_REQUESTS_PER_SECOND,
    BoundedClient,
    Budget,
    BudgetExhausted,
    ServiceUnavailable,
)
from api_guard.openapi_inspector import (
    DocumentUnusable,
    describe_inventory,
    inspect,
    load_document,
)
from api_guard.probes import PROBE_EMAIL_DOMAIN, Probe, SeedFailed, seed_two_tenants
from api_guard.target_scope import (
    BUILT_IN_HOSTS,
    DEFAULT_SCOPE_FILE,
    LOCAL_LAB,
    PROFILES,
    ScopeRefusal,
    load_scope_file,
    resolve_target,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_OUT_OF_SCOPE = 3
EXIT_SERVICE_UNAVAILABLE = 4

#: The default target: the reference API as the README's own instructions start it.
DEFAULT_TARGET = "http://127.0.0.1:8000"

#: The one sentence an operator is shown before this tool writes anything, and the same sentence
#: the results document carries. **One string, deliberately:** the warning on the terminal and the
#: record in the report must not be able to disagree, and the domain is interpolated rather than
#: retyped because a hardcoded copy of it already went stale once - it still said `.invalid` after
#: the probe domain moved to `example.com`.
WRITE_NOTE = (
    "The live checks WRITE to the target: they register throwaway accounts at "
    f"{PROBE_EMAIL_DOMAIN} and create a workspace and one note for each. Point this at a lab or "
    "a dev database, never at anything whose data matters."
)

#: Printed in the header of every report, every time, with no flag to suppress it. The sentence
#: this tool exists to not overstate.
LIMITATION = (
    "This is NOT a security assessment. These checks look for a fixed, small list of specific "
    "issues against a single localhost target, with a fixed request budget and no fuzzing, no "
    "brute force and no load. The only claim supported by a clean result is that *the specific "
    "checks listed below did not find the specific issues they look for.* Checks marked "
    "'Not tested' were not run at all, and nothing here says anything about the issues no check "
    "looks for."
)

#: The checks that have not landed yet. Listed by name because a report whose 'Not tested'
#: section is empty reads as a report in which everything was tested.
#:
#: **This tuple shrinks as checks ship, and that is the point.** Module A's three checks were
#: here until they existed; they are gone from it now and are reported by name with a real status
#: instead. A planned-check list that outlived its checks would claim a check had not run when it
#: had, which is the same lie as the reverse and is harder to notice.
PLANNED_CHECKS: tuple[tuple[str, str], ...] = ()

#: Every check a target run performs or reports on, in the order the report prints them. Built
#: from the modules themselves rather than retyped, so a check cannot exist without appearing
#: here and a name here cannot refer to a check that does not exist.
ALL_CHECK_NAMES: tuple[str, ...] = (
    *LIVE_CHECKS,
    *CONFIG_CHECKS,
    CHECK_TRANSPORT,
    CHECK_DEPENDENCIES,
)


# ------------------------------------------------------------------------------------- plumbing


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="api-guard",
        description=(
            "Bounded, localhost-only security checks against the API Guard reference API. "
            "Targets 127.0.0.1 / localhost / ::1 only; never an external host."
        ),
        epilog=(
            "Exit codes: 0 no Confirmed finding, 1 a Confirmed finding, 2 usage, "
            "3 refused by the scope control, 4 target did not answer."
        ),
    )
    parser.add_argument("--version", action="version", version=f"api-guard {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    inspect = subcommands.add_parser(
        "inspect-openapi",
        help="inspect an openapi.json FILE (offline; no network, no URL fetching)",
        description=(
            "Reads an OpenAPI document from disk. A path only, deliberately: fetching a schema "
            "over the network would be a request, and a request needs a resolved target and a "
            "budget. Use `test-local` for anything that talks to a server."
        ),
    )
    inspect.add_argument("path", type=Path, help="path to an openapi.json file")
    inspect.add_argument(
        "--public",
        action="append",
        default=[],
        metavar="'METHOD /path'",
        help=(
            "an operation that is public on purpose, e.g. --public 'GET /api/v1/health'. "
            "Repeatable. There is deliberately NO built-in list: a public endpoint is a "
            "legitimate design and this tool cannot know which of yours are intended to be one, "
            "so a built-in default would be silently right for one API and silently wrong for "
            "every other."
        ),
    )
    inspect.add_argument(
        "--inventory",
        action="store_true",
        help="also print the operation list, marking each one OPEN or auth",
    )

    test_local = subcommands.add_parser(
        "test-local",
        help="run the live checks against a localhost target",
    )
    test_local.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default=LOCAL_LAB.name,
        help="the rule set to run under (default: %(default)s, which requires loopback)",
    )
    test_local.add_argument(
        "--target", default=DEFAULT_TARGET, help="base URL of the target (default: %(default)s)"
    )
    test_local.add_argument(
        "--max-requests",
        type=int,
        default=DEFAULT_MAX_REQUESTS,
        help="hard request budget for the whole run (default: %(default)s)",
    )
    test_local.add_argument(
        "--rate",
        type=float,
        default=DEFAULT_MAX_REQUESTS_PER_SECOND,
        help="maximum requests per second (default: %(default)s)",
    )
    test_local.add_argument(
        "--scope-file",
        type=Path,
        default=DEFAULT_SCOPE_FILE,
        help="TOML file authorising targets other than the built-in ones (default: %(default)s)",
    )
    test_local.add_argument(
        "--check",
        action="append",
        default=[],
        choices=ALL_CHECK_NAMES,
        metavar="NAME",
        help=(
            "run only this check; repeatable. Default: every check. Names: "
            + ", ".join(ALL_CHECK_NAMES)
        ),
    )
    test_local.add_argument(
        "--out", type=Path, default=None, help="write the results JSON here instead of stdout"
    )

    audit = subcommands.add_parser(
        "audit-dependencies",
        help="audit the committed lock files with pip-audit (CONTACTS PyPI, not the target)",
        description=(
            "Audit requirements.lock and requirements-audit.lock against PyPI's advisory "
            "service. This is the only command in this tool that talks to a host other than a "
            "loopback target, which is why it is a command of its own rather than part of "
            "test-local: a run aimed at localhost does not quietly open a connection to the "
            "internet."
        ),
    )
    audit.add_argument(
        "--pip-audit",
        default=None,
        metavar="PATH",
        help=(
            "the pip-audit executable to use. Default: this project's isolated .venv-audit, "
            "then PATH"
        ),
    )
    audit.add_argument("--out", type=Path, default=None, help="write the results JSON here")

    report = subcommands.add_parser(
        "report", help="render a results file as markdown or json"
    )
    report.add_argument("--input", type=Path, required=True, help="a results JSON file")
    report.add_argument("--format", choices=("markdown", "json"), default="markdown")
    report.add_argument("--out", type=Path, default=None, help="write here instead of stdout")

    scope = subcommands.add_parser("scope", help="inspect the target scope")
    scope_actions = scope.add_subparsers(dest="scope_command", required=True)
    show = scope_actions.add_parser("show", help="print the profile, the targets and the budget")
    show.add_argument("--scope-file", type=Path, default=DEFAULT_SCOPE_FILE)
    show.add_argument(
        "--target",
        default=None,
        help="also resolve this target and print the verdict (it is not contacted)",
    )
    return parser


def _write(text: str, destination: Path | None, stdout: TextIO) -> None:
    if destination is None:
        stdout.write(text if text.endswith("\n") else text + "\n")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    stdout.write(f"written to {destination}\n")


# ------------------------------------------------------------------------------------- commands


def _command_scope_show(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    profile = LOCAL_LAB
    stdout.write(f"profile: {profile.name}\n")
    stdout.write(
        f"  every resolved address must be loopback: {profile.require_loopback}\n"
        f"  redirects are followed: False (a 3xx is reported, never fetched)\n"
    )
    stdout.write(f"built-in hosts (any port): {', '.join(sorted(BUILT_IN_HOSTS))}\n")
    stdout.write(f"default budget: {Budget().describe()}\n")

    scope_file: Path = args.scope_file
    stdout.write(f"scope file: {scope_file}")
    try:
        entries = load_scope_file(scope_file)
    except ScopeRefusal as refusal:
        stdout.write("\n")
        stderr.write(f"refused: {refusal}\n")
        return EXIT_OUT_OF_SCOPE
    if not scope_file.exists():
        stdout.write(" (absent, which is the normal state: the built-in hosts need none)\n")
    else:
        stdout.write(f" ({len(entries)} entr{'y' if len(entries) == 1 else 'ies'})\n")
        for entry in entries:
            stdout.write(f"  - {entry.describe()}\n")
            stdout.write(f"    purpose: {entry.purpose}\n")

    if args.target is None:
        return EXIT_OK
    try:
        entry = resolve_target(args.target, profile=profile, scope_entries=entries)
    except ScopeRefusal as refusal:
        stderr.write(f"\n{args.target} is REFUSED: {refusal}\n")
        return EXIT_OUT_OF_SCOPE
    stdout.write(f"\n{args.target} is IN SCOPE: {entry.describe()}\n")
    return EXIT_OK


#: What a zero-finding run says. Generic, because the specific reason a clean result is not a
#: clean bill of health DIFFERS by command - an offline run read a document, a target run tried a
#: fixed list of scenarios - and a single sentence covering both would be true of neither. Each
#: command passes its own; this is the fallback and it still refuses to say "secure".
NOTHING_FOUND_NOTE = (
    "No check produced a finding. That is not a clean bill of health: it means the checks that "
    "ran did not find the specific issues they look for. Read the 'Not tested' lines above for "
    "what was not checked."
)

NOTHING_FOUND_OFFLINE = (
    "No check produced a finding. That is not a clean bill of health: these checks read a "
    "DOCUMENT, and a document can be right about an API that is wrong."
)

NOTHING_FOUND_TARGET = (
    "No check produced a finding. That is not a clean bill of health: it means these specific "
    "scenarios, on this build, behaved as they should. Checks not in this tool, and everything "
    "in the 'Not tested' lines above, were not examined."
)


def _render_check_results(
    results: Sequence[CheckResult],
    stdout: TextIO,
    *,
    nothing_found: str = NOTHING_FOUND_NOTE,
) -> int:
    """Print one line per check, then every finding in full. Returns the exit code.

    The one-line-per-check summary comes first and includes the Passed ones, deliberately: a
    report that prints only what it found cannot be distinguished from a report in which nothing
    ran. Reading "Passed" next to the check's own description is the only way a reader learns
    what was looked for.
    """
    width = max((len(result.check) for result in results), default=0)
    stdout.write("\n")
    for result in results:
        stdout.write(f"  {result.status.value:<11} {result.check:<{width}}  {result.description}\n")
        if result.not_tested_because:
            stdout.write(f"  {'':<11} {'':<{width}}  -> not tested: {result.not_tested_because}\n")

    findings = [finding for result in results for finding in result.findings]
    if not findings:
        stdout.write("\n" + nothing_found + "\n")
        return EXIT_OK

    stdout.write(f"\n{len(findings)} finding(s):\n")
    for number, finding in enumerate(findings, start=1):
        stdout.write(f"\n[{number}] {finding.title}\n")
        stdout.write(f"    check:    {finding.check}\n")
        stdout.write(f"    subject:  {finding.subject.value}\n")
        stdout.write(f"    detail:   {finding.detail}\n")
        stdout.write(f"    examined: {finding.evidence.what_was_examined}\n")
        stdout.write("    evidence:\n")
        for line in finding.evidence.excerpt.splitlines():
            stdout.write(f"      {line}\n")
        stdout.write(f"    reproduce: {finding.evidence.how_to_reproduce}\n")
        # Last, and never omitted. A reader's instinct is to over-read a security finding, and
        # this is the sentence that stops it - so it goes where the eye stops, not in a footnote.
        stdout.write(f"    DOES NOT ESTABLISH: {finding.does_not_establish}\n")
    return EXIT_FINDINGS


def _command_inspect_openapi(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    try:
        document = load_document(args.path)
    except DocumentUnusable as exc:
        # Not a finding, and not a traceback. "This is not an OpenAPI document" is a fact about
        # the input; reporting it as a weakness in the API it was meant to describe would be
        # inventing one.
        stderr.write(f"{exc}\n")
        return EXIT_USAGE

    if args.inventory:
        stdout.write(describe_inventory(document) + "\n")
    else:
        stdout.write(f"{document.source}\n")
        stdout.write(f"  title:      {document.title}\n")
        stdout.write(f"  version:    {document.version}\n")
        stdout.write(f"  paths:      {len(document.paths)}\n")
        stdout.write(f"  operations: {len(document.operations)}\n")

    results = inspect(document, public_allow_list=args.public)
    code = _render_check_results(results, stdout, nothing_found=NOTHING_FOUND_OFFLINE)
    if any(result.status is Status.CONFIRMED for result in results) and not args.public:
        stdout.write(
            "\nNote: nothing was named public. If an operation above is meant to be reachable "
            "without a credential, say so with --public 'METHOD /path' and run this again - the "
            "list is yours to curate, because this tool cannot know it.\n"
        )
    return code


#: The checks that need an account on the target before they can ask anything.
SEEDED_CHECKS: frozenset[str] = frozenset({*LIVE_CHECKS, "page-caps"})


def _needs_seeded_state(only: tuple[str, ...]) -> bool:
    """Is any selected check one that needs an account? If not, nothing is written to the target.

    This is what makes `--check security-headers` a read-only run: the seeding is skipped
    entirely rather than performed and left unused, so an operator who selects only the cheap
    checks creates no rows at all.
    """
    return not only or any(name in SEEDED_CHECKS for name in only)


def _command_test_local(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    profile = PROFILES[args.profile]
    try:
        budget = Budget(
            max_requests=args.max_requests, max_requests_per_second=args.rate
        )
    except ValueError as exc:
        stderr.write(f"usage error: {exc}\n")
        return EXIT_USAGE

    try:
        entries = load_scope_file(args.scope_file)
        entry = resolve_target(args.target, profile=profile, scope_entries=entries)
    except ScopeRefusal as refusal:
        stderr.write(f"refused: {refusal}\n")
        return EXIT_OUT_OF_SCOPE

    only = tuple(args.check)
    started = datetime.now(UTC)
    reachability: dict[str, object]
    results_list: list[CheckResult] = []

    # Said before the first write, not in a footnote after it. The live checks register two
    # throwaway accounts and create a workspace and a note for each, through the public API; an
    # operator who pointed this at a database they cared about deserves to have been told.
    seeding_attempted = _needs_seeded_state(only)
    if seeding_attempted:
        stderr.write(f"note: {WRITE_NOTE}\n")

    with BoundedClient(entry, budget) as client:
        try:
            response = client.request("GET", "/api/v1/health")
        except ServiceUnavailable as exc:
            # A clean result and a non-zero exit, with no traceback: "nothing is listening" is a
            # fact about the operator's machine, and a stack trace would make it look like a bug
            # in this tool.
            stderr.write(f"the target did not answer: {exc}\n")
            stderr.write(
                "Nothing was checked. Start the reference API on 127.0.0.1 and run this again; "
                "see lab/README.md.\n"
            )
            return EXIT_SERVICE_UNAVAILABLE
        # pragma below: unreachable, because Budget refuses max_requests=0 at construction.
        except BudgetExhausted as exc:  # pragma: no cover
            stderr.write(f"{exc}\n")
            return EXIT_USAGE
        reachability = {
            "path": "/api/v1/health",
            "status_code": response.status_code,
            "reachable": True,
        }
        # Seeded ONCE for the whole run, then shared. Per-check seeding meant five
        # registrations in a full run and the fifth got HTTP 429 from the target's own
        # registration rate limit - so a check reported `Not tested` in a full run and `Passed`
        # when run alone, which reads as a property of the target rather than a bug in the tool.
        # A checker whose own housekeeping trips a rate limit cannot be run against anything
        # that has one, and rate limiting is a control this project tests FOR.
        probes: tuple[Probe, Probe] | None = None
        seed_failure: str | None = None
        if seeding_attempted:
            try:
                probes = seed_two_tenants(client)
            except SeedFailed as exc:
                seed_failure = str(exc)
            except ServiceUnavailable as exc:
                seed_failure = f"the target stopped answering while seeding: {exc}"
        if seed_failure is not None:
            stderr.write(f"note: no probe state could be created - {seed_failure}\n")

        results_list.extend(run_live_checks(client, only=only, probes=probes))
        results_list.extend(
            run_config_checks(
                client, entry, only=only, probe=None if probes is None else probes[0]
            )
        )
        requests_made = client.requests_made
        slept = client.slept_seconds

    # Module D is reported, never run, by a target command. See `dependency_checks` for why.
    if not only or CHECK_DEPENDENCIES in only:
        results_list.append(not_part_of_a_target_run())

    findings = [
        {
            "check": finding.check,
            "title": finding.title,
            "subject": finding.subject.value,
            "detail": finding.detail,
            "evidence": {
                "what_was_examined": finding.evidence.what_was_examined,
                "excerpt": finding.evidence.excerpt,
                "how_to_reproduce": finding.evidence.how_to_reproduce,
            },
            "does_not_establish": finding.does_not_establish,
        }
        for result in results_list
        for finding in result.findings
    ]
    not_tested = [
        {"check": result.check, "reason": result.not_tested_because}
        for result in results_list
        if result.status is Status.NOT_TESTED
    ]
    checks = [
        {
            "check": result.check,
            "status": result.status.value,
            "description": result.description,
            "requests_spent": result.requests_spent,
        }
        for result in results_list
    ]

    results = {
        "tool": {"name": "api-guard", "version": __version__},
        "profile": profile.name,
        "target": entry.base_url,
        "scope_entry": {
            "base_url": entry.base_url,
            "authorized_by": entry.authorized_by,
            "purpose": entry.purpose,
            "expires": None if entry.expires is None else entry.expires.isoformat(),
            "source": entry.source,
        },
        "started_at": started.isoformat(),
        "finished_at": datetime.now(UTC).isoformat(),
        "budget": {
            "max_requests": budget.max_requests,
            "max_requests_per_second": budget.max_requests_per_second,
            "timeout_seconds": budget.timeout_seconds,
        },
        "requests_made": requests_made,
        # Accepted risk R16, recorded in the document and not only on the operator's terminal: a
        # report read a week later is the only surviving record that the target was written to,
        # and whoever reads it may not be the person who saw the warning. Two facts rather than
        # one boolean, because a seed that FAILED did not necessarily write nothing - the
        # registration can succeed and the step after it fail, and "seeded_accounts: false"
        # alone would read as "nothing was created".
        "wrote_to_target": {
            "seeding_attempted": seeding_attempted,
            "seeding_succeeded": probes is not None,
            "probe_email_domain": PROBE_EMAIL_DOMAIN,
            "note": WRITE_NOTE,
        },
        "seconds_spent_waiting_for_the_rate_cap": round(slept, 3),
        "reachability": reachability,
        "limitation": LIMITATION,
        "checks": checks,
        "findings": findings,
        "not_tested": not_tested,
    }
    _write(json.dumps(results, indent=2, sort_keys=True), args.out, stdout)
    _render_check_results(results_list, stderr, nothing_found=NOTHING_FOUND_TARGET)
    # The exit code is read by scripts, so it reflects Confirmed findings only. A Not tested
    # check is NOT a failure: collapsing "we could not look" into "we found something" would make
    # a broken run indistinguishable from a bad result.
    return EXIT_FINDINGS if findings else EXIT_OK


def _command_audit_dependencies(
    args: argparse.Namespace, stdout: TextIO, stderr: TextIO
) -> int:
    """Module D, on its own, because it is the one check that leaves this machine."""
    stderr.write(
        "note: this contacts PyPI's advisory service. It sends no traffic to any API "
        "target.\n"
    )
    result = check_dependencies(executable=args.pip_audit)
    if args.out is not None:
        payload = {
            "tool": {"name": "api-guard", "version": __version__},
            "generated_at": datetime.now(UTC).isoformat(),
            "limitation": LIMITATION,
            "checks": [
                {
                    "check": result.check,
                    "status": result.status.value,
                    "description": result.description,
                }
            ],
            "findings": [
                {
                    "check": finding.check,
                    "title": finding.title,
                    "subject": finding.subject.value,
                    "detail": finding.detail,
                    "evidence": {
                        "what_was_examined": finding.evidence.what_was_examined,
                        "excerpt": finding.evidence.excerpt,
                        "how_to_reproduce": finding.evidence.how_to_reproduce,
                    },
                    "does_not_establish": finding.does_not_establish,
                }
                for finding in result.findings
            ],
            "not_tested": (
                [{"check": result.check, "reason": result.not_tested_because}]
                if result.status is Status.NOT_TESTED
                else []
            ),
        }
        _write(json.dumps(payload, indent=2, sort_keys=True), args.out, stdout)
        return _render_check_results([result], stderr)
    return _render_check_results([result], stdout)


def _describe_write_record(record: object) -> str:
    """One header line saying whether this run created data on the target (accepted risk R16).

    A document produced before this field existed is rendered as **not recorded**, never as
    "no": absent evidence is not evidence of absence, and the one thing a reader must not be
    told is that a run which may have created accounts created nothing. A seed that failed is
    its own third answer for the same reason - the registration can succeed and the step after
    it fail.
    """
    if not isinstance(record, dict):
        return "not recorded by the run that produced this document"
    if not record.get("seeding_attempted"):
        return "no - no selected check needed an account, so nothing was created"
    if record.get("seeding_succeeded"):
        return (
            f"YES - two throwaway accounts at {record.get('probe_email_domain', '?')}, each "
            "with a workspace and one note"
        )
    return "ATTEMPTED and failed - rows may still exist from before the step that failed"


def render_markdown(results: dict[str, object]) -> str:
    """A minimal renderer. The finding schema, the JSON Schema and redaction land in Phase 6c.

    The *header* is already complete, because the header is the honesty: tool version, target,
    the scope entry that authorised it, the timestamp, the request count against the budget, and
    the limitation paragraph. A report that omitted any of those would be a report whose reader
    could not tell how much was looked at.
    """
    tool = results.get("tool", {})
    scope_entry = results.get("scope_entry", {})
    budget = results.get("budget", {})
    lines = [
        "# api-guard report",
        "",
        f"- **Tool:** {tool.get('name', 'api-guard')} {tool.get('version', '?')}",
        f"- **Profile:** {results.get('profile', '?')}",
        f"- **Target:** `{results.get('target', '?')}`",
        f"- **Authorised by:** {scope_entry.get('authorized_by', '?')} "
        f"({scope_entry.get('source', '?')}; expires {scope_entry.get('expires') or 'never'})",
        f"- **Purpose of this target:** {scope_entry.get('purpose', '?')}",
        f"- **Started:** {results.get('started_at', '?')}",
        f"- **Finished:** {results.get('finished_at', '?')}",
        f"- **Requests made:** {results.get('requests_made', '?')} of "
        f"{budget.get('max_requests', '?')} "
        f"(cap {budget.get('max_requests_per_second', '?')}/s, "
        f"{budget.get('timeout_seconds', '?')}s per request)",
        f"- **Wrote to the target:** {_describe_write_record(results.get('wrote_to_target'))}",
        "",
        "## What this report is not",
        "",
        # `or`, not `.get(key, default)`: a results document whose `limitation` key is present
        # and null would take the dict's own None as the value and print the string "None".
        # The default only fires when the key is ABSENT, which is not the case this guards.
        str(results.get("limitation") or LIMITATION),
        "",
    ]

    findings = results.get("findings") or []
    lines += ["## Findings", ""]
    if not findings:
        lines += [
            "None of the checks that ran produced a finding. That is not a clean bill of "
            "health: see the **Not tested** list below for what did not run.",
            "",
        ]
    else:
        for finding in findings:
            lines += [f"### {finding}", ""]

    not_tested = results.get("not_tested") or []
    lines += ["## Not tested", ""]
    if not not_tested:
        lines += ["Every check in this tool's list ran.", ""]
    else:
        lines += ["| Check | Why it did not run |", "|---|---|"]
        for item in not_tested:
            lines.append(f"| `{item.get('check', '?')}` | {item.get('reason', '?')} |")
        lines.append("")
    return "\n".join(lines)


def _command_report(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    try:
        results = json.loads(args.input.read_text(encoding="utf-8"))
    except OSError as exc:
        stderr.write(f"cannot read {args.input}: {exc}\n")
        return EXIT_USAGE
    except json.JSONDecodeError as exc:
        stderr.write(f"{args.input} is not valid JSON: {exc}\n")
        return EXIT_USAGE
    if not isinstance(results, dict):
        stderr.write(f"{args.input} does not hold a results object\n")
        return EXIT_USAGE

    if args.format == "json":
        _write(json.dumps(results, indent=2, sort_keys=True), args.out, stdout)
    else:
        _write(render_markdown(results), args.out, stdout)
    return EXIT_FINDINGS if results.get("findings") else EXIT_OK


# ----------------------------------------------------------------------------------------- main

_COMMANDS = {
    "inspect-openapi": _command_inspect_openapi,
    "test-local": _command_test_local,
    "audit-dependencies": _command_audit_dependencies,
    "report": _command_report,
}


def main(
    argv: Sequence[str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """The entry point. Returns an exit code rather than calling `sys.exit`, so it is testable.

    Streams are injectable for the same reason: a test should read what the command printed, not
    capture the process's stdout and hope nothing else wrote to it.
    """
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args = _build_parser().parse_args(argv)

    if args.command == "scope":
        return _command_scope_show(args, out, err)
    return _COMMANDS[args.command](args, out, err)


def run() -> None:  # pragma: no cover - the console-script shim
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    run()
