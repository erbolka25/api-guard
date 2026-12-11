"""A pytest plugin that fails the run if a live secret reaches any test's output.

WHY THIS EXISTS
---------------
Phase 1 of this project leaked a database password into pytest's output, and it was found by a
human reading a terminal. That is the whole problem: the control that caught it was somebody's
attention, which does not run on every commit and is not available in CI at 3 a.m. The fix for
the *instance* was ``SecretStr`` on every credential-bearing setting (so a fixture dump prints
``**********``); the fix for the *class* is this file. It was promised in the Phase 2c-1 roadmap
entry and is delivered in Phase 5.

WHAT IT CHECKS
--------------
After every test phase (setup, call, teardown) it scans

  * each captured section of that phase - ``Captured stdout``, ``Captured stderr``,
    ``Captured log`` - exactly as pytest would print them, and
  * the formatted failure report, if the phase failed,

for the **current** value of every secret this deployment actually holds: ``SECRET_KEY``, every
database password, and every database URL (which contains a password). A hit fails the run.

WHAT IT REPORTS, AND WHAT IT DELIBERATELY DOES NOT
--------------------------------------------------
It names the test, the phase, the section, and the **name** of the secret. It never prints the
value, never prints an excerpt, and never prints an offset - because a guard that quoted its
evidence would be a second copy of the leak, in the one place everybody looks.

It also **suppresses the output it found the secret in.** This is the part worth understanding:
detecting a leak and then letting pytest print the section anyway would be theatre. So the
offending section's text is replaced with a notice, and a failing phase's own failure report is
replaced too - which does mean losing the real traceback for that test. The trade is deliberate
and one-directional: the way to see that traceback is to fix the leak, not to read it. The
message says so.

HOW IT CAN GO VACUOUS, AND WHAT STOPS THAT
------------------------------------------
A scanner with nothing in its watch list passes everything, silently, forever. Three things
stand against that here:

  1. the terminal header prints how many values are being watched and under how many names (never
     the values), on every run, so "watching 0 values" is visible rather than inferred;
  2. ``tests/unit/test_secret_leak_guard.py`` asserts the registry built from the real
     environment contains ``SECRET_KEY`` and at least one database password - so an environment
     that would make this guard vacuous is a red test;
  3. the same module drives a real pytest subprocess over a test that prints a throwaway secret
     and asserts the run fails, that the secret's **name** appears in the output and that its
     **value** does not. That is the non-vacuity proof, and it runs on every commit rather than
     once on the afternoon it was written.

WHAT IT CANNOT SEE
------------------
  * Anything written outside pytest's capture: a file the test wrote, a database row, a Docker
    log, stdout under ``-s`` (capture disabled). Under ``-s`` the plugin says so out loud rather
    than reporting a clean run it did not perform.
  * A secret that is *transformed* before it is printed - base64, a URL-encoded password, a hash,
    a value split across two log lines. This is a substring search for exact bytes, and that is
    its honest limit. It catches the accident (a repr, a fixture dump, an exception message
    carrying a DSN), which is the thing that actually happens.
  * Any secret not in the registry below. The registry is a fixed list of variable names, so a
    credential added to ``.env`` under a new name is unwatched until somebody adds it here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

#: Where to read the environment file from. Overridable so the plugin's own test can point it at
#: a throwaway file holding a throwaway secret. Test-only code: nothing in `app/` reads this.
ENV_FILE_VARIABLE = "API_GUARD_SECRET_GUARD_ENV_FILE"

#: Values shorter than this are not watched. Not an optimisation - a correctness floor. A watched
#: value of "x" would match almost every line of output and the guard would fail every run, which
#: is how a noisy control gets switched off. Real credentials here are 32+ characters
#: (`token_urlsafe(24)`) and CI's deliberate literals are 25.
MIN_SECRET_LENGTH = 12

#: Not watched even when present: the committed placeholder. It is published in `.env.example`,
#: so it guards nothing, and watching it would fail any test that quoted the example file.
PLACEHOLDERS = frozenset({"CHANGE_ME", "changeme", "change_me"})

#: Secrets that are a bare value.
SECRET_VARIABLES = (
    "SECRET_KEY",
    "POSTGRES_PASSWORD",
    "APIGUARD_OWNER_PASSWORD",
    "APIGUARD_APP_PASSWORD",
    "PGPASSWORD",
)

#: Secrets that are a URL with a password inside it. Both the whole URL and the password on its
#: own are watched, under distinguishable names: a leak of the full DSN and a leak of just the
#: password are different accidents with different causes, and the report should say which.
URL_VARIABLES = (
    "DATABASE_URL",
    "TEST_DATABASE_URL",
    "MIGRATION_DATABASE_URL",
    "TEST_MIGRATION_DATABASE_URL",
)


@dataclass(frozen=True)
class Watched:
    """One value to look for, and the name to report it by. The value is never printed."""

    name: str
    value: str


@dataclass(frozen=True)
class Leak:
    nodeid: str
    when: str
    secret_name: str
    where: str


def read_env_file(path: Path) -> dict[str, str]:
    """Parse a ``.env`` file well enough to find credentials in it.

    Deliberately not a dotenv library: this needs no interpolation, no export syntax and no new
    dependency, and the failure mode of a parser that is too clever here is a *missed* secret.
    `KEY=value`, `#` comments, blank lines, and surrounding quotes stripped. Anything else is
    skipped rather than guessed at.
    """
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _password_of(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if not parsed.password:
        return None
    return unquote(parsed.password)


def _is_watchable(value: str) -> bool:
    return len(value) >= MIN_SECRET_LENGTH and value not in PLACEHOLDERS


def build_registry(
    environ: dict[str, str] | None = None, env_file: dict[str, str] | None = None
) -> tuple[Watched, ...]:
    """Collect every live secret value, from the process environment and the env file.

    **Both** sources, unioned, not one with the other as a fallback. Locally the values live in
    `.env`; in CI they are environment variables set by the workflow (there is no `.env` on a
    runner at all). Taking the union means the guard is loaded the same way in both places, and
    a value that differs between the two - a shell that still exports last week's URL - is
    watched under both values rather than silently half-watched.
    """
    environ = dict(os.environ) if environ is None else environ
    if env_file is None:
        path = environ.get(ENV_FILE_VARIABLE)
        env_file = read_env_file(Path(path) if path else Path(".env"))

    watched: dict[tuple[str, str], Watched] = {}

    def add(name: str, value: str | None) -> None:
        if value and _is_watchable(value):
            watched[(name, value)] = Watched(name=name, value=value)

    for source in (env_file, environ):
        for variable in SECRET_VARIABLES:
            add(variable, source.get(variable))
        for variable in URL_VARIABLES:
            url = source.get(variable)
            if not url:
                continue
            add(variable, url)
            add(f"{variable} (password)", _password_of(url))

    # Longest first, so a report about a full DSN is not pre-empted by the password inside it.
    return tuple(sorted(watched.values(), key=lambda w: (-len(w.value), w.name)))


def scan(text: str, watched: tuple[Watched, ...]) -> tuple[str, ...]:
    """The names of every watched secret whose exact value appears in ``text``.

    A pure function with no pytest in it, so the matching can be tested without a test run.
    """
    if not text:
        return ()
    return tuple(dict.fromkeys(w.name for w in watched if w.value in text))


SUPPRESSED = (
    "[suppressed by the secret-leak guard: this text contained the value of {names}. "
    "The guard does not print it. Reproduce locally after fixing the leak.]"
)


class SecretLeakGuard:
    """The plugin object. Registered in ``pytest_configure``; see the module docstring."""

    def __init__(self, watched: tuple[Watched, ...], capture_disabled: bool) -> None:
        self.watched = watched
        self.capture_disabled = capture_disabled
        self.leaks: list[Leak] = []
        self._already_reported: set[tuple[str, str, str]] = set()

    # ``pytest_runtest_makereport``, as a wrapper, and NOT ``pytest_runtest_logreport`` - which is
    # where this was first written and where it did not work. A ``logreport`` hook runs when the
    # report is PUBLISHED, and the terminal reporter is one of its consumers; marking the report
    # failed there was too late to change what the terminal had already counted, so the run
    # printed "SECRET LEAKS" above a cheerful "1 passed". (The non-zero exit came from the
    # ``pytest_sessionfinish`` safety net below, which is the only reason the first version's own
    # test went green - a near-miss worth recording: the belt passed while the braces did
    # nothing.) ``makereport`` is where the report is BUILT, so a wrapper here mutates it before
    # anybody sees it.
    #
    # ``trylast`` makes this the innermost wrapper, which is what gets the complete report: the
    # capture and logging plugins attach their sections to the item *before* yielding, so by the
    # time the innermost wrapper resumes, every captured section is on the report.
    @pytest.hookimpl(wrapper=True, trylast=True)
    def pytest_runtest_makereport(
        self, item: pytest.Item, call: pytest.CallInfo[None]
    ) -> object:
        report = yield
        if self.watched:
            self._inspect(report)
        return report

    def _inspect(self, report: pytest.TestReport) -> None:
        found: list[Leak] = []

        new_sections: list[tuple[str, str]] = []
        for title, content in report.sections:
            names = scan(content, self.watched)
            if names:
                found.extend(
                    Leak(report.nodeid, report.when, name, title) for name in names
                )
                new_sections.append((title, SUPPRESSED.format(names=", ".join(names))))
            else:
                new_sections.append((title, content))

        if report.longrepr is not None:
            names = scan(report.longreprtext, self.watched)
            if names:
                found.extend(
                    Leak(report.nodeid, report.when, name, "failure report") for name in names
                )

        if not found:
            return

        # Sections accumulate across a test's phases: the teardown report carries the call
        # phase's "Captured stdout call" too, so the same leak is seen twice. Suppress the text
        # every time it is seen - that is the point - but report and fail on the FIRST sighting
        # only, or one careless print would produce a FAILED and an ERROR for one mistake.
        report.sections = new_sections
        fresh = [
            leak
            for leak in found
            if (leak.nodeid, leak.secret_name, leak.where) not in self._already_reported
        ]
        if not fresh:
            return
        self._already_reported.update(
            (leak.nodeid, leak.secret_name, leak.where) for leak in fresh
        )

        self.leaks.extend(fresh)
        found = fresh
        names = ", ".join(dict.fromkeys(leak.secret_name for leak in found))
        where = ", ".join(dict.fromkeys(leak.where for leak in found))
        report.outcome = "failed"
        report.longrepr = (
            f"SECRET LEAK - the value of {names} appears in the {where} of this test's "
            f"{report.when} phase.\n\n"
            "The guard prints the secret's NAME and nothing else, and it has replaced the "
            "output it found the value in - including this test's own failure report, if that "
            "is where the value was. Losing the traceback is the intended cost: the way to see "
            "it is to stop printing the secret.\n\n"
            "What to do: find where this test puts the value into output. The usual causes are "
            "a plain str where a SecretStr belongs, a fixture pytest dumps on failure, an "
            "exception message carrying a DSN, or a log line built by string formatting.\n\n"
            "If a real secret has reached a terminal or a CI log, the project rule applies: "
            "rotate it and say so."
        )

    def pytest_report_header(self) -> str:
        """One line at the top of every run, so a vacuous guard is visible rather than inferred.

        Counts only. The values are the thing this file exists to keep out of output, and a
        header that printed "watching SECRET_KEY=..." would be the first leak.
        """
        names = len({w.name for w in self.watched})
        if not self.watched:
            return (
                "secret-leak guard: watching 0 values - nothing in the environment matched the "
                "registry, so this run proves nothing about secrets in output"
            )
        blind = ""
        if self.capture_disabled:
            blind = " (output capture is OFF, so captured sections are not scanned)"
        return (
            f"secret-leak guard: watching {len(self.watched)} value(s) "
            f"under {names} name(s){blind}"
        )

    def pytest_terminal_summary(self, terminalreporter: pytest.TerminalReporter) -> None:
        writer = terminalreporter
        if self.capture_disabled:
            writer.write_sep(
                "-",
                "secret-leak guard: output capture is OFF (-s), so captured sections were not "
                "scanned",
                yellow=True,
            )
        if not self.watched:
            writer.write_sep(
                "-",
                "secret-leak guard: 0 values watched - it cannot have found anything",
                yellow=True,
            )
        if not self.leaks:
            return
        writer.write_sep("=", "SECRET LEAKS", red=True, bold=True)
        for leak in self.leaks:
            writer.write_line(
                f"{leak.secret_name}  in the {leak.where} of {leak.nodeid} ({leak.when})"
            )
        writer.write_line("")
        writer.write_line(
            "Names only, by design. Rotate any real secret that reached a terminal or a CI log."
        )

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        # Marking the reports failed already fails the run; this is the belt beside the braces,
        # for the case where a leak is found in a phase pytest would not otherwise count.
        if self.leaks and session.exitstatus == 0:
            session.exitstatus = 1


PLUGIN_NAME = "api-guard-secret-leak-guard"


def pytest_configure(config: pytest.Config) -> None:
    """Register the guard as a plugin object rather than leaving the hooks at module level.

    One object holds the registry and the accumulated leaks, so there is no module-level mutable
    state to leak between a run and the subprocess runs its own test starts.
    """
    guard = SecretLeakGuard(
        watched=build_registry(),
        capture_disabled=config.getoption("capture", default=None) == "no",
    )
    config.pluginmanager.register(guard, name=PLUGIN_NAME)
