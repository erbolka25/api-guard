"""Tests for the secret-leak guard (Phase 5), including its non-vacuity proof.

Three layers, and the third is the one that matters.

1. **The matcher.** `scan`, `build_registry` and `read_env_file` are pure functions, so what
   counts as a watched secret is testable without running a test session at all.

2. **The registry is not empty.** `test_the_registry_watches_the_signing_key_and_a_database_...`
   builds the registry from the real environment this suite is running in and asserts the signing
   key and a database password are in it. A scanner with an empty watch list passes everything
   silently, which is the failure mode of this kind of control, so an environment that would make
   the guard vacuous is a **red test** rather than a quiet green run.

3. **A run in which a secret is printed really fails.** The only honest way to assert that is to
   perform such a run, so these tests drive a real pytest subprocess (pytest's own `pytester`
   plugin) over a generated test that prints a throwaway secret, and assert the run fails, that
   the secret's NAME is in the output, and that its VALUE is not.

**Why a throwaway value and not the real `SECRET_KEY`.** The obvious probe - print the live
signing key once, watch the guard fail, delete the test - would put a real credential into a
terminal and into this session's output, and the project's own rule is that a secret which
reaches any output must be rotated. So the probe would cost a `SECRET_KEY` rotation to prove,
once, what these subprocess runs prove on every commit with a value that authorises nothing. The
registry layer above is what connects the two: it asserts the *real* secrets are the ones being
watched, and these runs assert that a watched secret in output fails the run. Together they cover
what the one-off probe would have shown, and they keep covering it - which is the complaint the
roadmap makes about non-vacuity checks done by hand on one afternoon.
"""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest

from tests.secret_leak_guard import (
    ENV_FILE_VARIABLE,
    MIN_SECRET_LENGTH,
    PLACEHOLDERS,
    SECRET_VARIABLES,
    URL_VARIABLES,
    build_registry,
    read_env_file,
    scan,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

#: A value with the shape of a real credential and the authority of none: generated per run, so
#: it is in no file in this repository and nothing could ever have issued it.
def _throwaway() -> str:
    return secrets.token_urlsafe(24)


# --------------------------------------------------------------------------- the pure matcher


def test_scan_returns_the_name_of_every_watched_value_it_finds() -> None:
    watched = build_registry(
        environ={"SECRET_KEY": "k" * 40, "PGPASSWORD": "p" * 40}, env_file={}
    )
    assert scan("nothing interesting here", watched) == ()
    assert scan("the key is " + "k" * 40, watched) == ("SECRET_KEY",)
    assert set(scan("k" * 40 + " and " + "p" * 40, watched)) == {"SECRET_KEY", "PGPASSWORD"}


def test_scan_reports_each_name_once_however_often_the_value_appears() -> None:
    watched = build_registry(environ={"SECRET_KEY": "k" * 40}, env_file={})
    assert scan(("k" * 40 + "\n") * 5, watched) == ("SECRET_KEY",)


def test_scan_of_empty_text_is_empty_and_does_not_raise() -> None:
    watched = build_registry(environ={"SECRET_KEY": "k" * 40}, env_file={})
    assert scan("", watched) == ()


@pytest.mark.parametrize("placeholder", sorted(PLACEHOLDERS))
def test_the_committed_placeholder_is_never_watched(placeholder: str) -> None:
    """`.env.example` publishes it, so it guards nothing and watching it would be noise."""
    watched = build_registry(environ={"SECRET_KEY": placeholder}, env_file={})
    assert watched == ()


def test_a_value_shorter_than_the_floor_is_not_watched() -> None:
    """A correctness floor, not an optimisation: a one-character needle matches everything.

    A control that fires on normal output is a control somebody switches off - the same argument
    the hashing wait timeout and the rate limits are tuned by.
    """
    short = "x" * (MIN_SECRET_LENGTH - 1)
    assert build_registry(environ={"SECRET_KEY": short}, env_file={}) == ()
    long_enough = "x" * MIN_SECRET_LENGTH
    assert [w.name for w in build_registry(environ={"SECRET_KEY": long_enough}, env_file={})] == [
        "SECRET_KEY"
    ]


def test_a_database_url_contributes_both_itself_and_its_password() -> None:
    """Two names, because they are two different accidents.

    A full DSN in a log line usually means an exception message or a repr; a bare password
    usually means a plain `str` where a `SecretStr` belongs. The report should say which.
    """
    password = "p" * 32
    url = f"postgresql+psycopg://apiguard_app:{password}@127.0.0.1:5432/apiguard"
    names = [w.name for w in build_registry(environ={"DATABASE_URL": url}, env_file={})]
    assert set(names) == {"DATABASE_URL", "DATABASE_URL (password)"}
    values = {w.name: w.value for w in build_registry(environ={"DATABASE_URL": url}, env_file={})}
    assert values["DATABASE_URL (password)"] == password


def test_a_percent_encoded_password_is_watched_in_its_decoded_form() -> None:
    """What a leak prints is the decoded password, not the encoded one in the URL."""
    url = "postgresql+psycopg://u:pass%2Fword%2Fwith%2Fslashes@127.0.0.1:5432/d"
    values = {w.name: w.value for w in build_registry(environ={"DATABASE_URL": url}, env_file={})}
    assert values["DATABASE_URL (password)"] == "pass/word/with/slashes"


def test_a_url_with_no_password_contributes_only_itself() -> None:
    url = "postgresql+psycopg://apiguard_app@127.0.0.1:5432/apiguard_longenough"
    names = [w.name for w in build_registry(environ={"DATABASE_URL": url}, env_file={})]
    assert names == ["DATABASE_URL"]


def test_the_registry_is_the_union_of_the_environment_and_the_env_file() -> None:
    """Both sources, not one as a fallback.

    Locally the values are in `.env`; in CI they are environment variables and there is no `.env`
    on the runner at all. A shell still exporting last week's URL is then watched under BOTH
    values rather than silently half-watched.
    """
    from_file = "f" * 40
    from_env = "e" * 40
    watched = build_registry(
        environ={"SECRET_KEY": from_env}, env_file={"SECRET_KEY": from_file}
    )
    assert {w.value for w in watched} == {from_env, from_file}
    assert {w.name for w in watched} == {"SECRET_KEY"}


def test_longer_values_are_reported_before_the_values_they_contain() -> None:
    """A DSN contains its own password, so both match; the DSN should be named first."""
    password = "p" * 32
    url = f"postgresql+psycopg://u:{password}@127.0.0.1:5432/d"
    watched = build_registry(environ={"DATABASE_URL": url}, env_file={})
    assert scan(f"connecting to {url}", watched)[0] == "DATABASE_URL"


def test_read_env_file_handles_comments_blank_lines_and_quotes(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text(
        "\n".join(
            [
                "# a comment",
                "",
                "SECRET_KEY=plain",
                'POSTGRES_PASSWORD="double quoted"',
                "APIGUARD_APP_PASSWORD='single quoted'",
                "  SPACED  =  value  ",
                "NOT_AN_ASSIGNMENT",
            ]
        ),
        encoding="utf-8",
    )
    assert read_env_file(path) == {
        "SECRET_KEY": "plain",
        "POSTGRES_PASSWORD": "double quoted",
        "APIGUARD_APP_PASSWORD": "single quoted",
        "SPACED": "value",
    }


def test_read_env_file_of_a_missing_path_is_empty_rather_than_an_error(tmp_path: Path) -> None:
    """CI has no `.env` at all, so a missing file is the normal case there, not a fault."""
    assert read_env_file(tmp_path / "nope.env") == {}


# ------------------------------------------------- the registry built from the real environment


def test_the_registry_watches_the_signing_key_and_a_database_password() -> None:
    """The backstop against a vacuous guard, asserted against the environment really in use.

    If this fails, the suite is running somewhere the guard can see no secrets - and every other
    assertion about secrets not appearing in output would be passing for free.
    """
    watched = build_registry()
    names = {w.name for w in watched}
    assert "SECRET_KEY" in names, (
        "the guard cannot see SECRET_KEY, so it would pass a run that printed it"
    )
    assert any(name.endswith("(password)") for name in names), (
        "the guard is watching no database password"
    )
    assert all(len(w.value) >= MIN_SECRET_LENGTH for w in watched)


def test_every_variable_the_registry_knows_about_is_named_once() -> None:
    """A typo that duplicated a name would halve the registry without anything going red."""
    assert len(set(SECRET_VARIABLES)) == len(SECRET_VARIABLES)
    assert len(set(URL_VARIABLES)) == len(URL_VARIABLES)
    assert not set(SECRET_VARIABLES) & set(URL_VARIABLES)


# ---------------------------------------------------------------- the run really fails (level 3)

LEAKY_STDOUT = """\
def test_prints_a_secret():
    print("the value is " + {fake!r})
"""

LEAKY_LOG = """\
import logging

def test_logs_a_secret(caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger("leaky").info("connecting with %s", {fake!r})
"""

LEAKY_FAILURE_REPORT = """\
def test_fails_with_a_secret_in_the_message():
    assert False, "could not connect with " + {fake!r}
"""

CLEAN = """\
def test_prints_nothing_secret():
    print("all quiet")
"""


def _run_guarded(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    fake: str,
    *extra_args: str,
) -> pytest.RunResult:
    """Run a real pytest subprocess with the guard loaded and exactly one watched secret.

    The subprocess gets a throwaway env file naming `fake` as SECRET_KEY, and every real secret
    variable is cleared from its environment - so the run's only watched value is one this test
    generated, and a hit cannot be a real credential.
    """
    env_file = pytester.path / "throwaway.env"
    env_file.write_text(f"SECRET_KEY={fake}\n", encoding="utf-8")
    for variable in (*SECRET_VARIABLES, *URL_VARIABLES):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv(ENV_FILE_VARIABLE, str(env_file))
    monkeypatch.setenv("PYTHONPATH", str(REPO_ROOT))
    pytester.makepyfile(test_subject=source)
    return pytester.runpytest_subprocess(
        "-p", "tests.secret_leak_guard", "-p", "no:cacheprovider", *extra_args
    )


@pytest.mark.parametrize(
    ("label", "source"),
    [
        ("stdout", LEAKY_STDOUT),
        ("a log record", LEAKY_LOG),
        ("the failure report", LEAKY_FAILURE_REPORT),
    ],
)
def test_the_guard_fails_a_run_that_puts_a_secret_in_output(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, label: str, source: str
) -> None:
    """The non-vacuity proof, in all three places a secret actually surfaces.

    `the failure report` is the interesting one: the leak is in the text pytest prints to explain
    the failure, so the guard has to replace that text - losing a real traceback - rather than
    print it. That cost is deliberate and is stated in the guard's own message.
    """
    fake = _throwaway()
    result = _run_guarded(pytester, monkeypatch, source.format(fake=fake), fake)

    assert result.ret != 0, f"a run leaking a secret through {label} must not pass"
    stdout = result.stdout.str()
    assert "SECRET LEAK" in stdout
    assert "SECRET_KEY" in stdout, "the report must name the secret"
    assert fake not in stdout, (
        f"the guard printed the secret value it found in {label} - it must print the NAME only"
    )
    assert fake not in result.stderr.str()


def test_a_run_with_no_secret_in_its_output_passes(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half of non-vacuity: the guard must not fail a clean run.

    A check that fails everything is as useless as one that fails nothing, and it is the one
    people route around.
    """
    fake = _throwaway()
    result = _run_guarded(pytester, monkeypatch, CLEAN, fake)
    result.assert_outcomes(passed=1)
    assert result.ret == 0
    assert "SECRET LEAK" not in result.stdout.str()


def test_a_run_that_merely_mentions_the_secrets_name_passes(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Names are not values. Plenty of tests legitimately print the string "SECRET_KEY"."""
    fake = _throwaway()
    source = 'def test_names_it():\n    print("SECRET_KEY is required")\n'
    result = _run_guarded(pytester, monkeypatch, source, fake)
    result.assert_outcomes(passed=1)


def test_the_header_reports_how_many_values_are_watched(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _throwaway()
    result = _run_guarded(pytester, monkeypatch, CLEAN, fake)
    result.stdout.fnmatch_lines(["*secret-leak guard: watching 1 value(s)*"])


def test_a_guard_watching_nothing_says_so_out_loud(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failure mode of a scanner is silence, so an empty watch list must be visible.

    Pointed at an env file that does not exist, with every secret variable cleared, the guard has
    nothing to look for - and it must say that on the terminal rather than print a clean run it
    never performed.
    """
    for variable in (*SECRET_VARIABLES, *URL_VARIABLES):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv(ENV_FILE_VARIABLE, str(pytester.path / "does-not-exist.env"))
    monkeypatch.setenv("PYTHONPATH", str(REPO_ROOT))
    pytester.makepyfile(test_subject=CLEAN)
    result = pytester.runpytest_subprocess(
        "-p", "tests.secret_leak_guard", "-p", "no:cacheprovider"
    )
    result.stdout.fnmatch_lines(["*secret-leak guard: watching 0 values*"])
    result.stdout.fnmatch_lines(["*it cannot have found anything*"])


def test_capture_being_disabled_is_reported_rather_than_hidden(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under `-s` the captured sections do not exist, so the guard is partly blind.

    It states that on every such run. A tool that reported "no leaks" after looking at nothing
    would be worse than no tool, because the answer would be believed.
    """
    fake = _throwaway()
    result = _run_guarded(pytester, monkeypatch, CLEAN, fake, "-s")
    result.stdout.fnmatch_lines(["*output capture is OFF*"])
