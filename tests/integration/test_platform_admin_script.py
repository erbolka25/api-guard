"""`python -m app.scripts.platform_admin`, the only thing that sets `is_platform_admin`.

Phase 3c-2, decision **D2**. `writes_committed`, for the reason
`platform_admin_helpers.py` sets out: the column this command writes is not in the
application credential's column grant, so the arrangement has to use the schema owner's engine,
and a second connection cannot see an uncommitted row.

What is tested through which seam, and why the split matters
------------------------------------------------------------
`main()` takes an optional `session_factory` and an optional `prompt`, the same injection shape
`purge_tokens` uses. Most tests here hand in a factory bound to the **owner's** engine, which is
the credential production uses, and assert on the database afterwards. Two tests deliberately do
not:

- `test_the_command_cannot_do_its_job_as_the_application_role` hands in a factory on the
  **runtime** engine, and the command must fail. That is the privilege boundary asserted through
  the command itself rather than through a hand-written `UPDATE`.
- `test_the_real_entry_point_connects_as_the_schema_owner` passes **no** factory at all, so
  `_owner_engine` builds the connection from `MIGRATION_DATABASE_URL` exactly as it does at a
  terminal. Without it, every other test in this file would pass on a command whose production
  code path was broken, because every other test replaces that code path.

Nothing here drives a subprocess. A subprocess would commit against whatever `.env` points at -
the **development** database - which is both a test that leaves debris in the wrong place and one
that cannot assert on what it did without opening a second connection anyway.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.models.audit import AuditEvent, AuditEventType
from app.models.user import User
from app.scripts.platform_admin import EXIT_FAILED, EXIT_OK, main
from tests.integration.platform_admin_helpers import (
    create_committed_user,
    purge_committed_users,
    set_platform_admin,
)

pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# Distinct from every other module's addresses: these rows are really committed, so a shared
# address would couple two files together through the database.
TARGET_EMAIL = "script-target@example.com"
UNKNOWN_EMAIL = "script-nobody@example.com"

MODULE_EMAILS = (TARGET_EMAIL,)

#: A prompt that always answers correctly, for the tests that are not about the confirmation.
#: Takes the address from a closure rather than echoing the question, because a prompt that
#: replied with whatever it was asked would satisfy the confirmation check no matter what the
#: command put in front of it - which is the one thing the confirmation must not do.
def _types(answer: str) -> Callable[[str], str]:
    def prompt(_question: str) -> str:
        return answer

    return prompt


def _refuses(_question: str) -> str:
    raise AssertionError("the command must not prompt when --yes is passed")


@pytest.fixture
def clean_slate(owner_engine: Engine) -> Iterator[None]:
    """Remove this module's user before and after, and prove it was removed.

    As the schema owner, because `DELETE on users` is an operator's privilege the application
    deliberately lacks. The post-condition is asserted rather than assumed, so a regression in
    the cleanup is reported by this module instead of by an unrelated test failing later with a
    duplicate address nobody can trace.
    """
    purge_committed_users(owner_engine, MODULE_EMAILS)
    yield
    remaining = purge_committed_users(owner_engine, MODULE_EMAILS)
    assert remaining == 0, "the platform-admin script tests left a user behind"


@pytest.fixture
def owner_sessions(owner_engine: Engine) -> sessionmaker[Session]:
    """A session factory on the owner's credential - what production's `_owner_engine` builds."""
    return sessionmaker(bind=owner_engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def target(owner_engine: Engine, clean_slate: None) -> uuid.UUID:
    """A committed, active, non-admin account for the command to act on."""
    return create_committed_user(owner_engine, TARGET_EMAIL)


def _flag(owner_engine: Engine, user_id: uuid.UUID) -> bool:
    with Session(owner_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        return user.is_platform_admin


def _events(owner_engine: Engine, user_id: uuid.UUID) -> list[AuditEvent]:
    """Every audit row whose resource is this user, oldest first.

    Keyed on `resource_id` rather than on `actor_user_id`, and that is the point of the design
    rather than a quirk of the query: these events have **no actor**, because an operator at a
    database is not an API caller. A test that looked for them by actor would find nothing.
    """
    with Session(owner_engine) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.resource_id == user_id)
                .order_by(AuditEvent.event_time, AuditEvent.id)
            )
        )


# ============================================================== 1. grant, revoke, and the row


def test_grant_sets_the_flag_and_writes_one_event_with_no_actor(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """The main path, and the audit row is asserted in full.

    **`actor_user_id` is NULL and that is the design**, not missing data. There is no
    authenticated caller - the command runs at a terminal with the schema owner's credential - so
    there is no user id to attribute it to, and inventing one (the target, or the first
    administrator) would put a false attribution in a table that can never be corrected.

    The honest cost is asserted here so it cannot be forgotten: this row says *what* happened and
    not *who did it*. What identifies the operator is outside the database - who holds the owner
    credential, and the shell history of the machine it ran on - and that is recorded in
    `docs/SECURITY_ARCHITECTURE.md` rather than papered over.
    """
    assert _flag(owner_engine, target) is False, "setup: not an administrator yet"

    code = main(
        ["grant", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is True

    rows = _events(owner_engine, target)
    assert [row.event_type for row in rows] == [AuditEventType.PLATFORM_ADMIN_GRANTED]
    row = rows[0]
    assert row.actor_user_id is None, (
        "this event has no API actor by design; a user id here would be a false attribution"
    )
    assert row.resource_type == "user"
    assert row.resource_id == target
    assert row.workspace_id is None
    assert row.event_metadata == {"target_user_id": str(target)}


def test_revoke_clears_the_flag_and_writes_the_opposite_event(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Revocation, and the pair of events read as a history.

    Both rows are asserted together rather than just the second, because the thing the trail has
    to be able to answer is "was this account ever an administrator, and when did that stop?" -
    which a single row cannot say. The two event types are what make the direction readable;
    `PlatformAdminChangedMetadata` is deliberately one schema for both, because the direction is
    already the `event_type` and two identical classes would be two places to add a field to.
    """
    set_platform_admin(owner_engine, target, value=True)

    code = main(
        ["revoke", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is False
    assert [row.event_type for row in _events(owner_engine, target)] == [
        AuditEventType.PLATFORM_ADMIN_REVOKED
    ]


@pytest.mark.parametrize("action", ["grant", "revoke"])
def test_a_no_op_succeeds_and_writes_nothing(
    owner_engine: Engine,
    owner_sessions: sessionmaker[Session],
    target: uuid.UUID,
    action: str,
) -> None:
    """Already in the requested state: exit 0, **no audit row.**

    The same rule 3c-1 applied to a no-op role change. An audit trail that records events which
    did not happen is a trail somebody has to learn to discount, and the cost of that is paid
    every time it is read - by somebody who then cannot tell a real second promotion from a
    repeated command in a provisioning script that runs nightly.

    Exit 0 rather than 1, because the operator asked for a state and got it. A non-zero code here
    would make the command unusable from anything idempotent.
    """
    if action == "grant":
        set_platform_admin(owner_engine, target, value=True)

    code = main(
        [action, "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is (action == "grant")
    assert _events(owner_engine, target) == []


def test_the_email_is_normalised_the_way_registration_normalises_it(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """`  SCRIPT-Target@Example.COM  ` is the same account.

    Not a convenience. Addresses are stored normalised and the `users` table has a CHECK
    enforcing it, so an operator who pasted a capitalised address would otherwise get
    "no account with that email address" for an account that plainly exists - and the obvious
    next move is to go and write the `UPDATE` by hand, which is the one thing this command exists
    to be used instead of. A control people route around is not a control.

    It uses `normalize_email` rather than its own `.strip().lower()`, so there is one definition
    of the canonical form; the test is what stops a second one appearing.
    """
    code = main(
        ["grant", "--email", f"  {TARGET_EMAIL.upper()}  ", "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is True


# ========================================================== 2. the confirmation prompt


def test_the_prompt_must_be_answered_with_the_address(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Retyping the address is what continues; anything else aborts with exit 1.

    A `[y/N]` prompt would guard against a slip of the finger and nothing else. The dangerous
    mistake here is **being certain about the wrong account** - a copied address with a trailing
    character, the wrong one of two colleagues with similar names - and the only confirmation
    that catches it is one that makes the operator look at the account again. The same reasoning
    as `confirm_name` on workspace deletion (3c-1, OWASP API6).

    Exit 1 on abort, not 0: a provisioning script that ignored the code would otherwise treat
    "the operator typed the wrong address" as success.
    """
    for wrong in ("y", "yes", "", "script-targe@example.com", UNKNOWN_EMAIL):
        code = main(
            ["grant", "--email", TARGET_EMAIL],
            session_factory=owner_sessions,
            prompt=_types(wrong),
        )
        assert code == EXIT_FAILED, f"{wrong!r} was accepted as a confirmation"
        assert _flag(owner_engine, target) is False
        assert _events(owner_engine, target) == []


def test_the_prompt_accepts_the_address_in_any_casing(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """The retyped value is normalised before comparison, like the `--email` argument.

    Deliberately **unlike** `confirm_name`, which folds no case: a workspace name is free text
    whose exact form is the thing being confirmed, while an address has a canonical form that the
    database itself enforces. A prompt stricter than the database would refuse a correct answer,
    which is how a confirmation control teaches people to pass `--yes`.
    """
    code = main(
        ["grant", "--email", TARGET_EMAIL],
        session_factory=owner_sessions,
        prompt=_types(f" {TARGET_EMAIL.upper()} "),
    )

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is True


def test_the_prompt_is_skipped_only_with_yes(
    owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Non-vacuity for the two tests above: without `--yes` the prompt really is consulted.

    `_refuses` raises if it is called, so a command that had stopped prompting would fail this
    test loudly rather than silently losing its confirmation. Without this, a regression that
    dropped the prompt entirely would turn every test above green - they all pass a prompt that
    answers correctly.
    """
    with pytest.raises(AssertionError, match="must not prompt"):
        main(
            ["grant", "--email", TARGET_EMAIL],
            session_factory=owner_sessions,
            prompt=_refuses,
        )


# ============================================================== 3. failure paths


def test_an_unknown_address_is_a_clear_error_and_exit_1(
    owner_sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str]
) -> None:
    """A mistyped address must never read as success.

    The whole value of this command is that the person who ran it knows what it did, so
    "no account with that email address" on stderr with exit 1 is the only acceptable answer. A
    0 with no output would leave an operator believing a colleague had been promoted.

    Note what is *not* a concern here, in deliberate contrast with the API's posture (R1, R9,
    D6): this message confirms that an address has no account. The caller is an operator at a
    terminal holding the schema owner's credential, so they can answer that with one `SELECT`
    anyway - withholding it would cost clarity and buy nothing.
    """
    code = main(
        ["grant", "--email", UNKNOWN_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_FAILED
    captured = capsys.readouterr()
    assert "no account with that email address" in captured.err
    assert UNKNOWN_EMAIL in captured.err
    assert captured.out == "", "a failure must not also print a success line"


def test_the_command_cannot_do_its_job_as_the_application_role(
    runtime_engine: Engine, owner_engine: Engine, target: uuid.UUID,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """**The privilege boundary, asserted through the command itself.**

    Handed a session on the credential every API request runs under, the command fails - because
    since migration 0012 that role holds column-level `UPDATE` on `users` that does not include
    `is_platform_admin`. This is the same fact
    `test_database_privileges.py::test_the_runtime_role_cannot_update[is_platform_admin]`
    asserts with a raw statement, and it is worth asserting twice: that test proves the grant is
    narrow, and this one proves the *command* is the thing the narrow grant forces you to use.

    It is also the test that would notice if somebody "fixed" a deployment problem by pointing
    `_owner_engine` at `DATABASE_URL`. The command would keep working on a database where the app
    role had been widened, and the control would be gone with no test failing - except this one.

    The error output is asserted to be a bare exception **type**, with no SQL, no connection
    string and no `@`: a psycopg error can echo the URL it was built from, and in this project a
    secret that reaches any output is a secret that gets rotated.
    """
    app_sessions = sessionmaker(bind=runtime_engine, autoflush=False, expire_on_commit=False)

    code = main(
        ["grant", "--email", TARGET_EMAIL, "--yes"],
        session_factory=app_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_FAILED
    assert _flag(owner_engine, target) is False, "the flag must not have moved"
    captured = capsys.readouterr()
    assert "FAILED (ProgrammingError)" in captured.err
    assert "permission denied" not in captured.err, (
        "the driver's message must not be printed - only the exception type"
    )
    assert "@" not in captured.err, "the output must not be able to carry a connection URL"


# =================================================== 4. the production entry point, unmocked


def test_the_real_entry_point_connects_as_the_schema_owner(
    owner_database_url: SecretStr, target: uuid.UUID, owner_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`main()` with **no injected factory**, so `_owner_engine` really builds the connection.

    Every other test in this file replaces the one piece of production code that chooses a
    credential, which means every other test would pass on a command that could not connect at
    all. This one exercises it: `MIGRATION_DATABASE_URL` is pointed at the **test** database's
    owner URL and `get_settings`' cache is cleared, then the command is run exactly as a terminal
    would run it.

    The variable is set rather than the function patched, because the thing under test is that
    the command reads *that variable*. Patching `_owner_engine` would test the test.

    `get_settings` is `lru_cache`d, so the cache has to be cleared on the way in **and** on the
    way out - otherwise every later test in the session would see a `Settings` whose
    `MIGRATION_DATABASE_URL` points at the test database, which is the kind of leak that makes an
    unrelated module fail an hour later for no visible reason.
    """
    from app.core.config import get_settings

    monkeypatch.setenv(
        "MIGRATION_DATABASE_URL", owner_database_url.get_secret_value()
    )
    get_settings.cache_clear()
    try:
        code = main(["grant", "--email", TARGET_EMAIL, "--yes"], prompt=_refuses)
    finally:
        get_settings.cache_clear()

    assert code == EXIT_OK
    assert _flag(owner_engine, target) is True
    assert [row.event_type for row in _events(owner_engine, target)] == [
        AuditEventType.PLATFORM_ADMIN_GRANTED
    ]


def test_a_missing_migration_url_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No `MIGRATION_DATABASE_URL`: the command refuses, naming the variable, with exit 1.

    The alternative - falling back to `DATABASE_URL` because it is the one that is always set -
    is the exact shape of the misconfiguration `app/db/privileges.py` exists to catch, and here
    it would silently move the promotion to a credential that may not perform it. Refusing by
    name is the loud version.

    The settings object is substituted rather than the environment emptied, because `Settings`
    reads `.env` as well as the environment: a test that only unset the variable would still find
    it in the file, and one that disabled the file would leave `Settings` unable to build at all
    (its first run did exactly that, and failed on a missing `DATABASE_URL`). `make_settings()`
    supplies a valid configuration, and `migration_database_url=None` is passed **explicitly** -
    which is the second thing this test got wrong, and the more interesting one.

    **It passed locally and failed in CI**, because `make_settings()` builds `Settings` with
    `_env_file=None`, and that disables the **file** and not the **environment**. Here the
    variable lives in `.env`, so it was absent and the test measured what it claimed to; in CI it
    is an exported environment variable, so pydantic-settings picked it up, the engine built, and
    the command got far enough to report "no account with that email address". The test was
    asserting a *state of the machine it ran on*. An init keyword beats both sources, so passing
    `None` explicitly states the condition under test instead of hoping for it - and a test about
    a missing variable should say which variable is missing in its own code.

    **This test found a real bug.** `_owner_engine` was called outside `main()`'s `try`, so this
    raised `InsecureConfigurationError` as a traceback instead of returning 1 - contradicting the
    module's own rule that a management command reports and does not raise, and producing the one
    kind of output most likely to carry a connection string. The call is inside the `try` now.
    """
    from tests.conftest import make_settings

    settings = make_settings(migration_database_url=None)
    assert settings.migration_database_url is None, (
        "setup: this test is about a MISSING migration URL, and an inherited one would make it "
        "measure the machine it runs on instead"
    )
    monkeypatch.setattr("app.scripts.platform_admin.get_settings", lambda: settings)

    code = main(["grant", "--email", TARGET_EMAIL, "--yes"], prompt=_refuses)

    assert code == EXIT_FAILED
    captured = capsys.readouterr()
    assert "FAILED (InsecureConfigurationError)" in captured.err
    # The type only. The exception's own message names the variable and is deliberately not
    # printed, because an exception from this layer can carry a URL.
    assert "MIGRATION_DATABASE_URL" not in captured.err
    assert "@" not in captured.err


# =========================================================== 5. nothing secret is printed


def test_the_output_carries_no_secret_and_no_connection_string(
    owner_sessions: sessionmaker[Session],
    target: uuid.UUID,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """What this command prints ends up in shell scrollback and in CI logs.

    So the success line is checked against the things that must never be in it. The user id *is*
    printed, deliberately - it is the handle that stays valid and the one in the audit row - and
    the email is printed because a confirmation that would not show the account being changed is
    not a confirmation. Everything else is excluded:

    - no password and no hash (`$argon2id$`), which would be a credential in a log file;
    - no `@` other than the address itself, because an `@` is how a connection URL looks;
    - no `postgresql`, no `://`, no role name - the pieces of a connection string;
    - nothing from the environment that happens to be a secret.

    Asserted on **both** streams and for both actions, because a careless `print(settings)` or an
    exception message would land on either.
    """
    from app.core.config import get_settings

    secrets_that_must_not_appear = [
        get_settings().migration_database_url.get_secret_value(),  # type: ignore[union-attr]
        get_settings().database_url.get_secret_value(),
        get_settings().secret_key.get_secret_value(),  # type: ignore[union-attr]
    ]

    main(
        ["grant", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )
    main(
        ["revoke", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )
    captured = capsys.readouterr()
    output = captured.out + captured.err

    assert str(target) in captured.out, "the success line must name the account it changed"
    for secret in secrets_that_must_not_appear:
        assert secret not in output
    for fragment in ("postgresql", "://", "apiguard_owner", "apiguard_app", "$argon2id$"):
        assert fragment not in output, f"{fragment!r} must not appear in this command's output"
    # The only `@` is the address the operator typed.
    assert output.count("@") == output.count(TARGET_EMAIL)
