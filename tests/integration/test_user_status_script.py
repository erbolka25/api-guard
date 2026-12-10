"""`python -m app.scripts.user_status`, the only thing that writes `users.is_active`.

Phase 4b, decision **D13**. `writes_committed`, for the reason the platform-admin script module
gives and which migration 0013 made true of this column too: **the application's credential
cannot write `is_active`**, so the arrangement has to use the schema owner's engine, and a second
connection cannot see an uncommitted row.

What is tested through which seam, and why the split matters
------------------------------------------------------------
`main()` takes an optional `session_factory` and an optional `prompt`, the same injection shape
`platform_admin.py` and `purge_tokens` use. Most tests here hand in a factory bound to the
**owner's** engine - the credential production uses - and assert on the database afterwards.
Three deliberately do not:

- `test_the_command_cannot_do_its_job_as_the_application_role` hands in a factory on the
  **runtime** engine, and the command must fail. That is the privilege boundary asserted through
  the command itself rather than through a hand-written `UPDATE`.
- `test_the_real_entry_point_connects_as_the_schema_owner` passes **no** factory at all, so
  `_owner_engine` builds the connection from `MIGRATION_DATABASE_URL` exactly as it does at a
  terminal. Without it, every other test here would pass on a command whose production code path
  was broken, because every other test replaces that code path.
- `test_a_missing_migration_url_is_refused_by_name` substitutes the settings object, for the
  reason the platform-admin module records at length: `make_settings()` disables the `.env`
  **file** and not the **environment**, so a test that merely unset the variable would measure
  the machine it ran on - green locally, green-for-the-wrong-reason in CI.

Nothing here drives a subprocess. A subprocess would commit against whatever `.env` points at -
the **development** database - which is both a test that leaves debris in the wrong place and one
that cannot assert on what it did without opening a second connection anyway.

The one thing this module tests that the platform-admin module has no equivalent for
--------------------------------------------------------------------------------------
Deactivation does two things in one transaction: it flips the flag **and** revokes every live
refresh-token family. The flag alone already refuses every request, so the revocation is not what
makes deactivation take effect - it is what makes **reactivation** safe. If the families survived,
switching an account back on would silently restore every session that existed when it was
switched off, including the attacker's in the case deactivation usually responds to. That is
`test_reactivation_does_not_bring_the_old_sessions_back`, and it is the test this module exists
for.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.models.audit import AuditEvent, AuditEventType
from app.models.token import RefreshToken, RefreshTokenFamily
from app.models.user import User
from app.scripts.user_status import EXIT_FAILED, EXIT_OK, main
from tests.integration.auth_helpers import ME_PATH, auth, login, login_pair, refresh
from tests.integration.committed_helpers import (
    count_committed_users,
    create_committed_user,
    deactivate_committed_user,
    purge_committed_users,
)

pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# Distinct from every other module's addresses: these rows are really committed, so a shared
# address would couple two files together through the database.
TARGET_EMAIL = "status-target@example.com"
UNKNOWN_EMAIL = "status-nobody@example.com"

MODULE_EMAILS = (TARGET_EMAIL,)


#: A prompt that always answers with a fixed string. Takes the answer from a closure rather than
#: echoing the question, because a prompt that replied with whatever it was asked would satisfy
#: the confirmation no matter what the command put in front of it - which is the one thing the
#: confirmation must not do.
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
    deliberately lacks. The post-condition is asserted rather than assumed, so a regression in the
    cleanup is reported by this module instead of by an unrelated test failing later with a
    duplicate address nobody can trace.

    Deleting the user cascades to `refresh_token_families` and `refresh_tokens`, so the token rows
    these tests create go with it. The `audit_events` rows do not and cannot - the table is
    append-only even for the owner - so they are anonymised by `ON DELETE SET NULL` and stay. That
    is documented in `committed_helpers.py` and is the control working as designed.
    """
    purge_committed_users(owner_engine, MODULE_EMAILS)
    yield
    purge_committed_users(owner_engine, MODULE_EMAILS)
    assert count_committed_users(owner_engine, MODULE_EMAILS) == 0, (
        "the user_status script tests left a user behind"
    )


@pytest.fixture
def owner_sessions(owner_engine: Engine) -> sessionmaker[Session]:
    """A session factory on the owner's credential - what production's `_owner_engine` builds."""
    return sessionmaker(bind=owner_engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def target(owner_engine: Engine, clean_slate: None) -> uuid.UUID:
    """A committed, active account for the command to act on."""
    return create_committed_user(owner_engine, TARGET_EMAIL)


def _active(owner_engine: Engine, user_id: uuid.UUID) -> bool:
    with Session(owner_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        return user.is_active


#: The only two event types this command writes. The query below filters on them.
STATUS_EVENT_TYPES = (AuditEventType.USER_DEACTIVATED, AuditEventType.USER_REACTIVATED)


def _events(owner_engine: Engine, user_id: uuid.UUID) -> list[AuditEvent]:
    """This command's audit rows for one user, oldest first.

    Keyed on `resource_id` rather than on `actor_user_id`, and that is the design rather than a
    quirk of the query: these events have **no actor**, because an operator at a database is not
    an API caller. A test that looked for them by actor would find nothing.

    **Filtered by event type, which the platform-admin module's equivalent does not need to be.**
    Found by a failing test rather than by reasoning: `login_succeeded` also carries
    `resource_id = <the user>`, so in the tests here that log in first - and those are the ones
    about the sessions, which are this command's whole point - an unfiltered query returns the
    login row first and `rows[0].event_metadata["revoked_session_count"]` is a `KeyError`. The
    platform-admin tests never log in, so the same helper there is correct by accident.

    Filtering is the right fix rather than ordering differently or taking the last row: what each
    assertion means is "this command wrote exactly these events", and a query that also returns
    rows written by something else cannot express that.
    """
    with Session(owner_engine) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.resource_id == user_id,
                    AuditEvent.event_type.in_(STATUS_EVENT_TYPES),
                )
                .order_by(AuditEvent.event_time, AuditEvent.id)
            )
        )


def _live_token_counts(owner_engine: Engine, user_id: uuid.UUID) -> tuple[int, int]:
    """(live families, live tokens) for this user. Read as the owner: this is arrangement."""
    with Session(owner_engine) as session:
        families = session.scalar(
            select(func.count())
            .select_from(RefreshTokenFamily)
            .where(
                RefreshTokenFamily.user_id == user_id,
                RefreshTokenFamily.revoked_at.is_(None),
            )
        )
        tokens = session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        )
    return families or 0, tokens or 0


# ============================================ 1. deactivate, reactivate, and the audit row


def test_deactivate_switches_the_account_off_and_writes_one_event_with_no_actor(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """The main path, and the audit row is asserted in full.

    **`actor_user_id` is NULL and that is the design**, not missing data. There is no
    authenticated caller - the command runs at a terminal with the schema owner's credential - so
    there is no user id to attribute it to, and inventing one would put a false attribution in a
    table that can never be corrected.

    The honest cost is asserted here so it cannot be forgotten: this row says *what* happened and
    not *who did it*. What identifies the operator is outside the database - who holds the owner
    credential, and the shell history of the machine it ran on - recorded in
    `docs/SECURITY_ARCHITECTURE.md` rather than papered over.

    `revoked_session_count` is 0 here because the account had never logged in. The interesting
    value is asserted in `test_deactivation_revokes_every_live_session` below; what matters here
    is that the field is **present** and typed, because `UserStatusChangedMetadata` is shared with
    the reactivation event and a schema whose fields appear conditionally is one every reader has
    to branch on.
    """
    assert _active(owner_engine, target) is True, "setup: the account starts active"

    code = main(
        ["deactivate", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _active(owner_engine, target) is False

    rows = _events(owner_engine, target)
    assert [row.event_type for row in rows] == [AuditEventType.USER_DEACTIVATED]
    row = rows[0]
    assert row.actor_user_id is None, (
        "this event has no API actor by design; a user id here would be a false attribution"
    )
    assert row.resource_type == "user"
    assert row.resource_id == target
    assert row.workspace_id is None
    assert row.event_metadata == {
        "target_user_id": str(target),
        "revoked_session_count": 0,
    }


def test_reactivate_switches_it_back_on_and_writes_the_opposite_event(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Reactivation, and the pair of events read as a history.

    The second row is asserted alongside the first rather than alone, because the question the
    trail has to answer is "is this account switched off, and when did that change?" - which one
    row cannot say. The two event types are what make the direction readable;
    `UserStatusChangedMetadata` is deliberately one schema for both, because the direction is
    already the `event_type`.

    `revoked_session_count` is **0 on the reactivation and present**, which is a claim rather
    than a formality: reactivating must not revive the sessions the deactivation ended, so the
    zero is the trail stating that nothing was revived. An absent field would say nothing at all.
    """
    deactivate_committed_user(owner_engine, target)

    code = main(
        ["reactivate", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _active(owner_engine, target) is True
    rows = _events(owner_engine, target)
    assert [row.event_type for row in rows] == [AuditEventType.USER_REACTIVATED]
    assert rows[0].event_metadata == {
        "target_user_id": str(target),
        "revoked_session_count": 0,
    }


@pytest.mark.parametrize("action", ["deactivate", "reactivate"])
def test_a_no_op_succeeds_and_writes_nothing(
    owner_engine: Engine,
    owner_sessions: sessionmaker[Session],
    target: uuid.UUID,
    action: str,
) -> None:
    """Already in the requested state: exit 0, **no audit row.**

    The same rule 3c-1 applied to a no-op role change. An audit trail that records events which
    did not happen is a trail somebody has to learn to discount, and the cost of that is paid
    every time it is read - by somebody who then cannot tell a real second deactivation from a
    provisioning script that runs the command nightly.

    Exit 0 rather than 1, because the operator asked for a state and got it. A non-zero code here
    would make the command unusable from anything idempotent.
    """
    if action == "deactivate":
        deactivate_committed_user(owner_engine, target)

    code = main(
        [action, "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _active(owner_engine, target) is (action == "reactivate")
    assert _events(owner_engine, target) == []


def test_the_email_is_normalised_the_way_registration_normalises_it(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """`  STATUS-Target@Example.COM  ` is the same account.

    Not a convenience. Addresses are stored normalised and the `users` table has a CHECK enforcing
    it, so an operator who pasted a capitalised address would otherwise get "no account with that
    email address" for an account that plainly exists - and the obvious next move is to write the
    `UPDATE` by hand, which is the one thing this command exists to be used instead of. A control
    people route around is not a control.
    """
    code = main(
        ["deactivate", "--email", f"  {TARGET_EMAIL.upper()}  ", "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _active(owner_engine, target) is False


# ====================================================== 2. the sessions, which is the point


def test_deactivation_revokes_every_live_session(
    owner_engine: Engine,
    owner_sessions: sessionmaker[Session],
    live_client: Callable[[], TestClient],
    target: uuid.UUID,
) -> None:
    """Three real sessions, one command, and the count in the audit row is the real one.

    Three logins rather than one, because the bug this guards against is a command that revoked
    *the* session - the one it happened to find - and left the rest. One session would not tell
    them apart. They are made through the real login route so the rows are the ones production
    creates, not ones a test assembled.

    The count asserted in the metadata is the **token** count, like `revoke_family`'s, and it is
    3 rather than 6: each login writes one family row and one token row, and the number an
    investigation asks of a revocation is how many live credentials were killed. The field is
    named `revoked_session_count` and not anything containing "token" because the log redaction
    filter would replace the value with `[REDACTED]` - the over-matching is correct for a filter,
    so the field is named to live with it.
    """
    client = live_client()
    for _ in range(3):
        assert login(client, TARGET_EMAIL).status_code == 200
    assert _live_token_counts(owner_engine, target) == (3, 3), "setup: three live sessions"

    code = main(
        ["deactivate", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_OK
    assert _live_token_counts(owner_engine, target) == (0, 0)
    rows = _events(owner_engine, target)
    assert rows[0].event_metadata["revoked_session_count"] == 3


def test_reactivation_does_not_bring_the_old_sessions_back(
    owner_engine: Engine,
    owner_sessions: sessionmaker[Session],
    live_client: Callable[[], TestClient],
    target: uuid.UUID,
) -> None:
    """**The test this module exists for.** Reactivation restores the login, not the sessions.

    `is_active = false` alone already refuses every request, so revoking the families during
    deactivation is not what makes deactivation take effect. It is what makes reactivation safe.
    Suppose the families stayed live: switching the account back on - which is what an operator
    does after a password reset - would silently restore **every session that existed at the
    moment of deactivation**, including the attacker's, in the case deactivation usually responds
    to. The containment would be undone by the recovery step, and nothing would say so.

    So the old access token and the old refresh token are both held across the whole cycle and
    tried again at the end. Both must still be refused, and a fresh login must work - the second
    half being what stops this test passing in a world where reactivation simply did not work.
    """
    client = live_client()
    tokens = login_pair(client, TARGET_EMAIL)
    assert client.get(ME_PATH, headers=auth(tokens["access_token"])).status_code == 200

    assert (
        main(
            ["deactivate", "--email", TARGET_EMAIL, "--yes"],
            session_factory=owner_sessions,
            prompt=_refuses,
        )
        == EXIT_OK
    )
    assert client.get(ME_PATH, headers=auth(tokens["access_token"])).status_code == 401

    assert (
        main(
            ["reactivate", "--email", TARGET_EMAIL, "--yes"],
            session_factory=owner_sessions,
            prompt=_refuses,
        )
        == EXIT_OK
    )

    # The account works again...
    assert login(client, TARGET_EMAIL).status_code == 200
    # ...and the credentials that existed before the deactivation do not.
    fresh = live_client()
    assert fresh.get(ME_PATH, headers=auth(tokens["access_token"])).status_code == 401, (
        "the pre-deactivation access token came back to life - reactivation must not restore "
        "the sessions deactivation ended"
    )
    assert refresh(fresh, tokens["refresh_token"]).status_code == 401, (
        "the pre-deactivation refresh token came back to life"
    )


def test_the_flag_and_the_revocation_and_the_event_are_one_transaction(
    owner_engine: Engine,
    live_client: Callable[[], TestClient],
    target: uuid.UUID,
) -> None:
    """All three, or none. Asserted by making the audit insert fail.

    This matters more here than for most audited actions, because the three parts fail in
    different directions:
      - the flag without the revocation leaves an account whose reactivation silently restores the
        attacker's session, which is the bug the test above guards against;
      - the revocation without the flag logs everybody out of an account that can log straight
        back in;
      - either without the event is a security-relevant act with no record of it.

    The failure is induced by making `record_event` raise, which happens *after* the flag and the
    revocation have been written to the session and *before* the `commit()` - so if the three were
    not one transaction, the flag and the revocation would be committed and the event lost.
    `main()` catches the exception and reports it; the database must be untouched.

    The patch is on the name `app.scripts.user_status.record_event`, which is the one the command
    actually calls, rather than on `audit_service.record_event` - patching the definition would
    leave the command's own imported reference pointing at the original and the test would pass
    for no reason.
    """
    client = live_client()
    assert login(client, TARGET_EMAIL).status_code == 200
    assert _live_token_counts(owner_engine, target) == (1, 1)

    import app.scripts.user_status as module

    sessions = sessionmaker(bind=owner_engine, autoflush=False, expire_on_commit=False)
    original = module.record_event

    def exploding_record_event(*args: object, **kwargs: object) -> object:
        raise RuntimeError("the audit insert failed")

    module.record_event = exploding_record_event  # type: ignore[assignment]
    try:
        code = main(
            ["deactivate", "--email", TARGET_EMAIL, "--yes"],
            session_factory=sessions,
            prompt=_refuses,
        )
    finally:
        module.record_event = original  # type: ignore[assignment]

    assert code == EXIT_FAILED
    assert _active(owner_engine, target) is True, "the flag was committed without its event"
    assert _live_token_counts(owner_engine, target) == (1, 1), (
        "the revocation was committed without its event"
    )
    assert _events(owner_engine, target) == []


# ========================================================== 3. the confirmation prompt


def test_the_prompt_must_be_answered_with_the_address(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Retyping the address is what continues; anything else aborts with exit 1.

    A `[y/N]` prompt would guard against a slip of the finger and nothing else. The dangerous
    mistake here is **being certain about the wrong account**, and it matters more than for a
    promotion because this action is visible to its subject immediately: the wrong person is
    logged out of every device mid-sentence and cannot log back in. A promotion applied to the
    wrong account is quietly wrong until somebody notices; this one is an outage for a colleague.

    Exit 1 on abort, not 0: a script that ignored the code would otherwise treat "the operator
    typed the wrong address" as success.
    """
    for wrong in ("y", "yes", "", "status-targe@example.com", UNKNOWN_EMAIL):
        code = main(
            ["deactivate", "--email", TARGET_EMAIL],
            session_factory=owner_sessions,
            prompt=_types(wrong),
        )
        assert code == EXIT_FAILED, f"{wrong!r} was accepted as a confirmation"
        assert _active(owner_engine, target) is True
        assert _events(owner_engine, target) == []


def test_the_prompt_accepts_the_address_in_any_casing(
    owner_engine: Engine, owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """The retyped value is normalised before comparison, like the `--email` argument.

    Deliberately **unlike** `confirm_name` on workspace deletion, which folds no case: a
    workspace name is free text whose exact form is the thing being confirmed, while an address
    has a canonical form the database itself enforces. A prompt stricter than the database would
    refuse a correct answer, which is how a confirmation control teaches people to pass `--yes`.
    """
    code = main(
        ["deactivate", "--email", TARGET_EMAIL],
        session_factory=owner_sessions,
        prompt=_types(f" {TARGET_EMAIL.upper()} "),
    )

    assert code == EXIT_OK
    assert _active(owner_engine, target) is False


def test_the_prompt_is_skipped_only_with_yes(
    owner_sessions: sessionmaker[Session], target: uuid.UUID
) -> None:
    """Non-vacuity for the two tests above: without `--yes` the prompt really is consulted.

    `_refuses` raises if it is called, so a command that had stopped prompting would fail this
    test loudly rather than silently losing its confirmation. Without it, a regression that
    dropped the prompt entirely would turn every test above green - they all pass a prompt that
    answers correctly.
    """
    with pytest.raises(AssertionError, match="must not prompt"):
        main(
            ["deactivate", "--email", TARGET_EMAIL],
            session_factory=owner_sessions,
            prompt=_refuses,
        )


def test_the_prompt_says_what_the_action_will_do(
    owner_sessions: sessionmaker[Session],
    target: uuid.UUID,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A confirmation that does not say what it confirms is a keystroke, not a decision.

    The two actions print **different** warnings, and the difference is the one an operator needs:
    deactivation ends every session on every device and reactivation does not bring them back.
    Asserted because that sentence is the only place the asymmetry is communicated to the person
    performing it.
    """
    main(
        ["deactivate", "--email", TARGET_EMAIL],
        session_factory=owner_sessions,
        prompt=_types("wrong"),
    )
    deactivating = capsys.readouterr().out

    main(
        ["reactivate", "--email", TARGET_EMAIL],
        session_factory=owner_sessions,
        prompt=_types("wrong"),
    )
    reactivating = capsys.readouterr().out

    assert TARGET_EMAIL in deactivating and TARGET_EMAIL in reactivating
    assert "EVERY session" in deactivating
    assert "does NOT restore the sessions" in reactivating


# ============================================================== 4. failure paths


def test_an_unknown_address_is_a_clear_error_and_exit_1(
    owner_sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str]
) -> None:
    """A mistyped address must never read as success.

    The whole value of this command is that the person who ran it knows what it did, and here
    that is sharper than for a promotion: believing a compromised account has been switched off
    when it has not is the worst possible outcome of running this command.

    Note what is *not* a concern, in deliberate contrast with the API's posture (R1, R9, D6):
    this message confirms that an address has no account. The caller is an operator at a terminal
    holding the schema owner's credential, so they can answer that with one `SELECT` anyway -
    withholding it would cost clarity and buy nothing.
    """
    code = main(
        ["deactivate", "--email", UNKNOWN_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_FAILED
    captured = capsys.readouterr()
    assert "no account with that email address" in captured.err
    assert UNKNOWN_EMAIL in captured.err
    assert captured.out == "", "a failure must not also print a success line"


def test_the_command_cannot_do_its_job_as_the_application_role(
    runtime_engine: Engine,
    owner_engine: Engine,
    target: uuid.UUID,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """**The privilege boundary, asserted through the command itself.**

    Handed a session on the credential every API request runs under, the command fails - because
    since migration 0013 that role holds column-level `UPDATE` on `users` that does not include
    `is_active`. This is the same fact
    `test_database_privileges.py::test_the_runtime_role_cannot_update[is_active]` asserts with a
    raw statement, and it is worth asserting twice: that test proves the grant is narrow, and this
    one proves the *command* is the thing the narrow grant forces you to use.

    It is also the test that would notice if somebody "fixed" a deployment problem by pointing
    `_owner_engine` at `DATABASE_URL`. The command would keep working on a database where the app
    role had been widened, and the control would be gone with no test failing - except this one.

    The error output is asserted to be a bare exception **type**, with no SQL, no connection
    string and no `@`: a psycopg error can echo the URL it was built from, and in this project a
    secret that reaches any output is a secret that gets rotated.
    """
    app_sessions = sessionmaker(bind=runtime_engine, autoflush=False, expire_on_commit=False)

    code = main(
        ["deactivate", "--email", TARGET_EMAIL, "--yes"],
        session_factory=app_sessions,
        prompt=_refuses,
    )

    assert code == EXIT_FAILED
    assert _active(owner_engine, target) is True, "the flag must not have moved"
    captured = capsys.readouterr()
    assert "FAILED (ProgrammingError)" in captured.err
    assert "permission denied" not in captured.err, (
        "the driver's message must not be printed - only the exception type"
    )
    assert "@" not in captured.err, "the output must not be able to carry a connection URL"


@pytest.mark.parametrize("argv", [["grant"], ["off"], ["disable"], []])
def test_an_action_the_command_does_not_have_is_refused_by_argparse(argv: list[str]) -> None:
    """A positional choice, so there is no default and the two actions cannot both be passed.

    `SystemExit(2)` from argparse rather than a silent default. A command that defaulted to one
    of the two would be a command where forgetting the verb does something, and the something
    would be whichever was the default.
    """
    with pytest.raises(SystemExit) as raised:
        main([*argv, "--email", TARGET_EMAIL, "--yes"])
    assert raised.value.code == 2


def test_the_real_entry_point_connects_as_the_schema_owner(
    owner_database_url: SecretStr,
    target: uuid.UUID,
    owner_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`main()` with **no injected factory**, so `_owner_engine` really builds the connection.

    Every other test in this file replaces the one piece of production code that chooses a
    credential, which means every other test would pass on a command that could not connect at
    all. This one exercises it: `MIGRATION_DATABASE_URL` is pointed at the **test** database's
    owner URL and `get_settings`' cache is cleared, then the command is run exactly as a terminal
    would run it.

    The variable is set rather than the function patched, because the thing under test is that the
    command reads *that variable*. Patching `_owner_engine` would test the test.

    `get_settings` is `lru_cache`d, so the cache has to be cleared on the way in **and** on the
    way out - otherwise every later test in the session would see a `Settings` whose
    `MIGRATION_DATABASE_URL` points at the test database, which is the kind of leak that makes an
    unrelated module fail an hour later for no visible reason.
    """
    from app.core.config import get_settings

    monkeypatch.setenv("MIGRATION_DATABASE_URL", owner_database_url.get_secret_value())
    get_settings.cache_clear()
    try:
        code = main(["deactivate", "--email", TARGET_EMAIL, "--yes"], prompt=_refuses)
    finally:
        get_settings.cache_clear()

    assert code == EXIT_OK
    assert _active(owner_engine, target) is False
    assert [row.event_type for row in _events(owner_engine, target)] == [
        AuditEventType.USER_DEACTIVATED
    ]


def test_a_missing_migration_url_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No `MIGRATION_DATABASE_URL`: the command refuses, naming the variable, with exit 1.

    The alternative - falling back to `DATABASE_URL` because it is the one that is always set -
    would silently move the write to a credential that may not perform it, and the operator would
    see `permission denied` for a command that is supposed to work.

    The settings object is substituted rather than the environment emptied, for the reason the
    platform-admin module records at length: `make_settings()` builds `Settings` with
    `_env_file=None`, which disables the **file** and not the **environment**, so a test that
    merely unset the variable would be asserting a state of the machine it ran on - absent locally
    (where the value lives in `.env`) and present in CI (where it is exported). An init keyword
    beats both sources.
    """
    from tests.conftest import make_settings

    settings = make_settings(migration_database_url=None)
    assert settings.migration_database_url is None, (
        "setup: this test is about a MISSING migration URL, and an inherited one would make it "
        "measure the machine it runs on instead"
    )
    monkeypatch.setattr("app.scripts.user_status.get_settings", lambda: settings)

    code = main(["deactivate", "--email", TARGET_EMAIL, "--yes"], prompt=_refuses)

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
    owner_engine: Engine,
    live_client: Callable[[], TestClient],
    target: uuid.UUID,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """What this command prints ends up in shell scrollback and possibly in a CI log.

    Both of those have weaker access control than the database, so the output is a verb, an
    outcome, a user id and a count - and never a connection string, a password or a hash. The
    email address is the one deliberate exception: the operator typed it, it is already on their
    screen and in their shell history, and a confirmation that would not show the account is not
    a confirmation.

    A real session is created first so that a refresh token exists to be leaked; the assertion
    that its plaintext is absent would be vacuous otherwise.
    """
    client = live_client()
    tokens = login_pair(client, TARGET_EMAIL)

    code = main(
        ["deactivate", "--email", TARGET_EMAIL, "--yes"],
        session_factory=owner_sessions,
        prompt=_refuses,
    )
    assert code == EXIT_OK

    with Session(owner_engine) as session:
        user = session.get(User, target)
        assert user is not None
        password_hash = user.password_hash

    output = capsys.readouterr()
    combined = output.out + output.err
    assert str(target) in combined, "setup: the user id is what the success line reports"
    for secret in (
        tokens["refresh_token"],
        tokens["access_token"],
        password_hash,
        "postgresql",
        "@127.0.0.1",
        "apiguard_owner",
    ):
        assert secret not in combined, f"the command's output leaked {secret[:24]!r}"
