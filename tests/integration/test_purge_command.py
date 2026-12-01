"""The `python -m app.scripts.purge_tokens` management command (Phase 2c-2).

``purge_expired_tokens()`` itself is already covered in ``test_refresh.py``, in both
directions. What is tested here is the **command**: that it reaches the function, that it
reports what it removed, that it exits with a code a scheduler can act on, and that its output
is safe to mail from cron.

That last one is the reason this file exists at all. Cron mails stdout, and a scheduler ships it
to a log aggregator - in both cases to somewhere with weaker access control than the database
the rows came from. A cleanup job that printed a digest, or echoed a connection error
containing the DSN, would be a credential leak on a timer.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import generate_refresh_token
from app.models.token import RefreshToken, RefreshTokenFamily, RevokedAccessToken
from app.models.user import User
from app.scripts.purge_tokens import EXIT_FAILED, EXIT_OK, main

pytestmark = pytest.mark.integration


def add_refresh_token(db: Session, user: User, *, age_days: int) -> tuple[str, str]:
    """Insert a refresh-token row expiring ``age_days`` ago (negative = in the future).

    The family row is created too, and not only because the foreign key demands it: a token
    whose family does not exist is refused by the `fid` check, so a fixture that skipped it
    would be building a session the application could never have produced - and the purge
    assertions would then be made against rows that cannot occur.
    """
    plaintext, digest = generate_refresh_token()
    family = RefreshTokenFamily(user_id=user.id, auth_time=datetime.now(tz=UTC))
    db.add(family)
    db.flush()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=digest,
            family_id=family.id,
            expires_at=datetime.now(tz=UTC) - timedelta(days=age_days),
        )
    )
    db.flush()
    return plaintext, digest


def add_denylist_row(db: Session, *, age_days: int) -> str:
    jti = uuid.uuid4().hex
    db.add(
        RevokedAccessToken(
            jti=jti, expires_at=datetime.now(tz=UTC) - timedelta(days=age_days)
        )
    )
    db.flush()
    return jti


def test_the_command_deletes_only_expired_rows(
    db_session: Session, user: User, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both directions in one test, because either half alone would pass a broken command.

    A purge that deletes nothing passes a "live rows survive" test. A purge that deletes
    everything passes an "expired rows are gone" test. Only asserting both at once says the
    predicate is right.
    """
    _, expired_digest = add_refresh_token(db_session, user, age_days=1)
    _, live_digest = add_refresh_token(db_session, user, age_days=-7)
    expired_jti = add_denylist_row(db_session, age_days=1)
    live_jti = add_denylist_row(db_session, age_days=-1)

    exit_code = main(session_factory=lambda: db_session)
    assert exit_code == EXIT_OK

    surviving_refresh = set(db_session.scalars(select(RefreshToken.token_hash)))
    surviving_jtis = set(db_session.scalars(select(RevokedAccessToken.jti)))

    assert expired_digest not in surviving_refresh
    assert live_digest in surviving_refresh
    assert expired_jti not in surviving_jtis
    assert live_jti in surviving_jtis

    output = capsys.readouterr().out
    assert "purge_tokens: OK" in output
    assert "refresh_tokens_deleted=1" in output
    assert "revoked_access_tokens_deleted=1" in output


def test_the_output_contains_no_token_digest_or_identifier(
    db_session: Session, user: User, capsys: pytest.CaptureFixture[str]
) -> None:
    """Counts only. Not a token, not a digest, not a jti, not a user id.

    The plaintext is checked too even though the command never sees one: the assertion costs
    nothing and it is the one that would catch a future "helpful" change that logged the rows
    it was about to delete.
    """
    plaintext, digest = add_refresh_token(db_session, user, age_days=1)
    jti = add_denylist_row(db_session, age_days=1)
    # Read before the call: main() owns the session it is given and closes it on the way out,
    # which expunges every ORM instance - so touching `user` afterwards raises
    # DetachedInstanceError rather than failing the assertion. That ownership is correct for
    # the production path, where the command really does open and close its own session.
    user_id = str(user.id)

    assert main(session_factory=lambda: db_session) == EXIT_OK

    captured = capsys.readouterr()
    combined = captured.out + captured.err
    for secret in (plaintext, digest, jti, user_id):
        assert secret not in combined


def test_a_failure_exits_nonzero_without_printing_the_exception_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A scheduler can only act on the exit code, so a failure must not exit 0.

    And the message is withheld on purpose: a psycopg connection failure can echo the
    connection string back - host, user, database - and in this project a secret that reaches
    any output is a secret that gets rotated. The exception *type* is enough for an operator to
    tell "database unreachable" from "schema wrong"; the detail belongs in the application log,
    which passes through the redaction filter.
    """

    def exploding_factory() -> Session:
        raise RuntimeError("connection to host=db user=postgres password=hunter2 failed")

    assert main(session_factory=exploding_factory) == EXIT_FAILED

    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "purge_tokens: FAILED (RuntimeError)" in combined
    assert "hunter2" not in combined
    assert "password" not in combined


def test_running_it_twice_is_harmless(
    db_session: Session, user: User, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scheduler will run it on an empty table far more often than on a full one.

    The second run must report zero and succeed, not fail on "nothing to do" - an exit code
    that is nonzero when there was simply no work would page somebody every hour.
    """
    add_refresh_token(db_session, user, age_days=1)

    assert main(session_factory=lambda: db_session) == EXIT_OK
    capsys.readouterr()

    assert main(session_factory=lambda: db_session) == EXIT_OK
    second = capsys.readouterr().out
    assert "refresh_tokens_deleted=0" in second
    assert "revoked_access_tokens_deleted=0" in second
    assert "refresh_token_families_deleted=0" in second
