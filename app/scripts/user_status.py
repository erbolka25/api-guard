"""Switch an account off or back on. An **operator** command, not an API action.

    .venv\\Scripts\\python.exe -m app.scripts.user_status deactivate --email someone@example.com
    .venv\\Scripts\\python.exe -m app.scripts.user_status reactivate --email someone@example.com

Phase 4b, decision **D13**, and the second half of migration 0013: ``users.is_active`` is no
longer writable by the application's own database credential, and this file is the only thing
that writes it.

Why there is no endpoint for this
---------------------------------
The same argument `platform_admin.py` makes about ``is_platform_admin``, applied to the other
column that decides whether an account may act at all. ``is_active`` is read by
`get_active_user` on **every** authenticated request, so it is the switch that ends somebody's
access now rather than at token expiry. An endpoint that set it would mean the column is settable
over HTTP by definition, and its protection would become "the endpoint has a good authorization
check" - a single layer, in the one place a compromised process can reach.

Why this connects with the OWNER credential
-------------------------------------------
``MIGRATION_DATABASE_URL`` (``apiguard_owner``), not ``DATABASE_URL`` (``apiguard_app``). Since
migration 0013 that is not a convention but the only way the command *can* work: the application's
credential holds column-level ``UPDATE`` on ``users`` covering ``password_hash`` and ``updated_at``
and nothing else, so ``UPDATE users SET is_active = ...`` is ``permission denied`` for the role
every request runs under, whatever code path reaches it.

Stated as the property it buys: **a compromised application process can neither switch an account
off nor switch one back on.** Both directions matter, and the second is the one that is easy to
miss:

- it cannot **deactivate** every account in the database with one statement, which would be a
  denial of service needing no volume at all;
- it cannot **reactivate** an account an operator switched off, which is the containment step for
  a compromised or abusive account. A credential that can undo containment means the containment
  is only as strong as the web process - which is the thing that was compromised.

What deactivation does, and why revoking the sessions is not redundant
----------------------------------------------------------------------
``is_active = false`` **already** refuses every request: the flag is read from the database on
every one, so the account's next request fails even with a perfectly valid, unexpired token. So
why also revoke every refresh-token family?

The full argument is in :func:`app.services.token_service.revoke_all_sessions`. The short version
is that the second reason there is not a defence-in-depth nicety but a correctness bug avoided:
**if the families stayed live, reactivating the account would silently restore every session that
existed when it was switched off** - including the attacker's, in the case deactivation usually
responds to. An operator switching an account back on after a password reset would be undoing
their own containment without being told. Revoking here is what makes reactivation mean "this
person may log in again" rather than "everything that was running before resumes".

Access tokens are covered by the same act: each one carries its family's ``fid``, and a token
whose family is revoked is refused. So this does not need to touch the ``jti`` deny-list.

Reactivation deliberately revokes nothing. There is nothing live to revoke - the deactivation
ended it - and the audit event says so with ``revoked_session_count: 0``, which is a claim worth
recording rather than a field worth omitting: it is the trail stating that nothing was revived.

The cost, named: this event's actor cannot be a user id
-------------------------------------------------------
There is no authenticated caller, so the audit row's ``actor_user_id`` is **NULL** and the row
says *what* happened and not *who did it*. Inventing an actor would put a false attribution in an
append-only table, which is worse than an honest absence. What identifies the operator is outside
the database: who holds the owner credential, and the shell history or CI log of the machine this
ran on. Recorded in `docs/SECURITY_ARCHITECTURE.md` rather than papered over.

Why the output is a status line and nothing else
------------------------------------------------
The same reasons `platform_admin.py` gives. This runs at a terminal whose scrollback is kept, and
possibly from a CI job whose output is shipped somewhere with weaker access control than the
database - so it prints a verb, an outcome, a user id and a count, and never a connection string,
never a password, never a hash. An exception prints its **type** and not its message, because a
psycopg connection error can echo the connection string back, and in this project a secret that
reaches any output is a secret that gets rotated (the Phase 1 incident, in DEVELOPMENT_LOG.md).

The email address *is* printed, and that is deliberate rather than an oversight: the operator
typed it, it is already on their screen and in their shell history, and a confirmation prompt that
would not show what is about to change is not a confirmation.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from typing import Literal

from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import InsecureConfigurationError, Settings, get_settings
from app.core.logging import configure_logging
from app.models.audit import AuditEventType
from app.models.user import User, normalize_email
from app.services.audit_service import UserStatusChangedMetadata, record_event
from app.services.token_service import revoke_all_sessions

EXIT_OK = 0
EXIT_FAILED = 1

DEACTIVATE = "deactivate"
REACTIVATE = "reactivate"

SessionFactory = Callable[[], Session]
Prompt = Callable[[str], str]

#: The command's name in every line it prints, so a line found in a shell's scrollback or a CI log
#: says which tool wrote it.
TOOL = "user_status"


def _owner_engine(settings: Settings) -> Engine:
    """An engine on ``MIGRATION_DATABASE_URL``. Refuses to fall back to the app's credential.

    ``build_engine`` in `app/db/session.py` is deliberately not reused: it reads ``database_url``,
    which is the one URL this command must **not** use, and reusing it with a swapped argument
    would be one keyword away from running this as the application role. Since migration 0013
    that failure mode is a ``permission denied`` rather than a silent write, which is the privilege
    model doing its job - but the explicit refusal below is still better, because it names the
    missing variable instead of surfacing a Postgres error.

    Deliberately a near-copy of `platform_admin.py`'s function rather than a shared helper. The
    two commands are the only writers of the two columns the application may not write, and a
    shared "operator engine" module would be one import away from a third caller that is not an
    operator command at all. The duplication is four lines and it is the kind this project keeps.
    """
    if settings.migration_database_url is None:
        raise InsecureConfigurationError(
            "MIGRATION_DATABASE_URL is not set. An account is switched off with the schema "
            "owner's credential, never the application's - see this module's docstring. "
            "(.env.example lists the variable.)"
        )
    return create_engine(
        settings.migration_database_url.get_secret_value(),
        # Both for the reason build_engine gives: a bound parameter or a connection string in an
        # exception message is a secret in this command's output.
        hide_parameters=True,
        connect_args={"connect_timeout": 3},
    )


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=f"python -m app.scripts.{TOOL}",
        description=(
            "Switch an account off or back on. Runs locally with the schema owner's credential; "
            "deactivation also ends every session the account has; writes an audit event."
        ),
    )
    # A positional choice rather than a --deactivate/--reactivate pair of flags, so the two cannot
    # both be passed and there is no default: the action is always stated.
    parser.add_argument("action", choices=[DEACTIVATE, REACTIVATE])
    parser.add_argument(
        "--email",
        required=True,
        help="The account to change. Normalised the same way registration normalises it.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help=(
            "Skip the interactive confirmation. For scripted use only - the prompt is the "
            "protection against changing the wrong account."
        ),
    )
    return parser.parse_args(argv)


def _confirmed(action: str, email: str, prompt: Prompt) -> bool:
    """Ask the operator to retype the address. **Type it, do not confirm it.**

    The same mechanism as `platform_admin.py` and workspace deletion's ``confirm_name``, and the
    same reasoning: a ``[y/N]`` prompt protects against a slip of the finger and nothing else,
    while the dangerous mistake here is being *certain about the wrong account* - a copied address
    with a trailing character, the wrong one of two colleagues with similar names, the row above
    the one you meant in a spreadsheet. Retyping is the only confirmation that makes the operator
    look at the account again rather than at the question.

    It matters more here than for a promotion, because this action is **visible to its subject
    immediately**: the wrong person is logged out of every device mid-sentence and cannot log back
    in. A promotion applied to the wrong account is quietly wrong until somebody notices; this one
    is an outage for a colleague.

    The retyped value is **normalised** before comparison (``strip().lower()``, which is how every
    address in this system is stored), so differing whitespace or capitalisation is not treated as
    a different account - the stored form is what identifies a row, and a prompt stricter than the
    database would refuse a correct answer.
    """
    print(f"{TOOL}: about to {action} the account {email}")
    if action == DEACTIVATE:
        print(
            f"{TOOL}: this refuses every request from that account immediately - a valid, "
            "unexpired token stops working on its next use - and ends EVERY session it has, "
            "on every device. Reactivating does not bring those sessions back."
        )
    else:
        print(
            f"{TOOL}: this lets that account log in again. It does NOT restore the sessions "
            "that deactivation ended, which is deliberate."
        )
    typed = prompt(f"{TOOL}: retype the email address to continue: ")
    return normalize_email(typed) == email


def _apply(
    session: Session, action: str, email: str
) -> tuple[Literal["changed", "unchanged", "unknown"], str | None, int]:
    """Do the work in one transaction, and return what happened. **Does not print.**

    Separated from the printing and the argument handling so the whole decision is testable
    without a subprocess and without capturing stdout, exactly as `platform_admin.py` is: the
    tests drive this through :func:`main` with an injected session factory and assert on the
    outcome strings rather than parsing prose.

    The three outcomes are distinct on purpose:

    - ``unknown`` - no such account. **An error and exit 1**, never a silent success. An operator
      who mistypes an address must not be told the deactivation worked, because the whole value of
      this command is that the person who ran it knows what it did - and here, believing a
      compromised account has been switched off when it has not is the worst possible mistake.
    - ``unchanged`` - the account is already in the requested state. Exit 0, and **no audit row is
      written**, matching 3c-1's rule that a no-op records nothing: an audit trail of events that
      did not happen is a trail somebody has to learn to discount.
    - ``changed`` - the flag moved, an audit event is written, and for a deactivation every live
      session was revoked in the same transaction.

    **The revocation and the flag and the event share one transaction**, which is the same
    all-or-nothing property every audited action in this project has, and it matters more here
    than usual: a deactivation that flipped the flag and failed to revoke would leave an account
    whose reactivation silently restores the attacker's session, and a revocation that happened
    without the flag would log everybody out of an account that can simply log back in.

    There is no enumeration concern in distinguishing ``unknown``, unlike the API's posture (R1,
    R9, D6): the caller is an operator at a terminal with the schema owner's credential, so "does
    this address have an account?" is a question they can answer with one ``SELECT`` anyway.
    """
    normalized = normalize_email(email)
    user = session.scalar(select(User).where(User.email == normalized))
    if user is None:
        return "unknown", None, 0

    wanted_active = action == REACTIVATE
    if user.is_active == wanted_active:
        return "unchanged", str(user.id), 0

    user.is_active = wanted_active
    # Only on the way down. Reactivation has nothing live to revoke - the deactivation ended it -
    # and the event records 0, which is the trail stating that nothing was revived.
    revoked = 0 if wanted_active else revoke_all_sessions(session, user.id)
    record_event(
        session,
        AuditEventType.USER_REACTIVATED if wanted_active else AuditEventType.USER_DEACTIVATED,
        # NULL, and by design: there is no authenticated caller to attribute this to. See the
        # module docstring and `UserStatusChangedMetadata`.
        actor_user_id=None,
        metadata=UserStatusChangedMetadata(
            target_user_id=str(user.id), revoked_session_count=revoked
        ),
        resource_type="user",
        resource_id=user.id,
    )
    session.commit()
    return "changed", str(user.id), revoked


def main(
    argv: list[str] | None = None,
    *,
    session_factory: SessionFactory | None = None,
    prompt: Prompt = input,
) -> int:
    """Run one deactivation or reactivation. Returns the process exit code.

    ``session_factory`` and ``prompt`` are injection seams for the tests, the same shape
    `platform_admin.py` and `purge_tokens` use. Production passes neither, and gets the owner's
    engine and the real ``input``.
    """
    args = _parse(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    email = normalize_email(args.email)

    if not args.yes and not _confirmed(args.action, email, prompt):
        # Exit 1: an aborted confirmation is a failure of the command, not a quiet no-op. A script
        # that ignored the exit code would otherwise treat "the operator typed the wrong address"
        # as success.
        print(f"{TOOL}: ABORTED (the retyped address did not match)", file=sys.stderr)
        return EXIT_FAILED

    engine = None
    try:
        # Building the engine is INSIDE the try, for the reason `platform_admin.py` records as a
        # fix rather than a style choice: an unset MIGRATION_DATABASE_URL would otherwise raise
        # `InsecureConfigurationError` straight out of `main()` as a traceback - contradicting
        # this module's own rule that a management command reports and does not raise, and a
        # traceback from a command that talks to a database is exactly the output most likely to
        # carry a connection string.
        if session_factory is None:
            engine = _owner_engine(settings)
            session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        with session_factory() as session:
            outcome, user_id, revoked = _apply(session, args.action, email)
    except Exception as exc:  # noqa: BLE001 - a management command reports, it does not raise
        # Type only. See the module docstring on why the message is not printed.
        print(f"{TOOL}: FAILED ({type(exc).__name__})", file=sys.stderr)
        return EXIT_FAILED
    finally:
        if engine is not None:
            engine.dispose()

    if outcome == "unknown":
        print(f"{TOOL}: FAILED (no account with that email address: {email})", file=sys.stderr)
        return EXIT_FAILED
    if outcome == "unchanged":
        state = "already active" if args.action == REACTIVATE else "already deactivated"
        print(f"{TOOL}: OK (no change: {email} is {state}) {user_id}")
        return EXIT_OK

    if args.action == DEACTIVATE:
        print(
            f"{TOOL}: OK account deactivated, user {user_id}, "
            f"revoked_session_count={revoked} (reactivating will not restore them)"
        )
    else:
        print(f"{TOOL}: OK account reactivated, user {user_id}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
