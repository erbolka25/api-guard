"""Grant or revoke platform-administrator privilege. An **operator** command, not an API action.

    .venv\\Scripts\\python.exe -m app.scripts.platform_admin grant  --email someone@example.com
    .venv\\Scripts\\python.exe -m app.scripts.platform_admin revoke --email someone@example.com

Phase 3c-2, and the whole of the "set" half of decision **D2**: ``users.is_platform_admin`` is
never settable through any API request, and this file is the only thing that sets it.

Why this connects with the OWNER credential
-------------------------------------------
``MIGRATION_DATABASE_URL`` (``apiguard_owner``), not ``DATABASE_URL`` (``apiguard_app``). That is
not a convenience and it is not because the owner "has more access anyway" - it is the point of
the command, and since migration 0012 it is also the only way the command *can* work.

The application's credential holds **column-level** ``UPDATE`` on ``users`` covering
``password_hash``, ``is_active`` and ``updated_at``, and deliberately not
``is_platform_admin``. So ``UPDATE users SET is_platform_admin = true`` is refused by PostgreSQL
for the role every request runs under, whatever code path reaches it. Running this command as the
owner is therefore a *visible act of escalation*: it requires a second credential, which lives
somewhere else, is not in the application's environment, and is not reachable from any request.

Stated as the property it buys: **promotion is not something the running system can do to
itself.** A compromised application process - SQL injection, a deserialisation bug, a malicious
dependency, a handler somebody wrote carelessly in a future phase - cannot mint a platform
administrator, because the credential it holds may not write that column. An attacker has to
obtain the operator's credential and run a command on a machine that has it, which is a different
and much louder kind of compromise.

The two alternatives, and why each is worse:

- *An admin API endpoint that promotes people.* Then ``is_platform_admin`` is settable over HTTP
  by definition, D2 is gone, and the column's protection becomes "the endpoint has a good
  authorization check" - which is exactly the single-layer story this phase replaced. It also
  makes the first administrator a chicken-and-egg problem solvable only by a back door.
- *The same script using ``DATABASE_URL``.* Then the application's own credential must be able to
  write the column, and the column-level grant - the actual control - could not exist. The script
  would be a convention, and a convention is not a privilege boundary.

The cost, named: this event's actor cannot be a user id
-------------------------------------------------------
There is no authenticated caller, so the audit row's ``actor_user_id`` is **NULL** and the
``platform_admin_granted`` row says *what* happened and not *who did it*. Inventing an actor -
the target, or the first administrator - would put a false attribution in an append-only table,
which is worse than an honest absence. What identifies the operator is outside the database: who
holds the owner credential, and the shell history or CI log of the machine this ran on. Recorded
in `docs/SECURITY_ARCHITECTURE.md` rather than papered over.

Why the output is a status line and nothing else
------------------------------------------------
The same reason ``purge_tokens`` gives, and one more. This command is run at a terminal whose
scrollback is kept, and possibly from a CI job whose output is shipped to a log aggregator - in
both cases to somewhere with weaker access control than the database. So it prints a verb, an
outcome and a user id, and never a connection string, never a password, never a hash. An
exception prints its **type** and not its message, because a psycopg connection error can echo
the connection string back, and in this project a secret that reaches any output is a secret that
gets rotated (the Phase 1 incident, in DEVELOPMENT_LOG.md).

The email address *is* printed, and that is a deliberate exception rather than an oversight: the
operator typed it, it is already on their screen and in their shell history, and a confirmation
prompt that would not show what is about to be changed is not a confirmation. The **user id** is
what goes in the audit row and in the success line, because it is the handle that stays valid.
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
from app.services.audit_service import PlatformAdminChangedMetadata, record_event

EXIT_OK = 0
EXIT_FAILED = 1

GRANT = "grant"
REVOKE = "revoke"

SessionFactory = Callable[[], Session]
Prompt = Callable[[str], str]

#: The command's name in every line it prints, so a line found in a shell's scrollback or a CI
#: log says which tool wrote it.
TOOL = "platform_admin"


def _owner_engine(settings: Settings) -> Engine:
    """An engine on ``MIGRATION_DATABASE_URL``. Refuses to fall back to the app's credential.

    ``build_engine`` in `app/db/session.py` is deliberately not reused: it reads
    ``database_url``, which is the one URL this command must **not** use. Reusing it with a
    swapped argument would be one keyword away from running this as the application role - and
    since migration 0012 that failure mode is a ``permission denied`` rather than a silent
    promotion, which is the privilege model doing its job. The explicit refusal below is still
    better, because it names the missing variable instead of surfacing a Postgres error.
    """
    if settings.migration_database_url is None:
        raise InsecureConfigurationError(
            "MIGRATION_DATABASE_URL is not set. Platform-admin privilege is granted with the "
            "schema owner's credential, never the application's - see this module's docstring. "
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
            "Grant or revoke platform-administrator privilege. Runs locally with the schema "
            "owner's credential; writes an audit event."
        ),
    )
    # A positional choice rather than a --grant/--revoke pair of flags, so the two cannot both be
    # passed and there is no default: the action is always stated.
    parser.add_argument("action", choices=[GRANT, REVOKE])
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

    A ``[y/N]`` prompt protects against a slip of the finger and nothing else: the dangerous
    mistake here is not pressing the wrong key, it is being *certain about the wrong account* -
    a copied address with a trailing character, the wrong one of two colleagues with similar
    names, the row above the one you meant in a spreadsheet. Retyping is the only confirmation
    that makes the operator look at the account again rather than at the question.

    The same reasoning as ``confirm_name`` on workspace deletion (3c-1, OWASP API6), and the same
    comparison rules for the same reasons: the retyped value is **normalised** before comparison
    (``strip().lower()``, which is how every address in this system is stored), so differing
    whitespace or capitalisation is not treated as a different account - the stored form is what
    identifies a row, and a prompt stricter than the database would refuse a correct answer.

    Unlike ``confirm_name``, the value being matched is already on screen. That is unavoidable -
    the operator has to be told which account they are about to change - so this prompt is not a
    secret-knowledge check. It is a deliberate pause with the account in front of them.
    """
    print(f"{TOOL}: about to {action} platform-administrator privilege for {email}")
    if action == GRANT:
        print(
            f"{TOOL}: a platform administrator can read the audit trail of EVERY tenant "
            "(GET /api/v1/admin/audit-events). It grants no workspace access."
        )
    typed = prompt(f"{TOOL}: retype the email address to continue: ")
    return normalize_email(typed) == email


def _apply(
    session: Session, action: str, email: str
) -> tuple[Literal["changed", "unchanged", "unknown"], str | None]:
    """Do the work in one transaction, and return what happened. **Does not print.**

    Separated from the printing and the argument handling so the whole decision is testable
    without a subprocess and without capturing stdout: the tests drive this through
    :func:`main` with an injected session factory, and the outcome strings are what they assert
    on rather than parsing prose.

    The three outcomes are distinct on purpose:

    - ``unknown`` - no such account. **An error and exit 1**, never a silent success. An operator
      who mistypes an address must not be told the promotion worked; the whole value of this
      command is that the person who ran it knows what it did.
    - ``unchanged`` - the account is already in the requested state. Exit 0, and **no audit row
      is written**, which matches 3c-1's rule that a no-op role change records nothing: an audit
      trail of events that did not happen is a trail somebody has to learn to discount.
    - ``changed`` - the flag moved, and an audit event is written in the same transaction.

    There is no enumeration concern in distinguishing ``unknown`` here, which is the opposite of
    the API's posture (R1, R9, D6): the caller is an operator at a terminal with the schema
    owner's credential, so "does this address have an account?" is a question they can answer
    with one ``SELECT`` anyway. Withholding it would cost clarity and buy nothing.
    """
    normalized = normalize_email(email)
    user = session.scalar(select(User).where(User.email == normalized))
    if user is None:
        return "unknown", None

    wanted = action == GRANT
    if user.is_platform_admin == wanted:
        return "unchanged", str(user.id)

    user.is_platform_admin = wanted
    record_event(
        session,
        AuditEventType.PLATFORM_ADMIN_GRANTED if wanted else AuditEventType.PLATFORM_ADMIN_REVOKED,
        # NULL, and by design: there is no authenticated caller to attribute this to. See the
        # module docstring and `PlatformAdminChangedMetadata`.
        actor_user_id=None,
        metadata=PlatformAdminChangedMetadata(target_user_id=str(user.id)),
        resource_type="user",
        resource_id=user.id,
    )
    # One transaction for the flag and its record, like every audited action in this project: if
    # the audit insert fails, the promotion does not happen. A privilege granted with no record
    # that it was granted is the situation the event exists to prevent.
    session.commit()
    return "changed", str(user.id)


def main(
    argv: list[str] | None = None,
    *,
    session_factory: SessionFactory | None = None,
    prompt: Prompt = input,
) -> int:
    """Run one grant or revoke. Returns the process exit code.

    ``session_factory`` and ``prompt`` are injection seams for the tests, the same shape
    ``purge_tokens`` uses: the suite hands in a factory bound to its own rolled-back transaction
    and a prompt that returns a canned answer, so what the command really did is asserted against
    the database without driving a subprocess that commits for real and leaves debris when it
    fails. Production passes neither, and gets the owner's engine and the real ``input``.
    """
    args = _parse(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    email = normalize_email(args.email)

    if not args.yes and not _confirmed(args.action, email, prompt):
        # Exit 1: an aborted confirmation is a failure of the command, not a quiet no-op. A
        # script that ignored the exit code would otherwise treat "the operator typed the wrong
        # address" as success.
        print(f"{TOOL}: ABORTED (the retyped address did not match)", file=sys.stderr)
        return EXIT_FAILED

    engine = None
    try:
        # Building the engine is INSIDE the try, and the placement is a fix rather than a style
        # choice. It was outside, and the first run of
        # `test_a_missing_migration_url_is_refused_by_name` showed what that meant: an unset
        # `MIGRATION_DATABASE_URL` raised `InsecureConfigurationError` straight out of `main()`
        # as a traceback, which contradicts this module's own rule that a management command
        # reports and does not raise - and a traceback from a command that talks to a database
        # is exactly the output most likely to carry a connection string.
        if session_factory is None:
            engine = _owner_engine(settings)
            session_factory = sessionmaker(
                bind=engine, autoflush=False, expire_on_commit=False
            )
        with session_factory() as session:
            outcome, user_id = _apply(session, args.action, email)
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
        state = "already" if args.action == GRANT else "not"
        print(f"{TOOL}: OK (no change: {email} is {state} a platform administrator) {user_id}")
        return EXIT_OK

    verb = "granted to" if args.action == GRANT else "revoked from"
    print(f"{TOOL}: OK platform-administrator privilege {verb} user {user_id}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
