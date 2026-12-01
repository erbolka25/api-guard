"""Delete token rows that can no longer affect any decision.

    .venv\\Scripts\\python.exe -m app.scripts.purge_tokens

This is the tool accepted risk **R3** was missing. ``purge_expired_tokens()`` has existed and
been tested since 2c-1, but nothing could *run* it, so both token tables grew monotonically
with use — and ``revoked_access_tokens`` is read on every authenticated request.

Why a command and not an in-process scheduler
---------------------------------------------
The convenient answer is a background thread in the API, and it was rejected (decision
2026-12-01, THREAT_MODEL R3):

- The API runs behind **N uvicorn workers** and each would start its own timer, so "purge
  hourly" in the source silently becomes N overlapping purges per hour in production — a number
  that appears nowhere in the code, because the code says one.
- It ties data retention to the lifetime of the **web** process. Scale to zero overnight, or
  restart-loop on a bad config, and cleanup stops without anything reporting that it has: a
  control that fails silently exactly when the system is already unhealthy.
- It would mean a new dependency to re-implement what every deployment platform already has.

So scheduling belongs to the environment — cron, a systemd timer, a Kubernetes CronJob — and
the README carries the line to copy. **R3 stays accepted rather than closed:** a command is not
a schedule, and a deployment that never adds the line still grows both tables forever. Nothing
in this repository can detect that from the inside, which is precisely why it is written down.

Why the output is counts and nothing else
-----------------------------------------
Cron mails its output, or a scheduler ships it to a log aggregator — in both cases to somewhere
with weaker access control than the database the rows came from. So this prints two integers and
a status. No token, no digest, no user id, no row contents. The one thing the operator needs to
know is whether it ran and how much it removed, and that is exactly what it says.

An exception prints its **type** and not its message, which is deliberate even though it makes
debugging slightly harder. A connection failure from psycopg can echo the connection string
back — host, user, database — and in this project a secret that reaches any output is a secret
that gets rotated (see the Phase 1 incident in DEVELOPMENT_LOG.md). The type is enough to tell
an operator whether the database was unreachable or the schema was wrong; the detail belongs in
the application log, which passes through the redaction filter.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import build_engine, build_session_factory
from app.services.token_service import purge_expired_tokens

EXIT_OK = 0
EXIT_FAILED = 1

SessionFactory = Callable[[], Session]


def main(*, session_factory: SessionFactory | None = None) -> int:
    """Run one purge. Returns the process exit code.

    ``session_factory`` is an injection seam for the tests, the same one ``create_app`` uses for
    ``Settings``: the test suite can hand in a factory bound to its own rolled-back transaction
    and assert on what the command really deleted. Without it the command would have to be
    tested by driving a subprocess against a database it commits to for real, which is both
    slower and a test that leaves debris when it fails.
    """
    settings = get_settings()
    configure_logging(settings.log_level)

    engine = None
    if session_factory is None:
        engine = build_engine(settings)
        session_factory = build_session_factory(engine)

    try:
        with session_factory() as session:
            counts = purge_expired_tokens(session)
    except Exception as exc:  # noqa: BLE001 - a management command reports, it does not raise
        # Type only. See the module docstring on why the message is not printed.
        print(f"purge_tokens: FAILED ({type(exc).__name__})", file=sys.stderr)
        return EXIT_FAILED
    finally:
        if engine is not None:
            engine.dispose()

    print(
        "purge_tokens: OK "
        f"refresh_tokens_deleted={counts.refresh_tokens} "
        f"revoked_access_tokens_deleted={counts.revoked_access_tokens} "
        # A session that has fully aged out: its last token row was deleted by this run. It is
        # still a count and still identifies nobody.
        f"refresh_token_families_deleted={counts.refresh_token_families}"
    )
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
