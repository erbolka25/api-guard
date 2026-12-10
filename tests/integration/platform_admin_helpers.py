"""Helpers for the platform-admin tests, which have to commit. Phase 3c-2.

Why these tests cannot use the suite's rolled-back transaction
--------------------------------------------------------------
Every other integration test in this project runs inside one transaction on one connection,
rolled back at the end, with the application's session bound to the same connection. Two modules
already escape that - `test_deleted_subject.py` (a `DELETE` on a parent row would block on the
child-row lock held by the test's own transaction) and `test_last_owner_concurrency.py` (a race
between two transactions is invisible from inside one) - and the platform-admin tests are the
third, for a new reason that is the phase's whole point:

**As of migration 0012, the application's credential cannot write `users.is_platform_admin`.**
The grant is column-level and the column is not in it. So `user.is_platform_admin = True` on the
test's own session - the one-line arrangement every other test would use - is
`permission denied for table users`, which is the control working exactly as designed.

The project's rule for this situation is *escalate the setup step, not the test*
(`tests/integration/conftest.py`, the 2026-12-02 decision). Here escalating the setup step forces
committed rows: a second connection on the owner's credential cannot see an uncommitted row, so
the arrangement and the application have to agree about what is committed. Hence
`writes_committed` on both modules that use this file.

That is not a workaround dressed as a principle. It is how production works: the flag is set by
an operator running `app/scripts/platform_admin.py` with a credential the API does not have, and
a test that arranged it any other way would be arranging a state the system cannot reach.

**What is left behind, stated rather than discovered.** Logging in writes `login_succeeded` audit
rows and reading the trail writes `admin_audit_read` rows, and `audit_events` is append-only: the
trigger from migration 0005 refuses `DELETE` even to the schema owner. So the cleanup deletes the
users, the `ON DELETE SET NULL` on `actor_user_id` anonymises their events, and those anonymised
rows stay in the test database for good. The `platform_admin_granted` rows this module writes have
a NULL actor from the start and are never attached to anything, so they simply accumulate. Not
new - `test_register_concurrency` and `test_deleted_subject` have done the same since 2a - and it
is the append-only control working as designed rather than a leak.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Iterator

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy.orm import Session

from app.core import security
from app.core.security import hash_password
from app.main import create_app
from app.models.user import User, normalize_email
from tests.conftest import make_settings
from tests.integration.workspace_helpers import GENEROUS_AUTH_LIMITS, PASSWORD

ADMIN_EVENTS_PATH = "/api/v1/admin/audit-events"

#: The limits these modules build their applications with. The auth limits are raised because a
#: committed module registers and logs in several users per test and the defaults are 5
#: registrations per IP per hour; the **admin read limit keeps its configured default**, so the
#: rule this phase introduces is not the one adjusted to suit the harness. The one test that is
#: *about* that limit lowers it explicitly, which is what proves the configured number is the one
#: enforced rather than a constant somebody wrote in a test.
COMMITTED_LIMITS: dict[str, int] = dict(GENEROUS_AUTH_LIMITS)


def create_committed_user(owner_engine: Engine, email: str) -> uuid.UUID:
    """A real, committed, active, **non-admin** user - created as the schema OWNER.

    As the owner because these rows have to be deletable by the cleanup, and `apiguard_app` holds
    no `DELETE on users` (deleting an account is an operator's act and no application code path
    performs one). Creating them with the same credential that removes them keeps the arrangement
    in one role.

    The password hash comes from the application's own `hash_password`, not a placeholder, because
    these tests log in through the real route: a hand-made hash could pass while the two halves of
    the system disagreed about the format. It pays the real Argon2 cost (~24 ms), which decision
    D3 says every environment pays, including this one.
    """
    with Session(owner_engine) as session:
        user = User(email=normalize_email(email), password_hash=hash_password(PASSWORD))
        session.add(user)
        session.commit()
        return user.id


def set_platform_admin(owner_engine: Engine, user_id: uuid.UUID, *, value: bool) -> None:
    """Set or clear the flag - **as the OWNER, because the application cannot.**

    **CORRECTION (2026-12-08, Phase 4b.)** This paragraph used to read: "The contrast with
    `test_deleted_subject.py`'s `_deactivate_committed_user` is the point and is worth reading
    alongside it: that helper deliberately uses the **runtime** engine, because `UPDATE
    (is_active)` is a privilege the application genuinely holds. This one cannot, because
    `is_platform_admin` is not in the column grant." The first half stopped being true with
    migration 0013: decision **D13** revoked the application's column-level `UPDATE (is_active)`,
    so deactivation escalates to the owner too and that helper (now
    `committed_helpers.deactivate_committed_user`) uses the owner's engine. The contrast is gone
    because the two columns are now treated the same way, which was the point of D13.

    What is still true, and is the reason this function exists: `is_platform_admin` is not in the
    application's column grant, so this arrangement **cannot** be performed by the credential
    every request runs under. The surviving example of the opposite case - a privilege the
    application genuinely holds, so the arrangement must *not* escalate - is
    `committed_helpers.expire_committed_token`, which writes `refresh_tokens` on the runtime
    engine.

    The corrected sentence is left visible rather than rewritten, per decision **D12**: a stale
    claim in a comment is evidence of what we believed when we wrote it, and quietly replacing it
    makes "what did we actually know, and when?" unanswerable.

    This is a direct `UPDATE` rather than a call to `app.scripts.platform_admin`, deliberately:
    the arrangement for a test of the *endpoint* should not depend on the *script* being correct,
    or a bug in the script would fail every endpoint test with a confusing message. The script
    has its own module, where it is the subject rather than the scaffolding.
    """
    with Session(owner_engine) as session:
        session.execute(
            update(User).where(User.id == user_id).values(is_platform_admin=value)
        )
        session.commit()


def purge_committed_users(owner_engine: Engine, emails: tuple[str, ...]) -> int:
    """Delete these users and report how many remain. As the OWNER, for the reason above.

    Returns the remaining count instead of asserting, so the caller can make the assertion with
    its own message - the post-condition belongs to the fixture that owns the cleanup.
    """
    normalized = [normalize_email(email) for email in emails]
    with Session(owner_engine) as session:
        session.execute(delete(User).where(User.email.in_(normalized)))
        session.commit()
        remaining = session.scalar(
            select(func.count()).select_from(User).where(User.email.in_(normalized))
        )
    return remaining or 0


def live_client_factory(
    runtime_database_url: SecretStr, **overrides: object
) -> Iterator[Callable[[], TestClient]]:
    """Yield a builder for clients whose requests really commit, connected as `apiguard_app`.

    The important thing is what is **absent**: no `app.dependency_overrides[get_db]`. Without the
    override, `get_db` takes a session from the application's own factory on its own engine, so a
    handler's `commit()` is a real commit - which is what lets the owner's connection, in a
    different transaction, see what these requests did, and what lets a request see a flag the
    owner flipped underneath it.

    A factory rather than a single client, so a test can open a second client after changing the
    database and prove a behaviour on a **fresh** connection as well as a reused one. That matters
    for the revocation test: a stale pool connection would be the obvious way for a revoked
    administrator to keep working.

    Two restores, both for reasons this suite has been bitten by before and both copied from
    `test_deleted_subject.py`: `create_app()` replaces the root logger's handlers (which would
    throw away `captured_logs`' buffer), and it installs process-wide Argon2 parameters (which
    would change what later tests pay per hash).
    """
    original_params = security.current_params()
    clients: list[TestClient] = []

    def build(**per_client: object) -> TestClient:
        root = logging.getLogger()
        previous_handlers, previous_level = root.handlers, root.level
        application = create_app(
            make_settings(
                database_url=runtime_database_url.get_secret_value(),
                **{**COMMITTED_LIMITS, **overrides, **per_client},
            )
        )
        root.handlers, root.level = previous_handlers, previous_level
        client = TestClient(application)
        client.__enter__()
        clients.append(client)
        return client

    try:
        yield build
    finally:
        for client in reversed(clients):
            client.__exit__(None, None, None)
        security.configure_password_hashing(original_params)
