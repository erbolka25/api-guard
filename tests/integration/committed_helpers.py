"""Arrangement for the tests that really commit, and the credential each step uses.

A plain module, not a conftest, for the reason `auth_helpers.py` records: pytest collects
*fixtures* from conftest files, and importing a fixture by name across test modules looks like it
works and then fails lint as a redefinition. The one fixture these modules share - `live_client` -
is therefore in `conftest.py`; the plain functions are here.

**Which credential each function uses is the point of this module, not an implementation detail.**
Two modules in this suite commit for real - `test_deleted_subject.py` and
`test_deactivated_subject.py` - and both exist because the behaviour they test is reached through
a request that must run as ``apiguard_app``, while the *arrangement* needs a privilege the
application deliberately does not have. The rule at the top of `conftest.py` is **escalate the
setup step, not the test**, and these functions are where that escalation lives, once:

    create_committed_user      OWNER    - `apiguard_app` holds column-level INSERT on `users`, so
                                          it could create one; the owner is used anyway so that
                                          creation and deletion are one credential and a failure
                                          in the arrangement cannot be mistaken for a finding
                                          about the runtime role's grants
    delete_committed_user      OWNER    - the application holds no DELETE on `users`, and must
                                          not: deleting a user is an operator's act
    deactivate_committed_user  OWNER    - since Phase 4b (migration 0013, decision D13) the
                                          application holds no `UPDATE (is_active)` either
    expire_committed_token     RUNTIME  - `UPDATE on refresh_tokens` is a privilege the
                                          application really has and really uses (rotation), so
                                          this step does NOT escalate. The contrast is
                                          deliberate: a module where every arrangement used the
                                          owner would say nothing about which privileges the
                                          application genuinely holds

That last row is why `deactivate_committed_user` moving to the owner in 4b is worth noticing
rather than passing over. It used to be a RUNTIME step, and `test_deleted_subject.py` made a
point of the contrast - "deactivation goes through the runtime engine, because `UPDATE on users`
is a privilege the application really has". Migration 0013 made that false, which is the whole
object of decision D13: switching an account off is now an operator act.

What is left behind, stated rather than discovered
--------------------------------------------------
Logging in writes `login_succeeded` audit rows, and `audit_events` is append-only: the trigger
from migration 0005 refuses `DELETE` even to the schema owner, and the runtime role has no
`DELETE` grant either. So `purge_committed_users` deletes the users, the `ON DELETE SET NULL` on
`actor_user_id` anonymises their events, and those anonymised rows stay in the test database for
good. That is the append-only control working as designed, not a leak - and it is worth knowing
before wondering why the test database's `audit_events` grows.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy.orm import Session

from app.core.security import hash_password, hash_refresh_token
from app.models.token import RefreshToken
from app.models.user import User, normalize_email
from tests.integration.auth_helpers import PASSWORD


def create_committed_user(owner_engine: Engine, email: str) -> uuid.UUID:
    """A real, committed, active user - created as the OWNER.

    The password hash comes from the application's own `hash_password`, not a placeholder,
    because these tests log in through the real route: a hand-made hash could pass while the two
    halves of the system disagreed about the format. It pays the real Argon2 cost (~24 ms), which
    decision D3 says every environment pays, including this one.
    """
    with Session(owner_engine) as session:
        user = User(email=normalize_email(email), password_hash=hash_password(PASSWORD))
        session.add(user)
        session.commit()
        return user.id


def delete_committed_user(owner_engine: Engine, user_id: uuid.UUID) -> None:
    """Delete a user - as the OWNER, because the application cannot and must not.

    `apiguard_app` holds no `DELETE` on `users`, derived from what the code actually does. This
    statement is arrangement, not behaviour under test; the request that follows it is what runs
    as the runtime role.
    """
    with Session(owner_engine) as session:
        session.execute(delete(User).where(User.id == user_id))
        session.commit()


def deactivate_committed_user(owner_engine: Engine, user_id: uuid.UUID) -> None:
    """Switch an account off - as the OWNER, since Phase 4b.

    **This used to be a runtime-role step and the change is the phase.** Migration 0013 revoked
    the application's column-level `UPDATE (is_active)` on `users` (decision D13), so the
    credential every request runs under can no longer write this column in either direction - it
    cannot switch an account off, and it cannot undo an operator who did. Deactivation is now an
    operator act performed with the operator's credential, exactly like a platform-admin
    promotion, and `app/scripts/user_status.py` is the only thing that performs it in production.

    This function is the arrangement for tests whose *subject* is what the API does to a
    deactivated account. It deliberately does **not** go through the script: the script's own
    behaviour is `test_user_status_script.py`'s subject, and a test that arranged through it would
    be asserting two things at once and failing for either.

    It also writes **no audit event**, unlike the script. That is correct for an arrangement - the
    rows these tests assert on are the ones the *request under test* produces, and a
    `user_deactivated` row from the setup would be noise in every one of them.
    """
    with Session(owner_engine) as session:
        session.execute(update(User).where(User.id == user_id).values(is_active=False))
        session.commit()


def expire_committed_token(runtime_engine: Engine, presented: str) -> None:
    """Backdate a refresh token's expiry - as the RUNTIME role, which genuinely has this.

    The contrast with the three functions above is the point, and it is why this module exists
    rather than a single `owner_engine` helper: `UPDATE on refresh_tokens` is a privilege the
    application really holds and really uses on every rotation, so this step must **not**
    escalate. A module in which every arrangement ran as the owner would say nothing about which
    privileges the application genuinely has, and a grant quietly lost would stop being a red
    test.
    """
    with Session(runtime_engine) as session:
        session.execute(
            update(RefreshToken)
            .where(RefreshToken.token_hash == hash_refresh_token(presented))
            .values(expires_at=datetime.now(tz=UTC) - timedelta(seconds=1))
        )
        session.commit()


def purge_committed_users(owner_engine: Engine, emails: tuple[str, ...]) -> None:
    """Remove a module's users, as the OWNER. Used before and after each committing test."""
    with Session(owner_engine) as session:
        session.execute(delete(User).where(User.email.in_(emails)))
        session.commit()


def count_committed_users(owner_engine: Engine, emails: tuple[str, ...]) -> int:
    """How many of these addresses still have a row. For asserting a cleanup actually cleaned."""
    with Session(owner_engine) as session:
        return (
            session.scalar(
                select(func.count()).select_from(User).where(User.email.in_(emails))
            )
            or 0
        )
