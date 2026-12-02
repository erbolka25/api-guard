"""A token naming a subject that no longer exists, tested under the runtime role's privileges.

These three tests used to live in `test_login.py` and `test_refresh.py` carrying
`@pytest.mark.db_owner`, which swapped the whole connection - including the application's - to
the schema owner. The marker was honest about its cost and the cost was real:

    "the honest cost is that this test no longer exercises the route under the runtime role's
     grants (many others do)"

So the only three tests in the suite about a *deleted* subject were the three not running as
`apiguard_app`. The behaviour they assert is reached through `app/api/deps.py` and
`app/services/token_service.py`, both of which run as the runtime role in production, and a 500
caused by a missing grant on that path would have been invisible here.

Rebuilt (owner's decision, 2026-12-02) so that the **arrangement** escalates and the
**assertions** do not:

- a committed `users` row is created and later deleted through the **owner's** engine, because
  deleting a user is an operator's act and no code path in the application performs one -
  `apiguard_app` deliberately holds no `DELETE` on `users`;
- deactivation goes through the **runtime** engine, because `UPDATE on users` is a privilege the
  application really has and really uses (`needs_rehash`, `is_active`);
- every request under test goes through an application built on `TEST_DATABASE_URL`, i.e. as
  `apiguard_app`, with **no `get_db` override**, so the handler opens its own session and commits
  for real.

Why this module has to commit, and what that costs
--------------------------------------------------
Every other integration test runs inside one transaction that is rolled back, with the
application's session bound to the same connection. That cannot work here. Inserting a child row
(a refresh token) takes a `FOR KEY SHARE` lock on its parent `users` row, so a `DELETE FROM users`
issued on a *second* connection would block until the first transaction ended - the test would
wait on itself and then time out. Separate connections only see each other's committed work, so
the arrangement and the application have to agree about what is committed.

Hence `writes_committed`, and hence the `clean_slate` fixture, which purges this module's rows
before and after and asserts the post-condition rather than assuming it.

**What is left behind, stated rather than discovered.** Logging in writes `login_succeeded` audit
rows, and `audit_events` is append-only: the trigger from migration 0005 refuses `DELETE` even
to the schema owner, and the runtime role has no `DELETE` grant either. So the cleanup deletes
the users, the `ON DELETE SET NULL` on `actor_user_id` anonymises their events, and those
anonymised rows stay in the test database for good. That is not new - `test_register_concurrency`
has done the same since 2a - and it is the append-only control working as designed, not a leak.
It is worth knowing before wondering why the test database's `audit_events` grows.
"""

from __future__ import annotations

import io
import logging
import uuid
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy import text as text_
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.core import security
from app.core.security import hash_password
from app.main import create_app
from app.models.user import User, normalize_email
from tests.conftest import make_settings
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    INVALID_REFRESH_DETAIL,
    ME_PATH,
    PASSWORD,
    auth,
    events,
    login_pair,
    refresh,
)

# writes_committed: these three really commit, for the locking reason in the docstring above.
# The marker makes that selectable (`-m "not writes_committed"`) and flags it for review.
pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]


# Deliberately distinct from every address used by the rolled-back modules. These rows are really
# committed, so a shared address would couple two files together through the database - and the
# failure would show up as a mystery duplicate in whichever file ran second.
DELETED_SUBJECT_EMAIL = "deleted-subject@example.com"
DELETED_REFRESHER_EMAIL = "deleted-refresher@example.com"
DEACTIVATED_SUBJECT_EMAIL = "deactivated-subject@example.com"

MODULE_EMAILS = (
    DELETED_SUBJECT_EMAIL,
    DELETED_REFRESHER_EMAIL,
    DEACTIVATED_SUBJECT_EMAIL,
)


# --------------------------------------------------------------------------------- arrangement
#
# Three helpers, one per role, and which role each uses is the point of the module.


def _create_committed_user(owner_engine: Engine, email: str) -> uuid.UUID:
    """A real, committed, active user - created as the OWNER.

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


def _delete_committed_user(owner_engine: Engine, user_id: uuid.UUID) -> None:
    """Delete a user - as the OWNER, because the application cannot and must not.

    `apiguard_app` holds `SELECT, INSERT, UPDATE` on `users` and no `DELETE`, derived from what
    the code actually does. This statement is arrangement, not behaviour under test; the request
    that follows it is what runs as the runtime role.
    """
    with Session(owner_engine) as session:
        session.execute(delete(User).where(User.id == user_id))
        session.commit()


def _deactivate_committed_user(runtime_engine: Engine, user_id: uuid.UUID) -> None:
    """Switch an account off - as the RUNTIME role, which genuinely has this privilege.

    Not an escalation, and the contrast with the function above is deliberate: deactivation is
    something the application is granted (`UPDATE on users`) and deletion is not. Using the owner
    here too would have blurred a distinction the privilege model exists to draw.
    """
    with Session(runtime_engine) as session:
        session.execute(update(User).where(User.id == user_id).values(is_active=False))
        session.commit()


@pytest.fixture
def clean_slate(owner_engine: Engine) -> Iterator[None]:
    """Remove this module's users before and after, and prove none were left behind.

    The post-condition is asserted rather than assumed: if this cleanup ever regresses, this
    module must be what says so, instead of an unrelated test failing later with a duplicate
    address nobody can trace.

    As the schema owner, because deleting a `users` row needs `DELETE on users` and granting that
    to `apiguard_app` to make a test fixture work would widen production's privileges to suit the
    harness. Only the cleanup escalates.
    """

    def purge() -> None:
        with Session(owner_engine) as session:
            session.execute(delete(User).where(User.email.in_(MODULE_EMAILS)))
            session.commit()

    purge()
    yield
    purge()
    with Session(owner_engine) as session:
        remaining = session.scalar(
            select(func.count()).select_from(User).where(User.email.in_(MODULE_EMAILS))
        )
    assert remaining == 0, "the deleted-subject tests left users behind in the test database"


@pytest.fixture
def live_client(runtime_database_url: SecretStr) -> Iterator[Callable[[], TestClient]]:
    """Build a client whose requests really commit, connected as `apiguard_app`.

    The important thing is what is **absent**: there is no
    `app.dependency_overrides[get_db] = ...`. Without the override, `get_db` takes a session from
    the application's own factory on its own engine, so the handler's `commit()` is a real commit
    - which is what lets the owner's connection, in a different transaction, see the rows these
    requests create and delete the user underneath them.

    A factory rather than a client, so a test can open a second client after changing the database
    underneath the first and prove the behaviour on a *fresh* connection as well as a reused one.

    Two restores, both for reasons this suite has been bitten by before:

    - `create_app()` calls `configure_logging()`, which REPLACES the root logger's handlers. The
      `captured_logs` fixture installs its buffer there, so without the save/restore, building an
      application would throw that buffer away and every log assertion would be made against an
      empty string.
    - `create_app()` installs process-wide Argon2 parameters, so they are put back for the same
      reason `app_factory` does it: building an application must not change what later tests pay
      per hash.
    """
    original_params = security.current_params()
    clients: list[TestClient] = []

    def build() -> TestClient:
        root = logging.getLogger()
        previous_handlers, previous_level = root.handlers, root.level
        application = create_app(
            make_settings(database_url=runtime_database_url.get_secret_value())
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


# --------------------------------------------------------------------------------- the tests
#
# The first test is about this module rather than about the application. Without it, the three
# below would pass just as happily if a future edit pointed `live_client` at the owner's URL - and
# the whole reason this file exists is that they used to.


def test_the_requests_under_test_really_run_as_the_runtime_role(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """Non-vacuity for the rebuild itself: the right role, and the escalation is necessary.

    Two claims, because either one alone would be satisfiable by an accident:

    1. **The application connects as the runtime role.** Read from the live session with
       `current_user`, not from the URL string, so a credential that silently resolved to
       something else would be caught.
    2. **That role genuinely cannot delete a user.** This is what makes the owner's engine in
       `_delete_committed_user` a necessity rather than a habit. If `DELETE on users` were ever
       granted, the arrangement could stop escalating - and this assertion would be the thing
       that noticed, instead of nobody noticing that production had gained the privilege.
    """
    client = live_client()
    session_factory = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as session:
        assert session.scalar(text_("SELECT current_user")) == "apiguard_app"
        with pytest.raises(ProgrammingError, match="permission denied for table users"):
            session.execute(text_("DELETE FROM users WHERE false"))
        session.rollback()

    # And the owner's engine, which the arrangement uses, is a different role.
    with Session(owner_engine) as owner_session:
        assert owner_session.scalar(text_("SELECT current_user")) != "apiguard_app"


def test_a_token_for_a_deleted_user_is_refused(
    live_client: Callable[[], TestClient],
    owner_engine: Engine,
    captured_logs: io.StringIO,
    clean_slate: None,
) -> None:
    """The same control as the `is_active` check, in the harder case: no row left to check.

    A dependency that looked the user up and then wrote `if user and not user.is_active` the wrong
    way round - or that trusted the token's `sub` without a lookup at all - would hand the caller
    a 500 here, or worse, authenticate a ghost.

    Now also a test that the **runtime role** can take this path. `get_active_user` is a primary-
    key `SELECT` on `users` and the family check is a `SELECT` on `refresh_token_families`; both
    are grants `apiguard_app` holds, and until this rebuild nothing asserted that while actually
    connected as it.

    Why the log reason is asserted and not just the 401
    ---------------------------------------------------
    Found by running the non-vacuity probe rather than by reasoning: with `get_active_user`
    weakened to hand back a ghost `User` for a missing row, **this test still passed**. Deleting a
    user cascades to `refresh_token_families`, so the `fid` check refuses the request a moment
    later and the status code is 401 either way. Two independent mechanisms producing the same
    answer is exactly the defence in depth this project wants - and it means a test that asserts
    only the answer cannot tell you which mechanism is still working.

    So the reason is pinned. `subject_deleted` is written by one branch in `app/api/deps.py`, and
    it is the branch this test is named after. The family check has its own test
    (`test_refresh.py`), which is the right place for it.
    """
    client = live_client()
    user_id = _create_committed_user(owner_engine, DELETED_SUBJECT_EMAIL)
    token = login_pair(client, DELETED_SUBJECT_EMAIL)["access_token"]
    assert client.get(ME_PATH, headers=auth(token)).status_code == 200

    _delete_committed_user(owner_engine, user_id)

    response = client.get(ME_PATH, headers=auth(token))

    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL

    reasons = [
        event["reason"]
        for event in events(captured_logs)
        if event.get("msg") == "token_subject_not_servable"
    ]
    assert reasons == ["subject_deleted"], (
        "the request must have been refused by the subject lookup, not only by the family check"
    )


def test_a_deleted_user_cannot_refresh(
    live_client: Callable[[], TestClient], owner_engine: Engine, clean_slate: None
) -> None:
    """Harder case on the refresh path: the CASCADE means there may be no row left to find.

    Deleting the user cascades to `refresh_token_families` and from there to `refresh_tokens`, so
    the presented token hashes to nothing. Whatever the storage does, the answer must be a 401 and
    not a 500 - and a 500 is the plausible outcome of code that assumes the user row is still
    there.
    """
    user_id = _create_committed_user(owner_engine, DELETED_REFRESHER_EMAIL)
    client = live_client()
    tokens = login_pair(client, DELETED_REFRESHER_EMAIL)

    _delete_committed_user(owner_engine, user_id)

    response = refresh(client, tokens["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL


def test_deleted_and_deactivated_subjects_are_logged_differently_but_answered_identically(
    live_client: Callable[[], TestClient],
    owner_engine: Engine,
    runtime_engine: Engine,
    captured_logs: io.StringIO,
    clean_slate: None,
) -> None:
    """Decision D6: the response is for the caller, the log is for us.

    Both cases are a token naming a subject we will not serve, and the caller must not be able to
    tell which - so the two responses are compared byte-for-byte, with a shared `X-Request-ID`
    holding constant the one field designed to differ. The internal log, by contrast, must
    distinguish them: a deleted subject can mean a deletion raced a request in flight or that
    somebody is replaying a token from a long-dead account, while a deactivated subject is routine
    for a minute after an admin switches someone off and interesting only if it keeps happening.
    One log line for both throws that away.

    The two arrangements also use two different credentials on purpose - deactivation as
    `apiguard_app`, deletion as the owner - which is the privilege model restated as a test:
    switching an account off is something the application does, and deleting one is not.
    """
    shared = {"X-Request-ID": "identical-request-id"}

    deactivated_id = _create_committed_user(owner_engine, DEACTIVATED_SUBJECT_EMAIL)
    deleted_id = _create_committed_user(owner_engine, DELETED_SUBJECT_EMAIL)

    client = live_client()
    deactivated_token = login_pair(client, DEACTIVATED_SUBJECT_EMAIL)["access_token"]
    deleted_token = login_pair(client, DELETED_SUBJECT_EMAIL)["access_token"]

    _deactivate_committed_user(runtime_engine, deactivated_id)
    deactivated_response = client.get(ME_PATH, headers={**auth(deactivated_token), **shared})

    _delete_committed_user(owner_engine, deleted_id)
    deleted_response = client.get(ME_PATH, headers={**auth(deleted_token), **shared})

    assert deactivated_response.status_code == deleted_response.status_code == 401
    # Indistinguishable to the client: body AND headers.
    assert deactivated_response.content == deleted_response.content
    assert dict(deactivated_response.headers) == dict(deleted_response.headers)

    # Distinguishable to us.
    log_events = [
        event for event in events(captured_logs) if event.get("msg") == "token_subject_not_servable"
    ]
    reasons = {event["reason"]: event["user_id"] for event in log_events}
    assert reasons.keys() == {"subject_deactivated", "subject_deleted"}
    assert reasons["subject_deleted"] == str(deleted_id)
    assert reasons["subject_deactivated"] == str(deactivated_id)
