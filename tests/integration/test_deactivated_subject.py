"""What the API does to a deactivated account, tested under the runtime role's privileges.

Phase 4b. **These six tests used to live in `test_login.py` and `test_refresh.py`**, where their
arrangement wrote `is_active` through the application's own connection:

    user.is_active = False
    db_session.commit()

That was legal because migration 0012 granted the runtime role column-level
``UPDATE (is_active)`` on ``users`` - and 0012 named that grant, out loud, as **the one entry in
the privilege inventory without a call site**, kept only because these six arrangements needed
it. Decision **D13** set the deadline and migration 0013 met it: the grant is gone, switching an
account off is an operator act performed with the schema owner's credential
(`app/scripts/user_status.py`), and the arrangements had to move.

Why they could not simply escalate in place
-------------------------------------------
The rule at the top of this package's `conftest.py` is **escalate the setup step, not the test**,
and the obvious reading of it - swap `db_session` for a session on the owner's engine - does not
work here. The suite's isolation is one transaction on one connection, rolled back at the end,
with the application's session bound to the same connection. Every row in those tests is
therefore **uncommitted**, and a second connection on another credential cannot see an
uncommitted row: the owner's `UPDATE` would match zero rows and the test would assert nothing
while passing.

So the six are rebuilt as ``writes_committed`` tests, exactly as the three deleted-subject tests
were on 2026-12-02 and for the same reason: the arrangement commits through the **owner's**
engine, and every request under test goes through an application connected as ``apiguard_app``
with **no ``get_db`` override**, so the handler opens its own session and commits for real.

What that costs, stated rather than discovered
-----------------------------------------------
These tests now really write to the test database and clean up after themselves, and two of them
(`test_the_three_login_failure_responses_are_byte_identical` and
`test_every_refresh_failure_returns_a_byte_identical_body`) are this project's headline API2
evidence - so the most important assertions in the suite moved onto the most delicate harness in
it. The `clean_slate` fixture purges before and after and **asserts the post-condition** rather
than assuming it, so a regression in the cleanup is reported by this module instead of surfacing
three modules later as a duplicate address nobody can trace.

What is left behind is the same as the deleted-subject module's and is documented in
`tests/integration/committed_helpers.py`: the `login_succeeded` and `login_failed` rows these
tests write cannot be deleted by anybody - `audit_events` is append-only - so deleting the users
anonymises them via `ON DELETE SET NULL` and the anonymised rows stay. That is the append-only
control working as designed.

One test is new rather than moved
----------------------------------
`test_the_runtime_role_cannot_switch_an_account_off` is the non-vacuity check for the whole
rebuild: it proves the escalation in the arrangement is a **necessity** and not a habit. Without
it, every test below would pass just as happily if the grant came back, and the only thing left
disagreeing would be the privilege inventory - which somebody would then "fix".
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy import text as text_
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.models.user import User
from tests.integration.auth_helpers import (
    AUTH_FAILURE_DETAIL,
    INVALID_REFRESH_DETAIL,
    LOGIN_FAILURE_DETAIL,
    ME_PATH,
    UNKNOWN_EMAIL,
    WRONG_PASSWORD,
    auth,
    events,
    family_rows,
    login,
    login_pair,
    refresh,
    refresh_row,
)
from tests.integration.committed_helpers import (
    count_committed_users,
    create_committed_user,
    deactivate_committed_user,
    expire_committed_token,
    purge_committed_users,
)

# writes_committed: these really commit, for the locking reason the docstring above gives. The
# marker makes that selectable (`-m "not writes_committed"`) and flags it for review.
pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]


# Deliberately distinct from every address used by the rolled-back modules, and from the
# deleted-subject module's. These rows are really committed, so a shared address would couple two
# files together through the database - and the failure would show up as a mystery duplicate in
# whichever file ran second.
DEACTIVATED_EMAIL = "deactivated-login@example.com"
DEACTIVATED_REFRESHER_EMAIL = "deactivated-refresher@example.com"
DEACTIVATED_TOKEN_HOLDER_EMAIL = "deactivated-token-holder@example.com"
DEACTIVATED_LOGGED_EMAIL = "deactivated-logged@example.com"
BYTE_IDENTICAL_EMAIL = "deactivated-identical@example.com"
REFRESH_IDENTICAL_EMAIL = "deactivated-refresh-identical@example.com"

MODULE_EMAILS = (
    DEACTIVATED_EMAIL,
    DEACTIVATED_REFRESHER_EMAIL,
    DEACTIVATED_TOKEN_HOLDER_EMAIL,
    DEACTIVATED_LOGGED_EMAIL,
    BYTE_IDENTICAL_EMAIL,
    REFRESH_IDENTICAL_EMAIL,
)


@pytest.fixture(autouse=True)
def clean_slate(owner_engine: Engine) -> Iterator[None]:
    """Remove this module's users before **and** after each test, and prove none were left.

    ``autouse``, unlike the deleted-subject module's equivalent, and that is deliberate: every
    test here commits a user, so a test that forgot to request the fixture would leave a row
    behind and the *next* test to use that address would fail with a duplicate - a failure that
    names the wrong test. Making it automatic means the isolation is a property of the module
    rather than of each author remembering.

    Written as a generator so the post-condition assertion runs after the test body.
    """
    purge_committed_users(owner_engine, MODULE_EMAILS)
    yield
    purge_committed_users(owner_engine, MODULE_EMAILS)
    assert count_committed_users(owner_engine, MODULE_EMAILS) == 0, (
        "the deactivated-subject tests left users behind in the test database"
    )


# ------------------------------------------------------------------- non-vacuity for the rebuild


def test_the_runtime_role_cannot_switch_an_account_off(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """**Why the arrangement escalates.** Three claims, because any one alone is satisfiable.

    1. **The application connects as the runtime role.** Read from the live session with
       ``current_user``, not from a URL string, so a credential that silently resolved to
       something else would be caught here rather than making every test below weaker.
    2. **That role genuinely cannot write ``is_active``.** This is what makes
       `deactivate_committed_user`'s use of the owner's engine a necessity rather than a habit.
       If migration 0013 were ever reverted - or the grant re-added by hand - this is the
       assertion that notices, instead of nobody noticing that production had regained the
       privilege and the six tests below quietly going back to proving less.
    3. **The owner's engine is a different role**, so the escalation is a real one.

    The statement carries no ``WHERE``, deliberately: it must be refused before it can match a
    row, so a refusal cannot be mistaken for "there happened to be nothing to update".
    """
    client = live_client()
    session_factory = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as session:
        assert session.scalar(text_("SELECT current_user")) == "apiguard_app"
        with pytest.raises(ProgrammingError, match="permission denied for table users"):
            session.execute(text_("UPDATE users SET is_active = false"))
        session.rollback()

    with Session(owner_engine) as owner_session:
        assert owner_session.scalar(text_("SELECT current_user")) != "apiguard_app"


# ------------------------------------------------------------------------------------- login


def test_an_inactive_user_cannot_log_in(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """The simplest statement of the control, and the first assertion is not decoration.

    The login is proved to work *before* deactivation, so a failure caused by something unrelated
    - a wrong password in the arrangement, a hash format mismatch - cannot make the second half
    pass for the wrong reason.
    """
    user_id = create_committed_user(owner_engine, DEACTIVATED_EMAIL)
    client = live_client()
    assert login(client, DEACTIVATED_EMAIL).status_code == 200

    deactivate_committed_user(owner_engine, user_id)

    response = login(client, DEACTIVATED_EMAIL)

    assert response.status_code == 401
    assert response.json()["detail"] == LOGIN_FAILURE_DETAIL


def test_the_three_login_failure_responses_are_byte_identical(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """The headline API2 assertion: unknown email, wrong password and deactivated account must
    be indistinguishable on the wire.

    Note the ``X-Request-ID`` header. Our error envelope includes a request id, which differs per
    request by design - so the three bodies could never be byte-identical unless the three
    requests shared one. Supplying the same (validated, boring) id is the honest way to compare
    them: it holds the one field that is *supposed* to differ constant, so any remaining
    difference is a real leak. Without this the test would have to normalise the bodies, and a
    normalising test can be made to pass by normalising away the very thing it should catch.

    Moved here in Phase 4b with its arrangement escalated to the owner's engine (D13). The
    assertions are unchanged, which is the property the move had to preserve: this is the test
    that would catch a `Content-Length` differing by one byte between a deactivated account and
    an address that was never registered.
    """
    shared = {"X-Request-ID": "identical-request-id"}
    user_id = create_committed_user(owner_engine, BYTE_IDENTICAL_EMAIL)
    client = live_client()

    unknown = login(client, email=UNKNOWN_EMAIL, headers=shared)
    wrong_password = login(client, email=BYTE_IDENTICAL_EMAIL, password=WRONG_PASSWORD,
                           headers=shared)

    deactivate_committed_user(owner_engine, user_id)
    inactive = login(client, email=BYTE_IDENTICAL_EMAIL, headers=shared)

    responses = {"unknown": unknown, "wrong_password": wrong_password, "inactive": inactive}
    for label, response in responses.items():
        assert response.status_code == 401, label

    bodies = {label: response.content for label, response in responses.items()}
    assert len(set(bodies.values())) == 1, f"bodies differ: {bodies}"
    # Headers too: a differing Content-Length, or a WWW-Authenticate present on only one path,
    # would leak exactly as much as a differing body.
    header_sets = {label: dict(response.headers) for label, response in responses.items()}
    assert len({json.dumps(h, sort_keys=True) for h in header_sets.values()}) == 1, header_sets


def test_an_inactive_login_logs_its_own_distinct_reason(
    live_client: Callable[[], TestClient], owner_engine: Engine, captured_logs: io.StringIO
) -> None:
    """Decision D6: the response is byte-identical, the log distinguishes every reason.

    `inactive_user` is one of the six reasons D6 requires the internal log to tell apart, and the
    only one reachable by deactivating an account - so without this test the response-level
    indistinguishability above could be satisfied by a system that also could not tell the three
    apart internally, which is the opposite of what D6 asks for.
    """
    user_id = create_committed_user(owner_engine, DEACTIVATED_LOGGED_EMAIL)
    client = live_client()
    deactivate_committed_user(owner_engine, user_id)

    assert login(client, DEACTIVATED_LOGGED_EMAIL).status_code == 401

    log_events = [e for e in events(captured_logs) if e.get("msg") == "login_failed"]
    assert len(log_events) == 1
    assert log_events[0]["reason"] == "inactive_user"
    assert log_events[0]["user_id"] == str(user_id)


# ------------------------------------------------------- the database is consulted per request


def test_a_token_stops_working_the_moment_the_user_is_deactivated(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """The whole reason `get_active_user()` reads the database on every request.

    The token is still perfectly valid - correct signature, unexpired, right issuer, right
    audience. If the token alone were trusted, deactivating an account would take effect up to
    15 minutes later, because a self-contained token cannot be un-issued. For an account being
    locked *because* of abuse, those are the minutes that matter.

    The first assertion is not decoration: without it, a bug that rejected the token for some
    unrelated reason would make the second assertion pass for the wrong reason.

    **Now also a test that the deactivation really is an operator act.** The arrangement runs as
    the schema owner, so what this proves is the production path end to end: an operator switches
    the account off with a credential the web process does not hold, and the web process - which
    cannot have made that change itself - refuses the next request.
    """
    user_id = create_committed_user(owner_engine, DEACTIVATED_TOKEN_HOLDER_EMAIL)
    client = live_client()
    token = login_pair(client, DEACTIVATED_TOKEN_HOLDER_EMAIL)["access_token"]
    assert client.get(ME_PATH, headers=auth(token)).status_code == 200

    deactivate_committed_user(owner_engine, user_id)

    response = client.get(ME_PATH, headers=auth(token))
    assert response.status_code == 401
    assert response.json()["detail"] == AUTH_FAILURE_DETAIL


# ------------------------------------------------------------------------------------ refresh


def test_a_deactivated_user_cannot_refresh_and_the_family_dies(
    live_client: Callable[[], TestClient], owner_engine: Engine, runtime_engine: Engine
) -> None:
    """Deactivation has to reach the refresh chain, not just the access token.

    Leaving the rest of the family live would mean a deactivated user's session could be resumed
    with any other token in it - the same mistake as trusting an access token's claims.

    The family rows are read on the **runtime** engine, because `SELECT on refresh_tokens` is the
    application's own privilege and reading them as the owner would say nothing about whether the
    role that has to see them can.
    """
    user_id = create_committed_user(owner_engine, DEACTIVATED_REFRESHER_EMAIL)
    client = live_client()
    tokens = login_pair(client, DEACTIVATED_REFRESHER_EMAIL)

    with Session(runtime_engine) as session:
        row = refresh_row(session, tokens["refresh_token"])
        assert row is not None
        family_id = row.family_id

    deactivate_committed_user(owner_engine, user_id)

    response = refresh(client, tokens["refresh_token"])

    assert response.status_code == 401
    assert response.json()["detail"] == INVALID_REFRESH_DETAIL
    with Session(runtime_engine) as session:
        rows = family_rows(session, family_id)
        assert rows, "the family should still have rows; only their revoked_at changes"
        assert all(row.revoked_at is not None for row in rows)


def test_every_refresh_failure_returns_a_byte_identical_body(
    live_client: Callable[[], TestClient], owner_engine: Engine, runtime_engine: Engine
) -> None:
    """Why this matters more here than on login.

    "This token was already used" versus "this token never existed" tells an attacker holding a
    stolen token whether the victim has refreshed since the theft - which is exactly what tells
    them whether to act now or wait. So the four outcomes are compared byte-for-byte, with a
    shared X-Request-ID holding constant the one field designed to differ.

    Moved here in 4b because one of its four cases - `inactive` - needs an arrangement the
    application's credential may no longer perform. The other three are unchanged, and the
    `expired` case deliberately still runs on the **runtime** engine: `UPDATE on refresh_tokens`
    is a privilege the application really holds and really uses on every rotation, so escalating
    that step too would have blurred the distinction this module exists to draw.
    """
    shared = {"X-Request-ID": "identical-request-id"}
    user_id = create_committed_user(owner_engine, REFRESH_IDENTICAL_EMAIL)
    client = live_client()

    unknown = refresh(client, "never-issued-at-all", headers=shared)

    rotated_away = login_pair(client, REFRESH_IDENTICAL_EMAIL)
    refresh(client, rotated_away["refresh_token"])
    reused = refresh(client, rotated_away["refresh_token"], headers=shared)

    expiring = login_pair(client, REFRESH_IDENTICAL_EMAIL)
    expire_committed_token(runtime_engine, expiring["refresh_token"])
    expired = refresh(client, expiring["refresh_token"], headers=shared)

    inactive_session = login_pair(client, REFRESH_IDENTICAL_EMAIL)
    deactivate_committed_user(owner_engine, user_id)
    inactive = refresh(client, inactive_session["refresh_token"], headers=shared)

    responses = {
        "unknown": unknown,
        "reused": reused,
        "expired": expired,
        "inactive": inactive,
    }
    for label, response in responses.items():
        assert response.status_code == 401, label

    bodies = {label: r.content for label, r in responses.items()}
    assert len(set(bodies.values())) == 1, f"bodies differ: {bodies}"
    headers = {label: json.dumps(dict(r.headers), sort_keys=True) for label, r in responses.items()}
    assert len(set(headers.values())) == 1, headers


# ---------------------------------------------------------------------------------- the pair


def test_an_account_switched_back_on_can_log_in_again(
    live_client: Callable[[], TestClient], owner_engine: Engine
) -> None:
    """Non-vacuity for the whole module: deactivation is reversible, and reversing it works.

    Every test above asserts a refusal. A system that had simply broken login for this module's
    addresses - a bad hash in the arrangement, a login path that always 401s for a committed user
    - would satisfy all of them. This is the test that cannot pass in that world.

    The reactivation goes through the owner's engine directly rather than through
    `app/scripts/user_status.py`, for the reason `committed_helpers.py` gives: the script's own
    behaviour is `test_user_status_script.py`'s subject, and a test that arranged through it would
    be asserting two things at once and failing for either.
    """
    user_id = create_committed_user(owner_engine, DEACTIVATED_EMAIL)
    client = live_client()
    deactivate_committed_user(owner_engine, user_id)
    assert login(client, DEACTIVATED_EMAIL).status_code == 401

    with Session(owner_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        user.is_active = True
        session.commit()

    assert login(client, DEACTIVATED_EMAIL).status_code == 200
