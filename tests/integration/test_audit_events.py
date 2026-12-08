"""Audit events: what is written, what is refused, and that it is append-only (Phase 2c-3).

A note on scoping that matters for every test here
--------------------------------------------------
`audit_events` is append-only, so a test that commits **cannot clean up after itself** — the
trigger refuses `DELETE` and `TRUNCATE`. The two `writes_committed` concurrency tests therefore
leave rows behind permanently, and the test database accumulates them.

Consequently **no test in this file asserts on the whole table.** Every query is scoped to the
user the test created. That is not a workaround: it is the same discipline the endpoint itself
needs, and a test that asserted `count(audit_events) == 1` would be asserting something about
the database's history rather than about the code.
"""

from __future__ import annotations

import re
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.models.audit import AUDIT_EVENT_TYPES, AuditEvent, AuditEventType
from app.models.user import User
from app.services.audit_service import (
    METADATA_SCHEMAS,
    LoginFailedMetadata,
    LogoutMetadata,
    NoMetadata,
    record_event,
)
from tests.integration.auth_helpers import (
    EMAIL,
    LOGIN_PATH,
    OTHER_EMAIL,
    PASSWORD,
    REGISTER_PATH,
    UNKNOWN_EMAIL,
    WRONG_PASSWORD,
    login,
    login_pair,
    logout,
    refresh,
)

pytestmark = pytest.mark.integration


def events_of(db: Session, user: User, event_type: str | None = None) -> list[AuditEvent]:
    """This user's audit rows, oldest first. Always scoped — see the module docstring."""
    statement = (
        select(AuditEvent)
        .where(AuditEvent.actor_user_id == user.id)
        .order_by(AuditEvent.event_time, AuditEvent.id)
    )
    if event_type is not None:
        statement = statement.where(AuditEvent.event_type == event_type)
    return list(db.scalars(statement))


def user_by_email(db: Session, email: str) -> User:
    row = db.scalar(select(User).where(User.email == email))
    assert row is not None, f"expected a user for {email}"
    return row


# ------------------------------------------------------------------ the allow-list


def test_the_audit_event_types_match_the_model(connection: Connection) -> None:
    """The database's CHECK constraint and ``AUDIT_EVENT_TYPES`` must list exactly the same set.

    **This test is named in the docstrings of migrations 0009-0013, which have claimed since
    Phase 3c-2 that it "keeps them in step". It did not exist until Phase 4b** - the claim was
    written before the test was, and nothing caught that because nothing checks a docstring.
    Written now rather than the claims deleted, because the claims are the right ones: a
    migration may not import application code, so the list of event types genuinely exists twice
    by necessity, and the only thing that can hold two necessary copies together is an assertion.

    What it catches that the two tests below do not: a migration that widened the model's tuple
    and forgot the constraint - in which case `record_event` happily builds a row that the
    database then refuses, so the *first* use of the new event type is a 500 in whatever code
    path shipped it. Or the reverse, a constraint widened without the model, which leaves an
    event type the database accepts and no call site can name.

    The constraint's expression is read back from ``pg_constraint`` and the quoted literals are
    extracted from it, so this compares what PostgreSQL is **enforcing** rather than what the
    latest migration file says. A hand-altered constraint on a developer's database is as much a
    finding as a missing migration, and it is the one a reader would never think to check.

    The literals are matched as ``'name'::`` and not as ``'name'::text``, because PostgreSQL
    normalises the migration's ``event_type IN (...)`` into
    ``(event_type)::text = ANY (ARRAY['user_registered'::character varying, ...])`` - the
    *column* is cast to text and each literal to ``character varying``. Measured, not assumed:
    the first version of this test looked for ``::text`` on the literals, matched nothing, and
    reported every event type as missing from the database. A regex that finds nothing is the
    failure mode a test like this has, which is why the assertion below prints both differences
    rather than a bare inequality.
    """
    expression = connection.scalar(
        text("""
            SELECT pg_get_constraintdef(c.oid)
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = 'public'
              AND t.relname = 'audit_events'
              AND c.conname = 'ck_audit_events_event_type_allowed'
        """)
    )
    assert expression, "the event-type CHECK constraint is missing from audit_events"

    enforced = set(re.findall(r"'([a-z_]+)'::", expression))
    assert enforced == set(AUDIT_EVENT_TYPES), (
        "the database's CHECK constraint and app/models/audit.py disagree about the event types. "
        f"only in the database: {sorted(enforced - set(AUDIT_EVENT_TYPES))}; "
        f"only in the model: {sorted(set(AUDIT_EVENT_TYPES) - enforced)}"
    )


def test_every_allowed_event_type_has_a_metadata_schema() -> None:
    """The two lists must agree, or an event type exists that nothing validates.

    ``AUDIT_EVENT_TYPES`` is what the database's CHECK constraint permits;
    ``METADATA_SCHEMAS`` is what the service will validate. A type in the first and not the
    second is an event that can be written with unchecked metadata the moment somebody adds a
    call site.
    """
    assert set(METADATA_SCHEMAS) == set(AUDIT_EVENT_TYPES)


@pytest.mark.parametrize("event_type", AUDIT_EVENT_TYPES)
def test_metadata_refuses_fields_that_must_never_be_stored(event_type: str) -> None:
    """``extra="forbid"`` is the control, asserted against the fields we actually fear.

    These are not arbitrary names. They are the values that happen to be in scope at each call
    site - the address that failed to log in, the source that sent it, the token that was
    replayed - which is exactly what gets added to a metadata dict by somebody being helpful.
    """
    schema = METADATA_SCHEMAS[event_type]
    for forbidden in ("email", "ip", "client_ip", "token", "refresh_token", "password",
                      "password_hash", "token_hash", "user_agent"):
        with pytest.raises(ValueError):
            schema(**{forbidden: "x"})  # type: ignore[arg-type]


def test_recording_an_event_with_the_wrong_metadata_type_is_refused(
    db_session: Session, user: User
) -> None:
    """A programming error, caught at the call site rather than stored.

    Without this, handing a ``LogoutMetadata`` to a ``login_failed`` event would write a row
    whose metadata no reader expects - and ``summarize()`` would silently render the generic
    fallback, so the bug would surface as a vague sentence on a user's security page rather
    than as an error.
    """
    with pytest.raises(TypeError, match="requires LoginFailedMetadata"):
        record_event(
            db_session,
            AuditEventType.LOGIN_FAILED,
            actor_user_id=user.id,
            metadata=LogoutMetadata(revoked_session_count=1),
        )


# ------------------------------------------------------------------ what gets written


def test_registration_writes_exactly_one_event(client: TestClient, db_session: Session) -> None:
    response = client.post(
        REGISTER_PATH, json={"email": "audited@example.com", "password": PASSWORD}
    )
    assert response.status_code == 201, response.text

    registered = user_by_email(db_session, "audited@example.com")
    rows = events_of(db_session, registered)

    assert [row.event_type for row in rows] == [AuditEventType.USER_REGISTERED]
    assert rows[0].resource_type == "user"
    assert rows[0].resource_id == registered.id
    assert rows[0].event_metadata == {}


def test_a_successful_login_writes_exactly_one_event(
    client: TestClient, db_session: Session, user: User
) -> None:
    login_pair(client, EMAIL, PASSWORD)

    logins = events_of(db_session, user, AuditEventType.LOGIN_SUCCEEDED)
    assert len(logins) == 1
    assert logins[0].event_metadata == {}


def test_a_failed_login_for_an_existing_account_records_the_reason(
    client: TestClient, db_session: Session, user: User
) -> None:
    """The reason is stored even though the 401 must not reveal it (D6).

    Not a contradiction: the response is read by whoever sent the request, and this row is read
    only by the account's owner. Withholding "your password was wrong" from the owner *as well*
    as from an attacker would be one restriction too many.
    """
    assert login(client, email=EMAIL, password=WRONG_PASSWORD).status_code == 401

    failures = events_of(db_session, user, AuditEventType.LOGIN_FAILED)
    assert len(failures) == 1
    assert failures[0].event_metadata == {"reason": "bad_password"}


def test_a_failed_login_for_an_unknown_address_writes_no_row(
    client: TestClient, db_session: Session, user: User
) -> None:
    """The decision that keeps this table from being an anonymous write amplifier.

    An attacker chooses how many made-up addresses to POST, and the table is append-only by
    design - so there is no cleanup path to lean on, and the control that makes it evidence is
    the same control that makes unbounded growth unfixable. Those failures stay in the log,
    where volume is survivable because logs rotate.

    Asserted on the *whole table's* count for this one case, because the claim is that NO row
    exists anywhere - scoped by the only thing available, which is that no user matches.
    """
    before = db_session.scalar(select(AuditEvent.id).limit(1))
    total_before = len(list(db_session.scalars(select(AuditEvent.id))))

    assert login(client, email=UNKNOWN_EMAIL, password=PASSWORD).status_code == 401

    total_after = len(list(db_session.scalars(select(AuditEvent.id))))
    assert total_after == total_before, "an unknown address must not write an audit row"
    assert db_session.scalar(select(AuditEvent.id).limit(1)) == before


def test_logout_writes_one_event_with_the_session_count(
    client: TestClient, db_session: Session, user: User
) -> None:
    pair = login_pair(client, EMAIL, PASSWORD)
    assert logout(client, pair["access_token"], pair["refresh_token"]).status_code == 200

    logouts = events_of(db_session, user, AuditEventType.LOGOUT)
    assert len(logouts) == 1
    assert logouts[0].event_metadata == {"revoked_session_count": 1}
    assert logouts[0].resource_type == "session"


def test_reuse_detection_writes_one_event_carrying_the_family(
    client: TestClient, db_session: Session, user: User
) -> None:
    pair = login_pair(client, EMAIL, PASSWORD)
    rotated = refresh(client, pair["refresh_token"])
    assert rotated.status_code == 200
    assert refresh(client, pair["refresh_token"]).status_code == 401  # reuse

    detections = events_of(db_session, user, AuditEventType.REFRESH_REUSE_DETECTED)
    assert len(detections) == 1
    family_id = detections[0].event_metadata["family_id"]
    # A real family id, and the one this session actually belongs to.
    assert detections[0].resource_id == uuid.UUID(family_id)
    assert detections[0].resource_type == "session"


def test_a_plain_rotation_writes_no_event(
    client: TestClient, db_session: Session, user: User
) -> None:
    """``token_refreshed`` is deliberately not audited.

    It is legitimate and relentless - every live client, every fifteen minutes, forever - so it
    would be the overwhelming majority of rows and would bury the handful that mean something.
    A page where the user scrolls past two hundred "token refreshed" lines to find "a session
    token was reused" has made the important event harder to see.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    before = len(events_of(db_session, user))

    assert refresh(client, pair["refresh_token"]).status_code == 200

    assert len(events_of(db_session, user)) == before


def test_a_rate_limited_request_writes_no_event(rate_limited, db_session: Session) -> None:
    """``rate_limited`` is deliberately not audited: it is entirely attacker-driven.

    A row per refusal would hand an anonymous caller a write amplifier on an append-only table
    - using the rate limiter, whose whole job is to *bound* attacker-driven work, as the
    trigger.
    """
    api = rate_limited(register_rate_limit_per_ip=1)
    total_before = len(list(db_session.scalars(select(AuditEvent.id))))

    first = api.client.post(
        REGISTER_PATH, json={"email": "limited1@example.com", "password": PASSWORD}
    )
    assert first.status_code == 201
    refused = api.client.post(
        REGISTER_PATH, json={"email": "limited2@example.com", "password": PASSWORD}
    )
    assert refused.status_code == 429

    total_after = len(list(db_session.scalars(select(AuditEvent.id))))
    # Exactly one new row: the successful registration. The refusal added nothing.
    assert total_after == total_before + 1


# ------------------------------------------------------------------ no secrets


def test_no_credential_or_address_appears_anywhere_in_the_table(
    client: TestClient, db_session: Session, user: User, other_user: User
) -> None:
    """Runs a full flow, then scans every column of every row this flow produced.

    Scanning the *columns* rather than checking the fields we expect: the point is that nothing
    leaked into a place nobody was looking, and a test that only inspects ``metadata`` would
    miss a value written into ``resource_type``.
    """
    pair = login_pair(client, EMAIL, PASSWORD)
    login(client, email=EMAIL, password=WRONG_PASSWORD)
    login(client, email=UNKNOWN_EMAIL, password=PASSWORD)
    rotated = refresh(client, pair["refresh_token"]).json()
    refresh(client, pair["refresh_token"])  # reuse
    login_pair(client, OTHER_EMAIL, PASSWORD)
    second = login_pair(client, EMAIL, PASSWORD)
    logout(client, second["access_token"], second["refresh_token"])

    forbidden = [
        EMAIL,
        OTHER_EMAIL,
        UNKNOWN_EMAIL,
        PASSWORD,
        WRONG_PASSWORD,
        pair["refresh_token"],
        rotated["refresh_token"],
        pair["access_token"],
        # Each JWT segment separately: a header or payload fragment is still a fragment of a
        # live credential, and the whole token would not match if only part of it leaked.
        *pair["access_token"].split("."),
        *second["access_token"].split("."),
    ]

    rows = events_of(db_session, user) + events_of(db_session, other_user)
    assert rows, "the flow should have produced events"

    haystack = " ".join(
        " ".join(
            str(value)
            for value in (
                row.event_type,
                row.resource_type,
                row.resource_id,
                row.workspace_id,
                row.event_metadata,
                row.actor_user_id,
                row.event_time,
                row.id,
            )
        )
        for row in rows
    )
    for secret in forbidden:
        if not secret:
            continue
        assert secret not in haystack, "a credential or address leaked into audit_events"


# ------------------------------------------------------------------ append-only


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_update_on_audit_events_is_refused_by_the_database(
    db_session: Session, user: User
) -> None:
    """Enforced by a trigger, not by a convention in the service layer.

    The service layer is what gets a bug, and "we only ever insert" is a statement about
    today's code rather than about the table.
    """
    record_event(
        db_session,
        AuditEventType.LOGIN_SUCCEEDED,
        actor_user_id=user.id,
        metadata=NoMetadata(),
    )

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            text("UPDATE audit_events SET event_type = 'logout' WHERE actor_user_id = :uid"),
            {"uid": user.id},
        )
    db_session.rollback()


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_delete_on_audit_events_is_refused_by_the_database(
    db_session: Session, user: User
) -> None:
    record_event(
        db_session,
        AuditEventType.LOGIN_SUCCEEDED,
        actor_user_id=user.id,
        metadata=NoMetadata(),
    )

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            text("DELETE FROM audit_events WHERE actor_user_id = :uid"), {"uid": user.id}
        )
    db_session.rollback()


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_truncate_on_audit_events_is_refused_by_the_database(db_session: Session) -> None:
    """``TRUNCATE`` does not fire row-level triggers at all.

    Which is why the refusing trigger is statement-level: a row-level one would have left the
    single fastest way to erase the entire table completely unguarded.
    """
    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(text("TRUNCATE audit_events"))
    db_session.rollback()


def test_an_event_type_outside_the_allow_list_is_refused_by_the_database(
    db_session: Session, user: User
) -> None:
    """The CHECK constraint, and why it matters more than it looks.

    Without it a typo (``'login_suceeded'``) inserts cleanly, never matches the
    security-events filter, and becomes an audit event that exists and is invisible - worse
    than a missing row, because the table looks complete.
    """
    with pytest.raises(DBAPIError, match="ck_audit_events_event_type_allowed"):
        db_session.execute(
            text(
                "INSERT INTO audit_events (id, actor_user_id, event_type) "
                "VALUES (gen_random_uuid(), :uid, 'login_suceeded')"
            ),
            {"uid": user.id},
        )
    db_session.rollback()


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_deleting_a_user_anonymises_their_events_instead_of_removing_them(
    client: TestClient, db_session: Session
) -> None:
    """The one permitted mutation, and the reason migration 0005 exists.

    ``ON DELETE SET NULL`` is implemented as an ``UPDATE``, which the original trigger refused -
    so deleting a user who had ever done anything became impossible, which is the ``RESTRICT``
    behaviour the model explicitly rejects, reached by accident. The trigger now permits exactly
    this transition and only once the user is really gone.

    What must survive: the event itself. Account deletion must not be an evidence-destruction
    tool.
    """
    client.post(REGISTER_PATH, json={"email": "doomed@example.com", "password": PASSWORD})
    doomed = user_by_email(db_session, "doomed@example.com")
    assert len(events_of(db_session, doomed)) == 1
    event_id = events_of(db_session, doomed)[0].id

    db_session.delete(doomed)
    db_session.flush()

    survivor = db_session.get(AuditEvent, event_id)
    assert survivor is not None, "deleting a user must not delete the record of what they did"
    assert survivor.actor_user_id is None, "attribution should be dropped"
    assert survivor.event_type == AuditEventType.USER_REGISTERED


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_anonymisation_is_refused_while_the_user_still_exists(
    db_session: Session, user: User
) -> None:
    """What keeps the carve-out narrow enough to be acceptable.

    Without the ``NOT EXISTS (SELECT 1 FROM users ...)`` condition, anyone able to run
    ``UPDATE`` on this table could anonymise history at will - erasing *who* from every row
    while leaving *what* intact, which is most of the value of an audit trail. With it, reaching
    the permitted transition requires the user to already be deleted, which is a far larger and
    louder act than editing a log line.
    """
    record_event(
        db_session,
        AuditEventType.LOGIN_SUCCEEDED,
        actor_user_id=user.id,
        metadata=NoMetadata(),
    )

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            text(
                "UPDATE audit_events SET actor_user_id = NULL WHERE actor_user_id = :uid"
            ),
            {"uid": user.id},
        )
    db_session.rollback()


# db_owner: as `apiguard_app` this statement is refused by a GRANT and the trigger never runs
# at all - which is a real and separately tested defence (test_database_privileges.py), but it
# is not this test's subject. The trigger is the layer that catches a role which DOES hold the
# privilege, so the test has to connect as one. See the note in conftest.py.
@pytest.mark.db_owner
def test_attribution_cannot_be_invented_or_moved(db_session: Session, user: User) -> None:
    """The permitted transition is one-way: non-NULL to NULL, never the reverse.

    Otherwise an attacker could *assign* an action to somebody - which is worse than erasing
    it, because an audit trail that can be forged implicates the innocent rather than merely
    failing to implicate the guilty.
    """
    record_event(
        db_session,
        AuditEventType.LOGIN_SUCCEEDED,
        actor_user_id=None,
        metadata=NoMetadata(),
    )

    with pytest.raises(DBAPIError, match="append-only"):
        db_session.execute(
            text("UPDATE audit_events SET actor_user_id = :uid WHERE actor_user_id IS NULL"),
            {"uid": user.id},
        )
    db_session.rollback()


# ------------------------------------------------------------------ fail closed


def test_a_failing_audit_insert_rolls_the_whole_action_back(
    app: FastAPI,
    client: TestClient,
    db_session: Session,
    user: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail closed: if the event cannot be recorded, the action does not happen.

    Logout is the clearest case to assert, because its effect is observable: the refresh family
    must still be live and the access token must still work afterwards. The alternative -
    catching the error and proceeding - produces exactly what an audit trail exists to prevent:
    a security-relevant action that happened, was reported as successful, and left no record.

    The cost is honest and is stated in ``app/services/audit_service.py``: a fault in the audit
    path is an outage of the audited endpoints. Integrity over availability, which is the right
    way round for authentication.

    What this test does and does not prove
    --------------------------------------
    The rollback is performed **by the test**, and that needs saying rather than hiding. In
    production the rollback is `get_db`'s: it yields the session from inside
    ``with session_factory() as session:``, so when the route raises, FastAPI closes the
    generator, the context manager exits, ``Session.close()`` runs and the pending work is
    discarded. The integration fixture deliberately overrides `get_db` to hand every request
    the *same* session - that is what keeps a whole test inside one rolled-back transaction -
    so the uncommitted revocation survives from one request to the next here in a way it never
    does in a running server. Without the explicit rollback below, the next refresh in this
    test sees the pending `revoked_at` and reports reuse.

    So what is proved is the part that matters and the part this test can see: **the revocation
    was never committed.** The per-request session teardown is a property of `get_db` and
    SQLAlchemy's context manager, read rather than exercised here, and it is noted as such in
    DEVELOPMENT_LOG.md rather than claimed as covered.
    """
    pair = login_pair(client, EMAIL, PASSWORD)

    def exploding_record_event(*_args: object, **_kwargs: object):
        raise RuntimeError("audit storage is unavailable")

    # Patched where it is USED: the route imported the name into its own namespace.
    monkeypatch.setattr("app.api.v1.auth.record_event", exploding_record_event)

    # raise_server_exceptions=False, so the client returns the 500 the server really sent
    # instead of re-raising the exception in the test process. The default is the opposite
    # because it makes ordinary debugging easier - here the 500 IS the behaviour under test.
    with TestClient(app, raise_server_exceptions=False) as failing_client:
        response = logout(failing_client, pair["access_token"], pair["refresh_token"])
    assert response.status_code == 500
    assert "audit" not in response.text.lower(), "the 500 body must not narrate the cause"

    # Stand in for the per-request session teardown the fixture overrides away. See the
    # docstring: in production this is get_db's `with` block closing the session.
    db_session.rollback()
    monkeypatch.undo()

    # The whole point: nothing the logout did was durable.
    assert refresh(client, pair["refresh_token"]).status_code == 200, (
        "an unaudited logout must not have revoked the session"
    )
    assert events_of(db_session, user, AuditEventType.LOGOUT) == [], (
        "and no logout event should have been committed either"
    )


def test_a_failing_audit_insert_on_login_prevents_the_session(
    app: FastAPI, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same property on the way in: no audit row, no session.

    A login that minted a usable token pair without recording that it happened would be an
    authentication event invisible to the account's owner - the exact gap this phase exists to
    close.
    """

    def exploding_record_event(*_args: object, **_kwargs: object):
        raise RuntimeError("audit storage is unavailable")

    monkeypatch.setattr("app.api.v1.auth.record_event", exploding_record_event)

    with TestClient(app, raise_server_exceptions=False) as failing_client:
        response = failing_client.post(
            LOGIN_PATH, json={"email": EMAIL, "password": PASSWORD}
        )
    assert response.status_code == 500
    assert "access_token" not in response.text


# ------------------------------------------------------------------ metadata shapes


def test_login_failed_metadata_accepts_only_a_reason() -> None:
    assert LoginFailedMetadata(reason="bad_password").model_dump() == {"reason": "bad_password"}
    with pytest.raises(ValueError):
        LoginFailedMetadata(reason="bad_password", email=EMAIL)  # type: ignore[call-arg]


def test_metadata_objects_are_frozen() -> None:
    """A metadata object has no reason to change after construction.

    A mutable one invites a caller to "just add a field" between building it and writing it,
    which is the one path around ``extra="forbid"``.
    """
    metadata = LogoutMetadata(revoked_session_count=1)
    with pytest.raises(ValueError):
        metadata.revoked_session_count = 99  # type: ignore[misc]
