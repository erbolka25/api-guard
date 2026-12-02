"""Writing audit events, and the allow-list that decides what may go in one.

Two rules govern this module, and both are enforced by types rather than by review.

**1. Every event type has a declared metadata schema.** ``metadata`` is a JSONB column, which
means without a schema it is a dumping ground — and the thing most likely to be dumped into an
audit row is the context that was conveniently in scope: the email that failed to log in, the
address it came from, the token that was replayed. Each schema below is a Pydantic model with
``extra="forbid"``, so a caller cannot add a field by accident; adding one on purpose is a
visible change to a declared type that shows up in a diff.

**2. Writing an event never commits.** The row joins the caller's transaction, so the action and
its audit entry either both happen or neither does. See :func:`record_event`.

What is audited, and what is deliberately not
---------------------------------------------
**Audited:** ``user_registered``, ``login_succeeded``, ``logout``, ``refresh_reuse_detected``,
and ``login_failed`` *only for addresses that exist*.

**``login_failed`` for an unknown address is not audited**, and this is the decision in here
most worth understanding. Two reasons:

- *An attacker controls the volume.* Anybody can POST a thousand made-up addresses, and if each
  wrote a row then an unauthenticated caller could grow this table without limit. The table is
  append-only *by design*, so there is no cleanup path to lean on — the control that makes it
  evidence is the same control that makes unbounded growth unfixable. An audit table an
  anonymous caller can inflate is a denial-of-service target wearing a compliance badge.
- *Every row should tie to a real account.* ``actor_user_id`` is what makes a row reachable:
  the security-events endpoint filters on it, and an investigation pivots on it. A row for an
  address that was never registered has nobody to attribute it to and nobody to show it to — it
  would sit there forever, unreadable by anyone, describing a stranger's typo.

Those failures are not lost. They are logged (``login_failed`` with ``reason=unknown_email``),
where volume is survivable because logs rotate, and where the rate limiter's own
``rate_limit_exceeded`` events sit beside them. The split is deliberate: **logs are for us,
audit rows are for the account holder.**

**``rate_limited`` and ``token_refreshed`` are not audited either**, for the two halves of the
same reasoning:

- ``rate_limited`` is entirely attacker-driven. Writing a row per refusal hands an anonymous
  caller a write amplifier on an append-only table, which is the DoS above with the
  rate limiter — the control that is supposed to *bound* attacker-driven work — as the trigger.
  It is also the event the attacker most wants us to be busy recording.
- ``token_refreshed`` is legitimate and extremely frequent: every live client, every fifteen
  minutes, forever. It would be the overwhelming majority of rows and would bury the handful
  that mean something. A security-events page where the user scrolls past two hundred "token
  refreshed" lines to find "a session token was reused" has made the important event *harder*
  to see. Rotation is already in the logs and reconstructable from ``refresh_tokens``'s
  ``replaced_by_id`` chain, so nothing is lost that an investigation needs.

The shape of both arguments is worth naming: **an audit trail is only evidence if a reader can
find the signal in it, and only durable if an attacker cannot choose how fast it grows.**
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.models.audit import AuditEvent, AuditEventType

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- metadata schemas


class _Metadata(BaseModel):
    """Base for every metadata schema.

    ``extra="forbid"`` is the control: a caller passing ``email=...`` to any of these gets a
    ``ValidationError`` rather than a stored email address. ``frozen=True`` because a metadata
    object has no reason to change after it is built, and a mutable one invites a caller to
    "just add a field" between construction and the write.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)


class NoMetadata(_Metadata):
    """For events where the row itself is the whole fact.

    Registration and a successful login carry nothing: *who* is ``actor_user_id``, *when* is
    ``event_time``, and *what* is ``event_type``. There is no further detail that is both safe
    and useful — an address, a device or an IP would all be data we decided not to keep.
    """


class LoginFailedMetadata(_Metadata):
    """Why a login failed, for an account that exists.

    Safe to record *because of who can read it*: the security-events endpoint shows a user only
    their own rows, so "the password was wrong" and "the account is deactivated" are facts about
    the reader's own account. The same distinction in an HTTP *response* would be an enumeration
    oracle, which is why the 401 stays byte-identical (D6) — the difference lives here, behind
    authentication, and in the log.
    """

    reason: str


class LogoutMetadata(_Metadata):
    """How many sessions the logout ended.

    Deliberately named ``revoked_session_count`` rather than ``tokens_revoked``: the log
    redaction filter matches any field name containing "token" and would replace the number with
    ``[REDACTED]``. That over-matching is correct for a filter (one that under-matches leaks), so
    the field is named to live with it rather than the filter narrowed to suit the field. The
    same lesson as ``revoke_family()``.
    """

    revoked_session_count: int


class ReuseDetectedMetadata(_Metadata):
    """Which session chain was killed.

    The family id is **not** a credential: it is a server-generated UUID that travels in
    plaintext in every access token's ``fid`` claim, there is no endpoint that accepts one, and
    revocation keys off the database row rather than the value. It is here because it is the
    handle that joins this event to the rotation chain in ``refresh_tokens`` and to the
    ``token_family_revoked`` refusals in the log.
    """

    family_id: str


#: Which schema governs which event type. A missing entry is a ``KeyError`` at the call site
#: rather than an unvalidated write, which is why this is a lookup and not a default.
class MemberAddedMetadata(_Metadata):
    """Who was added, and at what role.

    **The added person's email address is deliberately not here**, and the temptation to put it
    there is the exact failure this module's ``extra="forbid"`` exists to stop: the address is
    the *input* to the endpoint, so it is the value sitting in scope at the call site. Two
    reasons it stays out:

    - *It is somebody else's identifier in somebody else's record.* The actor of this event is
      the person who did the adding, so this row is reachable through the actor - and an audit
      row that an owner can read must not become a channel for re-reading the addresses of
      people they have added, long after a later phase may have let those people change or
      delete them.
    - *Data minimisation with a working alternative.* ``member_user_id`` identifies the same
      person, resolves to the live ``users`` row, and goes stale correctly when that row is
      deleted. An address recorded here would be a frozen copy of personal data in an
      append-only table that has no deletion path at all (accepted risk R6).

    ``role`` is the role that was granted, not the actor's role. It is the field that makes the
    privilege-escalation question answerable after the fact: a trail of ``member_added`` events
    with ``role=admin`` is what an investigation reads to find out when the workspace acquired
    administrators.

    Both fields are ``str`` rather than ``uuid.UUID`` / ``Role``, because this object is dumped
    with ``mode="json"`` into a JSONB column and the stored form is what matters; typing them
    richer here would only move the conversion.
    """

    member_user_id: str
    role: str


METADATA_SCHEMAS: dict[str, type[_Metadata]] = {
    AuditEventType.USER_REGISTERED: NoMetadata,
    AuditEventType.LOGIN_SUCCEEDED: NoMetadata,
    AuditEventType.LOGIN_FAILED: LoginFailedMetadata,
    AuditEventType.LOGOUT: LogoutMetadata,
    AuditEventType.REFRESH_REUSE_DETECTED: ReuseDetectedMetadata,
    # The row itself is the whole fact: WHO created it is `actor_user_id`, WHICH workspace is
    # `workspace_id` and `resource_id`, and WHEN is `event_time`. The name is deliberately not
    # recorded - it is user-supplied text, it can be changed later, and a copy of it frozen in
    # an append-only table would be a second place a workspace's name lives.
    AuditEventType.WORKSPACE_CREATED: NoMetadata,
    AuditEventType.MEMBER_ADDED: MemberAddedMetadata,
}


# --------------------------------------------------------------------------- writing


def record_event(
    db: Session,
    event_type: str,
    *,
    actor_user_id: uuid.UUID | None,
    metadata: _Metadata,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    workspace_id: uuid.UUID | None = None,
) -> AuditEvent:
    """Add one audit row to the caller's transaction. **Does not commit.**

    Same transaction as the action, which is the whole design
    --------------------------------------------------------
    The row is added to the session the action is already using, so the action and its audit
    entry share a fate: both commit, or neither does. There is no window in which the logout
    happened and the record of it did not, and no window in which we recorded a registration
    that then failed.

    **This means the system fails closed, and that trade-off is deliberate.** If the audit
    insert raises, the surrounding transaction rolls back and the request fails — a logout that
    cannot be audited does not revoke anything, and the caller gets a 500 rather than a 200.
    The alternative, catching the error and proceeding, produces exactly the situation an audit
    trail exists to prevent: a system that performed a security-relevant action and has no
    record that it did, while telling the user it succeeded. Between "the action did not happen"
    and "the action happened invisibly", the first is recoverable - the client retries - and
    the second is permanent.

    The cost is honest and should be stated to anyone who asks: **a fault in the audit path is
    an outage of the audited endpoints.** Availability is traded for integrity. That is the
    right way round for authentication, and it would not obviously be the right way round for,
    say, a read-only reporting endpoint — so this is a decision about *these* events, not a
    principle to apply everywhere.

    Validation happens against the schema registered for ``event_type``, not against whatever
    the caller passed: handing a ``LogoutMetadata`` to a ``login_failed`` event is a programming
    error, and it is refused here rather than stored.
    """
    expected = METADATA_SCHEMAS[event_type]
    if not isinstance(metadata, expected):
        raise TypeError(
            f"audit event {event_type!r} requires {expected.__name__}, "
            f"got {type(metadata).__name__}"
        )

    event = AuditEvent(
        actor_user_id=actor_user_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        # Which tenant the action happened in, for the events that have one. Defaults to None so
        # that every pre-Phase-3 call site stays correct without being touched: a login is not
        # scoped to a workspace, and a column that had to be filled in with a meaningless value
        # would be a column whose NULLs no longer mean anything.
        #
        # Passed as a parameter rather than assigned on the returned object afterwards, which was
        # the first version of this. Assigning after the fact means the row is INSERTed without
        # it and then UPDATEd - and `audit_events` is append-only, so that UPDATE is refused by
        # the trigger. The signature is the only correct place for it.
        workspace_id=workspace_id,
        # mode="json" so UUIDs and datetimes become strings rather than objects psycopg would
        # have to guess about. The dict is exactly the schema's declared fields - nothing else
        # can be in it, because extra="forbid" refused it at construction.
        event_metadata=metadata.model_dump(mode="json"),
    )
    db.add(event)
    # flush, not commit: the row gets its primary key now (the caller may want it, and the
    # keyset cursor needs ids to exist) while the transaction stays open for the caller to
    # finish. A commit here would be the bug this docstring is about.
    db.flush()
    return event


def audit_metadata_for(event_type: str) -> type[_Metadata]:
    """The schema governing an event type. Used by the tests that assert the allow-list."""
    return METADATA_SCHEMAS[event_type]


def summarize(event_type: str, metadata: dict[str, Any]) -> str:
    """A safe, human-readable line for the security-events endpoint.

    Rendered server-side from the allow-listed metadata rather than returning the metadata
    itself. Two reasons:

    - **The response stays a closed set of strings.** A client that received raw metadata would
      be reading whatever a future event type decided to store, and the day somebody adds a
      field to a schema it would appear in an API response without anyone deciding it should.
      Here, adding a field changes nothing the client sees until a sentence below mentions it.
    - **It is the user-facing text**, so it is written for somebody who does not know what a
      refresh-token family is. "A session token was reused" means something; a family UUID does
      not.

    Unknown event types fall back to a generic line rather than raising. The endpoint already
    filters to the types it displays, so this is unreachable today - but an audit event that
    could crash the page showing it would be a self-inflicted denial of service on the one
    endpoint a user turns to when something is wrong.
    """
    if event_type == AuditEventType.LOGIN_SUCCEEDED:
        return "Signed in successfully."
    if event_type == AuditEventType.LOGIN_FAILED:
        reason = metadata.get("reason")
        if reason == "bad_password":
            return "A sign-in attempt failed because the password was incorrect."
        if reason == "inactive":
            return "A sign-in attempt was refused because this account is deactivated."
        return "A sign-in attempt failed."
    if event_type == AuditEventType.LOGOUT:
        count = metadata.get("revoked_session_count", 0)
        if count == 1:
            return "Signed out. 1 session was ended."
        return f"Signed out. {count} sessions were ended."
    if event_type == AuditEventType.REFRESH_REUSE_DETECTED:
        return (
            "A session token was presented twice, which can mean it was stolen. "
            "That session was ended for security reasons, and you were signed out of it. "
            "If this was not you, change your password."
        )
    if event_type == AuditEventType.USER_REGISTERED:
        return "This account was created."
    return "A security-relevant action was recorded."
