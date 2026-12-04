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

Phase 3b: note deletion is audited, note creation and ordinary edits are NOT
---------------------------------------------------------------------------
Four note operations exist; two write audit rows. The split is **volume against security
value**, which is the same test ``token_refreshed`` failed, applied to a resource whose whole
purpose is that users write to it constantly.

**Audited:**

- ``note_deleted`` - destructive, irreversible, and the one operation in the API where a user can
  act on **somebody else's object** (a workspace owner or admin moderating a shared note). The
  row carries the author's id, the ``by_moderator`` flag and the visibility at the moment of
  deletion, because the note is gone afterwards and those three fields are what make the
  question "was that deletion permitted?" answerable at all.
- ``note_visibility_changed`` - a change to **who can see the content**. ``private ->
  workspace`` exposes a note to every member of the workspace; this is a disclosure event, it is
  rare, and it is exactly what somebody investigating "how did my colleague see that?" needs.

**Not audited, and declared as exemptions rather than left as gaps:**

- ``note_created`` - the note *is* the record. Its ``created_at``, ``owner_user_id`` and
  ``workspace_id`` are on the row, readable by anybody the policy permits, and an audit event
  would be a less durable copy of a row that already exists. Against that: creation is the single
  most frequent write in a notes product, so a row per creation would make this table mostly a
  duplicate index of ``notes`` - and would bury ``note_deleted`` and
  ``refresh_reuse_detected`` the way ``token_refreshed`` would have.
- ``note_updated`` (title and content) - the highest-volume operation of all; a client that saves
  while the user types would write one row per keystroke-pause, forever, in an append-only table.
  The security value is near zero: an edit by the **author alone** (the policy permits nobody
  else, at either visibility) does not change who can see anything. ``notes.updated_at`` records
  that an edit happened, which is what an investigation needs in order to ask a better question.

The honest limitation, stated because the inventory test cannot state it: ``PATCH
/api/v1/notes/{id}`` is one route with two audit behaviours. It writes a row when the visibility
changes and nothing when only the text does, so "this route is audited" is true of the route and
not of every call to it. The inventory test asserts the route **has** an audited path;
``test_a_title_only_edit_writes_no_audit_event`` asserts the other half deliberately rather than
by omission.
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


class NoteDeletedMetadata(_Metadata):
    """Which note was deleted, whose it was, whether a moderator did it, and how it was shared.

    The richest metadata in this project, because note deletion is the **only** operation in the
    API where one user acts on another user's object, and the question "was that allowed?" has to
    be answerable from the trail after the row is gone.

    ``visibility`` is the field that does that work. The policy permits a moderator delete only
    for a workspace-visible note (:data:`~app.core.permissions.NOTE_PERMISSIONS`), and the note
    does not exist afterwards - so without the visibility recorded here, a `note_deleted` event
    with ``by_moderator=True`` would be indistinguishable from the one case the policy forbids.
    Recording it turns the audit trail from "an admin deleted something" into evidence that the
    rule was honoured.

    ``author_user_id`` is somebody other than the actor, which this module is otherwise careful
    about - ``MemberAddedMetadata`` explains why an added person's *email* stays out. An id is the
    minimising choice for the same reasons it is there: it resolves to the live ``users`` row
    rather than freezing a copy of personal data, and it goes stale correctly when that row is
    deleted. And it is necessary rather than convenient: "whose note did this admin delete?" is
    the first question an investigation asks, and ``actor_user_id`` answers the opposite one.

    **The title and the content are deliberately not here.** They are the user's own text, the
    deletion was very likely a request to be rid of them, and an append-only table has no
    deletion path at all (accepted risk R6) - so copying content into it would turn "delete my
    note" into "move my note somewhere it can never be deleted". The event records *that* a note
    was removed and under what authority, not what it said.

    ``by_moderator`` is derived (``not is_author``) rather than passed around, but it is stored
    explicitly instead of being left to a reader to infer by comparing ``actor_user_id`` with
    ``author_user_id``. A stored flag is queryable - "show me every moderator deletion this
    month" is one predicate - and an inference somebody has to re-derive is an inference somebody
    will re-derive wrongly.
    """

    author_user_id: str
    by_moderator: bool
    visibility: str


class NoteVisibilityChangedMetadata(_Metadata):
    """A note's visibility before and after. The only note *edit* that is audited.

    Both directions are recorded. ``private -> workspace`` is the disclosure - content that one
    person could read is now readable by every member of the workspace - and is the obvious one
    to keep. ``workspace -> private`` is kept too, and the reason is worth stating because
    recording only the exposure looks tidier: a trail that holds one direction cannot answer
    "what is this note's visibility history?", so a reader seeing `private -> workspace` could
    not tell whether it was the first such change or the fourth. An asymmetric trail is one
    everybody has to reason about before they can use it.

    The title and content are not here, for the reason above: this is a record of an access-level
    change, not a revision history. Nothing in this project stores note revisions, and if that is
    ever wanted it belongs in its own table with its own retention story, not in the append-only
    audit log.
    """

    from_visibility: str
    to_visibility: str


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
    AuditEventType.NOTE_DELETED: NoteDeletedMetadata,
    AuditEventType.NOTE_VISIBILITY_CHANGED: NoteVisibilityChangedMetadata,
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
