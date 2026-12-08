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

Phase 3c-1: all three destructive actions are audited, and the volume argument does not apply
-------------------------------------------------------------------------------------------
``member_role_changed``, ``member_removed`` and ``workspace_deleted`` are audited with **no
exemption argued**, which is a different posture from the note events above and worth stating so
it does not read as inconsistency.

The two exemptions in this module (``token_refreshed``, ``note_created``) were both bought by a
volume argument: the operation is legitimate, constant, and would bury the rows that mean
something. Nothing here is constant. Nobody changes a colleague's role all day, nobody is evicted
from a workspace all day, and a workspace is deleted once. Two of the three act on **somebody
else's access** rather than on the actor's own, and all three are irreversible in a way an edit is
not - so the "the row itself is the record" argument that exempted ``note_created`` has nothing to
stand on either: after a removal the membership row does not exist, and after a deletion neither
does the workspace.

Phase 3c-2: one READ is audited, and it is the only one
-------------------------------------------------------
``admin_audit_read`` breaks the rule every other entry in this module follows - that an audit
event records a change - and the exception is argued in full on
:class:`AdminAuditReadMetadata`. The short form: ``GET /api/v1/admin/audit-events`` is the only
endpoint in the API that reads rows belonging to everybody, so the access *is* the event; and it
is the reader of the mechanism that makes every other privileged action reviewable, so it is the
one actor whose behaviour nothing else in the system would describe. The volume argument that
bought the two exemptions below does not apply to it: platform administrators are few, the call
is deliberate, and a per-user rate limit plus a freshness requirement bound how many rows one
reader can write per hour by configuration rather than by their enthusiasm.

``platform_admin_granted`` and ``platform_admin_revoked`` are the first events here with a
**NULL actor by design** rather than by anonymisation: their writer is a local operator command,
not an authenticated request, so there is no user id to record and none is invented.

The asymmetry that remains, and it is deliberate: **a workspace deletion writes ONE event, not
one per evicted member.** The cascade removes every membership without going through
``remove_member``, so there are no ``member_removed`` rows for the people who lost access.
``WorkspaceDeletedMetadata`` records how many there were; it does not record who. Named in
`docs/SECURITY_ARCHITECTURE.md` §7 as a limitation, because an investigator reading the trail of
one user's access would see it end with no event explaining why.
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


class MemberRoleChangedMetadata(_Metadata):
    """Whose role changed, from what, to what.

    **Both ends of the change, not just the new role.** ``MemberAddedMetadata`` records only the
    role granted, which is right there - before the event there was no membership, so there was
    no previous value. Here there was one, and a row that recorded only ``to_role`` could not
    answer the question this event exists for: *did this workspace acquire an owner, or lose
    one?* A trail of ``to_role=admin`` events cannot tell a promotion from a demotion, and the
    demotion is the one that strips somebody of access.

    ``from_role`` is read off the membership row **before** it is written to, in the same
    transaction, so it is the value the change actually replaced rather than a value the caller
    asserted. The caller never sends ``from_role`` - the request body carries only the new role -
    which is deliberate: a client-supplied "previous" value would be an unverified claim sitting
    in an append-only table, and an attacker who could choose it could make a promotion look like
    a demotion.

    The actor is ``actor_user_id`` on the row, and ``member_user_id`` is the person whose access
    changed. The two are the same for a self-demotion, which is the second half of the
    ownership-transfer flow and is intended rather than a degenerate case.

    No email address, for the reasons ``MemberAddedMetadata`` sets out at length: an id resolves
    to the live ``users`` row and goes stale correctly when that row is deleted, while an address
    would be a frozen copy of somebody else's personal data in a table with no deletion path
    (accepted risk R6).
    """

    member_user_id: str
    from_role: str
    to_role: str


class MemberRemovedMetadata(_Metadata):
    """Who was removed, whether they removed themselves, and the role they held at removal.

    ``by_self`` is the field that separates two events the API deliberately serves through **one
    endpoint**: a member leaving a workspace, and somebody being evicted from it. Those are the
    same HTTP request with a different ``user_id`` in the path, and they are completely different
    facts about the workspace - one is a person's own decision, the other is an administrative
    act against them. Without this flag an investigation would have to re-derive it by comparing
    ``actor_user_id`` with ``member_user_id``, which is an inference somebody will eventually
    re-derive wrongly. It is stored for the same reason ``NoteDeletedMetadata.by_moderator`` is.

    ``role_at_removal`` is the evicted member's role at the moment the membership stopped
    existing, and it is what makes the authorization decision checkable afterwards. The policy
    lets an admin remove members and nobody else (``MANAGEABLE_ROLES``), and the membership row
    is gone once this has happened - so without this field a ``member_removed`` event written by
    an admin would be indistinguishable from the one case the policy forbids. Exactly the job
    ``NoteDeletedMetadata.visibility`` does for a moderator delete.

    What is deliberately **not** here: how many notes the removed member left behind. The notes
    are not touched by a removal (decision 3c-1: a removal is reversible and deleting content
    would not be), so there is no destruction to record - and a count would invite a reader to
    believe the removal had done something to them.
    """

    member_user_id: str
    by_self: bool
    role_at_removal: str


class WorkspaceDeletedMetadata(_Metadata):
    """How much was destroyed: the number of memberships and notes the cascade removed.

    This is the only metadata in this project that records a **quantity of other people's
    data**, and it is here because workspace deletion is the only action in the API that destroys
    content belonging to users who did not ask for it. The `notes` rows are gone, the
    `workspace_memberships` rows are gone, and the `workspaces` row is gone; afterwards the
    **only** thing in the database that says any of it existed is this event. A
    ``workspace_deleted`` row that recorded nothing but "a workspace was deleted" could not
    answer "how bad was that?", which is the first question asked about an irreversible action.

    Both counts are read inside the deleting transaction, before the ``DELETE`` - so they are the
    state that was actually destroyed, not an estimate and not a later re-count that would find
    nothing.

    **The workspace's name is not recorded**, consistently with ``workspace_created``: it is
    user-supplied text, it can be changed, and a copy frozen in an append-only table would be a
    second place a workspace's name lives. The handle a reader needs is ``workspace_id``, which is
    on the row and joins this event to every other event from that tenant - including the
    ``workspace_created`` that opened it. That join is what the no-foreign-key decision (§8 of
    `docs/SECURITY_ARCHITECTURE.md`) exists to protect: these rows outlive their workspace, which
    is the whole point of them.

    Neither count names a user, so this row says how much was lost without saying whose it was.
    The ``member_removed`` events that a removal would have written are **absent** for a cascade -
    nothing issues them - and that is a real limitation rather than an oversight: deleting a
    workspace ends everybody's membership and writes one event, not N. It is recorded in
    `docs/SECURITY_ARCHITECTURE.md` §7 rather than hidden here.
    """

    member_count: int
    note_count: int


class PlatformAdminChangedMetadata(_Metadata):
    """Who was promoted or demoted. **One schema for two event types**, deliberately.

    Both ``platform_admin_granted`` and ``platform_admin_revoked`` carry exactly this, and they
    share a class rather than having one each because the fields are the same fact - *whose
    platform-admin flag moved* - and the direction is already the ``event_type``. Two identical
    classes would be two places to add a field to, and the day somebody added it to one the two
    events would disagree about their own shape.

    ``actor_user_id`` on these rows is **NULL**, and that is the design rather than missing data.
    The writer is `app/scripts/platform_admin.py`, a local command run with the schema owner's
    credential: there is no authenticated API caller, so there is no user id to attribute it to.
    Inventing one - the target, say, or the first platform admin - would put a false actor in an
    append-only table, which is worse than an honest absence. A NULL actor here therefore means
    "an operator, at the database", and `GET /api/v1/admin/audit-events` returns it as such.

    What identifies the operator instead is **outside the database**: who holds
    ``MIGRATION_DATABASE_URL``, and the shell history or CI log of the machine the command ran
    on. That is a real limitation of this event and it is recorded in
    `docs/SECURITY_ARCHITECTURE.md` rather than papered over - an audit row that cannot name the
    person responsible answers "what happened" and not "who did it".

    ``target_user_id`` duplicates ``resource_id`` on the row, and the duplication is on purpose:
    ``resource_id``/``resource_type`` are the generic pivot columns every event uses, while a
    reader of the metadata alone - a JSONB query, a log line, the admin endpoint's response -
    should not have to know that *this* event's resource happens to be the promoted user.

    No email address, for the reason ``MemberAddedMetadata`` sets out at length: an id resolves
    to the live ``users`` row and goes stale correctly when that row is deleted, while an address
    would be a frozen copy of personal data in a table with no deletion path (accepted risk R6).
    The script takes an email, resolves it to an id, and records the id.
    """

    target_user_id: str


class AdminAuditReadMetadata(_Metadata):
    """One platform administrator's read of the audit trail. **The only audited READ.**

    Why a read is audited here when no other read in this project is
    ----------------------------------------------------------------
    Every other audited event is a change of state, and that is not an accident of taste: a read
    leaves the system as it found it, reads are the highest-volume thing an API does, and an
    audit table that grew with reads would bury the events that mean something (the argument that
    exempted ``token_refreshed`` and ``note_created``). ``GET /users/me/security-events`` writes
    nothing, and should not.

    This endpoint is different on all three counts.

    - **It is the one place in the API where somebody reads data that is not theirs.** Every
      other read is scoped by a ``WHERE`` clause to the caller's own rows or their own tenant;
      this one deliberately spans every tenant and every actor. The thing being recorded is not a
      change to the data - it is an *access* to all of it, which for an audit trail is the event.
    - **It is the watcher, so somebody has to watch it.** The audit trail is the mechanism by
      which every other privileged action is reviewable. A reader of the whole trail who left no
      trace would be the one actor in the system whose behaviour the system cannot describe -
      and "who has been reading the audit log?" is a question an incident asks early, because
      the trail tells an attacker which of their steps were recorded.
    - **The volume argument does not apply.** There is no honest-use pattern in which this
      endpoint is called constantly: platform administrators are few, the action is deliberate,
      and it carries a per-user rate limit and a freshness requirement, so the number of rows one
      reader can write per hour is bounded by configuration rather than by their enthusiasm. That
      bound is what makes auditing a read survivable in an append-only table.

    What the row records, and why each field
    ----------------------------------------
    The **query**, not the result. ``returned_count`` plus the filters is enough to answer "what
    did this reader ask for, and how much did they get?" without copying anybody's events into a
    second place - which would be the obvious mistake, and would mean an audit read duplicated a
    page of the audit log into the audit log.

    Every filter field is allow-listed at the point it is built: ``event_type`` has already been
    validated against ``AUDIT_EVENT_TYPES`` by the route's query model, ``workspace_id`` is a
    UUID, and ``since``/``until`` are ISO-8601 instants. So no caller-controlled free text
    reaches this table - the fields are either ``None`` or values the system itself recognises.
    That matters more here than for any other metadata in this module, because this is the only
    event type whose metadata is shaped by **query parameters**, and query parameters are the
    classic route for somebody's chosen string into a log.

    ``cursor`` is deliberately **absent**. It is an opaque base64 encoding of a timestamp and a
    row id, so recording it would add a second, harder-to-read copy of a position the
    ``since``/``until`` fields already describe in the open - and a page token in an audit row
    invites a reader to paste it back in rather than treat the row as evidence.

    ``limit`` is absent for a plainer reason: ``returned_count`` is the fact that matters (how
    much was disclosed), and the requested limit is only an upper bound on it.
    """

    returned_count: int
    #: Each is the filter the caller sent, or ``None`` for "unfiltered on this dimension". Typed
    #: ``str`` rather than richer types because this object is dumped with ``mode="json"`` into a
    #: JSONB column and the stored form is what matters.
    event_type: str | None = None
    workspace_id: str | None = None
    since: str | None = None
    until: str | None = None


class UserStatusChangedMetadata(_Metadata):
    """Who was switched off or back on, and how many sessions it ended (Phase 4b, D13).

    **One schema for two event types**, the same decision `PlatformAdminChangedMetadata` makes:
    the fields are one fact - *whose ability to act changed* - and the direction is already the
    ``event_type``. Two identical classes would be two places to add a field to, and the day
    somebody added it to one the two events would disagree about their own shape.

    ``actor_user_id`` on these rows is **NULL** and that is the design rather than missing data.
    The writer is `app/scripts/user_status.py`, a local command run with the schema owner's
    credential: there is no authenticated API caller, so there is no user id to attribute it to,
    and inventing one - the target, say - would put a false actor in an append-only table. What
    identifies the operator is outside the database: who holds ``MIGRATION_DATABASE_URL``, and
    the shell history or CI log of the machine the command ran on. That limitation is recorded in
    `docs/SECURITY_ARCHITECTURE.md` rather than papered over.

    ``revoked_session_count`` is on **both** event types, and is 0 for a reactivation rather than
    absent. Two reasons, and the second is the one that matters:

    - A schema whose fields appear conditionally is a schema every reader has to branch on, and
      ``extra="forbid"`` plus a shared class is what keeps the pair honest.
    - **0 on a reactivation is a claim worth making.** Reactivating an account must not restore
      the sessions the deactivation ended - if it did, switching a compromised account back on
      would hand the attacker their session back - so the number being zero is the audit trail
      stating that nothing was revived. An absent field would say nothing at all.

    Named ``revoked_session_count`` and not ``tokens_revoked`` for the reason `LogoutMetadata`
    gives: the log redaction filter matches any field name containing "token" and would replace
    the number with ``[REDACTED]``. The over-matching is correct for a filter, so the field is
    named to live with it rather than the filter narrowed to suit the field.

    No email address, for the reason `MemberAddedMetadata` sets out at length: an id resolves to
    the live ``users`` row and goes stale correctly when that row is deleted, while an address
    would be a frozen copy of personal data in a table with no deletion path (accepted risk R6).
    The command takes an email, resolves it to an id, and records the id.
    """

    target_user_id: str
    revoked_session_count: int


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
    AuditEventType.MEMBER_ROLE_CHANGED: MemberRoleChangedMetadata,
    AuditEventType.MEMBER_REMOVED: MemberRemovedMetadata,
    AuditEventType.WORKSPACE_DELETED: WorkspaceDeletedMetadata,
    # Phase 3c-2. The two promotion events share one schema - see the class for why - and the
    # admin read has its own, because it is the only event in this table describing a query.
    AuditEventType.PLATFORM_ADMIN_GRANTED: PlatformAdminChangedMetadata,
    AuditEventType.PLATFORM_ADMIN_REVOKED: PlatformAdminChangedMetadata,
    AuditEventType.ADMIN_AUDIT_READ: AdminAuditReadMetadata,
    # Phase 4b, D13. One schema for the pair - see the class for why - and the only metadata in
    # this module written by a command that is not the API.
    AuditEventType.USER_DEACTIVATED: UserStatusChangedMetadata,
    AuditEventType.USER_REACTIVATED: UserStatusChangedMetadata,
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
