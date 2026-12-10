"""Append-only audit events (Phase 2c-3).

Why this table exists when we already have logs
-----------------------------------------------
Phases 2a–2c-2 emit structured log events, and a log is the wrong instrument for this job. A log
can be rotated away, dropped by a filter, shipped nowhere, or lost with the container — this
project has already watched its own redaction filter replace a revocation *count* with
``[REDACTED]`` because the field name contained "token". That over-matching is correct for a log
and intolerable for evidence.

An audit event is meant to be **evidence a user or an investigator acts on**, which imposes two
requirements a log does not meet: it has to survive, and it has to be immutable. Surviving is why
it is a table in the same database as the data it describes, inside the same transaction as the
action it records. Immutability is why `UPDATE` and `DELETE` are rejected by a database trigger
rather than by a convention in the service layer.

What the trigger does not stop, stated here rather than discovered later
------------------------------------------------------------------------
A role with `SUPERUSER`, or the table's **owner**, can run
``ALTER TABLE audit_events DISABLE TRIGGER ALL`` and then rewrite or delete history freely. It
can also ``DROP TRIGGER``, or ``DROP TABLE``. As of 2026-12-01 **the application connects as
exactly such a role** (``apiguard``, which the ``postgres`` image creates as a superuser and
which owns both databases), so today the trigger stops application bugs and ordinary SQL
injection — a `DELETE` reached through an injected statement runs with the *connection's*
privileges but still trips the trigger unless the attacker also thinks to disable it — and it
does **not** stop a determined attacker who has reached the point of issuing DDL.

That is why Phase 4c (least-privilege database roles) is the other half of this control and is
scheduled, not aspirational: a runtime role holding only `INSERT` and `SELECT` on this table,
and not owning it, cannot disable a trigger on it nor bypass it with a privilege it does not
hold. The trigger and the grant are two independent mechanisms, and the honest statement today
is that only one of them is in place.

Data minimisation
-----------------
No IP address, no user agent, no email, no token, no digest, no password — ever. ``metadata``
is not a free-form dictionary: every event type has a Pydantic model with ``extra="forbid"``
(see ``app/services/audit_service.py``), so a caller cannot put a field in here by accident, and
adding a field is a visible change to a declared schema rather than a keyword argument nobody
reviews.

The IP omission is the same decision recorded for ``refresh_tokens`` and is deliberately
*inconsistent* with the rate limiter, which does log a source address: there, the address is the
only thing that makes the event actionable and the log is short-lived operational data. Here the
rows are long-lived, user-visible evidence, and an IP address in them would mean a retention
policy, a subject-access answer and a breach consequence for every row — in exchange for a
field no control we implement reads.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AuditEventType:
    """The allowed values of ``audit_events.event_type``.

    A plain class of constants rather than a Python ``Enum``, and rather than a PostgreSQL
    ``ENUM`` type. Both alternatives were considered:

    - A database ``ENUM`` type makes adding a value a schema migration with a lock, and
      removing one nearly impossible. A ``CHECK`` constraint is altered by dropping and
      re-adding it, which is reviewable in a migration and does not couple the type system to
      the deployment.
    - A Python ``Enum`` would be fine, but the values have to be written into a ``CHECK``
      constraint in a migration anyway, and the migration cannot import application code
      (a migration has to keep working when the code around it has moved on). So the list
      exists twice by necessity, and the test that asserts the two agree is the control.

    The ``CHECK`` constraint matters because it is the database refusing an event type nobody
    designed. Without it, a typo (``"login_suceeded"``) inserts cleanly, never appears in the
    security-events view - which filters by type - and is therefore an audit event that exists
    and is invisible. That is worse than a missing row, because the table looks complete.
    """

    USER_REGISTERED = "user_registered"
    LOGIN_SUCCEEDED = "login_succeeded"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    REFRESH_REUSE_DETECTED = "refresh_reuse_detected"
    # Phase 3a. Both carry a workspace_id, which is what makes them the first events that are
    # about a tenant rather than about an account.
    WORKSPACE_CREATED = "workspace_created"
    MEMBER_ADDED = "member_added"
    # Phase 3b. Note CREATION and ordinary EDITS are deliberately not audited - the reasoning is
    # in `app/services/audit_service.py`, and `test_every_state_changing_route_is_audited_or_
    # exempt` is where that decision is recorded as an explicit exemption rather than a gap.
    #
    # These two are audited because they are the note operations that change *who can see what*:
    # a deletion removes content (and may be done by somebody other than its author), and a
    # visibility change exposes content that was private to an entire workspace.
    NOTE_DELETED = "note_deleted"
    NOTE_VISIBILITY_CHANGED = "note_visibility_changed"
    # Phase 3c-1. The destructive membership and tenant actions, and the first events in this
    # project that record one user's authority being *taken away* rather than granted.
    #
    # All three are audited with no exemption argued, which is a change of emphasis worth
    # naming: the note events next door had to justify themselves against volume, because a user
    # writes notes all day. Nobody changes a colleague's role all day. These are rare, they are
    # destructive, and two of them act on somebody else's access - so the volume argument that
    # exempted `note_created` has nothing to weigh here.
    MEMBER_ROLE_CHANGED = "member_role_changed"
    MEMBER_REMOVED = "member_removed"
    WORKSPACE_DELETED = "workspace_deleted"
    # Phase 3c-2. Platform administration (decision D2), and the first events in this project
    # whose actor is **not a user of the API at all**.
    #
    # Both are written by `app/scripts/platform_admin.py`, which runs locally with the schema
    # owner's credential, so `actor_user_id` is NULL - there is no authenticated caller to
    # attribute them to, and inventing one would be worse than leaving it empty. The person
    # promoted is in `resource_id` and in the metadata; the person who did the promoting is
    # whoever had the operator credential, which the database cannot know and this row therefore
    # does not claim.
    PLATFORM_ADMIN_GRANTED = "platform_admin_granted"
    PLATFORM_ADMIN_REVOKED = "platform_admin_revoked"
    # Phase 3c-2, and the odd one out in this vocabulary: **it records a READ.**
    #
    # Every other event here records a change to state. This one is written when a platform
    # administrator reads the audit trail through `GET /api/v1/admin/audit-events`, and the
    # reasoning for the exception is in `app/services/audit_service.py` under
    # `AdminAuditReadMetadata`. In one line: the admin endpoint's whole purpose is to read
    # everybody's events across every tenant, so the only thing that keeps its reader
    # accountable is that the reading is itself an event somebody else can read.
    ADMIN_AUDIT_READ = "admin_audit_read"
    # Phase 4b, decision D13. Written by `app/scripts/user_status.py`, so `actor_user_id` is NULL
    # for the same reason the two platform-admin events above are: an operator at a terminal
    # holding the schema owner's credential is not an authenticated caller.
    #
    # These two are the first events about *one account's ability to act at all* that are not
    # about a credential. A `logout` ends a session the user chose to end; these end every session
    # and refuse every future one, and the subject does not get a say. That is also why the pair
    # is symmetric: a deactivation nobody can see being undone would make the trail say an account
    # is switched off when it is not, which is the state an investigation is most likely to read
    # wrongly.
    USER_DEACTIVATED = "user_deactivated"
    USER_REACTIVATED = "user_reactivated"


#: Every value the ``CHECK`` constraint permits. Order is the migration's order, so a diff of
#: this tuple and the constraint lines up - ``0004_audit_events.py`` for the first five,
#: ``0009_workspaces_and_memberships.py`` for the two workspace events, ``0010_notes.py``
#: for the two note events, ``0011_destructive_membership_actions.py`` for the three
#: destructive ones, and ``0012_platform_admin_column_grants.py`` for the three platform-admin
#: ones, and ``0013_operator_deactivation.py`` for the two deactivation ones;
#: each drops and re-adds the constraint with the full list.
#: The constraint is re-created rather than widened because PostgreSQL has no
#: ``ALTER ... CHECK``; that is the cost of a CHECK over an ENUM, and it is the cheaper cost.
AUDIT_EVENT_TYPES: tuple[str, ...] = (
    AuditEventType.USER_REGISTERED,
    AuditEventType.LOGIN_SUCCEEDED,
    AuditEventType.LOGIN_FAILED,
    AuditEventType.LOGOUT,
    AuditEventType.REFRESH_REUSE_DETECTED,
    AuditEventType.WORKSPACE_CREATED,
    AuditEventType.MEMBER_ADDED,
    AuditEventType.NOTE_DELETED,
    AuditEventType.NOTE_VISIBILITY_CHANGED,
    AuditEventType.MEMBER_ROLE_CHANGED,
    AuditEventType.MEMBER_REMOVED,
    AuditEventType.WORKSPACE_DELETED,
    AuditEventType.PLATFORM_ADMIN_GRANTED,
    AuditEventType.PLATFORM_ADMIN_REVOKED,
    AuditEventType.ADMIN_AUDIT_READ,
    AuditEventType.USER_DEACTIVATED,
    AuditEventType.USER_REACTIVATED,
)

EVENT_TYPE_MAX_LENGTH = 50
RESOURCE_TYPE_MAX_LENGTH = 50


class AuditEvent(Base):
    """One recorded security-relevant action. Insert-only.

    There is no ``updated_at``, no soft-delete flag and no status column, because there is no
    legitimate operation that changes a row here. A column that could be updated would be an
    invitation to update it.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN (" + ", ".join(f"'{value}'" for value in AUDIT_EVENT_TYPES) + ")",
            name="event_type_allowed",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        primary_key=True,
        # Generated in Python like every other id in this project, because the service needs it
        # inside the same transaction - and because the keyset cursor on the security-events
        # endpoint is (event_time, id), so the id has to exist before the row is committed.
        default=uuid.uuid4,
    )

    # NULLABLE, and ON DELETE SET NULL rather than CASCADE or RESTRICT. Each alternative is
    # wrong in a specific way:
    #
    #   CASCADE  - deleting a user would delete the record of what that user did. Account
    #              deletion would become an evidence-destruction tool, which is precisely the
    #              property an audit trail exists to deny. It is also the default people reach
    #              for by analogy with refresh_tokens, where cascading IS right: a live session
    #              of a deleted user is a liability, while a record of their actions is an
    #              asset.
    #   RESTRICT - deleting a user would be impossible once they had done anything at all,
    #              which makes a lawful erasure request unsatisfiable and turns the audit table
    #              into a reason the system cannot comply with anything.
    #   SET NULL - the event survives; the attribution does not. The row still says "a logout
    #              happened at 14:03" and no longer says who. That is a real loss and it is the
    #              one we choose, because an unattributed event is still evidence of a sequence
    #              and a deleted account's name is the part we are obliged to be able to drop.
    #
    # The consequence to keep in mind: after a user is deleted their events become invisible to
    # the security-events endpoint (which filters on actor_user_id) while remaining in the
    # table. That is intended - there is no longer anybody to show them to.
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Nullable and deliberately WITHOUT a foreign key - PERMANENTLY.
    #
    # Phase 2 left this comment saying "Phase 3 adds the FK". **Phase 3a looked and did not**,
    # and the reason is worth more than the FK would have been: the constraint is not merely
    # unnecessary here, it is *impossible* to add in any form that leaves the system working.
    # There are three referential actions and every one of them fails:
    #
    #   ON DELETE CASCADE  - deleting a workspace would delete the record of what happened in
    #                        it, which makes workspace deletion an evidence-destruction tool.
    #                        It does not even get that far: the append-only trigger from
    #                        migration 0005 refuses DELETE on this table unconditionally, so the
    #                        cascade would be REFUSED and `DELETE FROM workspaces` would fail
    #                        permanently. Wrong in intent and broken in mechanism.
    #   ON DELETE RESTRICT - a workspace could never be deleted once anything had happened in
    #                        it, which is immediately, because `workspace_created` is itself an
    #                        audit event. The owner-only "delete this workspace" action would be
    #                        unimplementable by construction.
    #   ON DELETE SET NULL - the action issues `UPDATE audit_events SET workspace_id = NULL`,
    #                        and the trigger refuses that too: the one UPDATE it permits
    #                        requires `NEW.workspace_id IS NOT DISTINCT FROM OLD.workspace_id`
    #                        (it exists to anonymise `actor_user_id`, nothing else). Deleting a
    #                        workspace would fail.
    #
    # The conflict underneath all three is real and not a quirk of our trigger: **an audit row
    # must outlive the thing it is about, and a foreign key exists to prevent exactly that.**
    # A reference that must survive its referent is not a foreign key; it is a recorded value
    # that happened to be an id. So the column stays a plain UUID.
    #
    # Widening the trigger to permit `workspace_id -> NULL` was considered and rejected. The
    # trigger is narrow on purpose, and that particular mutation is the one an attacker would
    # want: detaching events from their workspace hides *which tenant* something happened in
    # while leaving the table looking complete.
    #
    # THE COST, stated because it is a real one: nothing in the database stops a garbage value
    # in this column, and nothing cleans it up. What bounds it is that `record_event` is the
    # only writer, it is called from the service layer with a workspace id that was just
    # resolved or just created in the same transaction, and
    # `test_every_audit_workspace_id_refers_to_a_real_workspace` asserts that every row's
    # workspace_id resolves - so a service that invented one is a red test rather than a
    # mystery row. That test necessarily passes vacuously for a workspace that has since been
    # deleted, which is the point: those rows are the ones the design is protecting.
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)

    event_type: Mapped[str] = mapped_column(String(EVENT_TYPE_MAX_LENGTH), nullable=False)

    # What kind of thing the event is about ("user", "session"), and its id. Separate from
    # metadata because these two are the dimensions an investigation pivots on, and burying
    # them in JSONB would mean no index could ever help.
    resource_type: Mapped[str | None] = mapped_column(
        String(RESOURCE_TYPE_MAX_LENGTH), nullable=True
    )
    resource_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)

    # server_default, not a Python default: the time an event is recorded should be the
    # database's clock, which is the one clock every writer shares. A Python default would make
    # the ordering of two events depend on whether the processes that wrote them agreed about
    # the time - and the keyset cursor on the security-events endpoint orders by exactly this
    # column, so disagreement would show up as rows appearing twice or not at all.
    #
    # clock_timestamp(), NOT now(). `now()` is transaction_timestamp(): the moment the
    # TRANSACTION started, identical for every statement inside it. Right for almost every
    # column in this schema and wrong for an audit trail - two events written in one
    # transaction would share a timestamp, so the order a user sees them in would be decided by
    # the tiebreak, which is a random UUID. clock_timestamp() is the wall clock at the moment
    # the statement runs, so the recorded time means "when this happened". Found by the test
    # suite; reasoned in alembic/versions/0006_audit_event_time_clock_timestamp.py.
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    # Mapped to the column "metadata" but named event_metadata in Python: `metadata` is
    # reserved on a SQLAlchemy declarative class (it is Base.metadata, the MetaData object),
    # so an attribute of that name would shadow it and break the mapper.
    #
    # JSONB rather than JSON so PostgreSQL stores it decomposed and can index into it later;
    # NOT NULL with a server default of '{}' so "no metadata" is an empty object rather than a
    # null that every reader has to special-case.
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default="{}"
    )


# Declared outside the class so the mapped columns can be referenced directly (inside
# ``__table_args__`` they do not exist yet). It must be declared SOMEWHERE in the metadata, not
# only in the migration: ``alembic check`` compares the database against the models, and an
# index that exists in one and not the other makes the next autogenerate want to DROP it - a
# silent performance cliff on the endpoint's keyset query, delivered by a migration nobody
# reviewed closely because it looked like cleanup. (That is exactly what `alembic check`
# reported when this was missing.)
#
# The shape is the endpoint's query, not a guess: WHERE actor_user_id = :me
# AND (event_time, id) < (:ts, :id) ORDER BY event_time DESC, id DESC.
Index(
    "ix_audit_events_actor_time",
    AuditEvent.actor_user_id,
    AuditEvent.event_time.desc(),
    AuditEvent.id.desc(),
)

# Phase 3c-2, migration 0012. The admin endpoint's index, and it is a *second* index rather than
# a reuse of the one above for a reason that is about the query and not about tidiness.
#
# `ix_audit_events_actor_time` leads with `actor_user_id`, so it can only be seeked into by a
# query that constrains that column. `GET /api/v1/admin/audit-events` deliberately does not: it
# is the cross-tenant, cross-actor view, so its `WHERE` names no actor and its ordering is
# `(event_time DESC, id DESC)` alone. Against the actor-leading index that is a full scan plus a
# sort, and the cost would grow with the table on the one endpoint whose whole job is to stay
# readable as the table grows - which is also the endpoint an attacker would most like to be
# expensive.
#
# The cost of a second index is honest and small: one more structure to maintain on every INSERT
# into an append-only table. It is accepted because the alternative is a keyset page that stops
# being a keyset page.
Index(
    "ix_audit_events_time",
    AuditEvent.event_time.desc(),
    AuditEvent.id.desc(),
)
