"""Workspace and membership models: the tenant boundary itself.

Everything in Phase 3 rests on one idea - a `Note` belongs to a `Workspace`, and a `User`
reaches a workspace only through a `WorkspaceMembership` row. The membership table is therefore
not a join table that happens to carry a role; it **is** the authorization data, and the
properties below are chosen with that in mind.

Why UUID primary keys (OWASP API1 / T1.1)
-----------------------------------------
The same reasoning as `User`, and it matters more here: a workspace id appears in a URL path
(`/api/v1/workspaces/{id}`), which means it is copied into chat messages, bookmarks, browser
history, referrer headers and support tickets. Sequential ids would make that path *guessable* -
given `/workspaces/41` an attacker knows 40 and 42 exist, and can walk every tenant in the
system. A random UUID removes the ability to guess an identifier you were never shown.

It is **defence in depth and not the access control.** The control is
`app/services/authorization_service.py`, because an attacker who legitimately learns a UUID -
from a shared link, a log line, a screenshot - must still be refused. UUIDs mean a missing
authorization check is not *also* instant full-tenant enumeration.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.permissions import Role
from app.db.base import Base

#: Long enough for a real team or project name, short enough that the column cannot be used as
#: free storage. The bound exists at three layers for three different reasons, which is worth
#: naming because it looks like duplication: the Pydantic schema rejects an over-long name with
#: a 422 before any work happens (T4.2), `String(...)` makes the database the final arbiter if
#: anything ever writes outside the schema, and the CHECK below rejects a name that is *only*
#: whitespace, which a length bound cannot see.
WORKSPACE_NAME_MAX_LENGTH = 100

#: Every role value the database will accept, as the CHECK constraint sees them.
#:
#: Derived from the `Role` enum rather than written out again, so this module cannot disagree
#: with `app/core/permissions.py`. Migration 0009 **does** write the values out a second time,
#: because a migration may not import application code - and
#: `test_the_role_check_constraint_matches_the_role_enum` is what keeps the two in step.
ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in Role)


class Workspace(Base):
    """One tenant. Owns notes (3b) and has members through `WorkspaceMembership`."""

    __tablename__ = "workspaces"
    __table_args__ = (
        # A name that is empty or only whitespace passes `String(100)` and `min_length=1` on a
        # schema that does not strip, and then exists as a workspace nobody can refer to in a
        # sentence. `btrim` rather than a length check, because " " has length 1.
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        primary_key=True,
        # Generated in Python, like every other id here, because the creating service needs the
        # value inside the same transaction: the membership row that makes the creator an owner
        # references it, and so does the audit event, and all three commit together.
        default=uuid.uuid4,
    )

    name: Mapped[str] = mapped_column(String(WORKSPACE_NAME_MAX_LENGTH), nullable=False)

    # NOT unique, and that is a decision rather than an omission. Two unrelated teams both
    # calling a workspace "Research" is normal, and a global uniqueness constraint on the name
    # would turn the creation endpoint into an oracle: a 409 would tell any authenticated caller
    # that *somebody* owns a workspace by that name, which is cross-tenant information disclosure
    # through a constraint. The name is a label; the id is the identity.

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


class WorkspaceMembership(Base):
    """A user's membership of one workspace, carrying their role in it (decision D1).

    The role lives here and nowhere else. There is no `User.role`, and there could not be: a
    user who is an owner of one workspace and a member of another has two roles, and a column on
    `users` could hold only one. A global role column is how "admin in A" silently becomes
    "admin in B" - threat T5.1 - so the schema is what makes D1 true rather than a convention
    the service layer is trusted to respect.
    """

    __tablename__ = "workspace_memberships"
    __table_args__ = (
        # ONE membership per user per workspace, enforced by the database.
        #
        # This is not tidiness. Without it, "add this user as a member" run twice gives the user
        # two rows, and every authorization decision then depends on which row the query happens
        # to return first - so a user demoted from `admin` to `member` would keep an `admin` row
        # and intermittently still be an admin. That is a privilege-escalation bug that
        # reproduces only under the right row order, which is the worst kind to find.
        #
        # It is also the arbiter for the duplicate-add 409. The service inserts and catches the
        # `IntegrityError` rather than checking first, for the reason `register_user` already
        # documents: check-then-insert is a time-of-check-to-time-of-use race, and the unique
        # index is the only thing that serialises concurrent writers.
        #
        # Column order is (user_id, workspace_id), not the reverse, because the index this
        # constraint creates is also the index for the single most frequent query in the API:
        # "what is this caller's role in this workspace?" - which has user_id in the leading
        # position. The reverse order would serve "who is in this workspace?" instead, which is
        # a rarer, Phase 3c query, and is covered by the separate index below.
        UniqueConstraint("user_id", "workspace_id", name="uq_workspace_memberships_user_workspace"),
        # Only the three declared roles, refused by the database.
        #
        # A CHECK constraint rather than a PostgreSQL ENUM type, the same choice `AuditEventType`
        # made and for the same reasons: adding a value to an ENUM is a migration that takes a
        # lock, removing one is close to impossible, and the type would couple the role
        # vocabulary to a deployment step. A CHECK is dropped and re-added in a reviewable
        # migration.
        #
        # Why have it at all, when `authorize()` only ever compares against declared roles: the
        # constraint catches the write path, not the read path. A service that stored
        # `role="Admin"` or `role="superuser"` would produce a row that matches no permission
        # set, so `authorize()` would deny everything for that member - a user whose access
        # silently breaks, with a row that looks plausible. Worse, a typo in the *other*
        # direction is unbounded: nothing but this constraint stops `role` becoming any string
        # at all. The database refusing an undesigned role is how a bad write fails loudly at
        # the moment it happens.
        CheckConstraint(
            "role IN (" + ", ".join(f"'{value}'" for value in ROLE_VALUES) + ")",
            name="role_allowed",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    # ON DELETE CASCADE in both directions, and each one is the right answer for a different
    # reason - worth stating, because `audit_events` next door deliberately does NOT cascade.
    #
    #   users      - a deleted user's memberships are live access grants. Leaving them would
    #                mean a workspace listing a member who no longer exists, and (if a user id
    #                were ever reused) access handed to a stranger. A membership is not a
    #                record of anything; it is a permission, and a permission belonging to
    #                nobody should not exist. The *record* that they were once a member lives in
    #                `audit_events`, which is exactly why that table does not cascade.
    #   workspaces - the same, from the other side: a membership of a workspace that is gone
    #                grants access to nothing and is only a row to be confused by.
    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )

    # Stored as the plain string the StrEnum carries, not as a SQLAlchemy Enum type: the Enum
    # type would create a PostgreSQL ENUM, which is the thing the CHECK constraint above exists
    # to avoid. The service converts to `Role` at the boundary.
    role: Mapped[str] = mapped_column(String(20), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )


# Declared outside the classes so the mapped columns can be referenced directly (inside
# `__table_args__` they do not exist yet) - the same reason `ix_audit_events_actor_time` is
# declared at module level in `app/models/audit.py`.
#
# Both must exist in the METADATA and not only in the migration: `alembic check` compares the
# database against the models, so an index present in one and absent from the other makes the
# next autogenerate want to DROP it - a silent performance cliff delivered by a migration that
# looked like cleanup.

#: The list endpoint's exact query: `WHERE user_id = :me ORDER BY created_at DESC, id DESC`,
#: with the keyset comparison `(created_at, id) < (:ts, :id)`.
#:
#: The leading column duplicates the unique constraint's, which is why this needs a reason
#: rather than just a justification. The unique index on `(user_id, workspace_id)` can satisfy
#: the *predicate* but not the *ordering*, so without this index every page of
#: `GET /api/v1/workspaces` is a sort. At today's scale - a handful of workspaces per user -
#: that sort is free, and the honest statement is that this index buys almost nothing today.
#: It is here because keyset pagination's whole claim is that page *k* costs the same as page 1,
#: and that claim is false without an index matching the ordering. An endpoint documented as
#: having a flat cost curve, which actually sorts, is a claim that becomes wrong quietly when
#: somebody's workspace count grows.
Index(
    "ix_workspace_memberships_user_created",
    WorkspaceMembership.user_id,
    WorkspaceMembership.created_at.desc(),
    WorkspaceMembership.id.desc(),
)

#: The `workspaces` -> `workspace_memberships` foreign key.
#:
#: PostgreSQL indexes the *referenced* column (it is a primary key) and **not** the referencing
#: one. So without this, `DELETE FROM workspaces WHERE id = :x` has to sequentially scan every
#: membership row in the table to find the ones to cascade - and so does every `UPDATE` of a
#: workspace's primary key. The query being served is issued by the schema itself rather than by
#: any endpoint, which is why it is easy to forget and why it is written down here.
#:
#: The matching index for the `users` foreign key already exists: the unique constraint's index
#: has `user_id` in its leading position, so a user's cascade is a seek.
Index("ix_workspace_memberships_workspace_id", WorkspaceMembership.workspace_id)
