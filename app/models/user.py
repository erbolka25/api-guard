"""User model.

Design notes that are security decisions, not style choices:

**UUID primary key instead of a sequential integer (OWASP API1).** Sequential ids are
*enumerable*: given `/users/41`, an attacker knows `/users/40` and `/users/42` exist and can
walk the entire table, and the id itself leaks how many users the system has and roughly when
an account was created. A random UUID removes the ability to guess the identifier of an object
you were never shown. This is **defence in depth and not an access control**: the real control
is the authorization check in the service layer, because an attacker who legitimately learns a
UUID (a shared link, a log, a response body) must still be denied. We use UUIDs so that a
missing authorization check is not *also* an instant full-table enumeration (T1.1).

**Email uniqueness is enforced by the database.** A `SELECT ... WHERE email = ?` followed by
an `INSERT` is a time-of-check-to-time-of-use race: two concurrent registrations both see "no
such user" and both insert. Only a UNIQUE constraint is atomic, because the database holds a
lock for the duration. The application check is a nicety; the constraint is the guarantee.

**Email is stored normalised (lowercased, stripped).** The domain part of an address is
case-insensitive, and in practice mail providers treat the local part that way too. Without
normalisation, `Erbol@example.com` and `erbol@example.com` are two distinct rows that pass the
UNIQUE constraint, which means two accounts for one mailbox, an ambiguous login, and a
password-reset flow that cannot tell which account was meant. Normalising on the way in makes
the constraint mean what we intend.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, String, func, text
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

EMAIL_MAX_LENGTH = 254  # SMTP path limit (RFC 5321); longer addresses are not deliverable
PASSWORD_HASH_MAX_LENGTH = 255  # an Argon2id PHC string is ~100 chars; 255 leaves headroom


def normalize_email(email: str) -> str:
    """Canonical stored form of an address. Used by the model, the service and the tests."""
    return email.strip().lower()


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        # The UNIQUE constraint only means "one account per mailbox" if every stored address is
        # already normalised. This CHECK makes the database enforce that invariant instead of
        # trusting every present and future write path to call normalize_email() first - a
        # management script, a migration or a fixture could all forget.
        CheckConstraint("email = lower(btrim(email))", name="email_normalized"),
        CheckConstraint("length(email) > 0", name="email_not_empty"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        primary_key=True,
        # Generated in Python, not by the DB: the service needs the id for the audit/log event
        # in the same transaction, without a round trip to read it back.
        default=uuid.uuid4,
    )
    email: Mapped[str] = mapped_column(
        String(EMAIL_MAX_LENGTH),
        # -> uq_users_email: the real duplicate-registration guard. No index=True as well,
        # because PostgreSQL backs a UNIQUE constraint with an index already; asking for both
        # just builds a second, redundant index on the same column.
        unique=True,
        nullable=False,
    )
    password_hash: Mapped[str] = mapped_column(String(PASSWORD_HASH_MAX_LENGTH), nullable=False)

    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    # Platform administration (decision D2). NOT NULL with a false server default, so a row
    # inserted by any path - including a migration or a manual INSERT that forgets the column -
    # is a non-admin. Privilege has to be granted explicitly and can never be the result of an
    # omission. It is settable only by a local management script, never through the API, and it
    # appears in no input schema (T3.4).
    is_platform_admin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )

    # Server-side clock: a timestamp set by the application would be the *app server's* idea of
    # now, which drifts between instances and is attacker-influenced if ever taken from input.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    def __repr__(self) -> str:
        # Deliberately excludes email and password_hash. __repr__ output ends up in logs,
        # debuggers and exception messages, which is exactly how credentials leak (TX.3).
        return f"User(id={self.id!r}, is_active={self.is_active!r})"
