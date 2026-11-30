"""Server-side token state: refresh tokens, and the access-token deny-list.

These two tables are what buy back the one thing a self-contained token cannot do - being
taken away before it expires. Phase 2b could revoke a *user* immediately (the database is
read on every request) but could not revoke a single *token*. These tables close that.

Data minimisation, stated as a decision
---------------------------------------
Neither table stores an IP address or a user agent, although both are easy to capture here and
both would make an incident investigation richer. They are omitted on purpose:

- An IP address is personal data in the GDPR sense, and a user agent is a fingerprinting
  surface. Collecting either means a retention policy, a subject-access answer and a breach
  consequence, for every row.
- They would not improve any control we actually implement. Reuse detection keys off the token
  itself; it does not need to know where the token came from. "Alert if the refresh IP
  changed" sounds useful and is mostly a false-positive generator - mobile clients change IP
  constantly, and an attacker behind the same NAT or VPN exit looks identical to the user.
- The honest version: this is a learning project with no incident-response process, so the
  data would be collected for a use that does not exist. If a real one appears - a session
  list a user can review, "you were logged in from a new device" - the right move is to add
  the column *then*, with a retention period, rather than to hoard it now in case.

What they do store is the minimum rotation and revocation need: who, which family, when it
dies, whether it is dead, and what replaced it.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.security import REFRESH_TOKEN_HASH_LENGTH
from app.db.base import Base

# A JWT `jti` here is a uuid4 hex string (32 chars). Sized exactly, so a value of the wrong
# shape fails to insert instead of being silently stored and never matching anything.
JTI_LENGTH = 32


class RefreshToken(Base):
    """One issued refresh token. The plaintext is never stored - only its SHA-256 digest.

    Rotation model: each successful refresh revokes the presented row and inserts a new one
    carrying the **same** ``family_id``. A family is therefore one login session's chain of
    tokens, and revoking a family logs that session out everywhere, however far the chain has
    advanced. ``replaced_by_id`` records the chain's links, which is what makes an incident
    reconstructable after the fact: given the token that was abused, you can walk forwards to
    see what it became and backwards to the login that started it.
    """

    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        # CASCADE, so deleting a user cannot be blocked by - or leave behind - their live
        # sessions. A refresh token outliving its owner would be a row whose user_id resolves
        # to nothing, and the code would then have to decide what that means on every read.
        ForeignKey("users.id", ondelete="CASCADE", name="fk_refresh_tokens_user_id_users"),
        nullable=False,
        # PostgreSQL does NOT index a foreign key column automatically. Without this index,
        # deleting a user requires a sequential scan of this table to find the rows to cascade,
        # and so does "revoke every session this user has" - both operations we perform.
        index=True,
    )

    # The lookup key for every refresh and every logout. UNIQUE is not just an index: two rows
    # sharing a digest would make rotation ambiguous (which one do we revoke?), and since the
    # digest is deterministic, a duplicate could only mean the same token was issued twice -
    # which must be impossible, and this constraint is what makes it so.
    token_hash: Mapped[str] = mapped_column(
        String(REFRESH_TOKEN_HASH_LENGTH), unique=True, nullable=False
    )

    # Shared by every token in one login's rotation chain. Indexed because revoking a family is
    # not a rare administrative action - it runs on every logout and on every reuse detection,
    # i.e. exactly when the system is under attack and least wants a sequential scan.
    family_id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), nullable=False, index=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Absolute expiry for the whole token, set at issue time from the token policy. Note it is
    # NOT extended by rotation beyond the policy window: see the service layer.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # NULL means live. Set on rotation, on logout and on reuse detection. A nullable timestamp
    # rather than a boolean, because "when" is the question an investigation asks, and a
    # boolean would need a second column to answer it.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # The token this one was rotated into. Self-referential and nullable: NULL on the newest
    # token of a live family, and on any token revoked for a reason other than rotation.
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey(
            "refresh_tokens.id",
            ondelete="SET NULL",
            name="fk_refresh_tokens_replaced_by_id_refresh_tokens",
        ),
        nullable=True,
    )

    # Deliberately NO index on expires_at. The only query that filters by it is the cleanup
    # DELETE, which removes a large fraction of the table when it runs - PostgreSQL will pick a
    # sequential scan for that regardless, so the index would add write cost to every token
    # issued and buy no read. This is the one index decision here that could go either way, and
    # it is recorded as such rather than quietly guessed.

    def __repr__(self) -> str:
        # No token_hash: a repr lands in logs, debuggers and exception messages. The digest is
        # not usable as a credential, but it IS the lookup key for a live session, and there is
        # no reason for it to travel.
        return f"RefreshToken(id={self.id!r}, revoked={self.revoked_at is not None!r})"


class RevokedAccessToken(Base):
    """Deny-list of access-token ``jti`` values, checked on every authenticated request.

    This is the piece that makes "log out now" true rather than "log out in up to 15 minutes".

    Why a deny-list and not an allow-list of issued tokens. An allow-list would be a row per
    minted access token - one per refresh, per client, per 15 minutes - and would make the
    access token stateful, which removes the reason it is a JWT at all. A deny-list holds only
    the tokens somebody actually revoked, so it is small, and it is bounded for free: a row can
    be deleted as soon as the token it names has expired anyway, because after that the normal
    ``exp`` check refuses the token without help.

    The cost, stated plainly: one extra primary-key lookup on every authenticated request, on
    top of the user lookup. That is the price of immediate revocation, and it is the same
    trade-off Phase 2b already made for ``is_active``.
    """

    __tablename__ = "revoked_access_tokens"

    # The jti IS the identity here, so it is the primary key: no surrogate id, and therefore no
    # way to insert the same jti twice. The PK index is also the hot path - this table is read
    # on every authenticated request and written only on logout.
    jti: Mapped[str] = mapped_column(String(JTI_LENGTH), primary_key=True)

    # When the denied token would have expired on its own. After this moment the row is dead
    # weight: `exp` verification rejects the token without consulting this table, so cleanup
    # can delete it. This column is what makes the deny-list self-limiting instead of
    # unbounded. No index, for the same reason as above.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"RevokedAccessToken(jti={self.jti!r})"
