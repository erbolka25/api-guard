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


class RefreshTokenFamily(Base):
    """One login session, as a row. The parent of a rotation chain.

    Until 2c-4 a "family" had no row anywhere: ``refresh_tokens.family_id`` was a bare UUID
    column and the family's existence was implied by the tokens carrying it. Two things forced
    a real parent table, and only the second one is a feature:

    1. **A family-level fact needed somewhere to live.** ``auth_time`` is a property of the
       *session*, not of any one token in it - it is the moment the password was verified, and
       it has to survive every rotation unchanged. Stored on the token rows it would have to be
       copied forward by rotation, which is precisely the code path that must never be able to
       change it. A column nobody copies cannot be copied wrongly.
    2. **Revocation and the ``fid`` check become one row and one primary-key lookup**, instead
       of "is there any live row in this family" over a secondary index.

    What that second point changed about an existing control, written here because it is a
    fail-open risk and not a refactor
    ---------------------------------------------------------------------------------------
    The old predicate - *a family is revoked when no live token row remains* - answered
    "revoked" for a family whose rows had all been **deleted** by cleanup, because a family
    with no rows has no live row. That was fail-closed by accident. The obvious new predicate
    (``revoked_at IS NOT NULL`` on this row) is **fail-open** in the same situation: the parent
    row would outlive its tokens and read as alive.

    Two things keep the new check fail-closed, and both are deliberate:

    - A ``family_id`` naming no row here reads as **revoked**, not as unknown (see
      :func:`app.services.token_service.is_token_family_revoked`), so a forged ``fid`` and a
      purged family both refuse.
    - Cleanup deletes a family as soon as it has no token rows left (see
      :func:`app.services.token_service.purge_expired_tokens`), so a parent row never outlives
      its chain in the first place.

    Still no IP address and no user agent, for the reasons in the module docstring. This table
    is exactly where "last seen from" would be easy to add, and it is still not added.
    """

    __tablename__ = "refresh_token_families"

    id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        # CASCADE for the same reason as on refresh_tokens: a session must not outlive its
        # owner. The two cascades overlap - deleting a user reaches refresh_tokens directly and
        # again through this table - which is harmless, and is what makes either path safe to
        # change later without the other quietly becoming load-bearing.
        ForeignKey(
            "users.id", ondelete="CASCADE", name="fk_refresh_token_families_user_id_users"
        ),
        nullable=False,
        # PostgreSQL does not index a foreign key column automatically, and this is the index
        # "revoke every session this user has" will use when Phase 3 needs it.
        index=True,
    )

    # The moment the **password** was verified for the session this family represents.
    #
    # This single column is the freshness control, so three of its properties are
    # load-bearing:
    #
    # - It is written **once**, by the one function that runs after a successful password
    #   verification (``start_session``). Rotation copies the family *reference* and never
    #   writes here, so a token obtained by refreshing inherits the original verification time
    #   instead of a new one. A gate that can be refreshed by refreshing is not a gate: the
    #   holder of a stolen refresh token would renew their own freshness forever, which is
    #   exactly the attacker this control exists for. That failure mode is silent - everything
    #   keeps working - which is why there is a test asserting the value is byte-identical
    #   after ten rotations, and another asserting this is the only assignment site in the
    #   application.
    # - It is **read from here**, never from a token claim. The first design of this gate put
    #   an `auth_time` claim in the access token, which is a value the attacker is holding -
    #   the same mistake as trusting `sub` without checking the signature, one level up. See
    #   the CORRECTION section of docs/THREAT_MODEL.md.
    # - It is NOT nullable and has no server default. A family with no recorded verification
    #   time would have to be treated as either infinitely fresh or never fresh, and whichever
    #   answer was chosen would apply to rows nobody meant to create.
    auth_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # Deliberately a separate column from auth_time, although at insert they are the same
    # instant. They mean different things: this is row metadata written by the database's
    # clock, while auth_time is a security fact written by the application's clock at the
    # moment the password verified. Merged into one column, the first feature that wants to
    # "touch" a session row - a last-seen timestamp, a device label - would silently reset the
    # freshness window of every session it touched.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # NULL means the session is live. Set by revoke_family() on logout, on reuse detection, and
    # on a subject that stopped being servable. A nullable timestamp rather than a boolean, for
    # the same reason as on the token rows: an investigation asks *when*.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self) -> str:
        # No auth_time. It is not a credential, but a repr lands in logs and debuggers, and the
        # habit in this project is that security-relevant values travel only where needed.
        return f"RefreshTokenFamily(id={self.id!r}, revoked={self.revoked_at is not None!r})"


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

    # Shared by every token in one login's rotation chain, and since 2c-4 a real foreign key:
    # the family has a row of its own, so a token can no longer name a session that does not
    # exist. Before the FK, a bug writing a stray UUID here produced a token belonging to a
    # family nothing could ever revoke - which is the failure mode the `fid` claim exists to
    # prevent, reintroduced one table over.
    #
    # The index stays. It is no longer what the revocation *check* uses (that is now a
    # primary-key lookup on the parent), but it is still what revoke_family()'s UPDATE and the
    # cleanup DELETE use, and both run at the worst possible moment - a logout, or reuse
    # detection while the system is under attack.
    family_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey(
            "refresh_token_families.id",
            # CASCADE so that deleting a dead session takes its chain with it, and so cleanup
            # can never leave a token row pointing at nothing.
            ondelete="CASCADE",
            name="fk_refresh_tokens_family_id_refresh_token_families",
        ),
        nullable=False,
        index=True,
    )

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
