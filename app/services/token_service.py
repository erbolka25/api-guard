"""Refresh-token rotation, reuse detection, and access-token revocation.

The problem this module solves
-----------------------------
Phase 2b's access token is self-contained: it cannot be un-issued, so its 15-minute lifetime
is the blast radius of a leak. Making it long enough to be convenient makes the leak worse;
making it short enough to be safe means re-entering a password constantly. A refresh token
breaks that trade-off by moving the long lifetime onto a credential that is **stateful** -
stored server-side, checked on every use, and therefore revocable.

Rotation and reuse detection, and the theft they catch
------------------------------------------------------
Every successful refresh **consumes** the presented token and issues a new one in the same
*family*. A refresh token is therefore single-use, and that single use is what turns a theft
from silent and permanent into loud and bounded.

Suppose an attacker steals refresh token ``R1`` (from a log file, a backup, a compromised
device, a leaked crash dump). Two things can happen, and both are survivable:

- **The attacker uses it first.** They get ``R2`` and access. Later the legitimate client
  presents ``R1`` - because that is still the token it holds - and ``R1`` is already revoked.
  That can only mean somebody else used it. We revoke the **entire family**, which kills the
  attacker's ``R2`` as well, and the user is forced to log in again (they notice).
- **The legitimate client uses it first.** It gets ``R2``. The attacker then presents ``R1``,
  which is now revoked, and the same thing happens: family dead, attacker out.

The crucial property is that there is *no* ordering in which the theft stays quiet. Without
rotation, a stolen refresh token is valid for its whole lifetime and nothing distinguishes the
thief's use from the owner's - the theft is undetectable by construction. Rotation converts
"an attacker shares the session indefinitely" into "the next refresh by either party ends the
session for both", and reuse detection is what performs that conversion.

**The cost, named rather than buried.** A client that legitimately refreshes twice with the
same token - two browser tabs, a retry after a timeout whose response was actually delivered -
is indistinguishable from a thief, and loses its family. We accept that: the alternative is a
grace window in which a replayed token is honoured, which is precisely the window an attacker
wants. This is the behaviour the OAuth 2.0 Security BCP recommends for the same reason. The
mitigation is a client that serialises its own refreshes, not a weaker server.

Why ``expires_at`` is inherited rather than extended on rotation
----------------------------------------------------------------
A rotated token keeps the expiry of the token it replaced, so ``REFRESH_TOKEN_EXPIRE_DAYS`` is
an **absolute maximum session lifetime**, not a sliding window. A sliding window is more
convenient and is what most implementations do, but it means an attacker who keeps a stolen
family alive by refreshing it never has to deal with an expiry at all - and the only other
thing that would stop them, reuse detection, requires the victim to also present a token. A
session that renews itself forever has no outer bound. The price is that active users log in
again every 7 days, which is a price we can state.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.security import (
    AccessTokenClaims,
    TokenConfig,
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
)
from app.models.audit import AuditEventType
from app.models.token import RefreshToken, RevokedAccessToken
from app.models.user import User
from app.services.audit_service import ReuseDetectedMetadata, record_event
from app.services.auth_service import SubjectNotServable, get_active_user

logger = logging.getLogger(__name__)


class InvalidRefreshTokenError(Exception):
    """The presented refresh token will not be honoured. Carries **no** reason.

    Same discipline as ``InvalidCredentialsError``: the route cannot leak why, because the
    exception does not know why. The reason is logged where it is discovered.
    """


@dataclass(frozen=True)
class IssuedTokens:
    """What a login or a refresh hands back."""

    access_token: str
    refresh_token: str
    expires_in: int


@dataclass(frozen=True)
class PurgeCounts:
    refresh_tokens: int
    revoked_access_tokens: int


# --------------------------------------------------------------------------- issuing


def issue_token_pair(
    db: Session,
    user: User,
    config: TokenConfig,
    *,
    family_id: uuid.UUID | None = None,
    expires_at: datetime | None = None,
) -> IssuedTokens:
    """Mint an access token and a refresh token, recording only the refresh token's digest.

    ``family_id`` is None at login (a new session starts a new family) and carries the existing
    family through a rotation. ``expires_at`` is likewise None at login, where it is computed
    from the policy, and carries the family's original expiry through a rotation - see the
    module docstring on why rotation does not extend it.

    The caller commits. Rotation has to revoke the old row and insert the new one in **one**
    transaction, so committing here would split that in half and leave a window in which a
    live session has no usable token at all.
    """
    issued, _row = _issue_pair_with_row(
        db, user, config, family_id=family_id, expires_at=expires_at
    )
    return issued


def _issue_pair_with_row(
    db: Session,
    user: User,
    config: TokenConfig,
    *,
    family_id: uuid.UUID | None,
    expires_at: datetime | None,
) -> tuple[IssuedTokens, RefreshToken]:
    """As :func:`issue_token_pair`, but also hands back the persisted row.

    Only rotation needs the row, to set ``replaced_by_id`` on the token it replaces. It is kept
    private so that nothing outside this module holds a ``RefreshToken`` object: a caller with
    one is a caller that can write to ``revoked_at`` directly, bypassing the conditional-update
    discipline that makes revocation atomic.
    """
    now = datetime.now(tz=UTC)
    plaintext, token_hash = generate_refresh_token()
    row = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        family_id=family_id or uuid.uuid4(),
        expires_at=expires_at or now + timedelta(days=config.refresh_token_expire_days),
    )
    db.add(row)
    # flush, not commit: the row needs its primary key now (rotation links to it) while the
    # transaction stays open for the caller to finish.
    db.flush()

    # row.family_id, not a fresh uuid: the access token must name the family it was
    # actually minted from, or the revocation check in app/api/deps.py would be asking
    # about a family nothing ever revokes.
    access_token, expires_in = create_access_token(config, user.id, row.family_id, now=now)
    return (
        IssuedTokens(access_token=access_token, refresh_token=plaintext, expires_in=expires_in),
        row,
    )


# --------------------------------------------------------------------------- rotation


def rotate_refresh_token(db: Session, presented: str, config: TokenConfig) -> IssuedTokens:
    """Consume a refresh token and issue a replacement, or raise ``InvalidRefreshTokenError``.

    The atomicity decision, which is the whole correctness story
    ------------------------------------------------------------
    Claiming the token is a single conditional statement::

        UPDATE refresh_tokens SET revoked_at = now()
         WHERE token_hash = :hash AND revoked_at IS NULL
        RETURNING ...

    Two requests presenting the same token both run it. The first matches a row and locks it.
    The second **blocks** on that lock - PostgreSQL cannot answer yet, because the first may
    still roll back. When the first commits, the second re-evaluates its ``WHERE`` clause
    against the new row version (PostgreSQL's EvalPlanQual behaviour for ``UPDATE``),
    ``revoked_at IS NULL`` is now false, and it matches **zero** rows. So exactly one caller
    can ever claim a given token, and the arbiter is the database, not a lucky interleaving.

    Why not ``SELECT ... FOR UPDATE`` then ``UPDATE``: it is also correct, and it is two
    statements instead of one. The check and the set are then separated by application code,
    which means the correctness depends on a developer remembering ``FOR UPDATE`` - and
    dropping it in a later refactor reintroduces the race *silently*, with every test still
    passing, because a race does not fail until it is raced. Here the correctness is inside the
    SQL: there is no window to forget about, and no read-then-write at all.

    Deliberately **not** in the ``WHERE`` clause: ``expires_at > now()``. Filtering on it would
    make an expired token match zero rows, landing it in the "could not claim" branch below
    alongside genuine reuse - and the row would still be un-revoked, so it would be
    indistinguishable from an anomaly. Instead an expired token is claimed and *then* rejected,
    which also has the small benefit of revoking it on the way out.
    """
    token_hash = hash_refresh_token(presented)

    claimed = db.execute(
        update(RefreshToken)
        .where(RefreshToken.token_hash == token_hash, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(tz=UTC))
        .returning(
            RefreshToken.id,
            RefreshToken.user_id,
            RefreshToken.family_id,
            RefreshToken.expires_at,
        )
    ).one_or_none()

    if claimed is None:
        _handle_unclaimable_token(db, token_hash)
        raise InvalidRefreshTokenError

    if claimed.expires_at <= datetime.now(tz=UTC):
        # The revocation above stands: an expired token is now also explicitly dead, so a
        # later presentation of it reads as reuse rather than as "expired" a second time.
        db.commit()
        logger.warning(
            "refresh_token_expired",
            extra={"user_id": str(claimed.user_id), "family_id": str(claimed.family_id)},
        )
        raise InvalidRefreshTokenError

    user = get_active_user(db, claimed.user_id)
    if isinstance(user, SubjectNotServable):
        # The account went away or was switched off while this family was alive. Revoke the
        # whole family, not just this token: leaving the rest of the chain live would mean a
        # deactivated user's session could be resumed by any other token in it, which is the
        # same mistake as trusting the access token's claims.
        revoked = revoke_family(db, claimed.family_id)
        db.commit()
        logger.warning(
            "refresh_rejected_subject_not_servable",
            extra={
                "user_id": str(claimed.user_id),
                "family_id": str(claimed.family_id),
                "reason": user.value,
                # NOT "tokens_revoked": the redaction filter matches any field name containing
                # "token" and would replace this COUNT with [REDACTED]. See revoke_family().
                "revoked_count": revoked,
            },
        )
        raise InvalidRefreshTokenError

    issued, new_row = _issue_pair_with_row(
        db,
        user,
        config,
        family_id=claimed.family_id,
        # Inherited, not recomputed: the family has an absolute lifetime (module docstring).
        expires_at=claimed.expires_at,
    )
    # Link the chain, so an investigation can walk forwards from an abused token to what it
    # became, and backwards to the login that started the family.
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == claimed.id)
        .values(replaced_by_id=new_row.id)
    )
    db.commit()

    logger.info(
        "refresh_token_rotated",
        extra={"user_id": str(user.id), "family_id": str(claimed.family_id)},
    )
    return issued


def _handle_unclaimable_token(db: Session, token_hash: str) -> None:
    """Decide what a failed claim means, and act on it. Never raises.

    Three cases, and only one of them is an attack signal.
    """
    existing = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))

    if existing is None:
        # Never issued, already purged, or simply garbage. Nothing to revoke, and nothing
        # interesting to say - this is also what an attacker guessing tokens produces, which is
        # why 2c-2's rate limit belongs on this endpoint.
        logger.warning("refresh_token_unknown")
        return

    if existing.revoked_at is not None:
        # REUSE. This token was already consumed - by a rotation, a logout, or an earlier
        # reuse - and somebody is presenting it again. See the module docstring for why the
        # whole family dies rather than just this token: a thief holds a *chain*, and revoking
        # only the replayed link leaves them with the one that still works.
        revoked = revoke_family(db, existing.family_id)
        # Audited in the same transaction as the revocation, so there is no state in which the
        # family died and nothing records why. This is the one audit event the user has no
        # other way to learn about: the 401 they get is byte-identical to every other refresh
        # failure, on purpose, because telling the caller "reuse detected" would tell a thief
        # they were caught.
        record_event(
            db,
            AuditEventType.REFRESH_REUSE_DETECTED,
            actor_user_id=existing.user_id,
            metadata=ReuseDetectedMetadata(family_id=str(existing.family_id)),
            resource_type="session",
            resource_id=existing.family_id,
        )
        db.commit()
        logger.warning(
            "refresh_token_reuse_detected",
            extra={
                "user_id": str(existing.user_id),
                "family_id": str(existing.family_id),
                "revoked_count": revoked,
            },
        )
        return

    # Live row that the conditional UPDATE still could not claim. This should be unreachable:
    # the UPDATE matches exactly this predicate. Log it as the anomaly it would be rather than
    # silently treating it as reuse, which would revoke a family for a reason we do not
    # understand, and answer the generic 401 either way.
    logger.error(
        "refresh_token_claim_anomaly",
        extra={"user_id": str(existing.user_id), "family_id": str(existing.family_id)},
    )


# --------------------------------------------------------------------------- revocation


def revoke_family(db: Session, family_id: uuid.UUID) -> int:
    """Revoke every live token in a family. Returns how many rows changed. Does not commit.

    A note on the field names used when callers log this count. The redaction filter in
    ``app/core/logging.py`` matches any ``extra=`` field whose NAME contains "token", so a field
    called ``tokens_revoked`` has its value replaced with ``[REDACTED]`` - even though a count is
    not a credential. That over-matching is correct and deliberate (a filter that under-matches
    leaks), so the right response is to name the metadata ``revoked_count`` rather than to narrow
    the filter. Discovered by a test, which is recorded here so the next person does not
    "fix" the filter instead.

    ``revoked_at IS NULL`` in the predicate makes this idempotent: revoking an
    already-revoked family changes nothing and reports 0, so a double logout, or a reuse
    detected twice, is not an error. It also preserves the ORIGINAL revocation timestamps,
    which is what an investigation needs - overwriting them would erase the moment the session
    actually died.
    """
    result = db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(tz=UTC))
    )
    return result.rowcount


def revoke_session(db: Session, user: User, presented: str) -> int:
    """Revoke the family of a refresh token **belonging to this user**. Does not commit.

    The ownership check is in the ``WHERE`` clause, not in a branch after the lookup. That is
    the point: scoped this way, another user's token is simply *not found*, so there is no code
    path on which it could be acted upon. The alternative - fetch by digest, then compare
    ``user_id`` - is one forgotten comparison away from letting any authenticated caller log
    out any other user by digest, and it is the shape of bug OWASP API1 is about.

    Returns the number of tokens revoked. The caller answers the same way regardless, because
    the count distinguishes "not yours" from "not a token at all", and the client has no
    business knowing which.
    """
    row = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(presented),
            RefreshToken.user_id == user.id,
        )
    )
    if row is None:
        # Deliberately says nothing about whether the token exists - only that this caller has
        # no such token. Enough to investigate a confused client; not enough to probe with.
        logger.info("logout_refresh_token_not_found_for_caller", extra={"user_id": str(user.id)})
        return 0
    return revoke_family(db, row.family_id)


def revoke_access_token(db: Session, claims: AccessTokenClaims) -> None:
    """Add this access token's ``jti`` to the deny-list. Does not commit.

    ``ON CONFLICT DO NOTHING`` because logging out twice with the same access token must be a
    no-op, not a 500 - and an endpoint that can be made to error by repeating a legitimate
    request is both an availability bug and an oracle.

    ``expires_at`` comes from the token's own verified ``exp``, which is what lets cleanup
    delete the row later: after that moment, ordinary expiry verification rejects the token
    without this table's help.
    """
    db.execute(
        pg_insert(RevokedAccessToken)
        .values(jti=claims.jti, expires_at=claims.expires_at)
        .on_conflict_do_nothing(index_elements=["jti"])
    )


def is_token_family_revoked(db: Session, family_id: uuid.UUID) -> bool:
    """True if this refresh family has no live token left, i.e. the session is over.

    What "revoked" means here, exactly
    ----------------------------------
    A family is alive while **some** row in it has ``revoked_at IS NULL``. During normal use
    that is always true: rotation revokes the presented token and inserts its replacement in
    the same transaction, so the family always has exactly one live row. It becomes false only
    when something revoked the whole family at once - reuse detection, a logout, or a subject
    that stopped being servable - because :func:`revoke_family` sets ``revoked_at`` on every
    remaining row.

    So this single predicate covers all three, and it covers them without any new state: the
    `refresh_tokens` table already recorded the fact. Nothing had to be written to make access
    tokens revocable; what was missing was a way to *ask*, which is the ``fid`` claim.

    The cost, and why we pay it
    ---------------------------
    **One extra indexed lookup on every authenticated request.** ``family_id`` is already
    indexed, and the query selects a constant with ``LIMIT 1``, so it is an index probe that
    stops at the first live row rather than a count. It joins two reads the request already
    does - the ``jti`` deny-list and the user row - on a connection that is already open, so it
    is a third probe and not a third round trip to a new server.

    We pay it because the alternative is the 15-minute window described in
    ``docs/THREAT_MODEL.md``: reuse detection fires, the family dies, and the thief's access
    token keeps opening every endpoint until it expires on its own. A revocation mechanism that
    takes effect in 15 minutes is not revocation; it is a shorter expiry with extra steps. The
    same reasoning already justified consulting the database for the user on every request
    (``get_active_user``) rather than trusting the token's claims, and this is the same trade
    one table over.

    **Why not a join** with the user lookup, which would make it one query instead of two:
    because they answer independent questions and fail for different reasons, and the log has
    to say which. Merged, a single "not authorised" outcome would cover a deleted user, a
    deactivated user and a dead session - and distinguishing those is exactly what decision D6
    is about. One index probe is a cheap price for keeping three causes distinguishable in the
    log. If profiling ever says otherwise, the right move is a single query with three labelled
    ``EXISTS`` columns, not a join that loses the labels.
    """
    live = db.scalar(
        select(RefreshToken.id)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .limit(1)
    )
    return live is None


def is_access_token_revoked(db: Session, jti: str) -> bool:
    """True if this ``jti`` is on the deny-list. One primary-key lookup.

    Selecting the key rather than the row, so nothing is loaded into the session that the
    caller might be tempted to use.
    """
    denied = db.scalar(select(RevokedAccessToken.jti).where(RevokedAccessToken.jti == jti))
    return denied is not None


# --------------------------------------------------------------------------- cleanup


def purge_expired_tokens(db: Session, now: datetime | None = None) -> PurgeCounts:
    """Delete token rows that can no longer affect any decision. Commits.

    Safe by construction, which is why it can be a plain unconditional DELETE:

    - A **refresh token** past ``expires_at`` is refused by the expiry check in
      :func:`rotate_refresh_token` whether or not its row exists, so deleting it changes no
      answer. Note this does mean a *very* old replayed token stops being reported as reuse and
      starts being reported as unknown; both are a 401, and keeping rows forever purely to
      improve a log message is not a trade worth making.
    - A **deny-list row** past ``expires_at`` names an access token that ordinary ``exp``
      verification now rejects unaided. The row is dead weight, and deleting it is what keeps
      the deny-list bounded rather than growing for the lifetime of the deployment.

    **Not scheduled yet.** Nothing calls this on a timer: there is no scheduler in this project
    (no cron, no Celery, no APScheduler), and adding one is a deployment decision, not a code
    one. Until then both tables grow with use. That is a disclosed limitation, not an
    oversight - the function exists and is tested, so scheduling it is a one-line change
    wherever the deployment's scheduler lives. The access-token deny-list is the one that
    matters first, because it is read on **every** authenticated request.
    """
    cutoff = now or datetime.now(tz=UTC)
    refresh_deleted = db.execute(
        delete(RefreshToken).where(RefreshToken.expires_at < cutoff)
    ).rowcount
    denied_deleted = db.execute(
        delete(RevokedAccessToken).where(RevokedAccessToken.expires_at < cutoff)
    ).rowcount
    db.commit()
    logger.info(
        "expired_tokens_purged",
        extra={
            "refresh_rows_deleted": refresh_deleted,
            "denylist_rows_deleted": denied_deleted,
        },
    )
    return PurgeCounts(
        refresh_tokens=refresh_deleted, revoked_access_tokens=denied_deleted
    )
