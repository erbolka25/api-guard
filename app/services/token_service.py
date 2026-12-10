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
What a family is, since 2c-4
----------------------------
A family is a row (``refresh_token_families``), not just a shared UUID. It carries the one fact
a session has that no individual token does: ``auth_time``, the moment the **password** was
verified. Writing it is the exclusive job of :func:`start_session`; rotation carries the family
forward by reference and has no way to touch it. That asymmetry is the step-up freshness control
in ``GET /users/me/security-events`` - a caller who refreshes a stolen family forever never gets
a newer ``auth_time``, because nothing in the refresh path can write one.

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
from app.models.token import RefreshToken, RefreshTokenFamily, RevokedAccessToken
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
    # Families whose last token row was deleted by the same purge. Counted separately rather
    # than folded into the number above, because a family and a token dying are different
    # events: one is "a session has fully aged out", the other is "one link of a chain has".
    refresh_token_families: int


# --------------------------------------------------------------------------- issuing


def start_session(
    db: Session,
    user: User,
    config: TokenConfig,
    *,
    now: datetime | None = None,
) -> IssuedTokens:
    """Begin a new session: create its family, then mint the first token pair.

    **Call this only after a password has been verified.** It is the one function in the
    application that writes ``auth_time``, and that is the entire freshness control:

    - ``auth_time`` records *when the password was verified*, so the step-up gate on
      ``GET /users/me/security-events`` measures the age of a real authentication event rather
      than the age of whatever token the caller happens to be holding.
    - Rotation reaches the family by **reference** (``_issue_pair_with_row(family_id=...)``) and
      has no parameter, no keyword and no code path that could write ``auth_time``. A thief
      refreshing a stolen family therefore never becomes fresh, however often they refresh.

    This used to be ``issue_token_pair(family_id=None)``, where "a new session" was expressed by
    *omitting* an argument. That was renamed deliberately: the function that mints the password's
    freshness must be impossible to call by accident, and a default-valued parameter is how it
    would have been. A ``start_session`` in a diff is a question a reviewer asks; a missing
    keyword argument is not.

    ``now`` is the request's single instant (``app.api.deps.get_now``), and it is used for
    **exactly one value**: ``auth_time``. The tokens themselves are stamped from the wall clock
    inside ``_issue_pair_with_row``, deliberately:

    - ``auth_time`` is the input to a decision made *later*, by a gate that reads the same
      dependency. Both readings therefore come from one clock, which is what makes a window
      measured in minutes mean anything.
    - ``iat`` and ``exp`` are about the token's own validity and are checked by **PyJWT against
      the real clock**. Stamping them from an injected instant was the first version of this,
      and the test suite refused it immediately: a token minted at a faked-forward instant has
      an ``iat`` in the future, which PyJWT rejects with ``ImmatureSignatureError``. In
      production the two clocks are the same reading, so nothing is given up - and in the suite
      the separation is what allows a test to age a *session* without aging the *token*, which
      is precisely the state this gate exists to distinguish.

    The caller commits. A login commits the session and its audit row together; rotation has to
    revoke the old row and insert the new one in **one** transaction, so committing here would
    split that in half and leave a window in which a live session has no usable token.
    """
    now = now or datetime.now(tz=UTC)
    family = RefreshTokenFamily(user_id=user.id, auth_time=now)
    db.add(family)
    # flush, not commit: the family needs its primary key before a token can point at it, and
    # the FK on refresh_tokens.family_id means an un-flushed family would fail the insert.
    db.flush()
    issued, _row = _issue_pair_with_row(db, user, config, family_id=family.id, expires_at=None)
    return issued


def _issue_pair_with_row(
    db: Session,
    user: User,
    config: TokenConfig,
    *,
    family_id: uuid.UUID,
    expires_at: datetime | None,
) -> tuple[IssuedTokens, RefreshToken]:
    """Mint a pair inside an existing family, and hand back the persisted row.

    Only rotation needs the row, to set ``replaced_by_id`` on the token it replaces. It is kept
    private so that nothing outside this module holds a ``RefreshToken`` object: a caller with
    one is a caller that can write to ``revoked_at`` directly, bypassing the conditional-update
    discipline that makes revocation atomic.

    ``family_id`` is **required and non-optional**, and it used to fall back to a fresh
    ``uuid.uuid4()`` when omitted. That fallback is gone: with a families table, an invented id
    names a family that has no row, and - because an unknown family reads as *revoked* - the
    token would be dead on arrival. Worse, before the parent table existed the same fallback
    produced a token belonging to a family nothing could ever revoke. Either way the caller
    must now have created a family (``start_session``) or be carrying one forward (rotation).

    The timestamps here come from the wall clock and are deliberately **not** overridable: a
    token's ``iat`` and ``exp`` are verified against the real clock by PyJWT, so a token stamped
    from any other clock is a token that fails verification (see ``start_session``).
    """
    now = datetime.now(tz=UTC)
    plaintext, token_hash = generate_refresh_token()
    row = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        family_id=family_id,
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

    if is_token_family_revoked(db, claimed.family_id):
        # Unreachable through this module's own code paths: revoke_family() revokes the parent
        # row and every live token row in one statement pair, so a claimable (live) token
        # cannot belong to a revoked family. It is checked anyway, because since 2c-4 the
        # session's liveness has TWO representations - the parent row and the token rows - and
        # a future change that revokes only the parent (which is what "family revocation is one
        # row" invites) would otherwise let rotation keep a revoked session alive indefinitely.
        # The parent row is the authority; this is the line that says so.
        revoke_family(db, claimed.family_id)
        db.commit()
        logger.error(
            "refresh_rejected_family_revoked",
            extra={
                "user_id": str(claimed.user_id),
                "family_id": str(claimed.family_id),
            },
        )
        raise InvalidRefreshTokenError

    issued, new_row = _issue_pair_with_row(
        db,
        user,
        config,
        # The family is carried forward by reference. Note what is NOT here: anything that
        # could write `auth_time`. Rotation inherits the password verification time of the
        # login that started the family, which is what stops a stolen family from refreshing
        # its way back to "fresh".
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
    now = datetime.now(tz=UTC)
    # The parent row first, because it is the authority the `fid` check and rotation consult.
    # If this transaction were somehow torn between the two statements - it cannot be, they
    # share one transaction - the order that survives is the one where the session is already
    # refused while a token row still looks live, rather than the reverse.
    db.execute(
        update(RefreshTokenFamily)
        .where(RefreshTokenFamily.id == family_id, RefreshTokenFamily.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    # The token rows are revoked as well, and that is NOT redundant book-keeping: reuse
    # detection works by asking whether the presented token's own row was already revoked
    # (see _handle_unclaimable_token). Leaving the rows live would mean a replay of a token
    # from a dead family reported as "unknown token" instead of as reuse, and the one audit
    # event the user has no other way to learn about would stop being written.
    result = db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    # Still the TOKEN count, not a session count: callers log it and the logout audit event
    # records it, and "how many live tokens did this kill" is the number an investigation asks
    # of a revocation. A family is always exactly one row, so counting that would be a constant.
    return result.rowcount


def revoke_all_sessions(db: Session, user_id: uuid.UUID) -> int:
    """Revoke **every** live session of one user. Returns tokens revoked. Does not commit.

    Phase 4b, used by `app/scripts/user_status.py` when an operator deactivates an account.

    Why this exists when ``is_active = false`` already refuses every request
    ------------------------------------------------------------------------
    It does, and immediately: `get_active_user` reads ``users`` on every request, so a
    deactivated subject's token is refused on its very next use rather than at expiry. So this
    function is **not** what makes deactivation take effect. It is here for three reasons, and
    the second is the one that would otherwise be a real bug:

    1. **Two independent mechanisms.** The ``is_active`` check lives in one dependency; the
       family check lives in another, keyed on the ``fid`` claim. A future route that
       authenticated through `get_current_caller` without resolving an active user - or a bug in
       that one branch - would still meet a revoked family. The same shape as the ``jti``
       deny-list standing beside the family check (2c-3): neither relies on the other being
       correct.

    2. **Reactivation must not hand the sessions back.** This is the sharp one. If the families
       stayed live, then ``is_active = true`` would silently restore *every session that existed
       at the moment of deactivation* - including the attacker's, in the case deactivation
       usually responds to. An operator switching a compromised account back on after a password
       reset would be undoing the containment without being told. Revoking here is what makes
       reactivation mean "this person may log in again" instead of "everything that was running
       before resumes".

    3. **The database should not say a dead account has live sessions.** ``refresh_tokens`` rows
       with ``revoked_at IS NULL`` for an account that cannot use them are state that is simply
       false, and an investigation reading that table would conclude the opposite of the truth.

    Access tokens are covered without touching the deny-list: every access token carries the
    ``fid`` of its family, and `get_current_caller` refuses a token whose family is revoked. So
    revoking the families ends the access tokens minted from them too - which is precisely the
    hole the ``fid`` claim was added to close in 2c-3.

    Implemented as two set-based ``UPDATE``s rather than a loop over
    :func:`revoke_family`, and the difference is not performance. A loop would issue 2N
    statements and - more importantly - would have to *read* the family ids first, so a family
    created between the read and the writes would survive. One predicate on ``user_id`` cannot
    have that gap.

    ``revoked_at IS NULL`` in both predicates makes it idempotent and preserves the **original**
    revocation timestamps, which is what an investigation needs: overwriting them would erase
    the moment each session actually died. Deactivating an already-deactivated account therefore
    reports 0, which is the same convention :func:`revoke_family` uses.
    """
    now = datetime.now(tz=UTC)
    # Families first, for the reason revoke_family gives: the family row is the authority the
    # `fid` check and rotation consult, so the order that would survive a torn transaction - and
    # one transaction cannot tear - is the one where the session is already refused.
    db.execute(
        update(RefreshTokenFamily)
        .where(
            RefreshTokenFamily.user_id == user_id,
            RefreshTokenFamily.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    result = db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    # The TOKEN count, like revoke_family's, because that is the number the audit event records
    # and the one an investigation asks of a revocation. See `UserStatusChangedMetadata` for why
    # the field is named `revoked_session_count` rather than anything containing "token".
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
    """True if this session is over: one primary-key lookup on ``refresh_token_families``.

    What "revoked" means here, exactly
    ----------------------------------
    The family's own row is the authority. A session is over when that row has a
    ``revoked_at`` - set by :func:`revoke_family` on reuse detection, on logout, and on a
    subject that stopped being servable - **or when there is no such row at all**.

    "No row reads as revoked" is the fail-closed half of this function, and it covers two
    different things at once:

    - a **forged or stale ``fid``**: a family id the server never issued, or one whose session
      has been deleted. There is nothing to be alive, so the answer is "over". The alternative -
      treating an unknown family as alive - would make the whole check bypassable by inventing
      a UUID, which is the one input an attacker fully controls.
    - a **purged** family: cleanup deletes a family once its last token row is gone. Without
      this clause the parent row would have to be kept forever to keep answering, or its
      absence would read as alive.

    How this changed in 2c-4, and the trap in the change
    ----------------------------------------------------
    Until 2c-4 the predicate was *"is there any live row in this family"*, over
    ``refresh_tokens``. That was correct and it was also fail-closed by accident: a family whose
    rows had all been purged had no live row, so it read as revoked. Replacing it with the
    parent row's ``revoked_at`` is **fail-open** unless the missing-row case is handled, because
    a parent row outliving its tokens reads as alive. Two mechanisms keep the new version
    closed: the clause above, and cleanup deleting childless families in the same transaction
    it deletes their tokens. Either one alone would be enough today, which is the point.

    The cost, and why we pay it
    ---------------------------
    **One primary-key lookup on every authenticated request** - cheaper than the indexed scan
    it replaces, and it joins two reads the request already does (the ``jti`` deny-list and the
    user row) on a connection that is already open.

    We pay it because the alternative is the 15-minute window described in
    ``docs/THREAT_MODEL.md``: reuse detection fires, the family dies, and the thief's access
    token keeps opening every endpoint until it expires on its own. A revocation mechanism that
    takes effect in 15 minutes is not revocation; it is a shorter expiry with extra steps.

    **Why not a join** with the user lookup, which would make it one query instead of two:
    because they answer independent questions and fail for different reasons, and the log has
    to say which. Merged, a single "not authorised" outcome would cover a deleted user, a
    deactivated user and a dead session - and distinguishing those is exactly what decision D6
    is about. If profiling ever says otherwise, the right move is one query with three labelled
    ``EXISTS`` columns, not a join that loses the labels.
    """
    live = db.scalar(
        select(RefreshTokenFamily.id).where(
            RefreshTokenFamily.id == family_id, RefreshTokenFamily.revoked_at.is_(None)
        )
    )
    return live is None


def family_authentication_time(db: Session, family_id: uuid.UUID) -> datetime | None:
    """When the password was verified for this session, or None if there is no such session.

    This is the read half of the step-up freshness gate, and three things about it are
    deliberate.

    **It reads the database, not a claim.** An ``auth_time`` claim inside the access token would
    be free to check and worthless: the token is held by whoever is making the request, and the
    first version of this design was rejected for exactly that reason (the CORRECTION section in
    ``docs/THREAT_MODEL.md``). A claim says what was true when it was signed, and the thing we
    need to know - how long ago the password was verified for this session - is a fact the
    server already stores.

    **It selects the column, not the row.** Nothing is loaded into the session that a caller
    could be tempted to write to, which is the same discipline as
    :func:`is_access_token_revoked` and the reason ``RefreshTokenFamily`` objects do not escape
    this module. A caller holding the row could assign ``auth_time``; a caller holding a
    ``datetime`` cannot.

    **None means "no such family", not "fresh".** The caller must treat it as a refusal. In
    practice it is unreachable - the family check in ``get_current_caller`` has already run on
    the same transaction - but a function whose empty answer could be read as success is one
    refactor away from a gate that opens when the session is missing.
    """
    return db.scalar(
        select(RefreshTokenFamily.auth_time).where(RefreshTokenFamily.id == family_id)
    )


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
    - A **family with no token rows left** is a session that has fully aged out: every token in
      it has expired and been deleted, and the access tokens minted from it expired hours or
      days earlier (minutes against days). Deleting it is not optional book-keeping, for two
      reasons. It is what keeps ``refresh_token_families`` bounded - otherwise it grows by one
      row per login forever, and it is the parent of the hottest check in the system. And it is
      what keeps :func:`is_token_family_revoked` fail-closed: an empty family left behind would
      be a row saying "this session is alive" with nothing left that could ever revoke it.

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
    # AFTER the token delete and in the same transaction, so "has no tokens" is evaluated
    # against the rows this purge just removed. Keyed on absence rather than on an expiry of
    # its own: a family has no expiry, its tokens do, and the longest-lived token in the chain
    # is what decides when the session is really gone.
    #
    # It cannot catch a session that is being created concurrently. A family and its first
    # token are inserted in one transaction, so another connection either sees both or neither -
    # and if it sees both, the token is unexpired and NOT EXISTS is false. There is no
    # interleaving in which this statement deletes a live session's parent row.
    families_deleted = db.execute(
        delete(RefreshTokenFamily).where(
            ~select(RefreshToken.id)
            .where(RefreshToken.family_id == RefreshTokenFamily.id)
            .exists()
        )
    ).rowcount
    db.commit()
    logger.info(
        "expired_tokens_purged",
        extra={
            "refresh_rows_deleted": refresh_deleted,
            "denylist_rows_deleted": denied_deleted,
            "family_rows_deleted": families_deleted,
        },
    )
    return PurgeCounts(
        refresh_tokens=refresh_deleted,
        revoked_access_tokens=denied_deleted,
        refresh_token_families=families_deleted,
    )
