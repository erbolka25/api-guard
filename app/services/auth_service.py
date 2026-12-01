"""Authentication services: registration (2a) and login (2b).

Token *minting* deliberately does not live here. This module answers "are these credentials
valid, and who do they belong to", which is a question about the database; turning that answer
into a bearer token is a question about HTTP. Keeping them apart is what lets a management
script authenticate a user without a web framework in scope, and it keeps the signing key out
of every function that only needed to look a user up.
"""

from __future__ import annotations

import logging
import uuid
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.security import (
    dummy_password_hash,
    hash_password,
    needs_rehash,
    verify_password,
)
from app.models.audit import AuditEventType
from app.models.user import User, normalize_email
from app.schemas.auth import LoginRequest
from app.schemas.user import UserCreate
from app.services.audit_service import (
    LoginFailedMetadata,
    NoMetadata,
    record_event,
)

logger = logging.getLogger(__name__)

UNIQUE_EMAIL_CONSTRAINT = "uq_users_email"


class EmailAlreadyRegisteredError(Exception):
    """Raised when the email is already taken. Carries no message: see the route handler.

    A domain exception rather than an HTTPException keeps the service layer independent of
    FastAPI, so it stays testable and reusable from the management scripts in later phases.
    """


def register_user(db: Session, payload: UserCreate) -> User:
    """Create a user and return it.

    Duplicate handling is **insert-then-catch**, not check-then-insert, and that is a
    correctness decision, not a style one::

        # WRONG: a race between two concurrent registrations
        if db.scalar(select(User).where(User.email == email)):   # (1) both see "free"
            raise EmailAlreadyRegisteredError
        db.add(User(email=email, ...))                           # (2) both insert

    Between (1) and (2) nothing holds a lock, so two requests arriving at the same moment both
    pass the check. Whichever commits second either creates a duplicate account (if there is no
    constraint) or raises anyway (if there is one) - so the pre-check never removes the need to
    handle the error, it only makes the bug rarer and harder to reproduce. The UNIQUE index is
    the only atomic arbiter, because the database serialises writes to it. We therefore let the
    database decide and translate its answer.
    """
    user = User(
        email=payload.email,  # already normalised by the schema validator
        password_hash=hash_password(payload.password),
        # is_active / is_platform_admin are intentionally NOT set from the payload. There is no
        # model_dump() of request data into the ORM anywhere in this function: that pattern is
        # exactly how mass assignment happens (T3.4). Their values come from the column
        # defaults, which means a non-admin, active account.
    )
    db.add(user)
    try:
        # flush before the audit row, not after: `user.id` is assigned by the column default
        # at flush time, so the audit event has nothing to attribute itself to until this runs.
        # It also moves the UNIQUE violation from commit() to here, which is why the whole
        # sequence sits inside this try.
        db.flush()
        record_event(
            db,
            AuditEventType.USER_REGISTERED,
            actor_user_id=user.id,
            metadata=NoMetadata(),
            resource_type="user",
            resource_id=user.id,
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if UNIQUE_EMAIL_CONSTRAINT in str(getattr(exc, "orig", exc)):
            raise EmailAlreadyRegisteredError from exc
        # A different constraint failed (e.g. the email-normalisation CHECK). That is a bug in
        # our code, not bad input, so let it become a 500 rather than mislabelling it a 409.
        raise

    # Log the id only. The email is PII (A6) and would make this log line a user directory;
    # the password obviously never appears. The id is enough to correlate with later events,
    # and the redaction filter is a safety net, not an excuse to log sensitive values.
    logger.info("user_registered", extra={"user_id": str(user.id)})
    return user


class InvalidCredentialsError(Exception):
    """Authentication failed. Carries **no** reason, by design.

    The caller cannot accidentally leak *why* a login failed, because this exception does not
    know. The reason is logged at the point it is discovered, where the full context is
    available and the output goes to a server-side log rather than to the client.
    """


def authenticate_user(db: Session, payload: LoginRequest) -> User:
    """Return the user if these credentials are valid, else raise ``InvalidCredentialsError``.

    Three failure modes - unknown address, wrong password, deactivated account - and all three
    raise the same exception, so the route cannot tell them apart and therefore cannot leak
    which one happened (T2.4, OWASP API2). The internal log records the real reason, with the
    user id where one is known and **never** the email or the password.

    The ORDER of the checks is a security decision, not an accident
    ----------------------------------------------------------------
    The password is verified *before* ``is_active`` is consulted, even though checking a
    boolean is far cheaper than a ~24 ms Argon2 verify. Doing the cheap check first would
    return early for a deactivated account, so a deactivated account would answer
    measurably faster than an active one with a wrong password - handing an attacker a way to
    enumerate suspended accounts (often the interesting ones) purely from response time. The
    same reasoning drives the dummy verify on the unknown-address path.

    Why the hash is upgraded here
    -----------------------------
    A successful verification is the only moment the plaintext password is legitimately in
    hand, so it is the only moment a stored hash can be re-made with stronger parameters. That
    is what makes raising the Argon2 cost a deployment setting rather than a mass password
    reset: each user's hash is upgraded the next time they log in. The upgrade is deliberately
    *not* fatal if it cannot be persisted - see the comment at that call site.
    """
    email = normalize_email(payload.email)
    user = db.scalar(select(User).where(User.email == email))

    if user is None:
        # Spend the same work as a real verify, so the response time does not reveal that the
        # address is unknown. The result is discarded: the dummy hash is of a random secret,
        # so it cannot match, and nothing here depends on the outcome.
        verify_password(dummy_password_hash(), payload.password)
        # No user id exists to log, and the email must not be logged (it would make this line
        # a directory of attempted addresses, and failed logins are exactly where typo'd real
        # addresses show up). So the event records only that it happened and why.
        logger.warning("login_failed", extra={"reason": "unknown_email"})
        raise InvalidCredentialsError

    if not verify_password(user.password_hash, payload.password):
        logger.warning(
            "login_failed", extra={"reason": "bad_password", "user_id": str(user.id)}
        )
        # Audited, because this address exists and the row therefore belongs to somebody who
        # can read it. The unknown-address path above is deliberately NOT audited: an attacker
        # chooses how many made-up addresses to send, and this table is append-only by design,
        # so there is no cleanup path to lean on. See app/services/audit_service.py.
        #
        # Not committed here. The route commits in its exception handler, so a failed login and
        # the record of it share one transaction like every other audited action.
        _audit_failed_login(db, user, "bad_password")
        raise InvalidCredentialsError

    if not user.is_active:
        logger.warning(
            "login_failed", extra={"reason": "inactive_user", "user_id": str(user.id)}
        )
        _audit_failed_login(db, user, "inactive")
        raise InvalidCredentialsError

    if needs_rehash(user.password_hash):
        try:
            user.password_hash = hash_password(payload.password)
            db.commit()
        except SQLAlchemyError as exc:
            # The upgrade is an improvement, not the point of the request: this caller has
            # already proved who they are. Failing the login because a *successful*
            # authentication could not be written back would convert a storage hiccup into an
            # outage of the login endpoint, and would do it only for users whose hash happens
            # to be out of date. So roll back and carry on with the old hash, which is still a
            # valid credential - and log the error TYPE (never the driver message, which can
            # carry host names and usernames) so a rollout that is silently failing to persist
            # is visible rather than merely slow.
            db.rollback()
            logger.warning(
                "password_hash_upgrade_failed",
                extra={"user_id": str(user.id), "error_type": type(exc).__name__},
            )
        else:
            # The password itself is never logged; this records that a credential was re-made,
            # so a parameter rollout can be observed finishing (the count falls to zero as
            # users return) instead of being assumed.
            logger.info("password_hash_upgraded", extra={"user_id": str(user.id)})

    logger.info("login_succeeded", extra={"user_id": str(user.id)})
    return user


def _audit_failed_login(db: Session, user: User, reason: str) -> None:
    """Record a failed login against an account that exists. Does not commit.

    The reason is recorded even though the HTTP response must not distinguish these cases
    (decision D6). That is not a contradiction: the response is read by whoever sent the
    request, and this row is read only by the account's owner through
    ``GET /users/me/security-events``. "Your password was wrong" and "your account is
    deactivated" are facts about the reader's own account, and withholding them from the owner
    while withholding them from an attacker is one restriction too many.
    """
    record_event(
        db,
        AuditEventType.LOGIN_FAILED,
        actor_user_id=user.id,
        metadata=LoginFailedMetadata(reason=reason),
        resource_type="user",
        resource_id=user.id,
    )


class SubjectNotServable(StrEnum):
    """Why a token's subject cannot be served. Returned instead of a bare ``None``.

    The client must not be able to tell these apart - both produce the identical 401 - but
    **we** need to, and an enum rather than a boolean is what stops the two from being
    conflated again by a future caller writing ``if user is None``. The values double as the
    log's ``reason`` field, so adding a case here cannot silently log nothing.
    """

    DELETED = "subject_deleted"
    DEACTIVATED = "subject_deactivated"


def get_active_user(db: Session, user_id: uuid.UUID) -> User | SubjectNotServable:
    """Load a user for an authenticated request, or say why they may no longer be served.

    The return type is deliberately not ``User | None``. Operationally, "this token names an
    account that no longer exists" and "this token names an account somebody switched off" are
    different events: the first can mean a deletion raced a request in flight, or that someone
    is replaying a token from a long-deleted account; the second is routine the minute after an
    admin deactivates somebody, and *sustained* only if a client is hammering a suspended
    account. Collapsing them into one log line throws that away. The HTTP response stays
    byte-identical either way (decision D6): the response is for the caller, the log is for us.

    Why this reads the database on **every** request instead of trusting the token's claims.
    A signed token proves only what was true when it was signed. Everything that can change
    afterwards - the account being deactivated, deleted, locked, or (from Phase 3) losing a
    membership - is invisible to a token minted before the change, and a self-contained token
    cannot be un-issued. Trusting the token alone would mean a deactivated user keeps full
    access for the remainder of the token's lifetime, so "deactivate this account" would be a
    request that takes effect up to 15 minutes later. For an account that is being locked
    *because* of abuse, those minutes are exactly the ones that matter.

    The cost is one indexed primary-key lookup per request, which is the cheapest query the
    database can do and which the session is already open for. That is the trade-off, stated
    plainly: we give up part of the statelessness that makes JWTs attractive in exchange for
    deactivation that is immediate. A deployment that cannot afford the lookup would need a
    short deny-list instead (Phase 2c builds one for revocation) - but it would still be a
    weaker control, because a deny-list has to be told about each change while a fresh read
    cannot be out of date.
    """
    user = db.get(User, user_id)
    if user is None:
        return SubjectNotServable.DELETED
    if not user.is_active:
        return SubjectNotServable.DEACTIVATED
    return user
