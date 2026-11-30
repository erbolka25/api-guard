"""Authentication services. Phase 2a: registration only (no login, no tokens yet)."""

from __future__ import annotations

import logging

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.user import User
from app.schemas.user import UserCreate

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
