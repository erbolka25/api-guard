"""User schemas.

Two models, one per direction. ``UserCreate`` is what the client may *send*; ``UserRead`` is
what we are willing to *return*. Sharing one model between the two is the single most common
cause of OWASP API3 findings: a field added for internal use (``is_platform_admin``) becomes
both settable by the client and visible in responses the moment the model is reused.

Password length policy, with the actual standard rather than folklore
---------------------------------------------------------------------
**ASVS 5.0 V6 Authentication:**

- **6.2.1 (L1)** requires user-set passwords of "at least 8 characters in length although a
  minimum of 15 characters is strongly recommended".
- **6.2.9 (L2)** requires "that passwords of at least 64 characters are permitted".
- **6.2.5 (L1)** requires "that passwords of any composition can be used, without rules
  limiting the type of characters permitted", and states there "must be no requirement for a
  minimum number of upper or lower case characters, numbers, or special characters".

Our choice is **min 12, max 128**, and neither number is simply copied from the standard:

- **12 is above the ASVS 5.0 mandatory floor of 8 and below its recommended 15.** The floor of
  8 is too low to resist offline cracking once a hash database leaks, which is the threat the
  hash is defending against (T2.1). 15 is better and is the honest recommendation, but every
  character of friction pushes users toward reuse and toward writing the password down, and we
  have no password manager, no breach-list check and no MFA in the MVP to lean on. 12 is the
  point we can defend: meaningfully above the minimum, still usable for a four-word passphrase.
- **128 satisfies the 64-character floor with room to spare, and the cap exists for a
  different reason: denial of service.** Argon2 costs time and memory proportional to the input
  it is given, and hashing happens *before* authentication, so it is work an unauthenticated
  caller can demand. Without a cap, a single request with a multi-megabyte "password" is a
  cheap way to burn server CPU and memory (T4.2/T4.3). Note that ASVS 5.0 sets **no maximum**
  at all and no input-length cap for hashing cost, so this bound is our own decision, not a
  requirement we are quoting.

**Why no composition rules** ("must contain a digit and a symbol"), per 6.2.5: they shrink the
search space instead of growing it. Told to add a digit and a capital, people produce
``Password1!`` - predictable mutations that crackers model directly, because the rules tell the
attacker the shape of the answer. They also block genuinely strong passphrases that happen to
be all lowercase. Length is what actually multiplies the search space, so the modern guidance
(NIST SP 800-63B and ASVS) is to require length, allow every character including spaces and
Unicode, and check the result against known-breached passwords. That breach check is **ASVS
6.2.4 (L1)** and **6.2.12 (L2)**, and we do **not** implement it yet - it is a real, open gap,
recorded as such rather than quietly skipped.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.user import normalize_email

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128


class UserCreate(BaseModel):
    """Registration input. Everything the client is allowed to decide, and nothing else."""

    model_config = ConfigDict(
        # The core API3 control. Default pydantic behaviour is to *ignore* unknown fields, which
        # fails silently: a request sending {"is_platform_admin": true} would get a cheerful 201
        # and the sender could not tell the field was dropped - and neither could we, from the
        # response. "forbid" turns that into a 422, which is both safe and auditable (T3.4).
        extra="forbid",
        # Keeps the submitted password out of pydantic's own error text (belt and braces: the
        # global validation handler already strips the echoed input).
        hide_input_in_errors=True,
    )

    email: EmailStr = Field(max_length=254)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("email")
    @classmethod
    def _normalize(cls, value: str) -> str:
        # Normalise at the edge so that every layer below - uniqueness check, lookup, audit -
        # sees one canonical form.
        return normalize_email(value)


class UserRead(BaseModel):
    """Registration/profile output: an explicit allow-list of three fields.

    Listing what goes *out* (rather than excluding what must not) means a column added to the
    model later - a password reset token, an internal flag, a billing id - is invisible here by
    default. Opt-in exposure fails safe; opt-out exposure fails open (T3.3).

    Deliberately absent: ``password_hash`` (A2 - offline cracking material, and nothing a client
    can use), ``is_platform_admin`` (tells an attacker which accounts are worth targeting), and
    ``is_active`` (an internal state signal).
    """

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: uuid.UUID
    email: EmailStr
    created_at: datetime
