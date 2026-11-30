"""Password hashing (Argon2id).

Why a *slow* hash at all (OWASP API2 / T2.1). A password hash is the last line of defence
after a database leak. A fast hash like SHA-256 can be tried billions of times per second on
a GPU, so a leaked table of SHA-256 passwords is cracked in bulk. A password hashing function
is deliberately expensive in **time and memory**, which is what makes large-scale offline
cracking uneconomic. Memory cost is the part GPUs and ASICs struggle to parallelise, which is
why Argon2 is preferred over PBKDF2.

Why Argon2id specifically: it is the hybrid variant, resistant both to side-channel attacks
(the `i` half) and to time-memory trade-off attacks (the `d` half), and it is the first entry
in the approved list of ASVS 5.0 Appendix C.

No custom crypto and no manual salt handling: ``argon2-cffi`` generates a fresh 16-byte random
salt per hash and encodes it, along with every parameter, into the returned PHC string. That
is what lets us change parameters later without locking out existing users: each stored hash
carries the parameters it was made with (see :func:`needs_rehash`).
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# --------------------------------------------------------------------------- parameters
# ASVS 5.0 Appendix C ("Hash Functions for Password Storage") states Argon2id minimums as a
# curve, not a single point: t=1 needs m >= 47104 KiB, t=2 needs m >= 19456 KiB, t>=3 needs
# m >= 12288 KiB, all with p=1. We sit exactly on the t=2 row, which is also the configuration
# in the OWASP Password Storage Cheat Sheet.
#
# NOTE: these are the approved *minimums*, and they are LOWER than argon2-cffi's own defaults
# (t=3, m=65536 KiB, p=4). Pinning them explicitly is therefore a deliberate floor, chosen so
# the starting point is a documented standard rather than a library default that could change
# under us in a future release. Raising them is a one-line change here: existing hashes keep
# verifying, and each user's hash is upgraded on their next successful login via needs_rehash().
ARGON2_TIME_COST = 2  # t: passes over memory
ARGON2_MEMORY_COST_KIB = 19456  # m: 19 MiB, expressed in KiB as Argon2 defines it
ARGON2_PARALLELISM = 1  # p: lanes
ARGON2_HASH_LEN = 32  # bytes of output
ARGON2_SALT_LEN = 16  # bytes of random salt, generated per hash by the library

_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
)


def hash_password(password: str) -> str:
    """Return a PHC-format Argon2id hash: ``$argon2id$v=19$m=...,t=...,p=...$salt$hash``.

    Callers must enforce a maximum length *before* calling this (see ``UserCreate``): Argon2
    has no cheap input limit of its own, so an unbounded password is an unbounded amount of
    hashing work, which is a denial-of-service lever (T4.2).
    """
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Return True only if ``password`` matches ``password_hash``. Never raises.

    Returning a bool rather than propagating exceptions matters for authentication: a handler
    that has to catch three exception types to decide "is this login valid" will eventually
    catch one too few, and an uncaught exception becomes a 500. A 500 on a wrong password is
    also an oracle, because it distinguishes a bad password from a stored hash that is corrupt
    or was written by a different algorithm.

    Both failure modes collapse to False:
    - ``VerifyMismatchError`` (wrong password) and other ``VerificationError``s;
    - ``InvalidHashError`` for a malformed or non-Argon2 stored hash. Note this one derives
      from ``ValueError``, **not** from ``Argon2Error``, so catching ``Argon2Error`` alone
      would still let it escape.
    """
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """True if this hash was made with weaker parameters than we use now.

    Call this after a *successful* verification: that is the only moment the plaintext is
    legitimately in hand, so it is the only moment the hash can be upgraded. This is how
    parameters get raised over time without a forced password reset for everyone.

    A malformed hash returns True: it cannot be verified anyway, so "needs replacing" is the
    safe answer and never weakens a stored credential.
    """
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True
