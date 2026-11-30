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

Parameters are **configurable** (``ARGON2_TIME_COST`` / ``ARGON2_MEMORY_KIB`` /
``ARGON2_PARALLELISM``) with a hard floor; see :func:`argon2_parameter_problems` and
:func:`configure_password_hashing`.
"""

from __future__ import annotations

from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# --------------------------------------------------------------------------- parameters
# ASVS 5.0 Appendix C ("Hash Functions for Password Storage") and the OWASP Password Storage
# Cheat Sheet state the Argon2id minimum as a CURVE, not a single point: memory and time trade
# off against each other, so a lower memory floor is only acceptable with more passes.
#
#     t=1 -> m >= 47104 KiB (46 MiB)      t=4 -> m >=  9216 KiB (9 MiB)
#     t=2 -> m >= 19456 KiB (19 MiB)      t=5 -> m >=  7168 KiB (7 MiB)
#     t=3 -> m >= 12288 KiB (12 MiB)
#
# all with p=1. We sit exactly on the t=2 row by default.
OWASP_MIN_MEMORY_KIB_BY_TIME_COST: dict[int, int] = {
    1: 47104,
    2: 19456,
    3: 12288,
    4: 9216,
    5: 7168,
}
# The standard publishes no row beyond t=5, so we do not extrapolate the curve further
# downwards - an extrapolation of a *weakening* curve is exactly the kind of guess a floor
# exists to prevent. Above t=5 we hold the t=5 memory floor, which is strictly stronger than
# that row (same memory, more passes).
OWASP_MIN_TIME_COST = min(OWASP_MIN_MEMORY_KIB_BY_TIME_COST)
_HIGHEST_PUBLISHED_TIME_COST = max(OWASP_MIN_MEMORY_KIB_BY_TIME_COST)
# Every published row specifies p=1, so 1 is the only parallelism floor the standard supports.
OWASP_MIN_PARALLELISM = 1

# Defaults. NOTE: these are the approved *minimums*, and they are LOWER than argon2-cffi's own
# defaults (t=3, m=65536 KiB, p=4). Pinning them explicitly is a deliberate floor, chosen so
# the starting point is a documented standard rather than a library default that could change
# under us in a future release. Raising them is now a deployment setting rather than a code
# change: existing hashes keep verifying, and each user's hash is upgraded on their next
# successful login via needs_rehash().
ARGON2_TIME_COST = 2  # t: passes over memory
ARGON2_MEMORY_COST_KIB = 19456  # m: 19 MiB, expressed in KiB as Argon2 defines it
ARGON2_PARALLELISM = 1  # p: lanes
ARGON2_HASH_LEN = 32  # bytes of output
ARGON2_SALT_LEN = 16  # bytes of random salt, generated per hash by the library


@dataclass(frozen=True)
class Argon2Params:
    """The three tunable cost parameters, as one value that can be passed and compared.

    Frozen because a hasher is built from these once: a parameter set that could be mutated
    after the hasher exists would make the stored hashes and ``needs_rehash()`` disagree about
    what "current" means.
    """

    time_cost: int = ARGON2_TIME_COST
    memory_cost_kib: int = ARGON2_MEMORY_COST_KIB
    parallelism: int = ARGON2_PARALLELISM


DEFAULT_PARAMS = Argon2Params()


def minimum_memory_kib(time_cost: int) -> int:
    """The OWASP/ASVS minimum memory for this time cost, in KiB.

    Clamped at both ends of the published table: below t=1 there is no row (and the caller is
    rejected on time cost anyway), and above t=5 we keep the t=5 floor rather than inventing
    a weaker one.
    """
    clamped = min(max(time_cost, OWASP_MIN_TIME_COST), _HIGHEST_PUBLISHED_TIME_COST)
    return OWASP_MIN_MEMORY_KIB_BY_TIME_COST[clamped]


def argon2_parameter_problems(params: Argon2Params) -> list[str]:
    """Return a human-readable problem per parameter below the standard's floor; [] if fine.

    Returns a list rather than raising so the caller decides the failure mode, and so a
    misconfiguration reports *all* of its problems at once instead of one per restart.

    Why enforce a floor in software at all, when the parameters are ours to choose? Because
    the realistic failure is not malice but tuning under pressure: logins feel slow, someone
    halves the memory cost to make a load test pass, and the system silently drops below the
    level the threat model assumes. Cost parameters are the entire strength of the control -
    there is no other mechanism that makes a leaked hash table expensive - so "weaker than the
    standard" has to be a startup failure, not a graph someone notices later. Values are safe
    to name in the message: cost parameters are public (they are printed inside every stored
    PHC string) and are not secrets.
    """
    problems: list[str] = []
    if params.time_cost < OWASP_MIN_TIME_COST:
        problems.append(
            f"ARGON2_TIME_COST={params.time_cost} is below the OWASP minimum "
            f"of {OWASP_MIN_TIME_COST}"
        )
    if params.parallelism < OWASP_MIN_PARALLELISM:
        problems.append(
            f"ARGON2_PARALLELISM={params.parallelism} is below the OWASP minimum "
            f"of {OWASP_MIN_PARALLELISM}"
        )
    floor = minimum_memory_kib(params.time_cost)
    if params.memory_cost_kib < floor:
        problems.append(
            f"ARGON2_MEMORY_KIB={params.memory_cost_kib} is below the OWASP minimum of {floor} "
            f"for ARGON2_TIME_COST={params.time_cost}"
        )
    return problems


def build_password_hasher(params: Argon2Params = DEFAULT_PARAMS) -> PasswordHasher:
    """Construct a hasher. Hash and salt lengths are NOT configurable: 32/16 bytes are the
    recommended values, and there is no deployment-specific reason to change either, so they
    stay constants instead of becoming two more settings that can be set wrongly."""
    return PasswordHasher(
        time_cost=params.time_cost,
        memory_cost=params.memory_cost_kib,
        parallelism=params.parallelism,
        hash_len=ARGON2_HASH_LEN,
        salt_len=ARGON2_SALT_LEN,
    )


# Process-wide hasher. Module-level mutable state is a deliberate trade-off, recorded because
# it is a trade-off: hashing cost is a property of the *process* (it is bounded by that
# machine's RAM and its concurrent login rate), not of a request or a tenant, so threading a
# hasher through route -> service -> hash_password() would add a parameter to every call site
# while giving the caller a choice nobody should make per call. The cost is that a test which
# changes the parameters must restore them; the `argon2_params` fixture in tests/conftest.py
# does that in a finally block so no test has to remember.
_params: Argon2Params = DEFAULT_PARAMS
_hasher: PasswordHasher = build_password_hasher(_params)


def configure_password_hashing(params: Argon2Params) -> None:
    """Install validated parameters for this process. Called once from ``create_app()``.

    Deliberately does **not** validate: validation belongs to ``Settings``, which must refuse
    to *start* the process. If it were re-checked here, a caller could be tempted to handle the
    error and carry on with weak parameters.
    """
    global _params, _hasher
    _params = params
    _hasher = build_password_hasher(params)


def current_params() -> Argon2Params:
    """The parameters in force. Tests and the ``/health`` story want this to be observable
    rather than inferred from a hash string."""
    return _params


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

    Note it verifies against the parameters **stored in the hash**, not the current ones: that
    is what keeps old credentials working after a parameter change.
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
