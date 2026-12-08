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

import hashlib
import secrets
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from jwt import InvalidTokenError
from pydantic import SecretStr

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


# ========================================================= concurrency cap (phase 4a, API4)
# The gap this closes, named in the 2c-2 report: **nothing bounded concurrent in-flight
# hashes.** The rate limiter bounds requests *per key per window*. Ten permitted logins
# arriving in the same millisecond from ten different source addresses are ten separate
# per-IP buckets, each one perfectly happy - and each one really allocates
# ARGON2_MEMORY_KIB. ~190 MiB at ten, ~950 MiB at fifty, and the failure mode past the
# machine's memory is the OOM killer, which takes the whole process rather than one request.
# The limiter cannot see that as one event, because from its point of view it is not one
# event. It is not a rate-limiting problem and no rate limit solves it.
#
# WHY THE CAP IS ON THE PRIMITIVE AND NOT ON THE CALL SITES
# ---------------------------------------------------------
# This is the part that matters, and getting it wrong reopens the timing oracle that D4 and
# the login equaliser exist to close.
#
# `authenticate_user` has two paths. A known address verifies against the stored hash; an
# unknown address verifies against `dummy_password_hash()`, deliberately paying the same
# ~24 ms so that response time does not reveal whether the account exists. A cap wrapped
# around the *real* verify only - the obvious place, since that is "the expensive one that
# matters" - would mean that under saturation:
#
#     unknown address -> no slot needed      -> answers fast, 401
#     known address   -> waits for a slot    -> answers 250 ms later, or 503
#
# which is an **account-existence oracle rebuilt out of the mitigation for an account-existence
# oracle**, and a sharper one than the original: the signal is now hundreds of milliseconds
# instead of microseconds, and an attacker can *create* the condition that produces it by
# sending concurrent requests themselves. They would not even need to measure carefully - under
# load, "fast 401" means no account and "503" means there is one.
#
# So the slot is acquired inside `hash_password` and `verify_password`. Every hash this process
# performs goes through one of those two functions, so the dummy verify is capped by
# construction rather than by a caller remembering - and a route added in Phase 7 that hashes a
# password inherits the cap without knowing it exists. There is no code path on which the cap
# can be bypassed, which is a different and stronger claim than "every current caller acquires
# it".
#
# WHY A `threading` SEMAPHORE AND NOT AN ASYNCIO ONE
# --------------------------------------------------
# Every route in this application is a `def`, not an `async def`, so FastAPI runs each one in
# anyio's worker threadpool. The contention is therefore between OS threads, and an
# `asyncio.Semaphore` - which is not thread-safe and whose waiters live on one event loop -
# would not see it. The threadpool's own size (anyio's default limiter, 40 threads) is also the
# second bound on the waiting set: a request can only be waiting here if it already occupies
# one of those threads, so the queue cannot grow past the threadpool no matter how many
# connections arrive. The timeout below is the first bound. **There is never an unbounded
# queue** - that is what the two bounds together mean.
#
# WHY BOUNDED
# -----------
# `BoundedSemaphore`, not `Semaphore`: a `release()` without a matching `acquire()` silently
# raises the ceiling on a plain semaphore, and the bug would present as the cap quietly
# ceasing to hold under exactly the load it exists for. The bounded variant raises
# `ValueError` on the extra release instead, so a mismatched `try/finally` is a loud failure.

#: Defaults, used before `configure_hashing_concurrency` runs. They exist so that importing
#: this module and hashing a password works - a management script, a unit test - without an
#: application having been built. `create_app()` replaces them with the configured values.
DEFAULT_MAX_CONCURRENT_HASHES = 8
DEFAULT_HASH_WAIT_TIMEOUT_SECONDS = 0.25


class HashingCapacityExceeded(Exception):
    """Every hashing slot is occupied and this caller waited its ceiling out.

    A domain exception, like `InvalidCredentialsError`: `app/core/security.py` imports no web
    framework, and the translation to 503 lives in `app/core/errors.py` as a registered handler
    so that **every** caller answers identically. See that handler for why the status is 503 and
    not 429.

    ``waited_ms`` is the configured ceiling, not a measurement, and it is carried for the log
    only: it is the one number that distinguishes "the cap refused instantly because the
    timeout is zero" from "the cap refused after waiting", which is the first thing to check
    when a deployment starts answering 503.
    """

    def __init__(self, waited_ms: int) -> None:
        super().__init__("No password-hashing capacity available.")
        self.waited_ms = waited_ms


_max_concurrent_hashes: int = DEFAULT_MAX_CONCURRENT_HASHES
_hash_wait_timeout_seconds: float = DEFAULT_HASH_WAIT_TIMEOUT_SECONDS
_hash_slots: threading.BoundedSemaphore = threading.BoundedSemaphore(
    DEFAULT_MAX_CONCURRENT_HASHES
)


def configure_hashing_concurrency(max_concurrent: int, wait_timeout_seconds: float) -> None:
    """Install the capacity ceiling for this process. Called once from ``create_app()``.

    Separate from `configure_password_hashing` even though both are called from the same two
    lines of `create_app`, because they answer different questions and are tuned against
    different things. The Argon2 parameters are a **cryptographic strength** decision with a
    floor the application refuses to start below; this is a **capacity** decision with no floor
    at all, because there is no such thing as a cap that is too strong. Merging them into one
    `configure(...)` would put a value with a security floor and a value without one behind one
    name, and the first person to relax the signature for the capacity half would relax it for
    both.

    Like `configure_password_hashing`, this deliberately does **not** validate: `Settings` has
    already refused to build outside the bounds, and re-checking here would invite a caller to
    handle the error and carry on with no cap.

    A **new** semaphore rather than an adjustment of the existing one. A semaphore's count
    cannot be lowered safely while permits are held - the arithmetic would have to be deferred
    until the holders returned, and a `BoundedSemaphore` would then raise on their release.
    Replacing the object means any hash already in flight finishes against the old one and
    releases to it, which is correct: it was admitted under the old ceiling. Nothing new can
    acquire the old object, because nothing reads it again.
    """
    global _max_concurrent_hashes, _hash_wait_timeout_seconds, _hash_slots
    _max_concurrent_hashes = max_concurrent
    _hash_wait_timeout_seconds = wait_timeout_seconds
    _hash_slots = threading.BoundedSemaphore(max_concurrent)


def current_hashing_concurrency() -> tuple[int, float]:
    """The cap and the wait ceiling in force, as ``(max_concurrent, timeout_seconds)``.

    Observable rather than inferred, for the same reason `current_params()` is: a test that
    asserted the cap by counting threads would be asserting the behaviour of its own harness,
    and the fixture that restores this after a test has to be able to read it first.
    """
    return _max_concurrent_hashes, _hash_wait_timeout_seconds


@contextmanager
def hashing_slot() -> Iterator[None]:
    """Hold one of the ``max_concurrent`` hashing slots, or raise ``HashingCapacityExceeded``.

    Public rather than private because it is the seam a future caller needs: anything that
    performs Argon2 work outside these two functions - a management script that re-hashes in
    bulk, a Phase 7 key-derivation step - must take a slot, and a private helper would be
    copied instead of called.

    ``acquire(timeout=0)`` is a legal configuration and means "refuse rather than wait". It is
    not the default, because refusing on the first instant of contention would 503 an honest
    burst of nine simultaneous logins that the queue drains in 24 ms.
    """
    timeout = _hash_wait_timeout_seconds
    # Captured before the acquire: `configure_hashing_concurrency` may replace the object
    # between the acquire and the release, and releasing a permit to a *different* semaphore
    # than the one it was taken from would raise `ValueError` on a BoundedSemaphore - turning a
    # reconfiguration into a 500 for whichever requests were in flight.
    slots = _hash_slots
    if not slots.acquire(timeout=timeout if timeout > 0 else None, blocking=timeout > 0):
        raise HashingCapacityExceeded(waited_ms=round(timeout * 1000))
    try:
        yield
    finally:
        slots.release()


def configure_password_hashing(params: Argon2Params) -> None:
    """Install validated parameters for this process. Called once from ``create_app()``.

    Deliberately does **not** validate: validation belongs to ``Settings``, which must refuse
    to *start* the process. If it were re-checked here, a caller could be tempted to handle the
    error and carry on with weak parameters.
    """
    global _params, _hasher
    _params = params
    _hasher = build_password_hasher(params)
    # The dummy hash exists to cost exactly what a real verify costs, so it is worthless if it
    # keeps the old parameters after a change. Rebuilt here rather than checked on each use, so
    # the cost is paid at startup and not on somebody's login.
    _rebuild_dummy_hash()


def current_params() -> Argon2Params:
    """The parameters in force. Tests and the ``/health`` story want this to be observable
    rather than inferred from a hash string."""
    return _params


def hash_password(password: str) -> str:
    """Return a PHC-format Argon2id hash: ``$argon2id$v=19$m=...,t=...,p=...$salt$hash``.

    Callers must enforce a maximum length *before* calling this (see ``UserCreate``): Argon2
    has no cheap input limit of its own, so an unbounded password is an unbounded amount of
    hashing work, which is a denial-of-service lever (T4.2).

    Takes a hashing slot (phase 4a) and may therefore raise ``HashingCapacityExceeded``. The
    slot is here rather than at the call site so that no caller can hash without one; see the
    concurrency-cap block above for why that is the whole of the control.
    """
    with hashing_slot():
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

    **It does, however, raise ``HashingCapacityExceeded``** (phase 4a), which looks like a
    contradiction of "never raises" above and is not. The two failure modes collapsed to False
    are facts about *this credential* - a wrong password, a corrupt stored hash - and a caller
    that had to tell them apart would eventually leak which one happened. Capacity is a fact
    about the *process* and about no credential at all: returning False for it would report a
    failed authentication that was never attempted, which would write a `login_failed` audit
    row against an innocent account, charge that account's per-email failure allowance, and
    tell the caller their password was wrong when the server had simply not looked. The
    exception is how "we did not check" stays distinguishable from "we checked and it is
    wrong".

    The slot is taken **around** the try, not inside it: a capacity refusal must not be caught
    by the `except` clauses below, and placing the acquire inside would put it one edit away
    from being swallowed into a False.
    """
    with hashing_slot():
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


# =========================================================================== JWT tokens
# A JWT is a *self-contained* credential: the server does not look anything up to decide
# whether it is genuine, it recomputes a MAC over the token's own bytes. That is what makes it
# cheap, and also what makes the verification code security-critical - the token is supplied
# entirely by the attacker, including the header that says how to check it.
#
# ASVS 5.0 V9 ("Self-contained Tokens") is the relevant chapter; OWASP API2 is the risk.

JWT_ALGORITHM = "HS256"
# noqa justified, not silenced: S105 fires on any literal assigned to a name containing
# "TOKEN", and this is the public VALUE of the `type` claim - it is printed inside every token
# we issue. Narrowed to this line so the rule keeps guarding every other assignment.
ACCESS_TOKEN_TYPE = "access"  # noqa: S105

# Claims the decoder REQUIRES to be present. Requiring a claim is not the same as verifying
# it: PyJWT validates `exp` if it is there and ignores its absence otherwise, so a token with
# no `exp` at all would be a token that never expires. Listing them makes absence an error.
# "type" is not a registered JWT claim, but PyJWT's `require` works on any claim name.
REQUIRED_CLAIMS = ("exp", "iat", "sub", "jti", "iss", "aud", "type", "fid")


@dataclass(frozen=True)
class TokenConfig:
    """Everything needed to mint and check a token, as one value.

    ``secret_key`` stays a ``SecretStr`` so that printing this object - in a log line, a
    pytest fixture dump, an exception repr - cannot print the signing key.
    """

    secret_key: SecretStr
    issuer: str
    audience: str
    access_token_expire_minutes: int
    # Opaque refresh tokens are not signed and carry no claims, so `secret_key`, `issuer` and
    # `audience` mean nothing to them - but their lifetime is part of the same policy as the
    # access token's and is only meaningful next to it, so it is carried here rather than read
    # from Settings separately at the point of use.
    refresh_token_expire_days: int = 7


@dataclass(frozen=True)
class AccessTokenClaims:
    """The claims of a token that has already been fully verified.

    A distinct type rather than the raw dict, on purpose: once a value has this type, the
    signature, the expiry, the issuer, the audience and the token type have all been checked.
    Passing a bare dict around invites code that reads payload["sub"] from a token nobody
    verified.
    """

    subject: uuid.UUID
    jti: str
    issued_at: datetime
    expires_at: datetime
    # The refresh-token family this access token was minted from. Present on every token as of
    # 2c-3, which is what lets revocation reach an access token at all: see the `fid` note in
    # create_access_token and the family check in app/api/deps.py.
    family_id: uuid.UUID


class TokenError(InvalidTokenError):
    """Our own rejections (wrong token type, unparseable subject).

    Subclasses PyJWT's ``InvalidTokenError`` so that every reason a token can be refused -
    the library's and ours - is caught by one ``except`` clause. A caller that had to list two
    exception families would eventually miss one, and a missed one becomes a 500 on an invalid
    token: both an availability bug and an oracle, since a 500 is distinguishable from a 401.
    """


def create_access_token(
    config: TokenConfig,
    subject: uuid.UUID,
    family_id: uuid.UUID,
    now: datetime | None = None,
) -> tuple[str, int]:
    """Return ``(encoded_token, expires_in_seconds)`` for this user.

    Claims, and why each one is there:

    - ``sub`` - the user's UUID as a string (RFC 7519 defines ``sub`` as a StringOrURI, and
      PyJWT >= 2.10 rejects a non-string ``sub``). This is the only identity the API trusts,
      and it is a UUID rather than an email so that changing an address neither invalidates a
      token nor silently re-points it at a different account.
    - ``exp`` - expiry. The whole damage-control story for a leaked bearer token: a
      self-contained token cannot be un-issued, so a short lifetime is what bounds the window.
    - ``iat`` - issue time. Needed to reason about a token's age, and in 2c to reject every
      token issued before a password change.
    - ``jti`` - a random unique id. Nothing in 2b reads it. It exists because revocation in 2c
      needs a handle to deny, and a claim cannot be added retroactively to tokens already in
      circulation - minting it now means 2c does not inherit a population of tokens it has no
      way to revoke.
    - ``iss`` / ``aud`` - who issued this and who it is for. They stop a token minted by a
      *different* service that happens to share a signing key (a staging environment, another
      product in the same company, a copied .env) from being accepted here. Without them, "the
      signature is valid" means only "someone holding the key made this", not "we made this,
      for this API".
    - ``type`` - "access". Refresh tokens arrive in 2c, and they will share this signature and
      this claim shape. Without a type claim, a long-lived refresh token would be accepted as
      an access token, which quietly cancels the short access-token lifetime that is the entire
      reason for having a pair.
    - ``fid`` - the refresh-token **family** this token was minted from (added in 2c-3). This
      is the claim that makes an access token revocable by something other than an explicit
      deny-list entry, and it exists because of a design error recorded in
      ``docs/THREAT_MODEL.md``: without it, revoking a family stops the holder MINTING new
      access tokens and leaves the one they already hold working for the rest of its lifetime.
      Reuse detection therefore ended a thief's ability to *renew* access and not their access.
      With ``fid``, ``get_current_user`` can ask "is this token's family still alive?" on every
      request, so reuse detection, logout and a deactivated subject all take effect
      immediately.

      It is a UUID the server generated and never a client input, and it is **not** a secret -
      it travels in plaintext in every token, like ``iss`` and ``aud``. Knowing a family id
      grants nothing: there is no endpoint that takes one, and revocation is keyed on the
      database row, not on the claim.

    ``family_id`` is a required parameter with no default, deliberately. A default would let a
    caller mint a token with no family - or worse, with a placeholder family that is never
    revoked - which is precisely the hole this claim exists to close, reintroduced by
    convenience.
    """
    issued_at = now or datetime.now(tz=UTC)
    expires_in = config.access_token_expire_minutes * 60
    expires_at = issued_at + timedelta(seconds=expires_in)
    payload = {
        "sub": str(subject),
        "iat": issued_at,
        "exp": expires_at,
        "jti": uuid.uuid4().hex,
        "iss": config.issuer,
        "aud": config.audience,
        "type": ACCESS_TOKEN_TYPE,
        "fid": str(family_id),
    }
    token = jwt.encode(
        payload,
        config.secret_key.get_secret_value(),
        # The algorithm is OUR decision at signing time, and is never read back out of a token.
        algorithm=JWT_ALGORITHM,
    )
    return token, expires_in


def decode_access_token(config: TokenConfig, token: str) -> AccessTokenClaims:
    """Verify a token completely, or raise ``InvalidTokenError``. Returns verified claims.

    Two attacks this function exists to stop, and the exact line that stops each:

    **"alg": "none".** The JWT spec includes an algorithm literally called ``none``, meaning
    "unsigned". A decoder that takes the algorithm from the token's own header will accept a
    token with an empty signature and whatever claims the attacker wrote - including ``sub``
    of any user, which is a complete authentication bypass. Stopped by
    ``algorithms=[JWT_ALGORITHM]``: the header's ``alg`` is not an instruction, it is an
    assertion by the attacker, and anything outside this allow-list is refused before the
    signature is even examined. (``verify_signature`` defaults to True and is still stated
    explicitly below, because the expensive failure mode is always the implicit one.)

    **Algorithm confusion (RS256 -> HS256).** Against a service that verifies with an
    *asymmetric* key, an attacker takes the public key - which is public - rewrites the header
    to ``HS256``, and signs the token using that public key as the HMAC secret. A decoder that
    chooses its verification mode from the token's header then checks an HMAC under a key the
    attacker also holds, and the forgery verifies. The same line stops it: a token declaring
    any algorithm other than HS256 is rejected, so the decoder's mode can never be switched by
    the token. This is not theoretical - it is the live, unfixed advisory in python-jose
    (GHSA-3qf3-8w2g-rqmx), which is why this project does not use that library. We are
    symmetric (HS256) and so not the primary target of the RS256 variant, but pinning the
    algorithm costs one argument and removes the whole class, including the day someone adds
    an RS256 key.

    Everything else is stated explicitly rather than left to a default, because a default that
    changes in a future release would change our security posture without a diff of ours.
    """
    try:
        payload = jwt.decode(
            token,
            config.secret_key.get_secret_value(),
            algorithms=[JWT_ALGORITHM],
            issuer=config.issuer,
            audience=config.audience,
            options={
                "require": list(REQUIRED_CLAIMS),
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except InvalidTokenError:
        raise  # the caller logs the error TYPE and answers 401; no detail travels outward
    except Exception as exc:
        # PyJWT raises DecodeError (an InvalidTokenError) for garbage, but a non-string input
        # or an unforeseen edge case must still be a rejection, never an unhandled exception.
        raise TokenError("token could not be decoded") from exc

    # Independent presence check, deliberately duplicating options["require"] above.
    #
    # Found by a non-vacuity probe, not by reasoning: emptying the `require` list to confirm
    # the missing-claim tests were real turned them from 401s into a **KeyError**, because the
    # claims object below indexes payload["jti"] directly - and an escaped KeyError is a 500,
    # which is both an availability bug and an oracle (a 500 is distinguishable from the 401 a
    # merely-wrong token gets). The code was safe only because one option in one dict was
    # right. Now two independent mechanisms have to fail before a missing claim is anything
    # other than a 401, and the construction below cannot raise a non-token exception.
    missing = [claim for claim in REQUIRED_CLAIMS if payload.get(claim) is None]
    if missing:
        raise TokenError("token is missing required claims")

    # Checked AFTER the signature, never before: an unverified claim is attacker-controlled
    # data, and acting on one - even only to decide which check to run next - is how
    # verification ends up skipped.
    if payload.get("type") != ACCESS_TOKEN_TYPE:
        raise TokenError("token is not an access token")
    try:
        subject = uuid.UUID(payload["sub"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise TokenError("token subject is not a UUID") from exc
    try:
        family_id = uuid.UUID(payload["fid"])
    except (ValueError, TypeError, AttributeError) as exc:
        # Same treatment as `sub`, and for the same reason: this value is about to be used in a
        # database predicate, so a non-UUID has to be a token rejection here rather than an
        # exception somewhere in the query layer - where it would surface as a 500, which is
        # both an availability bug and an oracle.
        raise TokenError("token family id is not a UUID") from exc

    return AccessTokenClaims(
        subject=subject,
        jti=payload["jti"],
        issued_at=datetime.fromtimestamp(payload["iat"], tz=UTC),
        expires_at=datetime.fromtimestamp(payload["exp"], tz=UTC),
        family_id=family_id,
    )


# --------------------------------------------------------------------------- timing equaliser
# A login for an address that does not exist has no stored hash to verify, so a naive handler
# returns in microseconds while a real address costs a full Argon2 verify (~24 ms here). That
# difference is measurable over a network and turns the login endpoint into an account
# enumeration oracle (T2.4) however identical the response body is. The fix is to spend the
# same work on both paths, by verifying against a throwaway hash.
#
# The dummy hash is built with the CURRENT parameters, so it costs what a real verify costs,
# and it is rebuilt if the parameters change (see configure_password_hashing). It is computed
# eagerly rather than on first use, because a lazily built one would make the very first
# unknown-email login pay hash+verify while every later one pays only verify - a timing signal
# introduced by the mitigation for a timing signal.
#
# Honest scope: this equalises the DOMINANT cost, not every instruction. The database lookup,
# the response path and the network still differ slightly, so it narrows the channel rather
# than closing it. Rate limiting (2c) is what makes the remaining noise impractical to average
# out; the two controls are complements, not alternatives.
_dummy_password_hash: str = ""


def _rebuild_dummy_hash() -> None:
    global _dummy_password_hash
    # A random password, so no known-plaintext pair for the real parameters sits in memory.
    #
    # `_hasher.hash` directly, NOT `hash_password`, so this does not take a hashing slot. It
    # runs at import and from `configure_password_hashing`, i.e. at start-up before anything is
    # listening, where there is no contention to bound and where a slot could only produce a
    # pointless 250 ms wait or - if a cap of 1 were configured and some other thread held it - a
    # `HashingCapacityExceeded` out of application start-up. The *use* of this value, the dummy
    # verify on the unknown-email path, goes through `verify_password` and therefore IS capped,
    # which is the half that matters: see the concurrency-cap block above for why.
    _dummy_password_hash = _hasher.hash(secrets.token_urlsafe(32))


def dummy_password_hash() -> str:
    """A valid Argon2id hash of a random secret, for equalising the unknown-user path."""
    if not _dummy_password_hash:
        _rebuild_dummy_hash()
    return _dummy_password_hash


_rebuild_dummy_hash()


# ======================================================== opaque refresh tokens (phase 2c)
# A refresh token here is NOT a JWT. It is 32 bytes from the OS CSPRNG, handed to the client
# once, and stored only as a SHA-256 digest.
#
# Why opaque rather than a signed JWT
# -----------------------------------
# The entire purpose of a refresh token is that it is the half of the pair we CAN take back.
# A JWT validates itself, which is its selling point - and the moment we need revocation, we
# have to consult the database on every use anyway, at which point the JWT's advantage is gone
# and we are still paying for it:
#   - a JWT payload is base64, not encryption. A thief who finds one in a log learns the user
#     id, the issue time, the expiry and whatever else we put in it. An opaque token is 43
#     characters of noise: it says nothing about whose it is or what it opens.
#   - a JWT has an `alg` header, so it has an algorithm-confusion and an `alg: none` story.
#     A random string has no parser to attack and no claim-validation logic to get wrong.
#   - rotation and family tracking need server-side rows regardless (`family_id`,
#     `replaced_by_id`), so there is no statelessness left to preserve.
#
# Why SHA-256 is correct here, and why it would be WRONG for a password
# ---------------------------------------------------------------------
# This looks inconsistent next to Argon2id two hundred lines above, and it is worth being
# precise about why it is not.
#
# Argon2's slowness exists to compensate for LOW ENTROPY. A human-chosen password carries
# maybe 20-40 bits of real entropy, so an attacker holding the hash can enumerate the
# *plausible* space - wordlists, mutations, previous breaches. Making each attempt cost ~24 ms
# and 19 MiB multiplies the cost of that enumeration by a factor that makes it uneconomic.
# The slowness is not protecting the hash function; it is protecting a weak secret.
#
# A refresh token has no weak secret to protect. `secrets.token_urlsafe(32)` is 32 bytes from
# the operating system's CSPRNG: 2^256 equally likely values, no structure, no human pattern,
# nothing to guess *at*. There is no plausible subspace to enumerate, so brute force is
# infeasible whether each attempt costs 24 ms or 24 nanoseconds. Argon2 would multiply a cost
# that is already infinite and buy exactly nothing.
#
# What it WOULD cost is concrete, which is what makes this a decision rather than a shortcut:
#   1. Every refresh request would pay ~24 ms of CPU and 19 MiB of RAM, on the endpoint a
#      client calls automatically and repeatedly - so the "stronger" choice is also a
#      self-inflicted denial-of-service lever (T4.2).
#   2. Argon2 salts every hash with fresh randomness, by design. That makes the digest
#      NON-DETERMINISTIC, so `WHERE token_hash = :hash` cannot work: looking a token up would
#      mean loading every unexpired row and running a 24 ms verify against each one. A lookup
#      that scales with the number of live sessions, performed on an unauthenticated endpoint,
#      is a worse security property than the one we would be buying.
# A deterministic digest is a *requirement* of the lookup, not a convenience.
#
# Why hash at all, then? Preimage resistance, for one specific threat: a database leak - a
# backup, a read-only SQL injection, an over-broad analytics grant, a curious DBA - must not
# yield usable credentials. SHA-256 gives us exactly that and nothing we do not need.
#
# No pepper/HMAC key either, deliberately. A keyed digest would defend against precomputation,
# and there is no precomputation to defend against: rainbow tables exist for passwords because
# the input space is small. Nobody has a table of 2^256 random strings. Adding a key would add
# a second secret to manage, rotate and lose, for no threat we face.
REFRESH_TOKEN_BYTES = 32  # 256 bits of CSPRNG output
# 64 hex characters. Fixed-width, so the column can be CHAR-like and a malformed value is
# obvious; and a digest, so this column never holds anything a client could replay.
REFRESH_TOKEN_HASH_LENGTH = 64


def generate_refresh_token() -> tuple[str, str]:
    """Return ``(plaintext, sha256_hex)``. The plaintext is shown to the client exactly once.

    Returned as a pair so that no caller is tempted to keep the plaintext around in order to
    derive the hash later: the only code that ever sees the plaintext is the response
    serialiser, and the only thing that reaches the database is the digest.
    """
    plaintext = secrets.token_urlsafe(REFRESH_TOKEN_BYTES)
    return plaintext, hash_refresh_token(plaintext)


def hash_refresh_token(token: str) -> str:
    """SHA-256 of the token, hex-encoded. Deterministic, so it can be looked up by index."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
