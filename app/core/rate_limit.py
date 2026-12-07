"""Request throttling for the unauthenticated auth routes (OWASP API4 / T2.5, T4.3).

What this defends against, and what it deliberately does not
------------------------------------------------------------
Phases 2a-2c-1 made the auth endpoints resist *enumeration* (identical bodies, identical
headers, an equalised Argon2 cost on the unknown-email path) and *replay* (single-use refresh
rotation with reuse detection). None of that limits **guessing**: an attacker who simply asks
a million times gets a million answers, each one honest.

This module bounds the number of attempts. It is a **defensive** control, and the project's
hard rule applies - we never build the offensive counterpart. There is no brute-force tool, no
wordlist, no spraying helper anywhere in this repository, and the CLI in Phase 6 does not get
one either.

Three attacks are in scope:

- **Online password guessing against one account** (T2.5). Bounded by the per-email rule.
- **Credential stuffing / spraying across many accounts from one origin.** Bounded by the
  per-IP rule, which the per-email rule cannot see, because each individual account receives
  only one or two attempts.
- **Resource consumption** (T4.3). Every login verifies a password, and by decision D3 that
  costs a real Argon2id verify - ~24 ms of CPU and a genuine 19 MiB allocation - *including*
  on the unknown-email path, where the timing equaliser deliberately pays the same price. So
  an anonymous caller can demand unbounded CPU and memory with addresses that do not exist.
  ``/auth/refresh`` is the same shape with a database write instead of a hash.

Fixed window vs sliding window: why this is a sliding window
------------------------------------------------------------
A **fixed window** (a counter plus the window's start time) is one integer per key and is what
most tutorials show. Its flaw is the boundary: with a limit of 5 per minute, an attacker sends
5 at 11:00:59 and 5 more at 11:01:00 - ten attempts in two seconds, every one of them inside
the rules. The effective limit is **2N per window**, and the doubling happens exactly when
someone is trying.

This is a **sliding window log**: each key holds the timestamps of its recent allowed attempts,
and an attempt is permitted only if fewer than ``limit`` of them fall inside the trailing
window. There is no boundary to straddle, so the limit means what it says at every instant.

The usual objection to a sliding log is memory - but here the log is self-bounding: once a key
holds ``limit`` timestamps the next attempt is refused and **nothing is appended**, so a key
can never hold more than ``limit`` entries. With a limit of 5 that is five floats. The
unbounded dimension is the number of *keys*, which is handled explicitly below and is the part
an attacker actually controls.

The honest cost of the sliding log is that refusing without appending means the attacker gets
a fresh burst as the window rolls off, rather than being pushed further back for persisting. A
"penalty box" that extends on every refused attempt is a defensible alternative; it is not
implemented, because it also lets an attacker who knows a victim's email keep that victim's
counter permanently saturated (see R5), and this already does enough of that.

Why an interface, when there is one implementation
--------------------------------------------------
The in-memory implementation is **per process** (accepted risk R4): it resets on restart and
is multiplied by the worker count, so the MVP runs with a single uvicorn worker and production
needs a shared store. Redis is the obvious successor. The abstract base below exists so that
substitution is a substitution and not a rewrite - the three methods and the ``Decision`` are
the whole contract, and a Redis implementation satisfies it with a sorted set per key
(``ZREMRANGEBYSCORE`` then ``ZCARD`` then ``ZADD``, which is the same sliding log).

**No new dependency.** ``collections.deque``, ``threading.Lock`` and ``time.monotonic`` are
the entire mechanism.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import ip_address

# A clock returning monotonically increasing seconds. Injected rather than called directly so
# that tests cross a window boundary by *advancing* it, never by sleeping: a test that sleeps
# for the window is a test that either takes a real minute or forces the window down to
# something nobody would deploy, and in both cases the thing under test stops being the thing
# that ships.
Clock = Callable[[], float]

# time.monotonic, not time.time: a wall clock can jump - NTP correction, a VM resuming from
# suspend, a user fixing their timezone - and a backwards jump would make every live window
# look like it started in the future, which fails *open*. Monotonic time cannot go backwards.
# The price is that it is meaningless across processes and across restarts, which costs nothing
# here because the state is already per-process (R4).
DEFAULT_CLOCK: Clock = time.monotonic

# Upper bound on how many distinct keys the limiter will track at once. See
# InMemoryRateLimiter for why a bound is mandatory rather than prudent.
DEFAULT_MAX_ENTRIES = 10_000


def is_ip_address(value: str) -> bool:
    """True if ``value`` parses as an IPv4 or IPv6 address.

    Lives here rather than in two places because both callers need exactly the same answer:
    ``Settings`` refuses to start on a ``TRUSTED_PROXIES`` entry that is not an address, and
    the request path refuses to key the limiter on a forwarded value that is not one. Two
    copies of this check would be free to disagree, and the disagreement would show up as a
    deployment that starts cleanly and then throttles on a key no configuration mentions.
    """
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Rule:
    """``limit`` attempts permitted per ``window_seconds``."""

    limit: int
    window_seconds: int

    def __post_init__(self) -> None:
        if self.limit < 1 or self.window_seconds < 1:
            # A limit of 0 would refuse every request including the first, which is an outage
            # dressed up as a security control; a window of 0 would divide the timeline into
            # instants and permit everything. Both are configuration mistakes that must fail
            # loudly at construction rather than quietly at the first request.
            raise ValueError("A rate-limit rule needs limit >= 1 and window_seconds >= 1.")


@dataclass(frozen=True)
class Decision:
    """The limiter's answer. ``retry_after_seconds`` is 0 when allowed."""

    allowed: bool
    retry_after_seconds: int = 0


def ip_key(scope: str, ip: str) -> str:
    """Namespaced key for a per-IP rule.

    The scope prefix keeps ``/auth/login`` and ``/auth/register`` in separate buckets for the
    same address. Sharing one bucket would mean a user who mistyped their password three times
    could no longer register a second account, and - worse for reasoning about it - the
    effective limit on each endpoint would depend on traffic to the other.
    """
    return f"{scope}:ip:{ip}"


def email_key(scope: str, normalized_email: str) -> str:
    """Namespaced key for a per-email rule. The address must **already** be normalised.

    Normalisation is the caller's job because the canonical form is decided in exactly one
    place (``app.models.user.normalize_email``), and a second copy of ``.strip().lower()`` in
    this module would be a second definition free to drift from the first. What stops that
    drift is not this sentence but a test: ``Erbol@Example.COM`` and ``erbol@example.com`` are
    asserted to share one bucket, so a caller who forgets to normalise fails the suite rather
    than silently handing an attacker a fresh allowance per capitalisation.

    The address is **hashed**, so the limiter's keyspace is not a plaintext directory of every
    address anybody has tried to log in as - which is what it would otherwise become, sitting
    in process memory and in any heap dump or core file taken from it. This is data
    minimisation, not secrecy: the hash is unkeyed and the space of email addresses is
    guessable, so anyone who can read the keys and wants a specific address confirmed can hash
    it themselves. It removes the bulk-readable list, and that is all it claims to do.
    """
    digest = hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()
    return f"{scope}:email:{digest}"


def user_key(scope: str, user_id: uuid.UUID) -> str:
    """Namespaced key for a per-**authenticated-caller** rule.

    The third dimension, after IP and email, and the one with the strongest guarantee of the
    three. An IP is cheap to change (a proxy, a phone, a cloud instance) and an email in a
    request body is whatever the caller typed. A user id comes from a **verified access token**,
    resolved against the live database on every request, so the only way to get a fresh
    allowance is to authenticate as a different account - which costs a registration, and
    registration has its own per-IP limit.

    That is why the member-add endpoint is limited on this dimension rather than on IP. The
    thing being bounded there is accepted risk **R9**: an owner or admin can learn whether an
    address is registered. A per-IP bound would be no bound at all against a caller who can
    change address, while the account is the thing they cannot change for free.

    **Not hashed, unlike `email_key`.** The hash on email keys is data minimisation: it stops the
    limiter's keyspace becoming a plaintext directory of every address anybody has tried, which
    would sit in process memory and in any core dump taken from it. A user id is not personal
    data in that sense - it is a random, server-generated UUID that is already in the subject
    claim of every access token and in every log line this application writes - so hashing it
    would cost a digest per request and remove nothing an attacker who could read the keyspace
    did not already have.
    """
    return f"{scope}:user:{user_id}"


class RateLimiter(ABC):
    """The whole contract a shared-store implementation has to satisfy.

    Three methods rather than one, because the two rules on ``/auth/login`` need different
    things from the limiter and collapsing them would make one of the two wrong:

    - the **per-IP** rule counts *every* attempt, so the route wants "count this and tell me
      whether it is allowed" in one step - :meth:`hit`;
    - the **per-email** rule counts *failed* attempts only, so the route has to ask
      :meth:`check` before it knows the outcome, and :meth:`record` afterwards only if the
      password was wrong. A single ``hit()`` would count successful logins as attempts against
      the account, which means a user logging in normally would throttle themselves.
    """

    @abstractmethod
    def check(self, key: str, rule: Rule) -> Decision:
        """Is this key currently within ``rule``? Records nothing."""

    @abstractmethod
    def record(self, key: str, rule: Rule) -> None:
        """Count one attempt against this key. Never raises, never refuses."""

    @abstractmethod
    def hit(self, key: str, rule: Rule) -> Decision:
        """:meth:`check`, and :meth:`record` it if allowed. Atomic with respect to callers."""


@dataclass
class _Entry:
    """One key's recent allowed attempts, plus when the whole entry becomes droppable."""

    hits: deque[float] = field(default_factory=deque)
    expires_at: float = 0.0


class InMemoryRateLimiter(RateLimiter):
    """Per-process sliding-window limiter with a hard cap on the number of tracked keys.

    Why the cap is mandatory and not prudent
    ----------------------------------------
    The keys are derived from attacker-controlled input: a source address, and an email address
    from a request body. A caller cycling through a million addresses creates a million keys,
    and a dict that grows with every distinct value an attacker can type is a memory-exhaustion
    bug *in the control that exists to prevent resource exhaustion* (T4.3). The limiter would
    become the cheapest way to kill the process it protects.

    So inserting a key when the table is full does two things, in order:

    1. **Sweep expired entries.** An entry whose window has rolled off cannot affect any
       decision, so dropping it is free. In normal operation this alone keeps the table small,
       because entries outlive their window by nothing.
    2. If the table is *still* full, **evict the least recently used entry.** An ``OrderedDict``
       keeps insertion/access order, so this is ``popitem(last=False)``.

    The security consequence of eviction, stated rather than buried
    ---------------------------------------------------------------
    Eviction *is* an attack on the limiter: flood enough distinct emails and some victim's
    counter is discarded, resetting their allowance. That is real and it is why the two rules
    are not interchangeable. **LRU is what keeps it survivable:** the attacker's own per-IP key
    is touched on every single request they send, so it is by construction the *most* recently
    used key in the table and is the last thing eviction would reach. An attacker can therefore
    flush the per-email bucket they are targeting, but cannot flush the per-IP bucket that is
    counting them - they would have to evict their own counter to do it. Degraded, not
    defeated.

    An LFU policy would resist it better and is not used: it needs a frequency counter per key,
    which is more state in the structure whose size is the problem, and the decisive argument
    is that the real fix is the shared store (R4), not a cleverer eviction policy for state
    that a restart erases anyway.

    Thread safety
    -------------
    All public methods hold one lock. This is not optional: FastAPI runs synchronous route
    handlers in a worker **thread pool**, so several requests really do reach this object at
    once. Without the lock, two concurrent attempts could both read a count of ``limit - 1``
    and both be allowed - a race that would show up as a limit that is occasionally off by one
    under exactly the load an attacker generates, and never in a single-threaded test. The lock
    is held for a few microseconds of dict and deque work, with no I/O inside it.
    """

    def __init__(
        self,
        *,
        clock: Clock = DEFAULT_CLOCK,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1.")
        self._clock = clock
        self._max_entries = max_entries
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- public interface

    def check(self, key: str, rule: Rule) -> Decision:
        with self._lock:
            return self._decide(key, rule, self._clock())

    def record(self, key: str, rule: Rule) -> None:
        with self._lock:
            self._record(key, rule, self._clock())

    def hit(self, key: str, rule: Rule) -> Decision:
        """Check and record under a **single** acquisition of the lock.

        Calling ``check()`` then ``record()`` from the route would reintroduce exactly the race
        the lock exists to prevent: two threads could both pass the check before either
        recorded. The combined operation is the one callers should reach for.
        """
        with self._lock:
            now = self._clock()
            decision = self._decide(key, rule, now)
            if decision.allowed:
                self._record(key, rule, now)
            return decision

    def entry_count(self) -> int:
        """How many keys are tracked right now. For tests and operational curiosity.

        Deliberately **not** on :class:`RateLimiter`: it is a fact about this implementation's
        memory, and a Redis-backed limiter has no equivalent answer it could give cheaply.
        """
        with self._lock:
            return len(self._entries)

    # ----------------------------------------------------------------- internals

    def _decide(self, key: str, rule: Rule, now: float) -> Decision:
        entry = self._entries.get(key)
        if entry is None:
            return Decision(allowed=True)

        self._prune(entry, now - rule.window_seconds)
        if len(entry.hits) < rule.limit:
            return Decision(allowed=True)

        # The window frees up when its oldest attempt rolls off. Rounded **up**, and floored at
        # 1: a Retry-After of 0 invites an immediate retry that is certain to be refused, which
        # is a busy loop we asked for.
        retry_after = max(1, math.ceil(entry.hits[0] + rule.window_seconds - now))
        return Decision(allowed=False, retry_after_seconds=retry_after)

    def _record(self, key: str, rule: Rule, now: float) -> None:
        entry = self._entries.get(key)
        if entry is None:
            self._make_room(now)
            entry = _Entry()
            self._entries[key] = entry

        self._prune(entry, now - rule.window_seconds)
        if len(entry.hits) < rule.limit:
            # At the limit nothing is appended, which is what bounds a single key's memory to
            # `limit` floats no matter how long the flood lasts. See the module docstring for
            # the behavioural consequence (no penalty box) and why that is accepted.
            entry.hits.append(now)
        entry.expires_at = now + rule.window_seconds
        self._entries.move_to_end(key)

    @staticmethod
    def _prune(entry: _Entry, cutoff: float) -> None:
        """Drop attempts that have left the window. Cheap: the deque is time-ordered."""
        hits = entry.hits
        while hits and hits[0] <= cutoff:
            hits.popleft()

    def _make_room(self, now: float) -> None:
        if len(self._entries) < self._max_entries:
            return

        # Sweep first: an entry past its expiry cannot change any answer, so dropping it costs
        # nothing and in ordinary traffic this is the only step that ever runs.
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            del self._entries[key]

        # Still full: the table is under active pressure from distinct keys. Evict least
        # recently used, which is the end of the OrderedDict an attacker's own key is never at.
        while len(self._entries) >= self._max_entries:
            self._entries.popitem(last=False)


@dataclass(frozen=True)
class RateLimitPolicy:
    """Every rule the auth routes enforce, resolved from ``Settings`` in one place.

    Grouped for the same reason the token lifetimes are grouped: these numbers are only
    meaningful against each other. A per-email limit of 5 means nothing without knowing that
    the per-IP limit is 10 - and scattered through the settings, a deployment ends up with a
    per-IP limit so generous that the per-email rule is the only one that ever fires, so every
    attack looks like an attack on one account and a spraying attempt across a thousand
    accounts goes unnoticed.

    ``enabled`` exists so a developer can switch the limiter off locally while poking at the
    API by hand. It is refused in production by ``Settings`` - a flag that turns off a security
    control is a convenience in development and a vulnerability in deployment, and the only
    thing standing between the two is that the configuration refuses to start.
    """

    enabled: bool
    max_entries: int
    login_ip: Rule
    login_email: Rule
    register_ip: Rule
    refresh_ip: Rule
    # Phase 3a. The only rule keyed on the authenticated caller rather than on something the
    # caller controls - see `user_key` for why that dimension is the right one for this endpoint,
    # and THREAT_MODEL R9 for what it is bounding.
    member_add_user: Rule
    # Phase 3b. ONE rule for all three note write endpoints (create, update, delete), keyed on
    # the caller.
    #
    # One budget rather than three, and that is the decision: the resource being protected is
    # "writes to the notes table by one account" - storage, WAL, and the work of parsing bodies
    # up to 20 000 characters - and three separate budgets would simply let an attacker spend
    # three of them. Splitting them would be right if the three operations had different costs or
    # different abuse stories; they do not. What they share is the table they write to.
    note_write_user: Rule
    # Phase 3c-2. Per platform administrator, on a **read** - the only read in this policy.
    #
    # Two things are being bounded and neither is the usual one. First, the endpoint is the one
    # place in the API that returns rows belonging to everybody, so an unbounded reader could
    # page the entire audit trail of every tenant as fast as the database will serve it; the
    # limit turns "export everything" into something that takes visible, loggable hours. Second -
    # and this is the one that is easy to miss - every successful read **writes** an
    # `admin_audit_read` row into an append-only table, so without a limit the audit endpoint
    # would be a write amplifier on the audit log, which is precisely the DoS shape
    # `audit_service` refuses for `rate_limited`. The limit is what makes auditing a read safe.
    admin_audit_read_user: Rule
