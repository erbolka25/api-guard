"""HTTP glue for the rate limiter: who the caller is, and what a refusal looks like.

Deliberately separate from ``app/core/rate_limit.py``, which imports no web framework at all.
The split is not tidiness: the limiter is the part with the concurrency and the memory bound,
so it is the part that must be unit-testable without building an application, a request or a
database — and keeping FastAPI out of it is what guarantees that stays true.

This module holds the two decisions that are genuinely about HTTP:

1. **Which string identifies the caller**, which is the whole ``X-Forwarded-For`` question.
2. **What a refusal looks like**, which has to be identical for every caller regardless of
   whether the account they named exists.

Where the checks are called from, and why not a dependency
----------------------------------------------------------
These helpers are called explicitly at the top of each route handler rather than declared as
``dependencies=[Depends(...)]``. A dependency would be tidier and is the wrong choice here:
the DoD requires the limit to be enforced **before** the Argon2 verify, and with a dependency
that ordering is a property of FastAPI's resolution order — true today, invisible in the route,
and verifiable only by someone who already knows the framework's internals. Called at the top
of the handler, the ordering is the first thing a reviewer reads.

The cost is that a *new* auth route could forget to call them, which a dependency on a shared
router would have prevented. That is a real trade and the mitigation is Phase 5's route
inventory test, which is where "every route declares what it should" belongs mechanically.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import HTTPException, Request, status

from app.core.rate_limit import (
    RateLimiter,
    RateLimitPolicy,
    Rule,
    email_key,
    ip_key,
    is_ip_address,
    user_key,
)

logger = logging.getLogger(__name__)

# The one body every refusal carries. Says nothing about which rule fired, which dimension it
# was, or whether the account named exists — see the module docstring and
# ``_too_many_requests``.
RATE_LIMITED_DETAIL = "Too many requests"

# Used when the ASGI server reports no peer address at all. Starlette allows
# ``request.client`` to be None (a unix socket, a test transport, a server that does not
# populate it), and the alternative to a placeholder is a crash on an attribute of None inside
# a security control — so the failure mode is "everyone with no address shares one bucket",
# which throttles too much rather than too little. It is noted here because sharing a bucket
# is also a way to be denied service by somebody else, and if this value ever shows up in a
# real deployment's logs the server configuration is what needs fixing, not the limit.
UNKNOWN_PEER = "unknown"

LOGIN_SCOPE = "login"
REGISTER_SCOPE = "register"
REFRESH_SCOPE = "refresh"
MEMBER_ADD_SCOPE = "member_add"

#: One scope for all three note write endpoints, so they share one per-caller budget. See
#: `RateLimitPolicy.note_write_user` for why one and not three.
NOTE_WRITE_SCOPE = "note_write"

#: The admin audit read (Phase 3c-2). Its own scope, and therefore its own key namespace, so a
#: platform administrator's reading of the trail is counted separately from whatever note writing
#: the same person does as an ordinary member of a workspace. Sharing a bucket would make the
#: effective limit on each depend on traffic to the other - the reason `ip_key` gives for
#: namespacing login and register, applied to a caller who wears two hats.
ADMIN_AUDIT_READ_SCOPE = "admin_audit_read"


def client_ip(request: Request, trusted_proxies: frozenset[str]) -> str:
    """The address this request is attributed to for rate limiting.

    Why ``X-Forwarded-For`` is ignored by default
    ---------------------------------------------
    ``X-Forwarded-For`` is a request header. Anyone can send it, and they can send any value.
    A limiter that believes it unconditionally has **no per-IP limit at all** — the attacker
    increments the header on every request, lands in a fresh bucket each time, and the control
    reports healthy while doing nothing. Worse than useless: it also lets them pin the blame
    (and the throttle) on an address of their choosing, so a limiter keyed on a spoofable
    header can be used to lock a chosen third party out.

    The header is only meaningful when something we control appended it, which is exactly what
    ``TRUSTED_PROXIES`` encodes. The default is **empty**, so out of the box the header is not
    read at all and the peer address is used. That is the right default: a deployment with no
    proxy is correct by doing nothing, and a deployment with a proxy has to state it.

    How the header is read when the peer *is* trusted
    -------------------------------------------------
    The list is walked **from the right**, skipping entries that are themselves trusted
    proxies, and the first remaining entry is the client. Right-to-left matters: the rightmost
    entries were appended by infrastructure we trust, while the leftmost were supplied by the
    original caller and are attacker-controlled. Taking the *first* entry — the common
    implementation, and the one most tutorials show — is equivalent to trusting the client,
    because a caller can simply send ``X-Forwarded-For: 1.2.3.4`` and have their own address
    appended after it.

    A candidate that is not a valid IP address is discarded and the peer is used instead. Even
    behind a trusted proxy, the *values* further left in the list came from the caller, and
    without this check an attacker would be writing arbitrary strings — of arbitrary length —
    straight into the limiter's keyspace, which is the table whose size is bounded on purpose.
    """
    peer = request.client.host if request.client else UNKNOWN_PEER

    # Not a trusted hop (the default case: the set is empty): the header is not evidence.
    if peer not in trusted_proxies:
        return peer

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer

    for candidate in reversed([part.strip() for part in forwarded.split(",")]):
        if not candidate or candidate in trusted_proxies:
            continue
        if not is_ip_address(candidate):
            # Attacker-supplied junk in a position we would otherwise believe. Fall back to the
            # peer rather than keying on it.
            break
        return candidate

    # Every hop was a trusted proxy, or the list was junk. The nearest honest answer is the
    # peer: it throttles the proxy rather than a forged client, which is the safe direction.
    return peer


def policy_of(request: Request) -> RateLimitPolicy:
    policy: RateLimitPolicy = request.app.state.rate_limit_policy
    return policy


def limiter_of(request: Request) -> RateLimiter:
    """The app's limiter.

    Per application instance rather than module-global, which is what lets each test build an
    app with its own limiter and its own fake clock, and lets the integration suite prove the
    *configured* limit is what fires rather than a constant someone wrote in a test.
    """
    limiter: RateLimiter = request.app.state.rate_limiter
    return limiter


def _too_many_requests(retry_after_seconds: int) -> HTTPException:
    """The single 429. Identical for every caller, every rule and every dimension.

    Nothing in it says which rule fired or whether the account named exists, and that second
    property is **structural rather than careful**: the per-email check runs before any
    database lookup, so at the moment this is raised the server does not know whether the
    address exists. There is no branch here that could leak it, because there is no knowledge
    to leak. That is the difference between a response that happens to be identical and one
    that cannot differ.

    ``Retry-After`` is sent because the alternative is worse. Without it a well-behaved client
    retries immediately and keeps retrying — so the limit, which exists to reduce load, would
    *generate* load from honest clients. An attacker learns from it only how long their own
    attempts have been counted, which they could time themselves.
    """
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=RATE_LIMITED_DETAIL,
        headers={"Retry-After": str(retry_after_seconds)},
    )


def _ip_rule(policy: RateLimitPolicy, scope: str) -> Rule:
    """The per-IP rule for a scope.

    A lookup rather than a ``Rule`` argument at the call site: passing the rule in would let a
    route enforce ``register_ip`` under the ``login`` scope - a mismatch that produces no error,
    no failing test and a limit nobody can find in the configuration. Here the scope decides
    both the key namespace and the numbers, so they cannot disagree.
    """
    match scope:
        case _ if scope == LOGIN_SCOPE:
            return policy.login_ip
        case _ if scope == REGISTER_SCOPE:
            return policy.register_ip
        case _ if scope == REFRESH_SCOPE:
            return policy.refresh_ip
        case _:
            raise ValueError(f"No per-IP rate-limit rule is defined for scope {scope!r}.")


def enforce_ip_limit(request: Request, scope: str) -> str:
    """Count this request against its source address, or raise 429. Returns the address.

    The address is returned because the caller usually wants it again for a log line, and
    resolving it twice would be two chances to resolve it differently.
    """
    policy = policy_of(request)
    ip = client_ip(request, request.app.state.trusted_proxies)
    if not policy.enabled:
        return ip

    decision = limiter_of(request).hit(ip_key(scope, ip), _ip_rule(policy, scope))
    if not decision.allowed:
        logger.warning(
            "rate_limit_exceeded",
            extra={
                "scope": scope,
                "dimension": "ip",
                # The source address IS logged, and it is the one piece of personal data this
                # API records deliberately. Without it the event cannot be acted on at all -
                # not blocked, not correlated across endpoints, not told apart from a
                # misbehaving client - and unlike an email address it does not name an
                # account. Retention is a deployment question, flagged in THREAT_MODEL R4.
                "client_ip": ip,
                "retry_after_seconds": decision.retry_after_seconds,
            },
        )
        raise _too_many_requests(decision.retry_after_seconds)
    return ip


def _user_rule(policy: RateLimitPolicy, scope: str) -> Rule:
    """The per-caller rule for a scope.

    A lookup rather than a ``Rule`` argument at the call site, for the reason ``_ip_rule``
    records: passing the rule in would let a route enforce one scope's numbers under another
    scope's key namespace, a mismatch that produces no error, no failing test and a limit nobody
    can find in the configuration.
    """
    if scope == MEMBER_ADD_SCOPE:
        return policy.member_add_user
    if scope == NOTE_WRITE_SCOPE:
        return policy.note_write_user
    if scope == ADMIN_AUDIT_READ_SCOPE:
        return policy.admin_audit_read_user
    raise ValueError(f"No per-user rate-limit rule is defined for scope {scope!r}.")


def enforce_user_limit(request: Request, scope: str, user_id: uuid.UUID) -> None:
    """Count this request against the **authenticated caller**, or raise 429.

    The dimension that cannot be changed for free. ``user_id`` comes from a verified access token
    resolved against the live database, so an attacker wanting a fresh allowance has to
    authenticate as a different account - which costs a registration, and registration has its
    own per-IP limit. See ``user_key`` for why that matters more than it sounds.

    ``hit`` rather than ``check``-then-``record``: unlike the login rule, every call to this
    endpoint counts, successful or not. The login rule counts only failures because counting
    successes would let a user throttle themselves by logging in normally. Here the opposite is
    true - the thing being bounded (R9: learning whether an address is registered) is learned
    just as well from a **success** as from a 404, so counting only failures would leave the
    oracle unbounded for anybody who adds real people between probes.

    Unlike the login limiter, this runs on an endpoint that is already authenticated, so the
    refusal cannot leak anything about who exists: by the time it is reached the caller has
    proved who they are and been found to be an owner or admin of the workspace.
    """
    policy = policy_of(request)
    if not policy.enabled:
        return

    decision = limiter_of(request).hit(user_key(scope, user_id), _user_rule(policy, scope))
    if not decision.allowed:
        logger.warning(
            "rate_limit_exceeded",
            extra={
                "scope": scope,
                "dimension": "user",
                # The user id, in full. It is not a credential and it is already in every log
                # line this application writes - and here it is the whole operational signal:
                # one account burning its member-add allowance is exactly the event somebody
                # should be able to find.
                "user_id": str(user_id),
                "retry_after_seconds": decision.retry_after_seconds,
            },
        )
        raise _too_many_requests(decision.retry_after_seconds)


def enforce_login_email_limit(request: Request, normalized_email: str) -> None:
    """Refuse if this address has used up its failure allowance. **Records nothing.**

    Read-only on purpose: this runs *before* the password is checked, when the outcome is not
    yet known. Counting here would count successful logins as attempts against the account, so
    a user logging in normally would throttle themselves - the rule would punish exactly the
    people it protects. The counting half is :func:`record_login_email_failure`.

    Login-specific by design, not by omission. The per-email dimension is meaningful only where
    a named account is the thing being guessed at. ``/auth/register`` has no account yet, and
    ``/auth/refresh`` carries no identity at all - its credential is an opaque random string -
    so there is nothing to key on there even in principle.
    """
    policy = policy_of(request)
    if not policy.enabled:
        return

    key = email_key(LOGIN_SCOPE, normalized_email)
    decision = limiter_of(request).check(key, policy.login_email)
    if not decision.allowed:
        logger.warning(
            "rate_limit_exceeded",
            extra={
                "scope": LOGIN_SCOPE,
                "dimension": "email",
                # Neither the address nor a user id. The id is not available and must not be:
                # looking it up is precisely the work this refusal exists to avoid, and a
                # lookup here would also make the 429 depend on whether the account exists.
                # A truncated digest is logged instead - stable, so repeated events correlate
                # to one unknown address, and confirmable by an operator who already suspects
                # a specific address and can hash it themselves. Per-account visibility
                # belongs in the audit events of Phase 2c-3, where the caller is authenticated.
                "email_fingerprint": key.rsplit(":", 1)[-1][:16],
                "retry_after_seconds": decision.retry_after_seconds,
            },
        )
        raise _too_many_requests(decision.retry_after_seconds)


def record_login_email_failure(request: Request, normalized_email: str) -> None:
    """Count one **failed** login against this address. Called only after a real failure.

    See THREAT_MODEL R5 for the residual risk this creates and why it is accepted: a caller who
    knows somebody's address can spend that address's allowance and slow their logins. The
    alternative - no per-email rule - leaves a distributed attacker unlimited guesses against a
    single account, which is the attack the rule exists for.
    """
    policy = policy_of(request)
    if not policy.enabled:
        return
    limiter_of(request).record(email_key(LOGIN_SCOPE, normalized_email), policy.login_email)
