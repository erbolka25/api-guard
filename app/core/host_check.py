"""A `Host` header allow-list, refusing in this API's own error envelope (Phase 4b, API8).

What the attack class actually is here
--------------------------------------
The 4b DoD asked for this to be named before the middleware was added, because the famous
version of the Host-header attack **does not apply to this API** and adding a control for a
threat you cannot state is how a project accumulates cargo cult.

The famous version is **password-reset poisoning**: an application builds an absolute URL from
`request.headers["host"]`, so an attacker sends `Host: evil.test`, the victim receives an email
containing `https://evil.test/reset?token=...`, clicks it, and hands the token over. This API
generates **no absolute URLs**: it sends no email, has no reset flow, returns no `Location`
header anywhere (there is no redirect in the codebase), and builds no link in any response body.
So that threat is absent, and will stay absent only as long as that remains true.

What the attack class *is*, for an API shaped like this one:

1. **Cache poisoning, which needs no URL generation at all.** A shared cache in front of this
   application keys an entry on the path and on whatever `Vary` names - not on `Host`, unless it
   was configured to. An attacker who can get a request with `Host: evil.test` served and stored
   can then have that stored response returned to other clients asking for the same path. The
   `Cache-Control: no-store` this phase also adds is the direct answer to that, and the two
   controls are independent: `no-store` asks every cache not to store, and this allow-list means
   a request with a foreign `Host` never produces a response to store in the first place. Neither
   relies on the other being obeyed.

2. **Routing confusion between virtual hosts.** `Host` is how a reverse proxy, an ingress or an
   ALB decides which backend a request belongs to. A request that reaches *this* process with a
   `Host` that this deployment does not serve means something upstream routed it here by
   accident, by a default-backend rule, or because somebody is probing the origin directly past
   the proxy. Answering it normally makes this process the default backend for the entire
   internet, which is how an "internal" service ends up reachable by name from outside.

3. **It is the one request field that names *us* rather than the caller**, and it is reflected
   into things that are easy to forget: a log line, a metric label, an error page, a
   `WWW-Authenticate` realm, the `url` of any future webhook. Each of those is a place an
   attacker-chosen string becomes ours. An allow-list means the string is one of ours before any
   of that can happen.

So the honest statement, and the one the README carries: **this control is not closing a hole
this API has today - it is making sure the hole cannot be opened by a future feature that
assumes `Host` is trustworthy.** It costs one header comparison per request.

Why this is not `starlette.middleware.trustedhost.TrustedHostMiddleware`
------------------------------------------------------------------------
Starlette ships one, and reimplementing a pinned dependency's vetted mechanism is usually the
wrong instinct. It was read and rejected on two measured behaviours, the same way
`app/core/body_limit.py` rejected Starlette's body limit:

    PlainTextResponse("Invalid host header", status_code=400)

- **The body is not this API's error shape.** Every other error here is
  `{"detail": ..., "request_id": ...}` as `application/json`; this would be 18 bytes of
  `text/plain` with no `request_id` in it. "Same shape for every error" either holds everywhere
  or is not a property - exactly the argument that made the body ceiling our own middleware.
  (`X-Request-ID` *would* still be present, because the request-id middleware wraps this one; the
  field inside the body is what goes missing, and that is the one a user can quote.)
- **`www_redirect=True` is the default, and a redirect is not a refusal.** When the allow-list
  names `www.example.com` and the request arrives for `example.com`, Starlette answers **307
  with a `Location` built from the request's own netloc**. That is the Host-header attack class
  in miniature: an unrecognised host reflected into a response header. It is switchable, but a
  control whose default is the thing you are defending against is a control you have to remember
  to configure correctly every time you install it.

Two smaller reasons, both about narrowing:

- **No wildcard patterns.** Starlette accepts `*.example.com`. A wildcard in a host allow-list
  means a subdomain nobody remembers creating - a dangling DNS record pointing at a provider
  somebody can claim - is a valid `Host` for this API. This module refuses any pattern containing
  `*`, except the single entry `"*"`, which means "do not check" and which `Settings` refuses in
  production.
- **A duplicate `Host` header is refused.** Starlette reads the first one. Two `Host` headers in
  one request is not a client anybody writes; it is a request-smuggling and header-injection
  shape, where the point is that two hops disagree about which one is real. Refusing is cheap and
  the alternative is picking a side.

The cost, stated rather than discovered: the matching is **ours** to get right, so the parsing
cases Starlette handles are tested explicitly here - a port, an IPv6 literal in brackets, a
missing header, mixed case, trailing whitespace, a duplicate header.
"""

from __future__ import annotations

import logging
import re

from starlette.responses import JSONResponse
from starlette.status import HTTP_400_BAD_REQUEST
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.errors import error_payload, request_id_of_scope
from app.core.middleware import REQUEST_ID_HEADER

logger = logging.getLogger(__name__)

#: The allow-list entry that switches the check off. Refused in production by `Settings`.
ALLOW_ANY = "*"

#: The one body every refusal carries. It does **not** name the hosts this deployment serves,
#: which is the same omission the body ceiling's 413 makes about its limit: the allow-list is a
#: fact about this deployment's topology, and an anonymous caller who can read it back from an
#: error has been handed the internal names to try next.
INVALID_HOST_DETAIL = "Invalid host"

#: A permitted allow-list entry: a bare host, optionally with a port, or an IPv6 literal in
#: brackets. No scheme, no path, no wildcard - see the module docstring on why a wildcard
#: subdomain is refused rather than supported.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
VALID_HOST_ENTRY = re.compile(
    rf"(?:{_LABEL}(?:\.{_LABEL})*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{{1,5}})?"
)


class InvalidHostAllowListError(ValueError):
    """An allow-list entry this middleware refuses to install.

    A `ValueError` rather than the config module's `InsecureConfigurationError`, because this is
    reached by constructing the middleware directly - which is what a test or a script does - and
    `Settings` has already refused the same values before they could get here. Two layers, the
    same shape as the body ceiling refusing `max_bytes < 1` that `Settings` also refuses.
    """


def normalize_host(raw: str | None) -> str | None:
    """The host from a `Host` header value, lowercased and without its port. None if unusable.

    None means "refuse", and it covers an absent header as well as a malformed one. Refusing an
    absent `Host` is deliberate: HTTP/1.1 requires it (RFC 9112 §3.2), and an HTTP/2 or HTTP/3
    request carries `:authority`, which every ASGI server maps into `host` - so a request with no
    host is either not HTTP/1.1, not well-formed, or synthesised. There is no legitimate caller to
    lose, and "no header" must not be a way past a check on that header.

    The bracketed form of an IPv6 literal is **kept**, because that is what a URL and a `Host`
    header carry (`[::1]:8000`), so an allow-list entry is written the same way a browser would
    send it. Stripping the brackets would mean the allow-list and the wire disagreed about the
    spelling of localhost.
    """
    if raw is None:
        return None
    host = raw.strip().lower()
    if not host:
        return None
    if host.startswith("["):
        # `[::1]:8000` -> `[::1]`. A closing bracket must exist and must come before any colon
        # that separates the port, or this is not an IPv6 authority.
        closing = host.find("]")
        if closing == -1:
            return None
        remainder = host[closing + 1 :]
        if remainder and not remainder.startswith(":"):
            return None
        return host[: closing + 1]
    # A bare IPv6 address with no brackets would have several colons; it is malformed in a `Host`
    # header and is refused here rather than silently truncated at the first colon.
    if host.count(":") > 1:
        return None
    return host.split(":", 1)[0] or None


class HostAllowListMiddleware:
    """Refuse a request whose `Host` is not one this deployment serves. Pure ASGI.

    Placed **outside** CORS and the body ceiling and **inside** the request-id middleware: a
    foreign `Host` is refused before a byte of body is read and before any CORS work, and the
    refusal still carries the `X-Request-ID` every response in this API carries.
    """

    def __init__(self, app: ASGIApp, *, allowed_hosts: list[str]) -> None:
        entries = [entry.strip().lower() for entry in allowed_hosts if entry.strip()]
        if not entries:
            # An empty list would refuse every request, which is an outage dressed as a control -
            # the same mistake as a rate limit of 0 or a body ceiling of 0. `Settings` refuses it
            # in production; this refuses it everywhere the middleware is constructed directly.
            raise InvalidHostAllowListError(
                "allowed_hosts must not be empty: an empty allow-list refuses every request."
            )
        self.allow_any = ALLOW_ANY in entries
        if not self.allow_any:
            for entry in entries:
                if not VALID_HOST_ENTRY.fullmatch(entry):
                    # The entry IS named here, unlike in the response and unlike `Settings`'
                    # messages. This exception is raised at construction, into a developer's
                    # traceback, about a value that is not a secret and that they typed; the rule
                    # about not echoing values is about *responses and logs*, which is where a
                    # value reaches somebody who did not type it.
                    raise InvalidHostAllowListError(
                        f"{entry!r} is not a valid ALLOWED_HOSTS entry: a bare host with an "
                        "optional port, or an IPv6 literal in brackets. Wildcard patterns are "
                        "refused - a subdomain nobody remembers creating would be a valid Host."
                    )
        self.app = app
        self.allowed = frozenset(entries)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.allow_any:
            await self.app(scope, receive, send)
            return

        host_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", ())
            if name == b"host"
        ]
        # Two `Host` headers is not a client anybody writes; it is the shape of a smuggling or
        # header-injection attempt, in which the whole point is that two hops disagree about which
        # one is real. Refusing is cheap; picking one is taking a side in that disagreement.
        host = normalize_host(host_values[0]) if len(host_values) == 1 else None

        if host is None or host not in self.allowed:
            await self._refuse(scope, receive, send, header_count=len(host_values))
            return

        await self.app(scope, receive, send)

    async def _refuse(
        self, scope: Scope, receive: Receive, send: Send, *, header_count: int
    ) -> None:
        """One 400, in this API's error envelope. Generic to the caller, specific in the log.

        The same split decision D6 makes about authentication failures, and the one
        `body_limit.py` makes about its two 413 cases: the response is for the caller, the log is
        for us. **The rejected host is not logged**, and that is not an oversight - it is an
        attacker-chosen string of unbounded length, so writing it into our logs would hand a
        caller a pen. The *number* of `Host` headers is logged, because it is ours to bound and it
        is the one fact that distinguishes "a probe with a forged host" from "something upstream
        is sending two", which are different problems with different fixes.
        """
        request_id = request_id_of_scope(scope)
        logger.warning(
            "host_not_allowed",
            extra={
                "request_id": request_id,
                "path": scope.get("path", ""),
                "method": scope.get("method", ""),
                "host_header_count": header_count,
            },
        )
        response = JSONResponse(
            status_code=HTTP_400_BAD_REQUEST,
            content=error_payload(INVALID_HOST_DETAIL, request_id),
            headers={REQUEST_ID_HEADER: request_id},
        )
        await response(scope, receive, send)
