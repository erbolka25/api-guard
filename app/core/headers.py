"""Security response headers, chosen for a JSON API rather than copied from a checklist.

Phase 4b, OWASP API8 / threat T8.4. Five headers go out, one comes off, and each one below is
argued from what *this* API serves. The roadmap's DoD asked for exactly that, because the usual
list is written for a web application that renders HTML with a session cookie - and this API
renders no HTML except `/docs` in development and authenticates with a bearer token. Three of the
headers people reach for first (`X-Frame-Options`, `X-XSS-Protection`, `Permissions-Policy`) are
therefore **not** sent, and the reasons are at the bottom of this docstring rather than left
implicit: a header sent for no reason is not free, it is a claim a reader will believe.

`X-Content-Type-Options: nosniff`
---------------------------------
Stops a browser from ignoring our `Content-Type` and guessing from the bytes. The relevance to a
JSON API is narrower than the usual telling, and it is real: a response this API sends can contain
caller-influenced text (a note's `content`, a workspace's name), and a browser that decided a
`application/json` body "looks like HTML" would parse that text as markup in **our** origin. The
header costs one line and removes the guessing. It also covers the `/docs` page, where a sniffed
stylesheet or script is the classic version of this bug.

`Referrer-Policy: no-referrer`
------------------------------
The honest case for this header is small, and it is not zero. A pure JSON endpoint is not
navigated to, so it sends no `Referer`; the header matters for the one HTML page this application
can serve, `/docs` in development, whose URL is a path on an internal host and whose links go to
a CDN and to `fastapi.tiangolo.com`. `no-referrer` rather than `strict-origin-when-cross-origin`
because there is nothing a third party needs to learn from a request that originated here, and
because the stricter value cannot be wrong later - a future endpoint that returned a URL with an
id in it would leak that id under the lenient value and not under this one.

`Content-Security-Policy: default-src 'none'; ...`
--------------------------------------------------
This is the header that does the most for a JSON API, and for a reason that is not the one CSP is
famous for. We are not defending a page against injected scripts; we are stating that **our
responses are not documents**. If a JSON body is ever rendered as a document - a `Content-Type`
set wrongly by a future route, a browser navigated straight at an endpoint, a proxy that rewrites
a header - then `default-src 'none'` means nothing in that body can load an image, open a socket,
run a script or pull a font. The attack it forecloses is "turn an API response into a page".

Four directives, and the last three are **not** redundant with `default-src`:

    default-src 'none'      the fetch directives all fall back to this one, so one word covers
                            script, style, image, font, connect, frame, object and worker
    frame-ancestors 'none'  does NOT fall back to default-src. This is the modern replacement for
                            `X-Frame-Options`, and it is the directive that matters for `/docs`:
                            a developer's docs page framed by a hostile site is a clickjacking
                            surface, and it is the only page here that could be framed usefully
    base-uri 'none'         does NOT fall back. Without it, injected markup in a document context
                            can repoint every relative URL on the page with one `<base>` tag
    form-action 'none'      does NOT fall back. Nothing here submits a form; saying so means an
                            injected form cannot post anywhere at all

**The `/docs` relaxation, and why it is development-only.** Swagger UI and ReDoc are HTML pages
that load their JavaScript and CSS from `cdn.jsdelivr.net`, their fonts from Google, their favicon
from `fastapi.tiangolo.com`, and run an **inline** `<script>` to boot themselves. Under
`default-src 'none'` those pages render blank. So the two documentation paths get a wider policy -
and that policy is wide: it permits a third-party CDN to supply executable code to our origin and
permits inline script. That is not a compromise this project would make for a production endpoint,
and it does not have to: `/docs` does not exist in production (the `docs_url`/`redoc_url` are
`None`, API8/T8.1), so the relaxation is **not installed at all** when `ENVIRONMENT=production`.
`relaxed_csp` is `None` there, and `headers_for` then has no branch to take. That is the property
worth stating plainly: the weaker policy is absent in production rather than unreachable in
production, and absent is the stronger of the two.

What the relaxation still keeps: `default-src 'none'`, so nothing beyond the named origins loads;
and `frame-ancestors`/`base-uri`/`form-action` at `'none'`, so the page cannot be framed, cannot
have its relative URLs repointed and cannot post anywhere. The cost is named rather than
discovered: this list is coupled to FastAPI's docs HTML, so a pin bump that moves Swagger UI to a
different CDN breaks `/docs` in development. The test
`test_the_docs_policy_names_every_origin_the_docs_html_loads_from` reads the generated HTML and
fails when that happens, which is the only way a coupling like this is survivable.

`Cache-Control: no-store`
-------------------------
**The shared-cache risk, which is the whole point of this header.** A response to an authenticated
request is somebody's private data, and a response from `POST /auth/login` or `POST /auth/refresh`
is a *credential* - the body literally contains an access token and a refresh token. Any cache
between us and the client may store a response it is not told not to: a corporate forward proxy, a
CDN, a reverse proxy in front of this app, the browser's own disk cache. Two concrete failures
follow, and they are different from each other:

- **Cross-user disclosure.** A shared cache that keyed a `GET /api/v1/users/me` response on the
  URL alone - no `Authorization` in the key, because caches key on the URL and on whatever `Vary`
  names - serves user A's profile to user B. This is not hypothetical; it is the standard shape of
  a cache-poisoning-adjacent bug, and the defence is to say "do not store this" rather than to
  hope every intermediary keys correctly.
- **Credentials at rest.** A refresh token written to a proxy's disk cache, or to a browser's,
  outlives the session that created it and is readable by anybody who later reads that disk. The
  token is valid for days (D5), so the window is not a moment.

`no-store`, not `no-cache`: `no-cache` permits storing and requires revalidation, which still
leaves the credential on a disk. `no-store` forbids storing it.

**Sent on every response, not only on the authenticated ones.** The task this implements asked for
authenticated responses plus the two token-issuing routes, and that set is strictly smaller than
"all" - so this is a deliberate widening, with the reasoning stated because a wider control is not
automatically a better one. Three arguments, pointing the same way:

- The alternative needs a *rule* for which responses are private, and the rule would have to be
  right about every future route. "Does the request carry an `Authorization` header?" is the
  obvious one and it is already wrong twice: `POST /auth/login` carries no such header and returns
  two tokens, and `POST /auth/register` carries none and returns an email address.
- There is no response here that anybody wants cached. `/api/v1/health` is the only candidate, and
  a cached liveness answer is worse than no answer - it is a stale "ok" from a process that may
  have died. The exemption list would be empty, and *an exemption mechanism with no user is attack
  surface* (decision D16, one phase earlier, about the body ceiling's would-be streaming opt-out).
- A header applied unconditionally is one a reviewer can verify by reading one line. A header
  applied by predicate is verified by trusting the predicate.

The cost, named: this API cannot be put behind a cache for performance without changing this
line. That is correct for every endpoint it has today.

`Strict-Transport-Security`, only when configured
-------------------------------------------------
Sent only when `HSTS_MAX_AGE_SECONDS` is greater than zero, which is **not** the default. Both
halves of that are deliberate; see `Settings.hsts_max_age_seconds` in `app/core/config.py` for the
full argument, which belongs next to the number. The short version, because it is the one header
here that can do damage:

- **Over plain HTTP the header does nothing.** RFC 6797 §7.2 requires a user agent to *ignore* an
  STS header received over a non-secure transport, so emitting it from a local `http://127.0.0.1`
  development server is not a weak control - it is no control, plus a line in a response that
  makes a reader believe otherwise.
- **Enabled wrongly it locks users out, and cannot be recalled.** The header's value is that the
  browser *remembers* it; a cached `max-age=31536000` means the browser refuses plain HTTP to that
  host for a year and turns a certificate error into a page with no "proceed anyway". There is no
  way to reach the browsers that already cached it. With `includeSubDomains`, every subdomain is
  included, so one host's expired certificate becomes an outage for all of them.

So the header is opt-in, and this project never generates the `preload` directive at all: joining
the preload list is a one-way door whose removal takes months and depends on browser vendors
shipping a new list.

The `Server` header, which this middleware can only half remove
---------------------------------------------------------------
`Server: uvicorn` is version-free but still names the stack, which is a line in an attacker's
reconnaissance for free (API8). It is deleted here if present - and **this is not where it comes
from.** Uvicorn adds it in its HTTP protocol layer, *below* ASGI, after the application has
returned, so no middleware can reach it. The real control is `--no-server-header` on the run
command, which is why the README's step 6 and this module's test both carry it. Deleting it here
covers the other producers - a different ASGI server, a response that set it by hand - and makes
the intent explicit in one place instead of living only in a command somebody may not copy.

Headers deliberately NOT sent
-----------------------------
- **`X-Frame-Options: DENY`** - superseded by `frame-ancestors 'none'` above, which every current
  browser honours and which `X-Frame-Options` cannot express (it has no origin list). Sending both
  is two declarations of one fact that are free to disagree, and on a JSON endpoint it is the
  cargo cult the roadmap's DoD named by name.
- **`X-XSS-Protection`** - controls an auditor that no current browser ships, and whose historical
  `1; mode=block` setting was itself an information-disclosure vector. A header that configures
  nothing is noise.
- **`Permissions-Policy`** - gates camera, geolocation and the like for a *document*. The only
  document here is `/docs` in development, which asks for none of them.
- **`Cross-Origin-Opener-Policy` / `Cross-Origin-Embedder-Policy`** - cross-origin isolation for
  documents that use `SharedArrayBuffer` and want to prevent window references. Same reason: there
  is no document in production to isolate.
"""

from __future__ import annotations

from dataclasses import dataclass

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: The strict policy, for every response that is not a documentation page. See the docstring for
#: why the last three directives are not redundant with the first.
STRICT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

#: The wider policy for `/docs` and `/redoc`, installed **only** outside production. Every origin
#: in it is one FastAPI's own documentation HTML loads from; `test_security_headers.py` reads that
#: HTML and fails if the set changes under a pin bump.
#:
#: `'unsafe-inline'` appears twice and is the uncomfortable part: both pages boot themselves from
#: an inline `<script>`, and ReDoc ships an inline `<style>`. A nonce would be the right answer and
#: is not available - the HTML is generated by the framework, not by us. This is the second reason
#: the relaxation is development-only.
DOCS_CSP = (
    "default-src 'none'; "
    "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com 'unsafe-inline'; "
    "img-src 'self' data: https://cdn.jsdelivr.net https://fastapi.tiangolo.com; "
    "font-src https://fonts.gstatic.com data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

#: The documentation paths the relaxed policy applies to. `/openapi.json` is deliberately absent:
#: it is a JSON document like every other response here and needs no relaxation to be read by the
#: page that fetches it (that fetch is governed by the *page's* `connect-src`, not by the JSON
#: response's own policy).
#:
#: `/docs/oauth2-redirect` is included because FastAPI mounts it alongside `/docs`; it is an HTML
#: page with an inline script, so under the strict policy it would be inert.
DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})

#: Sent on every response, documentation pages included. The CSP is added per path on top of this.
CONSTANT_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

#: Removed from every response if present. See the docstring: uvicorn's own copy is added below
#: the ASGI layer and `--no-server-header` is the control for that one.
STRIPPED_HEADERS: tuple[str, ...] = ("Server",)


@dataclass(frozen=True)
class SecurityHeaderPolicy:
    """What to send, resolved once at start-up rather than per request.

    Frozen and built in `create_app`, for the same reason the rate-limit policy and the token
    config are: a test can build an application with a different policy and prove the
    *configured* value is the one that goes out, instead of asserting against a constant it also
    wrote. Reading `Settings` per request would also mean the header depended on process-wide
    state that a test cannot vary.
    """

    #: The `Strict-Transport-Security` value, or None when HSTS is switched off (the default).
    hsts: str | None = None
    #: The relaxed documentation policy, or None in production - where `/docs` does not exist, so
    #: there is nothing to relax and the branch is absent rather than merely unreachable.
    relaxed_csp: str | None = None
    relaxed_csp_paths: frozenset[str] = DOCS_PATHS

    def headers_for(self, path: str) -> dict[str, str]:
        """The headers this response must carry. One function, two call sites.

        The second call site is `app/core/errors.py::unhandled_exception_handler`, and it exists
        because of something measured rather than assumed: **a 500 does not pass through user
        middleware.** Starlette builds the stack as `ServerErrorMiddleware` -> user middleware ->
        `ExceptionMiddleware` -> router, and a handler registered for `Exception` is installed on
        the *outermost* of those. So when a route raises, the exception propagates past this
        middleware - our `send` wrapper is never called - and the 500 is written by code outside
        it. Probed on 2026-12-08 with a marker header: present on 200 and on 404, absent on 500.

        Hence one function and two callers, rather than two lists of headers that are free to
        drift. `test_every_response_type_carries_the_headers` covers the 500 explicitly for the
        same reason.
        """
        headers = dict(CONSTANT_HEADERS)
        if self.relaxed_csp is not None and path in self.relaxed_csp_paths:
            headers["Content-Security-Policy"] = self.relaxed_csp
        else:
            headers["Content-Security-Policy"] = STRICT_CSP
        if self.hsts is not None:
            headers["Strict-Transport-Security"] = self.hsts
        return headers


def hsts_value(max_age_seconds: int, include_subdomains: bool) -> str | None:
    """The `Strict-Transport-Security` value, or None when it is switched off.

    A max age of 0 means "off" here and produces **no header**, which is not the same as sending
    `max-age=0`. `max-age=0` is a real instruction - it tells a browser to *forget* a policy it
    already has - and sending it on every response would be a deployment actively disabling HSTS
    for its own host. "We are not making a statement" and "we are telling you to forget" are
    different things, and the default must be the first.
    """
    if max_age_seconds <= 0:
        return None
    value = f"max-age={max_age_seconds}"
    if include_subdomains:
        value += "; includeSubDomains"
    return value


class SecurityHeadersMiddleware:
    """Add the policy's headers to every response. Pure ASGI: no body is read, nothing buffered.

    **Outermost of this application's own middleware**, which is a decision and not a default.
    Added last in `create_app`, so it wraps the request-id middleware, the host allow-list, CORS
    and the body ceiling - which means the headers are on the 400 from a rejected `Host`, the 413
    from an oversized body and the 204 of a CORS preflight, none of which are produced by a route
    and all of which are responses a browser or an attacker sees. Anywhere further in and the
    inventory test would have holes exactly where this phase's other controls answer.

    The one response it cannot reach is the 500, for the reason `headers_for` documents.
    """

    def __init__(self, app: ASGIApp, *, policy: SecurityHeaderPolicy) -> None:
        self.app = app
        self.policy = policy

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # Websocket and lifespan scopes carry no HTTP response headers. Passed through
            # untouched rather than guessed at, the same shape as the other two ASGI middlewares
            # in this project.
            await self.app(scope, receive, send)
            return

        values = self.policy.headers_for(scope.get("path", ""))

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in values.items():
                    # Assignment, not setdefault: a security header a response can override is a
                    # header whichever route gets written carelessly will override. No route sets
                    # any of these today, and this middleware is the one place that decides.
                    headers[name] = value
                for name in STRIPPED_HEADERS:
                    if name in headers:
                        del headers[name]
            await send(message)

        await self.app(scope, receive, send_with_security_headers)
