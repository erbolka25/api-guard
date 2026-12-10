"""Application settings, loaded from environment variables / .env.

Security design (ASVS 5.0 V13, OWASP API8):
- Secrets are typed as ``SecretStr`` so ``repr()``/logging prints ``**********``.
- In production the app refuses to start on an unsafe configuration (fail fast).
- Error messages name the problem, never the value.
"""

from __future__ import annotations

import re
from enum import StrEnum
from functools import lru_cache
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.headers import DOCS_CSP, SecurityHeaderPolicy, hsts_value
from app.core.host_check import ALLOW_ANY, VALID_HOST_ENTRY
from app.core.rate_limit import (
    DEFAULT_MAX_ENTRIES,
    RateLimitPolicy,
    Rule,
    is_ip_address,
)
from app.core.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    Argon2Params,
    TokenConfig,
    argon2_parameter_problems,
)

MIN_SECRET_KEY_LENGTH = 32
#: One day. The floor on a non-zero ``HSTS_MAX_AGE_SECONDS`` - see the validator for why a short
#: max age is refused rather than accepted as "some protection".
MIN_HSTS_MAX_AGE_SECONDS = 86_400

#: One DNS label, or an IPv4 octet: letters, digits and interior hyphens.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
#: A bare origin: ``scheme://host`` with an optional port, and nothing after it. Deliberately
#: narrow - no path, no trailing slash, no userinfo, no query, no ``null`` - because this is
#: matched against a browser's ``Origin`` header *literally*, and a browser never sends any of
#: those. Anything looser would accept a string that silently matches nothing. The IPv6
#: alternative is bracketed because that is how a URL carries one. See
#: ``_require_well_formed_cors_origins``.
_ORIGIN_PATTERN = re.compile(
    rf"https?://(?:{_LABEL}(?:\.{_LABEL})*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{{1,5}})?"
)
# Any value containing this marker is treated as an unfilled placeholder (see .env.example).
PLACEHOLDER_MARKER = "CHANGE_ME"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class InsecureConfigurationError(RuntimeError):
    """Raised when settings are unsafe for the selected environment.

    Deliberately NOT a ValueError: pydantic wraps ValueErrors from validators into a
    ValidationError whose text includes ``input_value=...``, which would print the very
    secret we are complaining about. A RuntimeError propagates as-is.
    """


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",  # .env also holds POSTGRES_* values meant for docker compose
        hide_input_in_errors=True,  # never echo raw values in validation errors
    )

    environment: Environment = Environment.DEVELOPMENT
    debug: bool = False
    log_level: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")

    # ---------------------------------------------------------------- database credentials
    # Two roles, two URLs, two passwords (decision D7). The split is in the CONFIGURATION, not
    # in a convention someone has to remember: `database_url` is the only credential the
    # application process ever holds, and nothing in `app/` reads the migration URLs - only
    # `alembic/env.py` does. If the application could reach the owner's credential, the
    # privilege split would be decoration, because a compromise of the web process would
    # recover it from the environment and reconnect with DDL rights.
    #
    # All four are SecretStr because each one contains a password.
    database_url: SecretStr  # the runtime role (apiguard_app)
    test_database_url: SecretStr | None = None  # the runtime role, test database
    # The schema owner (apiguard_owner). Optional in the model rather than required, because a
    # running application legitimately has no use for it and a deployment should be able to
    # leave it unset entirely - that is the strongest version of this control. `alembic/env.py`
    # refuses to run without it, which is where the requirement belongs.
    migration_database_url: SecretStr | None = None
    test_migration_database_url: SecretStr | None = None

    secret_key: SecretStr | None = None

    # ------------------------------------------------------------------ token policy
    # One block, because these five values are a single policy and are only meaningful
    # against each other. Scattering them through the settings is how a deployment ends up
    # with a 60-minute access token and a 30-day refresh token and nobody noticing that the
    # pair gives away most of what the short access lifetime was for.
    #
    # The trade-off the pair exists to resolve: a self-contained access token cannot be
    # un-issued, so its lifetime IS the blast radius of a leak (from a browser's storage, a
    # proxy log, a shared curl command). Short is safer. But short alone means re-entering a
    # password every few minutes, and "just make it 24h, the users complain" is the single
    # most common way this control is removed in practice. A refresh token moves the long
    # lifetime onto a credential that CAN be revoked, is used once and rotated, and is
    # checked against the database on every use - so the long-lived half is the half we can
    # actually take back.
    #
    # Each bound is a deliberate refusal, not a pydantic reflex:
    #   - access ceiling 60 min: above that the refresh mechanism is pointless, because the
    #     access token outlives the window in which revoking anything would matter.
    #   - refresh floor 1 day: below that the pair is worse than useless - users re-login
    #     constantly AND there is a second credential to steal.
    #   - refresh ceiling 30 days: a stolen refresh token that is never used is undetectable
    #     by reuse detection (nothing is reused), so the expiry is the ONLY thing that
    #     eventually closes that door. 30 days is the longest we are willing to leave it open.
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    # How recently the PASSWORD must have been verified before a caller may read their own
    # security events (step-up / re-authentication freshness, RFC 9470). It belongs in this
    # block because it is only meaningful next to the two lifetimes above: it is measured from
    # the login that created the session, NOT from the age of the token presented, so a client
    # that refreshes every 14 minutes for a week never becomes fresh again.
    #
    # Why 10 minutes by default. Long enough that a user who logs in, reads their profile and
    # then opens their security history is not challenged twice in one sitting; short enough
    # that it is an awkward window for somebody holding a stolen token to be sitting in. The
    # value is a usability/exposure dial and nothing in the code depends on its exact size.
    #
    # The bounds are refusals, not pydantic reflex:
    #   - floor 1 minute: 0 would make the endpoint permanently unreachable - an outage dressed
    #     as a control, the same mistake as a rate limit of 0 - and anything under a minute
    #     would expire while the page is being read, which is how a step-up gate gets removed
    #     by whoever is on call.
    #   - ceiling 60 minutes: above an hour the gate stops bounding anything. The point is that
    #     the attacker must act inside a short window after a REAL password login; stretch the
    #     window far enough and "fresh" converges on "authenticated at all", which is the state
    #     this setting exists to be different from. 60 also matches the access token's own
    #     ceiling, so the gate can never be looser than the credential it gates.
    security_events_max_auth_age_minutes: int = Field(default=10, ge=1, le=60)
    # Who signs the access token and who may accept it. These are not secrets - they travel in
    # every token in plaintext - but they must be CHECKED, which is what makes a token minted
    # by a staging deployment or a sibling service sharing the key unusable here. Defaults are
    # deliberately distinct strings: if issuer and audience were equal by default, a test that
    # mixed them up would still pass.
    #
    # Note they apply to the ACCESS token only. Refresh tokens are opaque random strings with
    # no claims at all (decision D5), so there is nothing in one to sign, and nothing to leak.
    jwt_issuer: str = Field(default="api-guard", min_length=1, max_length=255)
    jwt_audience: str = Field(default="api-guard-api", min_length=1, max_length=255)

    # ------------------------------------------------------------ CORS (Phase 4b, OWASP API8)
    #
    # **EMPTY BY DEFAULT, and empty means the middleware is not installed at all.** For an API with
    # no browser client the correct policy is no CORS headers whatsoever: a browser then refuses
    # every cross-origin read by default, which is the behaviour we want and costs us nothing to
    # get. CORS is not a control we add; it is a control we *relax*, per origin, on purpose.
    #
    # What it is relaxing, since "CORS" is the most misunderstood name in web security: the
    # same-origin policy stops a page on `evil.test` from READING a response from this API. It
    # does not stop the page from SENDING the request - a cross-origin `POST` is dispatched and
    # arrives here whatever the CORS configuration says. So an allow-list is about who may read
    # answers, and the thing that stops a hostile page from *acting* is that it has no credential
    # to attach (see `allow_credentials` below, which is where that stops being true).
    #
    # `"*"` is refused in production (T8.3) and permitted in development, which is the same shape
    # as the `SECRET_KEY` placeholder rule: a developer poking at the API from a file:// page or a
    # local front-end dev server genuinely needs it, and nothing it exposes locally is real. The
    # production refusal is not about the wildcard being bad on its own - with
    # `allow_credentials=False` a wildcard is survivable - it is that `"*"` plus a later change to
    # credentials is the single worst CORS configuration there is, and the day somebody makes that
    # change they will not be re-reading this file.
    cors_origins: list[str] = Field(default_factory=list)

    # ------------------------------------------------- the Host allow-list (Phase 4b, API8)
    #
    # Which values of the `Host` header this deployment serves. `app/core/host_check.py` carries
    # the threat analysis - cache poisoning, routing confusion, and `Host` being the one request
    # field that names *us* rather than the caller - and the honest statement that this is not
    # closing a hole the API has today but making sure a future feature cannot open one.
    #
    # DEFAULT `["*"]`, which switches the check off, and that needs defending because every other
    # default in this file is the safe one:
    #
    #   - The correct allow-list is a fact about a *deployment's* DNS, and the code cannot know
    #     it. Any non-wildcard default would be wrong: `127.0.0.1` breaks `localhost`,
    #     `localhost` breaks a container reached by service name, and either breaks the test
    #     suite, whose client sends `Host: testserver`.
    #   - A default that broke local development is a control a developer deletes rather than
    #     configures, and a deleted control is worth less than one that is off by default and
    #     refused in production.
    #
    # So the strength of this setting is entirely in the production refusal below: `"*"` and an
    # empty list are both refused at start-up, so a production deployment cannot have the check
    # off and cannot have it configured to refuse everything.
    #
    # Wildcard *patterns* (`*.example.com`) are refused everywhere, not just in production, and
    # that is a narrowing on purpose - Starlette's own middleware supports them. A wildcard in a
    # host allow-list means a subdomain nobody remembers creating, including a dangling DNS record
    # pointing at a provider somebody else can claim, is a valid `Host` for this API.
    allowed_hosts: list[str] = Field(default_factory=lambda: [ALLOW_ANY])

    # ------------------------------------------------------------ HSTS (Phase 4b, OWASP API8)
    #
    # The ONE security header in this project that is configurable, and the one that can do
    # damage. Every other header `app/core/headers.py` sends is a constant, because every other
    # header is a statement about *our* responses. `Strict-Transport-Security` is a statement
    # about the *transport* of the deployment, which the code cannot know, and an instruction the
    # browser then **remembers** - so it is the one that has to be a deployment decision.
    #
    # OFF BY DEFAULT (0), and that is not a weak default - it is the only honest one:
    #
    #   - **Over plain HTTP the header is required to be ignored.** RFC 6797 §7.2: a user agent
    #     MUST ignore an STS header field received over a non-secure transport. A local
    #     `http://127.0.0.1` dev server that sent it would be sending a line that does nothing, to
    #     a reader who would conclude the control is on. Worse than absent.
    #   - **The code cannot tell whether it is being served over TLS.** Behind a terminating proxy
    #     the application sees plain HTTP and the client sees HTTPS; directly, it may be either.
    #     `X-Forwarded-Proto` is a header, which is to say a claim by whoever sent it - the same
    #     reason `TRUSTED_PROXIES` is empty by default and `X-Forwarded-For` is ignored without an
    #     allow-list. So "send it when the request is secure" would be a control keyed on
    #     attacker-controlled input. An operator who knows the deployment is HTTPS sets the number.
    #
    # WHY ENABLING IT WRONGLY LOCKS USERS OUT, which is the asymmetry that makes opt-in correct.
    # The header's entire value is persistence: once a browser has cached `max-age=31536000` for a
    # host, it rewrites every `http://` request to that host locally and refuses to let the user
    # click past a certificate error - there is no "proceed anyway" for an HSTS host. That is
    # exactly what you want when the certificate is valid, and an outage you cannot recall when it
    # is not: an expired certificate, a certificate for the wrong name, a host moved back to plain
    # HTTP for an internal tool. **The browsers that cached it are unreachable.** You cannot push a
    # retraction; you can only wait out the max age, which is why the ceiling here is two years and
    # the floor is not zero-point-something.
    #
    # The bounds are refusals, not pydantic reflex:
    #   - 0 means OFF and sends no header (see `hsts_value` - `max-age=0` is a different
    #     instruction, it tells a browser to FORGET a policy, and sending that by default would be
    #     a deployment disabling HSTS for its own host).
    #   - the floor below (enforced by a validator, because "0 or >= 86400" is not expressible as a
    #     Field bound) is one day. A `max-age=300` is a control that expires between visits: the
    #     protection is only ever as long as the memory, so a short value buys the appearance of
    #     HSTS and none of the mechanism, while carrying the full lock-out risk for five minutes.
    #   - 63 072 000 is two years, the longest anyone sensibly sets. Above that the number stops
    #     being a policy and becomes a commitment nobody at that organisation will still work there
    #     to honour.
    #
    # There is deliberately **no `preload` setting.** The `preload` directive asks browser vendors
    # to ship this host in a list compiled into the browser, which means the protection applies
    # before the first visit - and removal takes months and is not in the deployment's control. A
    # one-way door is not a configuration value, and a project that cannot yet rotate a credential
    # (D11) should not be opening one.
    hsts_max_age_seconds: int = Field(default=0, ge=0, le=63_072_000)
    # OPT-IN, and separately from the max age on purpose. `includeSubDomains` is the clause that
    # turns one host's expired certificate into an outage for every subdomain, including ones
    # created after the header was set and ones nobody remembers. It is the right setting for a
    # deployment that owns every name under its domain and serves all of them over TLS; it is a
    # trap for one that has a `status.` page on a different provider. So enabling HSTS and widening
    # it to subdomains are two decisions, not one.
    hsts_include_subdomains: bool = False

    # ------------------------------------------------------- resource consumption (Phase 4a)
    #
    # Three numbers, one subject: what a single request, and the set of requests in flight at
    # one instant, may cost this process. The rate-limit block above bounds requests *per key
    # per window*; none of it bounds the cost of one request, and none of it can see ten
    # permitted requests arriving in the same millisecond from ten different addresses.
    #
    # --- the global request-body ceiling (closes the T4.2 gap 3b named) -------------------
    #
    # Derived from the largest legitimate body, which is a note create or update. The
    # arithmetic, which is the point of writing a number down rather than feeling one:
    #
    #   content   NOTE_CONTENT_MAX_LENGTH is 20 000 *characters*. The schema counts characters
    #             and so does the column's CHECK (`char_length`, not `octet_length`), so the
    #             byte cost depends on the encoding:
    #               ASCII                     20 000 x 1 =  20 000 bytes
    #               worst-case raw UTF-8      20 000 x 4 =  80 000 bytes
    #               every character \uXXXX-escaped by the client (JSON permits it)
    #                                         20 000 x 6 = 120 000 bytes
    #   title     200 characters x 4 bytes                =     800 bytes
    #   the rest  keys, braces, quotes, `visibility`, a `workspace_id` UUID
    #                                                     <     200 bytes
    #                                                       -------------
    #   ceiling needed                                        121 000 bytes
    #
    # 128 KiB = 131 072 bytes covers all three cases with ~10 KB spare. What it deliberately
    # does NOT cover: a client that escapes 20 000 *astral* characters as surrogate pairs
    # (`\uD83D\uDE00`, 12 bytes per character, 240 000 bytes). That body gets a 413, and the
    # trade is named rather than discovered - no real client JSON-escapes its entire payload,
    # and sizing the ceiling for the pathological case would double it for every endpoint to
    # accommodate nobody.
    #
    # Why a ceiling at all when every field is already bounded: the field bounds are enforced
    # by pydantic, which runs *after* the body has been read and parsed. A 50 MB body aimed at
    # `POST /notes` is received in full and handed to a JSON parser before any `max_length`
    # applies, so the per-field limits bound what is *stored* and bound nothing about what is
    # *spent*. This number is the one that bounds the spending.
    max_request_body_bytes: int = Field(default=131_072, ge=1_024, le=10_485_760)

    # --- the concurrent-hashing cap (closes the 2c-2 gap "nothing bounds in-flight hashes") -
    #
    # Memory arithmetic, from ARGON2_MEMORY_KIB and nothing else:
    #
    #   8 concurrent hashes x 19 456 KiB = 155 648 KiB = 152 MiB resident, worst case
    #
    # That is the budget. 8 rather than 50 for two reasons that point the same way. Memory: at
    # 50 the bill is 950 MiB, which is more than a modest container has, and the failure mode
    # of exceeding it is the OOM killer rather than a slow response - an availability loss that
    # takes the whole process, not one request. CPU: `ARGON2_PARALLELISM` is 1, so each
    # in-flight hash is one busy thread for ~24 ms; past the core count the hashes do not get
    # faster, they just all get slower together, so a cap above the core count buys latency
    # for everybody and throughput for nobody.
    #
    # Re-derive this number whenever ARGON2_MEMORY_KIB changes. The product is the thing that
    # matters, and raising the memory cost without lowering this cap is how a parameter that is
    # "stronger" becomes a denial-of-service lever against yourself (the warning that has been
    # in the Argon2 block below since 2a, now with something enforcing it).
    max_concurrent_password_hashes: int = Field(default=8, ge=1, le=256)

    # How long a request waits for a slot before it is refused with 503. Not zero, and not
    # long:
    #   - zero would refuse on the first instant of contention, so a burst of nine simultaneous
    #     logins would 503 one of them even though the queue drains in 24 ms. A control that
    #     fires on normal traffic is a control somebody turns off.
    #   - long is worse than refusing. A request waiting 10 s holds a connection, a worker
    #     thread and a database session for 10 s, so a long wait converts a bounded CPU problem
    #     into an unbounded connection problem - the queue becomes the attack. **There is never
    #     an unbounded queue:** this timeout is one bound and the ASGI threadpool is the other,
    #     since a request can only be waiting if it is already occupying one of its threads.
    # 250 ms is ~10 verify-times, so a transient burst clears and a saturated server answers
    # quickly instead of holding everything open.
    password_hash_wait_timeout_ms: int = Field(default=250, ge=0, le=5_000)

    # --- database timeouts (statement and lock) -------------------------------------------
    #
    # Applied as PostgreSQL connect options on the application's engine, so they are versioned
    # with the code and visible in the diff. See `build_engine` for why not `ALTER ROLE`.
    #
    # 5 s for a statement: every query in this API is a primary-key lookup, an indexed keyset
    # page of at most 50 rows, or a single-row write. The slowest legitimate one is far under
    # 100 ms, so 5 s is ~50x headroom - enough that a cold cache or a checkpoint cannot produce
    # a spurious 503, and still a bound rather than "forever".
    #
    # 2 s for a lock wait, and it MUST stay below the statement timeout. 3c-1's
    # `SELECT ... FOR UPDATE` on the owner memberships makes the second of two racing requests
    # *wait*, which is the mechanism and is correct - but a waiter with no ceiling waits for as
    # long as the holder is stuck, holding a connection and a worker thread while it does. If
    # the two values were the other way round a blocked lock wait would surface as a statement
    # timeout, and the two conditions would be indistinguishable in the log precisely when the
    # difference matters.
    statement_timeout_ms: int = Field(default=5_000, ge=100, le=120_000)
    lock_timeout_ms: int = Field(default=2_000, ge=50, le=120_000)

    # ------------------------------------------------------------ rate-limit policy (2c-2)
    # One block, for the same reason the token lifetimes are one block: these numbers only
    # mean anything against each other. A per-email limit of 5 is meaningless without knowing
    # the per-IP limit is 10 - and if the per-IP limit is generous enough that only the
    # per-email rule ever fires, then every attack looks like an attack on ONE account and a
    # spray across a thousand accounts, one attempt each, passes unremarked.
    #
    # What the limits defend and what they cost, per endpoint:
    #
    #   login per IP (10 / 5 min)   - the spraying and stuffing bound, and the only one that
    #     sees "many accounts, one attempt each". Counts EVERY attempt, success included,
    #     because a successful login is also what an attacker is trying to achieve. Generous
    #     enough for a household behind one NAT address to mistype a few passwords.
    #   login per email (5 / 15 min) - the per-account guessing bound (T2.5), and the only
    #     rule that still works when attempts arrive from a thousand different addresses.
    #     Counts FAILURES only, so a user logging in normally never throttles themselves. Its
    #     cost is accepted risk R5: someone who knows an address can slow that user's logins.
    #     15 minutes rather than an hour is the concession to R5.
    #   register per IP (5 / hour) - bounds accepted risk R1 (the 409 still says whether an
    #     address exists; now it can be asked 5 times an hour instead of endlessly) and T6.1,
    #     mass automated signup. The tightest of the four, because legitimate registration is
    #     rare per address: nobody signs up six times an hour.
    #   refresh per IP (30 / min) - deliberately LOOSE, and not aimed at guessing: a refresh
    #     token is a 256-bit random value, so guessing one is not something a limit needs to
    #     prevent. It bounds an unauthenticated endpoint that performs a database WRITE on
    #     every call (T4.3). Loose because refresh is legitimate recurring traffic from every
    #     live client and many clients share one NAT address - a tight limit here would log
    #     out an office, which is a self-inflicted outage sold as security.
    #
    # Every bound below is a sanity limit rather than a reflex: a limit of 0 is an outage
    # dressed as a control (it refuses the first request too), and a window of 0 divides the
    # timeline into instants and permits everything. Rule() refuses both as well, so the
    # mistake cannot survive reaching the limiter either.
    rate_limit_enabled: bool = True
    # The cap on tracked keys. The keys come from attacker-controlled input (a source address,
    # an email in a request body), so an uncapped table is a memory-exhaustion bug inside the
    # control that exists to prevent resource exhaustion. See InMemoryRateLimiter.
    rate_limit_max_entries: int = Field(default=DEFAULT_MAX_ENTRIES, ge=100, le=1_000_000)

    # Addresses whose X-Forwarded-For header is believed. EMPTY BY DEFAULT, which means the
    # header is ignored entirely - see app/api/rate_limit.py for why an allow-list is the only
    # safe way to read it, and why trusting it unconditionally turns every per-IP limit into
    # no limit at all.
    trusted_proxies: list[str] = Field(default_factory=list)

    login_rate_limit_per_ip: int = Field(default=10, ge=1, le=10_000)
    login_rate_limit_per_ip_window_seconds: int = Field(default=300, ge=1, le=86_400)
    login_rate_limit_per_email: int = Field(default=5, ge=1, le=10_000)
    login_rate_limit_per_email_window_seconds: int = Field(default=900, ge=1, le=86_400)
    register_rate_limit_per_ip: int = Field(default=5, ge=1, le=10_000)
    register_rate_limit_per_ip_window_seconds: int = Field(default=3_600, ge=1, le=86_400)
    refresh_rate_limit_per_ip: int = Field(default=30, ge=1, le=10_000)
    refresh_rate_limit_per_ip_window_seconds: int = Field(default=60, ge=1, le=86_400)
    # Per AUTHENTICATED CALLER, not per IP - the only rule in this policy keyed on something the
    # caller cannot change for free (see `user_key`). It bounds accepted risk R9: adding a member
    # by email tells an owner or admin whether that address is registered, so this number is
    # literally "how many address-existence checks one account may make per hour".
    #
    # 20/hour is chosen against the human activity, not against the attacker: setting up a team
    # is a handful of invitations in a sitting, and 20 leaves room for a busy day and for
    # mistyped addresses without being a budget anybody would enumerate with. A limit tuned to
    # the attacker instead would have to be about 2, which would break the legitimate case on
    # the first typo - and a control users route around is not a control.
    member_add_rate_limit_per_user: int = Field(default=20, ge=1, le=10_000)
    member_add_rate_limit_per_user_window_seconds: int = Field(default=3_600, ge=1, le=86_400)

    # Note writes (create + update + delete), per authenticated caller, Phase 3b.
    #
    # 120/hour is chosen against the human activity, like the number above, but the activity is a
    # different shape: inviting colleagues is occasional, while writing and editing notes is what
    # this product IS. Somebody drafting through a morning, saving as they go, can easily make
    # several dozen writes in an hour - so a limit tuned to the attacker (single digits) would
    # break the primary use case, and a control users route around is not a control.
    #
    # What 120 actually bounds is the cost: 120 writes x 20 000 characters is ~2.4 MB per account
    # per hour, which is the number to re-derive if `NOTE_CONTENT_MAX_LENGTH` changes. It is not
    # a defence against a determined attacker with many accounts - that is what registration's
    # per-IP limit is for, and what Phase 4a's concurrency cap is for. It is a bound on what ONE
    # authenticated account can cost, which is the dimension that cannot be changed for free.
    note_write_rate_limit_per_user: int = Field(default=120, ge=1, le=10_000)
    note_write_rate_limit_per_user_window_seconds: int = Field(default=3_600, ge=1, le=86_400)

    # The admin audit read, per platform administrator, Phase 3c-2. The only limit in this file
    # on a GET, and the two numbers are chosen against different things from the two above.
    #
    # 60/hour with a page cap of 50 is a ceiling of 3 000 audit rows an hour per administrator.
    # That is deliberately enough for the legitimate job - working through an incident, following
    # one tenant's timeline, paging back through a morning - and deliberately not enough to
    # export the trail of a busy deployment without it taking visible hours and leaving 60
    # `admin_audit_read` rows per hour behind, which is itself the signal somebody should see.
    #
    # It also bounds the write the read performs. Every successful call appends an
    # `admin_audit_read` row to an append-only table, so this number is simultaneously "how many
    # audit rows one administrator may read per hour" and "how many they may *write*". Without
    # it, the endpoint whose purpose is accountability would be the cheapest way to inflate the
    # table nobody can clean up (accepted risk R6).
    admin_audit_read_rate_limit_per_user: int = Field(default=60, ge=1, le=10_000)
    admin_audit_read_rate_limit_per_user_window_seconds: int = Field(
        default=3_600, ge=1, le=86_400
    )

    # --- Argon2id cost parameters -------------------------------------------------------
    # Tunable per deployment, because the right value is a property of the *machine* and not
    # of the code: the ceiling is (RAM available to the app) / (concurrent logins being
    # hashed), since each in-flight hash really does allocate ARGON2_MEMORY_KIB. A 19 MiB
    # cost with 50 simultaneous logins is ~1 GiB of resident memory, so the parameter that is
    # "stronger" on paper is also a denial-of-service lever against yourself (T4.2/T4.3) -
    # which is why this is a deployment decision and not a constant someone raises on a hunch.
    # Tune by measuring verify time on the target hardware: OWASP's guidance is to pick the
    # highest cost that keeps login latency acceptable (a few hundred ms at most), then
    # re-measure when the hardware changes.
    #
    # Raising them later is safe and needs no password reset: every stored PHC string carries
    # the parameters it was created with, so old hashes keep verifying and each user's hash is
    # re-made with the current parameters on their next successful login (needs_rehash()).
    # LOWERING them weakens every credential re-hashed afterwards and silently leaves the old,
    # stronger hashes alone - so the floor below refuses a start rather than letting that
    # happen quietly. The upper bounds are sanity limits: a typo of 1946 would be 2 MiB, which
    # the floor catches, but a typo of 194560000 would try to allocate 185 GiB per login.
    argon2_time_cost: int = Field(default=ARGON2_TIME_COST, ge=1, le=20)
    argon2_memory_kib: int = Field(default=ARGON2_MEMORY_COST_KIB, ge=8, le=4_194_304)
    argon2_parallelism: int = Field(default=ARGON2_PARALLELISM, ge=1, le=16)

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION

    @property
    def token_config(self) -> TokenConfig:
        """Signing material and claim policy for access tokens.

        Raises if ``SECRET_KEY`` is unset, but that is unreachable in practice: the validator
        below refuses to build Settings at all without one. The check stays because a property
        that silently signed tokens with ``""`` would be the worst possible failure - every
        token forgeable by anyone who guessed the key is empty - and "unreachable" is a claim
        about today's code, not about next month's.
        """
        if self.secret_key is None:
            raise InsecureConfigurationError("SECRET_KEY is required to sign access tokens.")
        return TokenConfig(
            secret_key=self.secret_key,
            issuer=self.jwt_issuer,
            audience=self.jwt_audience,
            access_token_expire_minutes=self.access_token_expire_minutes,
            refresh_token_expire_days=self.refresh_token_expire_days,
        )

    @property
    def rate_limit_policy(self) -> RateLimitPolicy:
        return RateLimitPolicy(
            enabled=self.rate_limit_enabled,
            max_entries=self.rate_limit_max_entries,
            login_ip=Rule(
                limit=self.login_rate_limit_per_ip,
                window_seconds=self.login_rate_limit_per_ip_window_seconds,
            ),
            login_email=Rule(
                limit=self.login_rate_limit_per_email,
                window_seconds=self.login_rate_limit_per_email_window_seconds,
            ),
            register_ip=Rule(
                limit=self.register_rate_limit_per_ip,
                window_seconds=self.register_rate_limit_per_ip_window_seconds,
            ),
            refresh_ip=Rule(
                limit=self.refresh_rate_limit_per_ip,
                window_seconds=self.refresh_rate_limit_per_ip_window_seconds,
            ),
            member_add_user=Rule(
                limit=self.member_add_rate_limit_per_user,
                window_seconds=self.member_add_rate_limit_per_user_window_seconds,
            ),
            note_write_user=Rule(
                limit=self.note_write_rate_limit_per_user,
                window_seconds=self.note_write_rate_limit_per_user_window_seconds,
            ),
            admin_audit_read_user=Rule(
                limit=self.admin_audit_read_rate_limit_per_user,
                window_seconds=self.admin_audit_read_rate_limit_per_user_window_seconds,
            ),
        )

    @property
    def security_header_policy(self) -> SecurityHeaderPolicy:
        """The headers every response carries (Phase 4b).

        Built here, from settings, and handed to `create_app` - which is what lets a test build an
        application with HSTS configured and assert the header that really goes out, rather than
        asserting a string it also wrote.

        ``relaxed_csp`` is ``None`` in production, and that is the control rather than a detail:
        `/docs` and `/redoc` do not exist there (API8/T8.1), so the wide policy those pages need is
        **not installed** instead of being installed and unreachable. See `app/core/headers.py`.
        """
        return SecurityHeaderPolicy(
            hsts=hsts_value(self.hsts_max_age_seconds, self.hsts_include_subdomains),
            relaxed_csp=None if self.is_production else DOCS_CSP,
        )

    @property
    def trusted_proxy_set(self) -> frozenset[str]:
        """``TRUSTED_PROXIES`` as a set, for an O(1) membership test per request."""
        return frozenset(proxy.strip() for proxy in self.trusted_proxies if proxy.strip())

    @property
    def argon2_params(self) -> Argon2Params:
        return Argon2Params(
            time_cost=self.argon2_time_cost,
            memory_cost_kib=self.argon2_memory_kib,
            parallelism=self.argon2_parallelism,
        )

    @model_validator(mode="after")
    def _require_a_secret_key(self) -> Self:
        """``SECRET_KEY`` must exist in **every** environment, as of Phase 2b.

        It was optional through Phase 1 because nothing used it yet. Now it signs access
        tokens, so a process without one cannot authenticate anybody - and the alternative to
        failing here is failing at the first login, as a 500, in whatever environment nobody
        tested. The *quality* checks (placeholder, minimum length) stay production-only on
        purpose: ``.env.example`` ships ``CHANGE_ME``, and a developer who copies it must still
        be able to boot. The trade-off is explicit - locally a weak key is allowed because the
        only thing it protects is a local database with fake users; in production it is not.
        """
        if self.secret_key is None or not self.secret_key.get_secret_value():
            raise InsecureConfigurationError(
                "Refusing to start: SECRET_KEY is missing (it signs access tokens)."
            )
        return self

    @model_validator(mode="after")
    def _refuse_weak_password_hashing(self) -> Self:
        """Refuse to start below the OWASP/ASVS Argon2id floor, in EVERY environment.

        Not production-only, unlike the checks below. The reason is that the other unsafe
        settings (a placeholder SECRET_KEY, DEBUG, CORS "*") are things a developer genuinely
        needs locally, so gating them on the environment is a convenience with no cost. A weak
        hashing parameter is different: it buys a developer nothing except faster tests, and
        letting it pass locally is how it reaches a deployment - the value is read from the
        environment, and the environment is exactly what differs between a laptop and a server.
        The honest consequence is that tests which want cheap hashing must say so explicitly
        through the code, not by quietly setting a weak value in .env.
        """
        problems = argon2_parameter_problems(self.argon2_params)
        if problems:
            raise InsecureConfigurationError(
                "Refusing to start with weak password hashing: " + "; ".join(problems) + "."
            )
        return self

    @model_validator(mode="after")
    def _require_well_formed_allowed_hosts(self) -> Self:
        """Every ``ALLOWED_HOSTS`` entry must be a bare host. In every environment.

        A host with a scheme (``https://api.example.com``), a path, or a wildcard pattern can
        never match a ``Host`` header, because a ``Host`` header carries none of those. The
        failure is the same shape as a malformed ``CORS_ORIGINS`` entry and worse in its effect:
        there, a silently-unmatched origin means a browser client is refused; here it means
        **every request to this deployment is refused**, because the allow-list the operator
        thinks names their host names nothing. An outage, from one string.

        Wildcards are refused rather than supported - see the field's comment and
        `app/core/host_check.py` - so `*.example.com` fails here by name instead of being quietly
        treated as a literal that matches nothing.

        The entry is not echoed, for the reason the trusted-proxy validator gives: the rule in
        this file is that an error message names the problem and never the value.
        """
        entries = [entry.strip() for entry in self.allowed_hosts if entry.strip()]
        bad = [
            entry
            for entry in entries
            if entry != ALLOW_ANY and not VALID_HOST_ENTRY.fullmatch(entry.lower())
        ]
        if bad:
            raise InsecureConfigurationError(
                f"Refusing to start: {len(bad)} ALLOWED_HOSTS "
                f"{'entry is' if len(bad) == 1 else 'entries are'} not a bare host. An entry is a "
                "hostname with an optional port, or an IPv6 literal in brackets - no scheme, no "
                "path, and no wildcard pattern. An entry a Host header can never equal refuses "
                "every request to this deployment."
            )
        return self

    @model_validator(mode="after")
    def _require_well_formed_cors_origins(self) -> Self:
        """Every ``CORS_ORIGINS`` entry must be a real origin. In every environment.

        An origin is ``scheme://host`` with an optional port and **nothing else** - no path, no
        trailing slash, no query. That is not pedantry about a URL grammar; it is what the
        comparison does. Starlette's ``CORSMiddleware`` matches the browser's ``Origin`` header
        against these strings **literally**, and a browser never sends a trailing slash. So
        ``https://app.example.com/`` matches nothing, ever.

        This is refused rather than tolerated for the same reason a malformed ``TRUSTED_PROXIES``
        entry is: it **fails safe, and that is exactly what makes it dangerous.** No origin
        matches, so no CORS headers go out, so the browser refuses the response - and the operator
        who added the entry believes the front-end is allow-listed. They will debug the front-end.
        Nothing would have told them the string was the problem.

        ``null`` is refused by the same rule, and worth naming because it is the one an attacker
        would like present: a sandboxed iframe and a ``file://`` page both send ``Origin: null``,
        so allow-listing it allows *any* of them.

        The value is not echoed. A misconfigured origin is not a secret, but the rule in this file
        is that an error message names the problem and never the value, and making an exception
        "just for the harmless ones" is how the habit is lost.
        """
        bad = [
            origin
            for origin in (raw.strip() for raw in self.cors_origins)
            if origin and origin != "*" and not _ORIGIN_PATTERN.fullmatch(origin)
        ]
        if bad:
            raise InsecureConfigurationError(
                f"Refusing to start: {len(bad)} CORS_ORIGINS "
                f"{'entry is' if len(bad) == 1 else 'entries are'} not a bare origin. An origin "
                "is scheme://host[:port] with no path and no trailing slash - a browser's Origin "
                "header never carries one, so an entry that does matches nothing and silently "
                "disables CORS for that client."
            )
        return self

    @model_validator(mode="after")
    def _refuse_a_token_hsts_max_age(self) -> Self:
        """``HSTS_MAX_AGE_SECONDS`` is either 0 (off) or at least a day. In every environment.

        Not expressible as a ``Field`` bound, because the permitted set is ``{0} u [86400, 2y]``
        and a ``ge=`` would either forbid "off" or permit five minutes.

        Why a short value is refused rather than tolerated. HSTS is **remembered** protection:
        its strength is exactly how long the browser keeps it, so `max-age=300` protects a user
        for five minutes after a visit and not at all on the next one - while carrying the whole
        lock-out risk during that window, because a certificate error inside it still has no
        "proceed anyway". The operator who typed 300 believes HTTPS is now enforced. It is not,
        and nothing would have told them.

        Refused everywhere rather than only in production, on the same reasoning as the Argon2
        floor (D3): a value this is read from the environment, and the environment is what differs
        between a laptop and a server. Allowing it locally is how it reaches a deployment. The
        honest consequence is that a developer who wants to *see* the header must set a real value;
        the test suite sets one explicitly, which is also how it proves the value is configurable.
        """
        if 0 < self.hsts_max_age_seconds < MIN_HSTS_MAX_AGE_SECONDS:
            raise InsecureConfigurationError(
                "Refusing to start: HSTS_MAX_AGE_SECONDS must be 0 (no header) or at least "
                f"{MIN_HSTS_MAX_AGE_SECONDS} seconds. A short max-age is protection the browser "
                "forgets between visits, with the full lock-out risk and none of the mechanism."
            )
        return self

    @model_validator(mode="after")
    def _require_valid_trusted_proxies(self) -> Self:
        """Every ``TRUSTED_PROXIES`` entry must parse as an IP address, in every environment.

        A typo here fails *safe* in the narrow sense - an address matching no peer means
        ``X-Forwarded-For`` is never believed - and that is exactly why it has to be refused
        rather than tolerated. The operator who added the entry believes the header is
        honoured. It is not, so every request behind that proxy is attributed to the proxy's
        own address: one bucket for the entire internet. The per-IP limits then throttle all
        legitimate users together, and the deployment has a self-inflicted outage whose cause
        is a silently ignored string in a config file.

        Refusing to start turns that into a startup error with the problem named. The entry is
        not echoed - a misconfigured proxy address is not a secret, but the rule in this file
        is that error messages name the problem and never the value, and making an exception
        "just for the harmless ones" is how the habit is lost.
        """
        bad = [proxy for proxy in self.trusted_proxy_set if not is_ip_address(proxy)]
        if bad:
            raise InsecureConfigurationError(
                f"Refusing to start: {len(bad)} TRUSTED_PROXIES "
                f"{'entry is' if len(bad) == 1 else 'entries are'} not a valid IP address."
            )
        return self

    @model_validator(mode="after")
    def _refuse_unsafe_production_config(self) -> Self:
        if not self.is_production:
            return self

        problems: list[str] = []
        secret = self.secret_key.get_secret_value() if self.secret_key else ""
        if not secret:
            problems.append("SECRET_KEY is missing")
        elif PLACEHOLDER_MARKER in secret.upper():
            problems.append("SECRET_KEY is still the .env.example placeholder")
        elif len(secret) < MIN_SECRET_KEY_LENGTH:
            problems.append(f"SECRET_KEY is shorter than {MIN_SECRET_KEY_LENGTH} characters")

        if self.debug:
            problems.append("DEBUG must be false")
        if not self.rate_limit_enabled:
            # The flag exists so a developer can poke at the API by hand without tripping a
            # limit. In production it is the difference between bounded and unbounded
            # guessing, and a control that can be switched off by one environment variable is
            # a control that WILL be switched off by one environment variable - during an
            # incident, by somebody debugging a 429, at 3am. Refusing to start is the only
            # place that decision gets caught before it becomes permanent.
            problems.append("RATE_LIMIT_ENABLED must be true")
        # The Host allow-list's entire strength is here, because the field's default is `["*"]`
        # (see the field's comment for why no non-wildcard default can be right). Both halves are
        # refused, and they are different mistakes with the same cause - somebody deployed without
        # setting the variable:
        #   "*"    the check is off, so this process is the default backend for any name that
        #          resolves to it, which is how an "internal" service becomes reachable by name
        #   empty  the check refuses everything, which is an outage dressed as a control - the
        #          same mistake as a rate limit of 0
        host_entries = [entry.strip() for entry in self.allowed_hosts if entry.strip()]
        if not host_entries:
            problems.append("ALLOWED_HOSTS must not be empty (it would refuse every request)")
        elif ALLOW_ANY in host_entries:
            problems.append(f'ALLOWED_HOSTS must not contain "{ALLOW_ANY}"')
        if any(origin.strip() == "*" for origin in self.cors_origins):
            problems.append('CORS_ORIGINS must not contain "*"')
        # Beyond what Phase 4b was asked for, and included because it is the same class of
        # mistake as the wildcard and costs one line. An allow-listed `http://` origin in
        # production means the page this API trusts is itself served over plain HTTP - so the
        # access token that page holds travels in cleartext on every request it makes, and an
        # attacker on the path can rewrite the page that holds it. Allow-listing such an origin is
        # declaring a cleartext client to be a trusted one.
        #
        # Flat, with no localhost exemption, and the cost is named: "production, but I want to
        # point my local front-end at it" becomes a refusal to start rather than a convenience.
        # That is the right way round - pointing a development page at a production API is how a
        # real token ends up in a development browser - and the escape hatch is to run the thing
        # you are debugging with ENVIRONMENT=development, which is what it is.
        insecure = [
            origin
            for origin in (raw.strip() for raw in self.cors_origins)
            if origin.startswith("http://")
        ]
        if insecure:
            problems.append(
                f"{len(insecure)} CORS_ORIGINS "
                f"{'entry is' if len(insecure) == 1 else 'entries are'} http:// - a cleartext "
                "origin cannot be a trusted one, because the token it holds travels in the clear"
            )

        if problems:
            raise InsecureConfigurationError(
                "Refusing to start in production: " + "; ".join(problems) + "."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Process-wide settings, read once. Tests build their own ``Settings`` instead."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
