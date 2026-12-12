"""A DELIBERATELY VULNERABLE stand-alone application, with EXACTLY THREE planted bugs.

    DO NOT DEPLOY THIS. DO NOT EXPOSE IT. DO NOT REUSE ITS DATA.
    Treating this application as a real service would be a security incident.

WHY IT EXISTS
-------------
It answers the one question a security tool cannot answer about itself: **can it find anything at
all?** Every check in `api_guard/` is otherwise run only against an API built to resist it, and a
clean result from that pairing proves the absence of false positives and nothing else. A checker
that has never seen the bug it looks for is a checker nobody has tested - and "it reported
nothing" is exactly what a broken checker reports.

So each planted bug is paired with the check that must find it. A check with no planted bug is a
check with no evidence that it works; a planted bug no check finds is a gap in the tool, reported
as one.

WHY IT SHARES NOTHING WITH THE REFERENCE API (owner's call, 2026-12-11)
-----------------------------------------------------------------------
This module imports **nothing** from `app`. It has no database, reads no `.env`, builds no
`Settings`, and keeps its users, tokens, workspaces and notes in plain dictionaries that live on
the application instance and die with the process. Its tokens are opaque strings in a dict - no
JWT, no signing key, nothing to confuse with a credential that matters anywhere else.

The first version did the opposite: it called `app.main.create_app()` and made three surgical
replacements, on the argument that a reimplementation would drift from the real API. That argument
is real and the cost is accepted - a route the reference API renames is a plant that has to be
rewritten here, and `tests/integration/test_cli_checks_against_the_lab.py` is what makes that a
red test rather than a silent divergence. What the sharing bought was not worth it:

  * **It dragged in real configuration.** `Settings()` reads `.env`, so the lab's documented run
    command pointed a knowingly vulnerable application at `DATABASE_URL` - the **development**
    database. Measured, not theorised: the command in this page's own "Running it" section
    resolved to the database named `apiguard`.
  * **It needed PostgreSQL to exist at all**, so the proof that the checks find anything could
    only run where Docker was up.
  * **It shared mutable module state with the real application.** The plants had to *shadow*
    routes rather than remove them, because this FastAPI version resolves through module-level
    `APIRouter` objects that every application in the process shares - so removing a route would
    have weakened the control group a comparison test builds moments later. A lab that can damage
    its own control group is one bad patch away from making its own proof meaningless.

Nothing in here can do any of that, because there is nothing here to do it with. That is what
"fix by construction rather than by documentation" means in this case: the risk was not that the
instructions were wrong, it was that correct instructions were the only thing preventing it.

THE CONTAINMENT PROPERTIES, EACH WITH A TEST
--------------------------------------------
1. **Not installed.** `pyproject.toml` packages `app*` and `api_guard*` only, so nothing under
   `lab/` ships in a wheel or arrives via `pip install -e .`.
2. **Refuses to build without an explicit opt-in.** `LAB_OPT_IN_VARIABLE` must equal
   `LAB_OPT_IN_PHRASE` exactly. A boolean flag would be one typo in a shell profile away from
   being set forever; a phrase somebody has to type is the same reasoning as the retyped
   confirmation in `app/scripts/platform_admin.py`.
3. **Refuses to build when `ENVIRONMENT` names production**, whatever the opt-in says, and the
   order matters: the environment is checked first, so no value of the opt-in can satisfy it. It
   reads the **process environment** and never a `.env` file, which is the whole point of this
   rewrite.
4. **Marks every response** with `LAB_MARKER_HEADER`, so a report's evidence identifies its own
   target instead of relying on whoever ran the tool.
5. **Refuses every request that does not come from a loopback address**, with HTTP 403, before
   any handler runs. This is what makes exposing it useless rather than merely discouraged: a
   reverse proxy or an `0.0.0.0` bind gets a refusal, and `lab/vulnerable_app/__main__.py`
   accepts no host argument to begin with.
6. **Holds nothing durable.** No database, no file, no shared config - the whole state is three
   dictionaries on the application object, so stopping the process is the cleanup.

WHAT IT IS NOT
--------------
It is not a second implementation of the reference API and must never be read as one. It
implements exactly the endpoints the CLI's checks exercise, in the shapes those checks expect,
and nothing else: no refresh tokens, no memberships, no roles, no audit trail, no rate limiting,
no password hashing worth the name. Those absences are **not** planted bugs - they are the
scaffolding that the three planted bugs need in order to be observable at all - and that is why
this file is short enough to read in one sitting.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: The variable and the exact phrase that must be in it. Not a boolean: `LAB=1` is one typo in a
#: shell profile away from being set forever, and nobody reads a `1`.
LAB_OPT_IN_VARIABLE = "API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE"
LAB_OPT_IN_PHRASE = "yes, this app is deliberately vulnerable"

#: Read from the process environment only - never from a `.env` file, and never through the
#: application's `Settings`, which this module deliberately cannot import.
ENVIRONMENT_VARIABLE = "ENVIRONMENT"
PRODUCTION_NAMES = frozenset({"production", "prod", "live"})

#: Stamped on every response the lab serves, so a reader who sees this header in a report's
#: evidence knows the finding came from the lab - and one who does not see it knows it did not.
LAB_MARKER_HEADER = "X-Api-Guard-Lab"
LAB_MARKER_VALUE = "deliberately-vulnerable"

#: The only addresses a request may arrive from. Loopback is a property of the *peer*, which is
#: why this is checked per request rather than only at bind time: a port forward, a proxy or an
#: `0.0.0.0` bind all produce a non-loopback peer, and all three are refused.
LOOPBACK_CLIENTS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})

#: The host `__main__` binds, with no argument that can change it.
LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PORT = 8001

#: The documented page maximum, enforced by the query parameter's own bound, and the request-body
#: ceiling. Both are **correct** behaviour that the lab keeps: a lab that was also missing these
#: would have the `page-caps` and `body-ceiling` checks firing against it, and a check that fires
#: against the lab for a reason nobody planted proves nothing about the check.
DOCUMENTED_PAGE_MAX = 50
MAX_BODY_BYTES = 128 * 1024

#: The security headers this application sends - and the one it deliberately does not. See LAB-3.
SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
#: LAB-3 is this name: the one expected header the lab never sends.
OMITTED_SECURITY_HEADER = "Content-Security-Policy"


class LabRefused(Exception):
    """The lab refused to build. Never a finding; always a refusal to start."""


@dataclass(frozen=True)
class PlantedBug:
    """One deliberate weakness, and the check that is supposed to find it.

    `found_by` is the contract between the lab and the tool.
    `tests/integration/test_cli_checks_against_the_lab.py` asserts that **every** entry here is
    Confirmed against the lab and Passed against the reference API, so a bug nobody checks for
    and a check nothing proves are both red tests rather than omissions.
    """

    bug_id: str
    title: str
    owasp: str
    found_by: str
    what_is_wrong: str
    how_it_is_observable: str


PLANTED_BUGS: tuple[PlantedBug, ...] = (
    PlantedBug(
        bug_id="LAB-1",
        title="Fetch-then-no-check: the single-note read has no object-level authorization",
        owasp="API1:2023 Broken Object Level Authorization",
        found_by="cross-tenant-authorization",
        what_is_wrong=(
            "`GET /api/v1/notes/{note_id}` looks the note up by id and returns it. It never asks "
            "whether the caller is in the note's workspace or whether a private note belongs to "
            "them. The reference API resolves a note through one query carrying BOTH the "
            "membership join and the visibility predicate, so a note failing either produces no "
            "row at all."
        ),
        how_it_is_observable=(
            "A user with a valid token of their own reads another tenant's PRIVATE note by id "
            "and gets HTTP 200 with the body, instead of 404."
        ),
    ),
    PlantedBug(
        bug_id="LAB-2",
        title="Mass assignment: the note update applies unknown body fields",
        owasp="API3:2023 Broken Object Property Level Authorization",
        found_by="mass-assignment",
        what_is_wrong=(
            "The update schema is `extra='allow'` and the handler copies every unknown field "
            "straight onto the stored note - including `owner_user_id`, which reassigns "
            "authorship, and `is_admin`, which is not a property of a note at all. On the "
            "reference API every input schema is `extra='forbid'`, so an unknown field is a 422 "
            "raised by validation before any handler runs."
        ),
        how_it_is_observable=(
            "A PATCH carrying `owner_user_id` returns 200 instead of 422, AND the note read "
            "back afterwards is attributed to a different user - the side effect, which is the "
            "half that matters."
        ),
    ),
    PlantedBug(
        bug_id="LAB-3",
        title=f"One security header is missing from every response: {OMITTED_SECURITY_HEADER}",
        owasp="API8:2023 Security Misconfiguration",
        found_by="security-headers",
        what_is_wrong=(
            f"The response-header middleware sends three of the four headers the checks expect "
            f"and never sends `{OMITTED_SECURITY_HEADER}`. The reference API sends it on every "
            "response - including the 500, which bypasses middleware and had to be handled "
            "separately."
        ),
        how_it_is_observable=(
            f"Every response - the 200, the 401 and the 404 alike - lacks "
            f"`{OMITTED_SECURITY_HEADER}`."
        ),
    ),
)


# ------------------------------------------------------------------------- the refusals to build


def _require_opt_in() -> None:
    """Two refusals, in this order, and the order is the control.

    The environment is checked **first**: if the opt-in were checked first, a machine with the
    variable exported for convenience would reach the environment check only to be told about a
    variable it had already satisfied. Refusing on the environment regardless of the opt-in means
    no value of the variable can make this application buildable in production.
    """
    environment = os.environ.get(ENVIRONMENT_VARIABLE, "").strip().lower()
    if environment in PRODUCTION_NAMES:
        raise LabRefused(
            f"the deliberately vulnerable lab refuses to build with "
            f"{ENVIRONMENT_VARIABLE}={environment}. There is no flag, variable or argument that "
            "changes this."
        )
    supplied = os.environ.get(LAB_OPT_IN_VARIABLE)
    if supplied != LAB_OPT_IN_PHRASE:
        raise LabRefused(
            "the deliberately vulnerable lab refuses to build without an explicit opt-in. Set "
            f"{LAB_OPT_IN_VARIABLE} to exactly:\n    {LAB_OPT_IN_PHRASE}\n"
            "It is a phrase rather than a flag because a flag is one typo in a shell profile "
            "away from being set forever, and nobody reads a '1'."
        )


# ------------------------------------------------------------------------------------ the store


@dataclass
class _Store:
    """The whole of the lab's state: four dictionaries, and nothing durable anywhere.

    One per application instance rather than one per module, so two labs built in one process
    cannot see each other's rows - which is what a module-level dict would have given, and is the
    same class of shared mutable state the previous implementation was rewritten to escape.
    """

    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    user_id_by_email: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    workspaces: dict[str, dict[str, Any]] = field(default_factory=dict)
    notes: dict[str, dict[str, Any]] = field(default_factory=dict)


# ----------------------------------------------------------------------------------- the schemas


class _Strict(BaseModel):
    """Every input schema here forbids unknown fields - except LAB-2's, which is the bug.

    Spelled out as a base class so that the one schema which does **not** inherit it is visible
    at a glance. That visibility is the point: "exactly three planted bugs" has to be checkable
    by reading, and a fourth accidental `extra='allow'` would be invisible if each model
    configured itself.
    """

    model_config = ConfigDict(extra="forbid")


class _Credentials(_Strict):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class _LoginRequest(_Strict):
    # Deliberately not `EmailStr`: a login must not tell a caller that an address is malformed
    # when it would not tell them the address is unknown. The refusal is one generic 401.
    email: str
    password: str


class _WorkspaceCreate(_Strict):
    name: str = Field(min_length=1, max_length=120)


class _NoteCreate(_Strict):
    workspace_id: str
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(default="", max_length=20_000)
    visibility: str = Field(default="private", pattern="^(private|workspace)$")


class _NoteUpdateAcceptingAnything(BaseModel):
    """LAB-2's schema. `extra="allow"` where every other input schema here forbids extras.

    One word, and it is the whole bug: on the reference API an unknown field is a 422 raised by
    validation **before any handler runs**, which is a property of every present and future input
    schema rather than of a handler somebody remembered to write carefully.
    """

    model_config = ConfigDict(extra="allow")

    title: str | None = None
    content: str | None = None
    visibility: str | None = None


# -------------------------------------------------------------------------------- the middleware


class _LoopbackOnlyMiddleware(BaseHTTPMiddleware):
    """Containment property 5: refuse any request whose peer is not loopback.

    Binding to `127.0.0.1` is a promise about one command line; this is a property of the running
    application. It is the difference between "the documentation says do not expose it" and "it
    does not work when exposed", and that difference is the whole reason this file was rewritten.
    """

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        client = request.client.host if request.client else None
        if client not in LOOPBACK_CLIENTS:
            return _json_response(
                403,
                {
                    "detail": (
                        "the api-guard lab serves loopback clients only. This application is "
                        "deliberately vulnerable and refuses to answer a request that reached "
                        f"it from {client or 'an unknown address'}."
                    )
                },
            )
        return await call_next(request)


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Sends `SECURITY_HEADERS` on every response - and never `OMITTED_SECURITY_HEADER`.

    LAB-3 is an omission rather than a wrong value, which is the common real shape: nobody sets
    a bad CSP, they forget the header and nothing fails.
    """

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        # LAB-3 >>> the planted bug is the absence of this header. Written as a deletion rather
        # than as an omission, so a reader sees what is missing instead of having to notice that
        # nothing sets it - and so that an inner response which happened to carry it still
        # reaches the caller without it, which is what makes the plant hold for every response.
        if OMITTED_SECURITY_HEADER in response.headers:
            del response.headers[OMITTED_SECURITY_HEADER]
        # <<< LAB-3
        return response


class _LabMarkerMiddleware(BaseHTTPMiddleware):
    """Stamp every response so a report's evidence identifies its own target.

    Outermost, so it wraps everything including a loopback refusal and a body-ceiling refusal.
    Deliberately **not** one of the three planted bugs and deliberately not something any check
    looks for: it is containment, and a check that keyed on it would stop working the moment
    somebody pointed the tool at a lab built another way.
    """

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers[LAB_MARKER_HEADER] = LAB_MARKER_VALUE
        return response


class _BodyCeilingMiddleware:
    """Refuse a request body over `MAX_BODY_BYTES` with HTTP 413, before any handler runs.

    Pure ASGI rather than `BaseHTTPMiddleware` because it has to read the body itself and then
    give it back: the same shape as the reference API's 4a middleware, and the reason no endpoint
    in either application can stream a body (decision D16). Correct behaviour, kept: a lab that
    also had no ceiling would make the `body-ceiling` check fire for a reason nobody planted.
    """

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            # Refused on the declared length alone, so an oversized body is not even read.
            await _send_json(send, 413, {"detail": "request body too large"})
            return

        body = b""
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                # A chunked body with no declared length: refused the moment it passes the
                # ceiling, which is why the length header is not trusted as the only gate.
                await _send_json(send, 413, {"detail": "request body too large"})
                return
            more = bool(message.get("more_body", False))

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return {"type": "http.disconnect"}
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


def _declared_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


def _json_response(status: int, payload: dict[str, Any]) -> Response:
    return Response(
        content=json.dumps(payload),
        status_code=status,
        media_type="application/json",
    )


async def _send_json(send: Send, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
        (LAB_MARKER_HEADER.lower().encode(), LAB_MARKER_VALUE.encode()),
    ]
    headers += [(name.lower().encode(), value.encode()) for name, value in SECURITY_HEADERS.items()]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


# ------------------------------------------------------------------------------------ the routes


def _token_for(store: _Store, user_id: str) -> str:
    """The lab's whole token scheme: an opaque random string in a dict.

    Not a JWT, not signed, not derived from anything - because a lab that minted something
    JWT-shaped would be a lab somebody could mistake for a credential that matters. It is
    unguessable (`secrets`) only so that two probe identities on a shared machine cannot read
    each other's notes by luck, which would make a cross-tenant result meaningless.
    """
    token = f"lab-{secrets.token_urlsafe(24)}"
    store.tokens[token] = user_id
    return token


def _unauthorized() -> HTTPException:
    # One generic refusal for every reason, exactly as the reference API does (D6): the response
    # is for the caller, and here there is no log to tell apart.
    return HTTPException(
        status_code=401,
        detail="not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


#: Declared as a security scheme rather than read as a raw header, so the lab's OpenAPI document
#: **says** that the protected operations need a credential. That matters beyond tidiness: it is
#: what lets module A be run against this document and report `Passed` on an application with a
#: confirmed object-level authorization bug - a document can be right about an API that is wrong,
#: and no offline check can see it. `auto_error=False` keeps the refusal ours, so a missing
#: credential and a bad one are the same generic 401.
_bearer = HTTPBearer(auto_error=False)


def current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> dict[str, Any]:
    """Resolve the bearer token against the store on the application this request reached.

    At module level rather than nested inside the factory, and that is not a style choice:
    with `from __future__ import annotations` FastAPI resolves a parameter's annotation against
    the function's **module globals** only, so a dependency referred to by a name that exists
    only in a closure raises `NameError` when the route is registered. The store is found through
    `request.app.state` instead of being captured, which is also what keeps two labs built in one
    process from sharing an identity.
    """
    store: _Store = request.app.state.store
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    user_id = store.tokens.get(credentials.credentials.strip())
    if user_id is None or user_id not in store.users:
        raise _unauthorized()
    return store.users[user_id]


#: The authenticated caller. Module level for the reason given in `current_user`'s docstring.
CurrentUser = Annotated[dict[str, Any], Depends(current_user)]


def create_vulnerable_app() -> FastAPI:
    """Build the lab. Raises `LabRefused` unless the opt-in and the environment both allow it.

    Takes no arguments on purpose. The previous version took a `Settings`, which is how it came
    to read `.env` and therefore how its own documented command pointed it at the development
    database.
    """
    _require_opt_in()

    store = _Store()
    app = FastAPI(
        title="API Guard LAB - DELIBERATELY VULNERABLE",
        description=(
            "A deliberately vulnerable stand-alone application with exactly three planted bugs. "
            "It exists so the api-guard CLI can be proved to find something. It shares no code, "
            "no configuration and no database with the reference API. DO NOT DEPLOY, DO NOT "
            "EXPOSE, DO NOT REUSE ITS DATA."
        ),
        # No interactive documentation: the lab is driven by a tool, and a knowingly vulnerable
        # application with a friendly UI is an invitation.
        docs_url=None,
        redoc_url=None,
    )
    app.state.store = store
    app.state.planted_bugs = PLANTED_BUGS

    def note_or_404(note_id: uuid.UUID) -> dict[str, Any]:
        note = store.notes.get(str(note_id))
        if note is None:
            raise HTTPException(status_code=404, detail="not found")
        return note

    def may_read(note: dict[str, Any], user: dict[str, Any]) -> bool:
        """The authorization rule LAB-1 does not apply, written once so it is visible.

        Used by the list endpoint and by the update endpoint, both of which are **correct**. That
        is what makes LAB-1 a planted bug rather than an application that was never finished: the
        rule exists, it is enforced everywhere else, and exactly one route skips it.
        """
        workspace = store.workspaces.get(note["workspace_id"], {})
        in_workspace = workspace.get("owner_user_id") == user["id"]
        if not in_workspace:
            return False
        return note["visibility"] != "private" or note["owner_user_id"] == user["id"]

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "lab": "deliberately-vulnerable"}

    @app.post("/api/v1/auth/register", status_code=201)
    def register(payload: _Credentials) -> dict[str, str]:
        email = payload.email.lower()
        if email in store.user_id_by_email:
            raise HTTPException(status_code=409, detail="already registered")
        user_id = str(uuid.uuid4())
        store.users[user_id] = {
            "id": user_id,
            "email": email,
            # Stored in the clear, and that is NOT a planted bug: it is a dictionary in one
            # process's memory with no credential of anybody's in it. Hashing it would imply
            # these accounts are worth protecting, and the honest statement is that they are
            # throwaway identities on a loopback-only toy.
            "password": payload.password,
            "is_admin": False,
        }
        store.user_id_by_email[email] = user_id
        return {"id": user_id, "email": email}

    @app.post("/api/v1/auth/login")
    def login(payload: _LoginRequest) -> dict[str, str]:
        user_id = store.user_id_by_email.get(payload.email.lower())
        user = store.users.get(user_id or "")
        if user is None or user["password"] != payload.password:
            raise _unauthorized()
        return {"access_token": _token_for(store, user["id"]), "token_type": "bearer"}

    @app.post("/api/v1/workspaces", status_code=201)
    def create_workspace(payload: _WorkspaceCreate, user: CurrentUser) -> dict[str, str]:
        workspace_id = str(uuid.uuid4())
        store.workspaces[workspace_id] = {
            "id": workspace_id,
            "name": payload.name,
            "owner_user_id": user["id"],
        }
        return {"id": workspace_id, "name": payload.name}

    @app.post("/api/v1/notes", status_code=201)
    def create_note(payload: _NoteCreate, user: CurrentUser) -> dict[str, Any]:
        workspace = store.workspaces.get(payload.workspace_id)
        if workspace is None or workspace["owner_user_id"] != user["id"]:
            # 404 rather than 403: "not yours" and "no such workspace" are the same answer, so
            # the response is not an existence oracle. Correct behaviour, kept.
            raise HTTPException(status_code=404, detail="not found")
        note_id = str(uuid.uuid4())
        note = {
            "id": note_id,
            "workspace_id": payload.workspace_id,
            "owner_user_id": user["id"],
            "title": payload.title,
            "content": payload.content,
            "visibility": payload.visibility,
        }
        store.notes[note_id] = note
        return note

    @app.get("/api/v1/notes")
    def list_notes(
        user: CurrentUser,
        workspace_id: str,
        limit: Annotated[int, Query(ge=1, le=DOCUMENTED_PAGE_MAX)] = 20,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        """The list endpoint, with the page cap enforced by the parameter's own bound.

        `le=DOCUMENTED_PAGE_MAX` means a limit above the documented maximum is a 422 from
        validation, not a silently clamped page - which is what the `page-caps` check looks for,
        and correct behaviour this lab keeps.
        """
        workspace = store.workspaces.get(workspace_id)
        if workspace is None or workspace["owner_user_id"] != user["id"]:
            raise HTTPException(status_code=404, detail="not found")
        visible = [
            note
            for note in store.notes.values()
            if note["workspace_id"] == workspace_id and may_read(note, user)
        ]
        return {
            "items": visible[offset : offset + limit],
            "total": len(visible),
            "limit": limit,
            "offset": offset,
        }

    # ------------------------------------------------------------------------- LAB-1: the BOLA

    @app.get("/api/v1/notes/{note_id}")
    def read_note_without_object_level_authorization(
        note_id: uuid.UUID, user: CurrentUser
    ) -> dict[str, Any]:
        """LAB-1. Fetch by id, then check nothing.

        Authentication is still required - an anonymous caller still gets 401 - and only
        OBJECT-level authorization is missing. That is the actual shape of API1: a legitimate
        user reading somebody else's object. A lab that turned authentication off would be
        testing something different and much easier.
        """
        note = note_or_404(note_id)
        # LAB-1 >>> the planted bug is the absence of the next line, which every other route has:
        #     if not may_read(note, user): raise HTTPException(status_code=404, ...)
        return note
        # <<< LAB-1

    # --------------------------------------------------------------- LAB-2: the mass assignment

    @app.patch("/api/v1/notes/{note_id}")
    def update_note_applying_unknown_fields(
        note_id: uuid.UUID, payload: _NoteUpdateAcceptingAnything, user: CurrentUser
    ) -> dict[str, Any]:
        """LAB-2. Accept unknown fields and apply them to the stored note.

        Object-level authorization **is** enforced here, deliberately: if it were not, this route
        would carry a second planted bug nobody declared, and "exactly three" would be false. The
        check PATCHes a note of its own, so the bug it finds is the mass assignment alone.
        """
        note = note_or_404(note_id)
        if not may_read(note, user) or note["owner_user_id"] != user["id"]:
            raise HTTPException(status_code=404, detail="not found")
        for name in ("title", "content", "visibility"):
            value = getattr(payload, name)
            if value is not None:
                note[name] = value
        # LAB-2 >>> every unknown field in the body is written straight onto the note.
        # `owner_user_id` is the one that matters: it reassigns authorship, which on the
        # reference API is not an operation and not a field in any schema.
        for name, value in (payload.model_extra or {}).items():
            note[name] = value
        # <<< LAB-2
        return note

    app.add_middleware(_BodyCeilingMiddleware)
    app.add_middleware(_SecurityHeadersMiddleware)
    app.add_middleware(_LoopbackOnlyMiddleware)
    # Added last, therefore outermost, so every response the lab serves is marked - including
    # the two refusals that never reach a handler.
    app.add_middleware(_LabMarkerMiddleware)

    _verify_plants(app)
    return app


def _verify_plants(app: FastAPI) -> None:
    """Refuse to build if a planted bug is not actually planted.

    A plant that silently does nothing turns "the check found nothing" into a result nobody can
    interpret, so each one is checked here rather than trusted. This replaces the previous
    version's test that a shadowed route existed on the real application - the mechanism is gone,
    the property it protected is not.
    """
    routes = {
        (method, getattr(route, "path", ""))
        for route in app.routes
        for method in getattr(route, "methods", ()) or ()
    }
    for method, path in (("GET", "/api/v1/notes/{note_id}"), ("PATCH", "/api/v1/notes/{note_id}")):
        if (method, path) not in routes:
            raise LabRefused(
                f"{method} {path} is not served by the lab, so a planted bug points at nothing. "
                "That is a finding about the lab, not something to work around."
            )
    if OMITTED_SECURITY_HEADER in SECURITY_HEADERS:
        raise LabRefused(
            f"LAB-3 claims `{OMITTED_SECURITY_HEADER}` is never sent, but the header dictionary "
            "contains it, so the plant would do nothing."
        )
    if not any(middleware.cls is _SecurityHeadersMiddleware for middleware in app.user_middleware):
        raise LabRefused("the lab's header middleware is not installed, so LAB-3 is untestable")
