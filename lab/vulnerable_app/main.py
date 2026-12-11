"""A DELIBERATELY VULNERABLE build of the reference API, with EXACTLY THREE planted bugs.

    DO NOT DEPLOY THIS. DO NOT EXPOSE IT. DO NOT REUSE ITS DATA.
    Treating this application as a real service would be a security incident.

WHY IT EXISTS
-------------
It answers the one question a security tool cannot answer about itself: **can it find anything at
all?** Every check in `api_guard/` has so far been run against an API built to resist it, and a
clean result from that pairing proves only the absence of false positives. A checker that has
never seen the bug it looks for is a checker nobody has tested - and "it reported nothing" is
exactly what a broken checker reports.

So each planted bug is paired with the check that must find it. A check with no planted bug is a
check with no evidence that it works; a planted bug no check finds is a gap in the tool, reported
as one.

WHY IT WEAKENS THE REAL APPLICATION RATHER THAN REIMPLEMENTING IT
-----------------------------------------------------------------
This module calls `app.main.create_app()` and then performs three surgical replacements. The
alternative - a second, hand-written FastAPI application - was rejected for two reasons:

  * **It would drift.** A reimplementation stops resembling the real API the first time a route
    changes, and then a CLI finding against the lab says nothing about whether the check would
    fire against the real thing.
  * **The bugs would stop being visible.** "Exactly three planted bugs, clearly labelled" is a
    claim a reader has to be able to verify. Here the three are three short functions in one
    file, each named `_plant_...`, each declaring its own `PlantedBug` record. In a
    reimplementation they would be three absences spread across a few thousand lines, which is
    indistinguishable from an ordinary mistake.

Everything the lab does NOT weaken is therefore byte-identical to the hardened application. That
is what makes "Confirmed against the lab, Passed against the reference API" an isolation of the
bug rather than a comparison of two programs.

THE CONTAINMENT PROPERTIES, EACH WITH A TEST
--------------------------------------------
1. **Not installed.** `pyproject.toml` packages `app*` and `api_guard*` only, so nothing under
   `lab/` ships in a wheel or arrives via `pip install -e .`.
2. **Refuses to build without an explicit opt-in.** `LAB_OPT_IN_VARIABLE` must equal
   `LAB_OPT_IN_PHRASE` exactly. A boolean flag would be one typo away from being set by accident;
   a phrase somebody has to type is the same reasoning as the retyped confirmation in
   `app/scripts/platform_admin.py`.
3. **Refuses to build in production**, whatever the opt-in says, and that order matters: the
   environment check cannot be satisfied by a variable somebody set for convenience.
4. **Marks every response** with `LAB_MARKER_HEADER`. A report generated against this app can
   therefore be told apart from one generated against the real API by reading the evidence, not
   by trusting the person who ran it.
5. **Never binds anything.** This module builds an application; the only places that serve it are
   the integration tests (on a loopback port) and `lab/README.md`'s documented command.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.deps import CurrentUser, get_db
from app.core.config import Settings
from app.core.headers import SecurityHeadersMiddleware
from app.main import create_app
from app.models.note import Note
from app.schemas.note import NoteRead

#: The variable and the exact phrase that must be in it. Not a boolean: `LAB=1` is one typo in a
#: shell profile away from being set forever, and nobody reads a `1`.
LAB_OPT_IN_VARIABLE = "API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE"
LAB_OPT_IN_PHRASE = "yes, this app is deliberately vulnerable"

#: Stamped on every response the lab serves. The point is that evidence in a report identifies
#: the target: a reader who sees this header in an excerpt knows the finding came from the lab,
#: and one who does not see it knows the finding did not.
LAB_MARKER_HEADER = "X-Api-Guard-Lab"
LAB_MARKER_VALUE = "deliberately-vulnerable"


class LabRefused(Exception):
    """The lab refused to build. Never a finding; always a refusal to start."""


@dataclass(frozen=True)
class PlantedBug:
    """One deliberate weakness, and the check that is supposed to find it.

    `found_by` is the contract between the lab and the tool. `tests/integration/` asserts that
    **every** entry here is Confirmed against the lab and Passed against the reference API, so a
    bug nobody checks for and a check nothing proves are both red tests rather than omissions.
    """

    bug_id: str
    title: str
    owasp: str
    found_by: str
    what_was_removed: str
    how_it_is_observable: str


PLANTED_BUGS: tuple[PlantedBug, ...] = (
    PlantedBug(
        bug_id="LAB-1",
        title="Object-level authorization removed from the single-note read",
        owasp="API1:2023 Broken Object Level Authorization",
        found_by="cross-tenant-authorization",
        what_was_removed=(
            "`GET /api/v1/notes/{note_id}` no longer goes through `read_note`, which resolves a "
            "note through a query carrying BOTH the workspace-membership join and the visibility "
            "predicate. It now does `db.get(Note, note_id)` - the exact call the real codebase "
            "has nowhere, and whose absence a test asserts."
        ),
        how_it_is_observable=(
            "A user with a valid token reads a note in a workspace they are not a member of, "
            "including another tenant's PRIVATE note, and gets 200 with the body."
        ),
    ),
    PlantedBug(
        bug_id="LAB-2",
        title="Mass assignment on the note update: `owner_user_id` is accepted and applied",
        owasp="API3:2023 Broken Object Property Level Authorization",
        found_by="mass-assignment",
        what_was_removed=(
            "`NoteUpdate` has `extra='forbid'`, so an unknown field is a 422 before a handler "
            "runs. The lab's schema allows extras and the handler applies `owner_user_id` if it is "
            "present, so authorship can be reassigned by sending a field that does not exist on "
            "the real API."
        ),
        how_it_is_observable=(
            "A PATCH carrying `owner_user_id` returns 200 instead of 422, AND the note read back "
            "afterwards is attributed to a different user - the side effect, which is the half "
            "that matters."
        ),
    ),
    PlantedBug(
        bug_id="LAB-3",
        title="The security-header middleware is not installed",
        owasp="API8:2023 Security Misconfiguration",
        found_by="security-headers",
        what_was_removed=(
            "`SecurityHeadersMiddleware`, which the real application adds last so that it wraps "
            "everything and so every response - the 500 included - carries the headers."
        ),
        how_it_is_observable=(
            "Any response lacks `X-Content-Type-Options`, `Content-Security-Policy`, "
            "`Referrer-Policy` and the rest of the policy the real app sends."
        ),
    ),
)


def _require_opt_in(settings: Settings) -> None:
    """Two refusals, in this order, and the order is the control.

    Production is checked **first**: if the opt-in were checked first, a machine with the variable
    exported for convenience would reach the environment check only to be told about a variable
    it had already satisfied. Refusing on the environment regardless of the opt-in means no value
    of the variable can make this application buildable in production.
    """
    if settings.is_production:
        raise LabRefused(
            "the deliberately vulnerable lab refuses to build with ENVIRONMENT=production. "
            "There is no flag, variable or argument that changes this."
        )
    supplied = os.environ.get(LAB_OPT_IN_VARIABLE)
    if supplied != LAB_OPT_IN_PHRASE:
        raise LabRefused(
            "the deliberately vulnerable lab refuses to build without an explicit opt-in. Set "
            f"{LAB_OPT_IN_VARIABLE} to exactly:\n    {LAB_OPT_IN_PHRASE}\n"
            "It is a phrase rather than a flag because a flag is one typo in a shell profile "
            "away from being set forever, and nobody reads a '1'."
        )


def _shadow_operation(app: FastAPI, path: str, method: str, endpoint: Any, summary: str) -> None:
    """Put a weakened handler in FRONT of the real one, so requests reach the weakened one.

    **Why shadowing rather than removal.** This FastAPI version keeps an included router as a
    single lazy entry in `app.router.routes` and resolves through it at request time, so the
    reference API's note routes do not live in that list - they live on the module-level
    `APIRouter` objects in `app/api/v1/`, which every application built in this process shares.
    Removing a route from one of those would weaken **the real application too**, for the rest of
    the process, including a test that built the real app afterwards to compare against. That is
    the one failure this lab must not have: a lab that silently damages its own control group
    turns "Confirmed against the lab, Passed against the real API" into a comparison of two
    weakened programs.

    `app.router.routes` is built per `FastAPI()` instance, so inserting at the front of it is
    app-local. Starlette matches the first route that fits, so the weakened handler wins; the real
    route still exists behind it, untouched and unreachable. A test asserts both halves: the lab
    returns the weakened behaviour, and an application built afterwards in the same process still
    returns the hardened behaviour.

    **A side effect worth keeping rather than hiding.** The OpenAPI document still describes the
    *real* operation - FastAPI's schema generation reaches the included router - so the lab's
    document says `GET /api/v1/notes/{note_id}` requires a Bearer token while the route served
    does not enforce object-level authorization. That is precisely the real-world shape of the
    bug, and it is a live demonstration of the limit module A states about itself: a document can
    declare a scheme that the code does not enforce, and no offline check can see it.
    """
    declared = app.openapi().get("paths", {}).get(path, {})
    if method.lower() not in declared:
        raise LabRefused(
            f"{method.upper()} {path} is not an operation of the reference API, so the lab "
            "cannot weaken it. The application changed and this plant now points at nothing - "
            "which is a finding about the lab, not something to work around."
        )
    app.add_api_route(
        path,
        endpoint,
        methods=[method.upper()],
        response_model=None,
        name=f"lab_{endpoint.__name__}",
        summary=summary,
        include_in_schema=False,
    )
    app.router.routes.insert(0, app.router.routes.pop())


# ----------------------------------------------------------------------------- LAB-1: BOLA


def _plant_bola_on_note_read(app: FastAPI) -> None:
    """LAB-1. Replace the scoped read with `db.get(Note, note_id)`.

    The real handler never holds a note the caller may not read, because `read_note` resolves it
    through a query whose `WHERE` carries the membership join and the visibility predicate - so a
    note failing either produces no row at all. This one looks the note up by primary key and
    returns it, which is the textbook shape of the bug and the exact call
    `test_routes_do_not_query_workspace_tables_directly` and its siblings exist to forbid.
    """
    def read_one_without_authorization(
        note_id: uuid.UUID,
        current_user: CurrentUser,
        db: Annotated[Session, Depends(get_db)],
    ) -> Any:
        # Authentication is still required - `CurrentUser` resolves a verified token, and an
        # anonymous caller still gets 401. Only OBJECT-level authorization is gone, which is the
        # actual shape of API1: a legitimate user reading somebody else's object.
        # LAB-1 >>> the planted bug is this one line: a primary-key lookup with no predicate.
        note = db.get(Note, note_id)
        # <<< LAB-1
        if note is None:
            return Response(status_code=404)
        return NoteRead.model_validate(note)

    _shadow_operation(
        app,
        "/api/v1/notes/{note_id}",
        "GET",
        read_one_without_authorization,
        "[LAB-1] Read one note with NO object-level authorization",
    )


# ------------------------------------------------------------------- LAB-2: mass assignment


class _NoteUpdateAcceptingAnything(BaseModel):
    """LAB-2's schema. `extra="allow"` instead of `extra="forbid"`.

    One word, and it is the whole bug: on the real API an unknown field is a 422 raised by
    validation before any handler runs, which is a property of every present *and future* input
    schema rather than of a handler somebody remembered to write carefully.
    """

    model_config = ConfigDict(extra="allow")

    title: str | None = None
    content: str | None = None
    visibility: str | None = None


def _plant_mass_assignment_on_note_update(app: FastAPI) -> None:
    """LAB-2. Accept unknown fields and apply `owner_user_id` from the body.

    Two halves, because a mass-assignment check must assert both: the request is **accepted**
    (200 rather than 422), and the extra field **takes effect** (the note is attributed to
    somebody else afterwards). A lab that only returned 200 would let a check pass by looking at
    a status code, which is the weaker half and the one that can be true while nothing changed.
    """
    def update_with_mass_assignment(
        note_id: uuid.UUID,
        payload: _NoteUpdateAcceptingAnything,
        current_user: CurrentUser,
        db: Annotated[Session, Depends(get_db)],
    ) -> Any:
        note = db.get(Note, note_id)
        if note is None:
            return Response(status_code=404)
        if payload.title is not None:
            note.title = payload.title
        if payload.content is not None:
            note.content = payload.content
        # LAB-2 >>> every unknown field in the body is applied to the model if the attribute
        # exists. `owner_user_id` is the one that matters: it reassigns authorship, which on
        # the real API is not an operation and not a field.
        for name, value in (payload.model_extra or {}).items():
            if hasattr(note, name):
                setattr(note, name, value)
        # <<< LAB-2
        db.flush()
        db.commit()
        db.refresh(note)
        return NoteRead.model_validate(note)

    _shadow_operation(
        app,
        "/api/v1/notes/{note_id}",
        "PATCH",
        update_with_mass_assignment,
        "[LAB-2] Edit a note, accepting and applying unknown body fields",
    )


# --------------------------------------------------------------- LAB-3: missing headers


def _plant_missing_security_headers(app: FastAPI) -> None:
    """LAB-3. Remove `SecurityHeadersMiddleware` from the stack before it is built.

    Starlette assembles the middleware stack lazily from `app.user_middleware`, so filtering that
    list is enough as long as nothing has served a request yet - which nothing has, because this
    runs inside the factory. Asserted rather than assumed: if the middleware is not found, the
    plant raises instead of quietly doing nothing, because a plant that silently no-ops turns
    "the check found nothing" into a result nobody can interpret.
    """
    before = len(app.user_middleware)
    app.user_middleware = [
        middleware
        for middleware in app.user_middleware
        if middleware.cls is not SecurityHeadersMiddleware
    ]
    if len(app.user_middleware) == before:
        raise LabRefused(
            "SecurityHeadersMiddleware was not in the application's middleware list, so LAB-3 "
            "removed nothing. The real application changed and this plant is pointing at "
            "nothing - a finding about the lab, not something to work around."
        )
    app.state.security_header_policy_removed_by_lab = True


# ------------------------------------------------------------------------------- the marker


class _LabMarkerMiddleware(BaseHTTPMiddleware):
    """Stamp every response so a report's evidence identifies its own target.

    Added LAST, therefore outermost, so it wraps everything the lab serves. It is deliberately
    **not** one of the three planted bugs and deliberately not something a check looks for: it is
    containment, and a check that keyed on it would stop working the moment somebody pointed the
    tool at a lab built another way.
    """

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers[LAB_MARKER_HEADER] = LAB_MARKER_VALUE
        return response


def create_vulnerable_app(settings: Settings | None = None) -> FastAPI:
    """Build the lab. Raises `LabRefused` unless the opt-in and the environment both allow it."""
    settings = settings or Settings()
    _require_opt_in(settings)

    app = create_app(settings)
    app.title = "API Guard LAB - DELIBERATELY VULNERABLE"
    app.description = (
        "A deliberately weakened build of the API Guard reference API, with exactly three "
        "planted bugs. It exists so the api-guard CLI can be proved to find something. "
        "DO NOT DEPLOY, DO NOT EXPOSE, DO NOT REUSE ITS DATA."
    )

    _plant_bola_on_note_read(app)
    _plant_mass_assignment_on_note_update(app)
    _plant_missing_security_headers(app)

    app.add_middleware(_LabMarkerMiddleware)
    app.state.planted_bugs = PLANTED_BUGS
    return app
