"""The lab's containment properties, and the presence of exactly three planted bugs.

A deliberately vulnerable application is a liability unless the reasons it cannot be mistaken for
a real one are **tested** rather than documented. Every row of the containment table in
`lab/vulnerable_app/README.md` has a test here, and the table names each one.

These are unit tests and none of them needs Docker, which is a consequence of the 2026-12-11
rewrite rather than a convenience: the lab has no database, so there is nothing to connect to.
`tests/unit/test_lab_isolation.py` is what holds that property by reading the source; this file
holds the behaviour.

**Why every client address is given explicitly.** `TestClient` presents itself as the peer
`testclient` by default, and the lab refuses any request whose peer is not a loopback address
(containment property 5). Passing `client=("127.0.0.1", ...)` is therefore not boilerplate - it is
the test saying which side of that control it is on, and
`test_a_request_from_a_non_loopback_peer_is_refused` is the other side.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from lab.vulnerable_app import (
    LAB_MARKER_HEADER,
    LAB_MARKER_VALUE,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    OMITTED_SECURITY_HEADER,
    PLANTED_BUGS,
    SECURITY_HEADERS,
    LabRefused,
    create_vulnerable_app,
)
from lab.vulnerable_app import main as lab_main

LOOPBACK_PEER = ("127.0.0.1", 48000)


@pytest.fixture
def opted_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)
    monkeypatch.delenv(lab_main.ENVIRONMENT_VARIABLE, raising=False)


def lab_client(app=None) -> TestClient:
    return TestClient(app or create_vulnerable_app(), client=LOOPBACK_PEER)


# -------------------------------------------------------------- 1. not an installed package


def test_the_lab_is_not_an_installed_package() -> None:
    """Containment property 1. `pip install -e .` must not put the lab on the import path.

    Asserted against `pyproject.toml` rather than against the installed metadata, because the
    package list is the thing a future edit would change: a new `include` glob that happened to
    match `lab*` is the way this property gets lost.
    """
    config = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    include = config["tool"]["setuptools"]["packages"]["find"]["include"]
    assert include == ["app*", "api_guard*"], (
        "the package list changed; confirm it still cannot match anything under lab/"
    )
    assert not any(glob.startswith("lab") for glob in include)


# ------------------------------------------------------------------ 2 and 3. the refusals


def test_the_lab_refuses_to_build_without_the_opt_in_phrase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Containment property 2."""
    monkeypatch.delenv(LAB_OPT_IN_VARIABLE, raising=False)
    monkeypatch.delenv(lab_main.ENVIRONMENT_VARIABLE, raising=False)
    with pytest.raises(LabRefused, match="without an explicit opt-in"):
        create_vulnerable_app()


@pytest.mark.parametrize(
    "value",
    ["", "1", "yes", "true", "YES, THIS APP IS DELIBERATELY VULNERABLE", " " + LAB_OPT_IN_PHRASE],
)
def test_only_the_exact_phrase_opts_in(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """A phrase compared for equality, not a truthy flag.

    `LAB=1` is one typo in a shell profile away from being set forever, and nobody reads a `1`.
    Case and surrounding whitespace are not forgiven, for the same reason the retyped
    confirmation in `app/scripts/platform_admin.py` is not: the typing IS the control.
    """
    monkeypatch.delenv(lab_main.ENVIRONMENT_VARIABLE, raising=False)
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, value)
    with pytest.raises(LabRefused, match="without an explicit opt-in"):
        create_vulnerable_app()


@pytest.mark.parametrize("environment", ["production", "PRODUCTION", " prod ", "live"])
def test_no_opt_in_value_makes_the_lab_buildable_in_production(
    monkeypatch: pytest.MonkeyPatch, environment: str
) -> None:
    """Containment property 3, and the ORDER of the two checks is the control being tested.

    The environment is read **before** the opt-in, so a machine with the variable exported for
    convenience still cannot build this application in production. Were it the other way round,
    the opt-in would be satisfiable and the environment check would be the only thing left - one
    edit away from being the thing somebody relaxes.

    It reads the **process environment** and never a `.env` file, which is the point of the
    rewrite: the previous version asked `Settings` - and `Settings` reads `.env`, which is how a
    knowingly vulnerable application came to be documented with a command that pointed it at the
    development database.
    """
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)
    monkeypatch.setenv(lab_main.ENVIRONMENT_VARIABLE, environment)
    with pytest.raises(LabRefused, match="refuses to build with ENVIRONMENT"):
        create_vulnerable_app()


def test_a_development_environment_still_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    """The non-vacuity half: the refusal above must be about production, not about everything."""
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)
    monkeypatch.setenv(lab_main.ENVIRONMENT_VARIABLE, "development")
    assert create_vulnerable_app() is not None


# ---------------------------------------------------------------------- 4. the marker header


def test_every_lab_response_is_marked(opted_in: None) -> None:
    """Containment property 4: a report's evidence identifies its own target.

    A reader who sees this header in an excerpt knows the finding came from the lab, and one who
    does not see it knows the finding did not - which does not depend on trusting whoever ran the
    tool to say which target they pointed it at. The sample includes a 401 and a 404 because the
    marker has to survive the responses no handler produced.
    """
    client = lab_client()
    for path in ("/api/v1/health", "/api/v1/notes", "/does-not-exist"):
        response = client.get(path)
        assert response.headers.get(LAB_MARKER_HEADER) == LAB_MARKER_VALUE, path


def test_the_refusals_are_marked_too(opted_in: None) -> None:
    """The two responses that never reach a handler: a loopback refusal and a body refusal.

    They are the responses most likely to end up in a report's evidence when something is wrong,
    so they are the ones that most need to name their own target.
    """
    app = create_vulnerable_app()
    refused_peer = TestClient(app, client=("10.0.0.9", 1234)).get("/api/v1/health")
    assert refused_peer.status_code == 403
    assert refused_peer.headers.get(LAB_MARKER_HEADER) == LAB_MARKER_VALUE

    oversized = lab_client(app).post(
        "/api/v1/auth/login",
        content=b'{"password":"' + b"a" * (lab_main.MAX_BODY_BYTES + 1) + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    assert oversized.headers.get(LAB_MARKER_HEADER) == LAB_MARKER_VALUE


def test_the_real_application_carries_no_lab_marker() -> None:
    """The non-vacuity half of the tests above: the marker must distinguish, not merely exist."""
    response = TestClient(create_app()).get("/api/v1/health")
    assert LAB_MARKER_HEADER not in response.headers


# ------------------------------------------------------------------ 5. loopback peers only


@pytest.mark.parametrize("peer", ["10.0.0.9", "192.168.1.4", "203.0.113.7", "testclient"])
def test_a_request_from_a_non_loopback_peer_is_refused(opted_in: None, peer: str) -> None:
    """Containment property 5, and the reason it exists rather than a sentence in a README.

    Binding `127.0.0.1` is a promise about one command line. This is a property of the running
    application: a port forward, a reverse proxy or an `0.0.0.0` bind all present a non-loopback
    peer, and all three get HTTP 403 before any handler runs. "Do not expose it" becomes "it does
    not work when exposed", which is the difference between an instruction and a control.
    """
    response = TestClient(create_vulnerable_app(), client=(peer, 1234)).get("/api/v1/health")
    assert response.status_code == 403
    assert "loopback clients only" in response.text


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1"])
def test_a_loopback_peer_is_served(opted_in: None, peer: str) -> None:
    """The non-vacuity half: the refusal above must distinguish peers, not refuse everything."""
    response = TestClient(create_vulnerable_app(), client=(peer, 1234)).get("/api/v1/health")
    assert response.status_code == 200


# -------------------------------------------------------- 6. nothing durable, nothing shared


def test_two_labs_in_one_process_share_no_state(opted_in: None) -> None:
    """Containment property 6: the state is per application instance, not per module.

    A module-level dictionary would have been simpler and would have reintroduced the exact class
    of bug the rewrite removed - shared mutable state between two applications in one process,
    which is what forced the previous lab's plants to shadow routes rather than remove them.
    """
    first, second = lab_client(), lab_client()
    credentials = {"email": "a@api-guard-probe.example.com", "password": "a-long-password-12"}
    assert first.post("/api/v1/auth/register", json=credentials).status_code == 201
    # The same address registers cleanly on the second lab, which it could not do if the two
    # shared a store - and 409 is what the first one answers for a repeat.
    assert second.post("/api/v1/auth/register", json=credentials).status_code == 201
    assert first.post("/api/v1/auth/register", json=credentials).status_code == 409


def test_building_the_lab_does_not_weaken_a_real_app_built_afterwards(opted_in: None) -> None:
    """True by construction since the rewrite, and still asserted.

    The previous lab weakened a shared `APIRouter`, so this was the property most at risk: a lab
    that damages its own control group turns "Confirmed against the lab, Passed against the real
    API" into a comparison of two weakened programs. Keeping the test means a future lab that
    reached into the application again would fail here rather than quietly invalidate the proof.
    """
    lab = create_vulnerable_app()
    real = create_app()

    lab_response = lab_client(lab).get("/api/v1/health")
    real_response = TestClient(real).get("/api/v1/health")

    assert OMITTED_SECURITY_HEADER not in lab_response.headers, "LAB-3 did not take effect"
    assert OMITTED_SECURITY_HEADER in real_response.headers, (
        "building the lab damaged the control group"
    )


def test_authentication_is_still_required_so_lab_1_is_object_level_only(opted_in: None) -> None:
    """The planted BOLA must not be reachable anonymously.

    A lab that simply turned authentication off would be testing a different and much easier
    thing, and a check that passed against it would prove nothing about object-level
    authorization - which is the control this project spends most of its design on.
    """
    response = lab_client().get("/api/v1/notes/11111111-1111-1111-1111-111111111111")
    assert response.status_code == 401


# --------------------------------------------------------------- exactly three planted bugs


def test_there_are_exactly_three_planted_bugs_and_each_names_its_check() -> None:
    """Asserted as an equality: the failure that matters is a bug being ADDED.

    `found_by` is the contract between the lab and the tool, so it may not be blank - a planted
    bug with no named check is a weakness nobody is using to prove anything.
    """
    assert [bug.bug_id for bug in PLANTED_BUGS] == ["LAB-1", "LAB-2", "LAB-3"]
    assert {bug.found_by for bug in PLANTED_BUGS} == {
        "cross-tenant-authorization",
        "mass-assignment",
        "security-headers",
    }
    for bug in PLANTED_BUGS:
        assert bug.owasp.startswith("API")
        assert bug.what_is_wrong and bug.how_it_is_observable


def test_each_planted_bug_is_marked_inline_in_the_source() -> None:
    """"Clearly labelled" is a claim a reader has to be able to check, so it is checked here.

    Each bug has an opening `# LAB-n >>>` and a closing `# <<< LAB-n` around the lines that are
    the bug, so somebody reading the file does not have to infer which part is deliberate.
    """
    source = Path("lab/vulnerable_app/main.py").read_text(encoding="utf-8")
    for bug in PLANTED_BUGS:
        assert source.count(f"# {bug.bug_id} >>>") == 1, bug.bug_id
        assert source.count(f"# <<< {bug.bug_id}") == 1, bug.bug_id


def test_the_readme_documents_every_planted_bug_and_every_check() -> None:
    """A planted bug missing from the README is an undocumented backdoor in a file whose entire
    value is that a reader can see all of it."""
    readme = Path("lab/vulnerable_app/README.md").read_text(encoding="utf-8")
    for bug in PLANTED_BUGS:
        assert bug.bug_id in readme
        assert bug.found_by in readme
    assert "DO NOT DEPLOY" in readme


def test_a_plant_that_would_do_nothing_refuses_to_build(
    opted_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A silent no-op plant turns "the check found nothing" into a result nobody can interpret.

    Proved by making LAB-3 vacuous - putting the omitted header back into the dictionary the
    middleware sends - and asserting the factory refuses rather than serving an application whose
    planted bug is not planted.
    """
    monkeypatch.setitem(SECURITY_HEADERS, OMITTED_SECURITY_HEADER, "default-src 'none'")
    with pytest.raises(LabRefused, match="the plant would do nothing"):
        create_vulnerable_app()


def test_the_lab_serves_only_the_endpoints_the_checks_need(opted_in: None) -> None:
    """The lab is not a second implementation of the API and must not grow into one.

    Asserted as an equality so that a route added here is a decision somebody makes on purpose:
    every endpoint exists because a check exercises it, and an endpoint nothing exercises is
    surface with no purpose in an application that is vulnerable on purpose.
    """
    app = create_vulnerable_app()
    served = {
        (method, route.path)
        for route in app.routes
        for method in getattr(route, "methods", ()) or ()
        if route.path.startswith("/api/")
    }
    assert served == {
        ("GET", "/api/v1/health"),
        ("POST", "/api/v1/auth/register"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/workspaces"),
        ("GET", "/api/v1/notes"),
        ("POST", "/api/v1/notes"),
        ("GET", "/api/v1/notes/{note_id}"),
        ("PATCH", "/api/v1/notes/{note_id}"),
    }
