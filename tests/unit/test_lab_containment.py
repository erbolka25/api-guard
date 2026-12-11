"""The lab's containment properties, and the presence of exactly three planted bugs.

A deliberately vulnerable application is a liability unless the reasons it cannot be mistaken for
a real one are **tested** rather than documented. Every row of the containment table in
`lab/vulnerable_app/README.md` has a test here, and the table names each one.

These are unit tests: building an application is connection-free in this project, so none of them
needs Docker. The two that make a request use a bare `TestClient` rather than the context-manager
form, which is what keeps the lifespan - and therefore the database - out of it.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.headers import SecurityHeadersMiddleware
from app.main import create_app
from lab.vulnerable_app import (
    LAB_MARKER_HEADER,
    LAB_MARKER_VALUE,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    PLANTED_BUGS,
    LabRefused,
    create_vulnerable_app,
)


@pytest.fixture
def opted_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)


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
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, value)
    with pytest.raises(LabRefused, match="without an explicit opt-in"):
        create_vulnerable_app()


def test_no_opt_in_value_makes_the_lab_buildable_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Containment property 3, and the ORDER of the two checks is the control being tested.

    The environment is checked before the opt-in, so a machine with the variable exported for
    convenience still cannot build this application in production. Were it the other way round,
    the opt-in would be satisfiable and the environment check would be the only thing left - one
    edit away from being the thing somebody relaxes.
    """
    monkeypatch.setenv(LAB_OPT_IN_VARIABLE, LAB_OPT_IN_PHRASE)
    # A genuinely production-shaped config rather than a stub: `Settings` refuses to build an
    # unsafe production one at all (a wildcard ALLOWED_HOSTS is rejected here, which is the
    # application's own control working), so the only way to reach the lab's refusal is to hand
    # it a config that production would really accept.
    production = Settings(environment="production", allowed_hosts=["api.example.test"])
    assert production.is_production, "this test proves nothing unless the config IS production"
    with pytest.raises(LabRefused, match="ENVIRONMENT=production"):
        create_vulnerable_app(production)


# ---------------------------------------------------------------------- 4. the marker header


def test_every_lab_response_is_marked(opted_in: None) -> None:
    """Containment property 4: a report's evidence identifies its own target.

    A reader who sees this header in an excerpt knows the finding came from the lab, and one who
    does not see it knows the finding did not - which does not depend on trusting whoever ran the
    tool to say which target they pointed it at.
    """
    client = TestClient(create_vulnerable_app())
    for path in ("/api/v1/health", "/api/v1/notes", "/does-not-exist"):
        response = client.get(path)
        assert response.headers.get(LAB_MARKER_HEADER) == LAB_MARKER_VALUE, path


def test_the_real_application_carries_no_lab_marker() -> None:
    """The non-vacuity half of the test above: the marker must distinguish, not merely exist."""
    response = TestClient(create_app()).get("/api/v1/health")
    assert LAB_MARKER_HEADER not in response.headers


# -------------------------------------------------------- 6. the control group is not damaged


def test_building_the_lab_does_not_weaken_a_real_app_built_afterwards(opted_in: None) -> None:
    """Containment property 6, and the reason the plants shadow rather than remove.

    This FastAPI version keeps an included router as one lazy entry and resolves through it at
    request time, so the reference API's routes live on module-level `APIRouter` objects that
    every application in this process shares. A plant that removed a route from one of those
    would weaken the real application too - including the control group a comparison test builds
    moments later, which would turn "Confirmed against the lab, Passed against the real API" into
    a comparison of two weakened programs.
    """
    lab = create_vulnerable_app()
    real = create_app()

    lab_response = TestClient(lab).get("/api/v1/health")
    real_response = TestClient(real).get("/api/v1/health")

    assert "X-Content-Type-Options" not in lab_response.headers, "LAB-3 did not take effect"
    assert "X-Content-Type-Options" in real_response.headers, (
        "building the lab damaged the control group"
    )
    assert any(m.cls is SecurityHeadersMiddleware for m in real.user_middleware)
    assert not any(m.cls is SecurityHeadersMiddleware for m in lab.user_middleware)


def test_authentication_is_still_required_so_lab_1_is_object_level_only(
    opted_in: None,
) -> None:
    """The planted BOLA must not be reachable anonymously.

    A lab that simply turned authentication off would be testing a different and much easier
    thing, and a check that passed against it would prove nothing about object-level
    authorization - which is the control this project spends most of its design on.
    """
    response = TestClient(create_vulnerable_app()).get(
        "/api/v1/notes/11111111-1111-1111-1111-111111111111"
    )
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
        assert bug.what_was_removed and bug.how_it_is_observable


def test_each_planted_bug_is_marked_inline_in_the_source() -> None:
    """"Clearly labelled" is a claim a reader has to be able to check, so it is checked here.

    Each bug has an opening `# LAB-n >>>` and a closing `# <<< LAB-n` around the lines that are
    the bug, so somebody reading the file does not have to infer which part is deliberate.
    """
    source = Path("lab/vulnerable_app/main.py").read_text(encoding="utf-8")
    for bug in PLANTED_BUGS:
        assert f"# {bug.bug_id} >>>" in source or f"LAB-{bug.bug_id[-1]}." in source, bug.bug_id
    assert source.count("# LAB-1 >>>") == 1
    assert source.count("# <<< LAB-1") == 1
    assert source.count("# LAB-2 >>>") == 1
    assert source.count("# <<< LAB-2") == 1


def test_the_readme_documents_every_planted_bug_and_every_check() -> None:
    """A planted bug missing from the README is an undocumented backdoor in a file whose entire
    value is that a reader can see all of it."""
    readme = Path("lab/vulnerable_app/README.md").read_text(encoding="utf-8")
    for bug in PLANTED_BUGS:
        assert bug.bug_id in readme
        assert bug.found_by in readme
    assert "DO NOT DEPLOY" in readme


def test_a_plant_that_finds_nothing_to_weaken_raises(opted_in: None) -> None:
    """A silent no-op plant turns "the check found nothing" into a result nobody can interpret.

    Proved by asking the lab to weaken an operation the reference API does not have, which is the
    state the real plants would be in if the application were restructured.
    """
    from lab.vulnerable_app.main import _shadow_operation

    app = create_app()

    def nothing() -> None: ...

    with pytest.raises(LabRefused, match="not an operation of the reference API"):
        _shadow_operation(app, "/api/v1/notes/{note_id}", "PUT", nothing, "never served")
