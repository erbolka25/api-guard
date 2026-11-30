"""Configurable Argon2id cost parameters and their hard floor.

The cost parameters ARE the strength of password hashing: there is no other mechanism that
makes a leaked hash table expensive to crack. Making them tunable per deployment is necessary
(the ceiling is a property of the machine's RAM and its concurrent login rate, not of the
code), but a tunable security parameter with no floor is a security parameter that will
eventually be tuned to nothing - usually by someone making a slow login or a slow test suite
faster. These tests pin down both halves: the knob works, and it cannot go below the standard.

Reference: OWASP/ASVS 5.0 Appendix C publishes a curve, not a point -
t=1->47104, t=2->19456, t=3->12288, t=4->9216, t=5->7168 KiB, all with p=1.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from app.core.config import InsecureConfigurationError
from app.core.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    DEFAULT_PARAMS,
    OWASP_MIN_MEMORY_KIB_BY_TIME_COST,
    Argon2Params,
    argon2_parameter_problems,
    current_params,
    hash_password,
    minimum_memory_kib,
    needs_rehash,
    verify_password,
)
from app.main import create_app
from tests.conftest import make_settings

# ------------------------------------------------------------------ defaults are unchanged


def test_defaults_are_the_values_phase_2a_shipped() -> None:
    """Making the parameters configurable must not have changed what they are.

    Phase 2a measured 24.34 ms median verify time at t=2/m=19456/p=1 and recorded it in the
    roadmap DoD. If a refactor quietly moved the default, that measurement - and the DoD item
    resting on it - would be describing a configuration that no longer exists.
    """
    assert DEFAULT_PARAMS == Argon2Params(time_cost=2, memory_cost_kib=19456, parallelism=1)
    assert (ARGON2_TIME_COST, ARGON2_MEMORY_COST_KIB, ARGON2_PARALLELISM) == (2, 19456, 1)


def test_settings_defaults_match_the_code_defaults() -> None:
    assert make_settings().argon2_params == DEFAULT_PARAMS


def test_an_unconfigured_process_hashes_with_the_defaults() -> None:
    digest = hash_password("correct horse battery staple")
    assert f"m={DEFAULT_PARAMS.memory_cost_kib}" in digest
    assert f"t={DEFAULT_PARAMS.time_cost}" in digest
    assert f"p={DEFAULT_PARAMS.parallelism}" in digest


# ------------------------------------------------------------------ the floor (the curve)


@pytest.mark.parametrize(
    ("time_cost", "floor"), sorted(OWASP_MIN_MEMORY_KIB_BY_TIME_COST.items())
)
def test_each_published_row_of_the_curve_is_on_the_floor(time_cost: int, floor: int) -> None:
    """Sitting exactly on a published row is allowed: the standard says "at least"."""
    assert minimum_memory_kib(time_cost) == floor
    assert argon2_parameter_problems(Argon2Params(time_cost, floor, 1)) == []
    # One KiB below the same row is not.
    assert argon2_parameter_problems(Argon2Params(time_cost, floor - 1, 1)) != []


def test_the_curve_is_not_extrapolated_below_its_last_published_row() -> None:
    """t=9 must not be allowed less memory than t=5.

    The curve trades memory away as passes increase, so a naive extrapolation would keep
    lowering the memory floor forever and end up permitting a configuration no standard ever
    endorsed. Above the last published row we hold that row's floor, which is strictly
    stronger than it (same memory, more passes).
    """
    assert minimum_memory_kib(9) == OWASP_MIN_MEMORY_KIB_BY_TIME_COST[5]
    assert argon2_parameter_problems(Argon2Params(9, 7168, 1)) == []
    assert argon2_parameter_problems(Argon2Params(9, 7167, 1)) != []


@pytest.mark.parametrize(
    ("params", "expected_fragment"),
    [
        # Memory halved: the single most likely real-world weakening, because it is what makes
        # a slow login or a slow test suite fast.
        (Argon2Params(2, 9728, 1), "ARGON2_MEMORY_KIB=9728"),
        # Argon2's own library default memory, but with only one pass: t=1 needs 47104, so
        # 65536/1 passes while 19456/1 does not. A plausible "I used the library default" edit.
        (Argon2Params(1, 19456, 1), "ARGON2_MEMORY_KIB=19456"),
        (Argon2Params(0, 19456, 1), "ARGON2_TIME_COST=0"),
        (Argon2Params(2, 19456, 0), "ARGON2_PARALLELISM=0"),
        (Argon2Params(2, 8, 1), "ARGON2_MEMORY_KIB=8"),
    ],
)
def test_below_floor_parameters_are_reported(
    params: Argon2Params, expected_fragment: str
) -> None:
    problems = argon2_parameter_problems(params)
    assert problems, f"{params} should have been rejected"
    assert any(expected_fragment in problem for problem in problems)


def test_all_problems_are_reported_at_once() -> None:
    """One problem per restart would mean three restarts to fix three typos."""
    problems = argon2_parameter_problems(Argon2Params(0, 8, 0))
    assert len(problems) == 3


# ------------------------------------------------------------------ Settings refuses to start


@pytest.mark.parametrize(
    "overrides",
    [
        {"argon2_memory_kib": 9728},  # below the t=2 row
        {"argon2_time_cost": 1},  # t=1 needs 47104, not the default 19456
        {"argon2_memory_kib": 12288, "argon2_time_cost": 2},  # right for t=3, not for t=2
    ],
)
def test_weak_parameters_refuse_to_start_in_any_environment(overrides: dict[str, int]) -> None:
    """Not production-only, deliberately.

    A placeholder SECRET_KEY or DEBUG=true is something a developer needs locally, so gating
    those on the environment costs nothing. Weak hashing buys a developer nothing but a faster
    test run, and the value comes from the environment - which is precisely what differs
    between a laptop and a server. So it fails everywhere.
    """
    for environment in ("development", "test", "production"):
        extra: dict[str, object] = {"environment": environment}
        if environment == "production":
            extra["secret_key"] = "x" * 64
        with pytest.raises(InsecureConfigurationError, match="weak password hashing"):
            make_settings(**extra, **overrides)


def test_the_refusal_message_names_the_bad_value_and_the_floor_it_missed() -> None:
    """Note what this test documents by what it CANNOT reach.

    ``argon2_time_cost=0`` and ``argon2_parallelism=0`` never get as far as this validator:
    pydantic's ``ge=1`` field bounds reject them first with a ValidationError. So two
    independent mechanisms guard these settings, and the floor validator only ever sees values
    that are structurally plausible. Below-floor *memory* is the case only the floor catches,
    because 9728 is a perfectly valid positive integer.
    """
    with pytest.raises(InsecureConfigurationError) as exc_info:
        make_settings(argon2_memory_kib=9728)

    message = str(exc_info.value)
    # Cost parameters are public - they are printed inside every stored PHC string - so naming
    # them is safe and is the only way the message is actionable. Contrast with SECRET_KEY,
    # whose refusal must NOT echo the value.
    assert "ARGON2_MEMORY_KIB=9728" in message
    assert "19456" in message  # the floor it missed
    assert "ARGON2_TIME_COST=2" in message  # and which time cost that floor belongs to


@pytest.mark.parametrize(
    "overrides",
    [
        {"argon2_memory_kib": 4_194_305},  # 4 GiB per hash: a typo, not a hardening
        {"argon2_time_cost": 21},
        {"argon2_parallelism": 17},
    ],
)
def test_absurdly_high_parameters_are_also_rejected(overrides: dict[str, int]) -> None:
    """The floor is not the only bound.

    A fat-fingered 194560000 would try to allocate ~185 GiB for every login, which fails
    closed in the worst way: the process starts, and then every authentication attempt dies on
    a memory error. Caught by pydantic's field bounds, so this raises ValidationError rather
    than InsecureConfigurationError - a different mechanism, which is why it has its own test.
    """
    with pytest.raises(Exception) as exc_info:  # noqa: B017 - pydantic ValidationError
        make_settings(**overrides)
    assert "InsecureConfigurationError" not in type(exc_info.value).__name__


# ------------------------------------------------------------------ the knob actually works


def test_configured_parameters_reach_the_stored_hash(
    argon2_params: Callable[[Argon2Params], None],
) -> None:
    stronger = Argon2Params(time_cost=3, memory_cost_kib=20480, parallelism=1)
    assert argon2_parameter_problems(stronger) == []

    argon2_params(stronger)
    digest = hash_password("correct horse battery staple")

    assert current_params() == stronger
    assert "t=3" in digest
    assert "m=20480" in digest


def test_create_app_installs_the_configured_parameters(
    argon2_params: Callable[[Argon2Params], None],
) -> None:
    """The settings value has to actually be installed, not merely validated.

    Without the configure_password_hashing() call in create_app(), every test above would
    still pass and the deployment setting would do nothing at all.
    """
    argon2_params(DEFAULT_PARAMS)  # registers the restore; create_app does the change
    settings = make_settings(argon2_time_cost=3, argon2_memory_kib=20480)

    create_app(settings)

    assert current_params() == Argon2Params(3, 20480, 1)


def test_raising_the_configured_cost_marks_existing_hashes_for_rehash(
    argon2_params: Callable[[Argon2Params], None],
) -> None:
    """The migration path for a deployment that tunes the cost upwards.

    This is the whole reason raising parameters is safe: the old hash still verifies (nobody
    is locked out), and it is flagged so the next successful login replaces it.
    """
    password = "correct horse battery staple"
    old_digest = hash_password(password)
    assert needs_rehash(old_digest) is False

    argon2_params(Argon2Params(time_cost=3, memory_cost_kib=20480, parallelism=1))

    assert verify_password(old_digest, password) is True
    assert needs_rehash(old_digest) is True


def test_the_fixture_restores_the_process_parameters() -> None:
    """Guards the guard: the module state is shared, so a leaked change would silently alter
    the cost of every test that runs after it."""
    assert current_params() == DEFAULT_PARAMS
