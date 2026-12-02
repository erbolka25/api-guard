"""The start-up privilege predicate, in isolation (Phase 2e / decision D7).

These are the cases that are awkward to arrange against a real cluster - a role that is a
superuser *and* owns tables, a role with `CREATEROLE` and nothing else - and they are the cases
that matter, because each attribute alone voids the model. The integration half
(`tests/integration/test_database_privileges.py`) proves the facts are really read from the
catalog; this half proves the verdict on a given set of facts is right.

Why the predicate is a pure function at all, rather than a method that queries. Because the
interesting input is a role that this project does not have and should never create. Testing
"a superuser is refused" by making a superuser would mean the test suite can create superusers.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from app.db.privileges import RoleFacts, privilege_problems

CONSTRAINED = RoleFacts(
    role_name="apiguard_app",
    is_superuser=False,
    bypasses_rls=False,
    can_create_databases=False,
    can_create_roles=False,
    can_create_in_schema=False,
    owned_table_count=0,
)


def test_a_constrained_role_has_no_problems() -> None:
    assert privilege_problems(CONSTRAINED) == []


# Each attribute on its own, because each one on its own is sufficient to void the model and a
# test that only checked the combination would pass for a role with exactly one of them.
@pytest.mark.parametrize(
    ("attribute", "value", "expected_fragment"),
    [
        ("is_superuser", True, "SUPERUSER"),
        ("bypasses_rls", True, "BYPASSRLS"),
        ("can_create_roles", True, "CREATEROLE"),
        ("can_create_databases", True, "CREATEDB"),
        ("can_create_in_schema", True, "CREATE on schema public"),
        ("owned_table_count", 1, "owns"),
    ],
)
def test_each_excess_privilege_is_reported_on_its_own(
    attribute: str, value: object, expected_fragment: str
) -> None:
    problems = privilege_problems(replace(CONSTRAINED, **{attribute: value}))
    assert len(problems) == 1
    assert expected_fragment in problems[0]


def test_owning_a_single_table_is_enough() -> None:
    """One owned table is the whole finding, not a proportion of one.

    `ALTER TABLE audit_events DISABLE TRIGGER ALL` needs ownership of exactly one table - that
    one. A check that tolerated "only a few" would tolerate the only one that matters.
    """
    assert privilege_problems(replace(CONSTRAINED, owned_table_count=1))
    assert "1 table(s)" in privilege_problems(replace(CONSTRAINED, owned_table_count=1))[0]


def test_every_problem_is_reported_at_once() -> None:
    """Not just the first. A deployment that is handed one problem, fixes it, restarts, and is
    handed the next has learned that the control is adversarial rather than informative."""
    problems = privilege_problems(
        RoleFacts(
            role_name="apiguard",
            is_superuser=True,
            bypasses_rls=True,
            can_create_databases=True,
            can_create_roles=True,
            can_create_in_schema=True,
            owned_table_count=6,
        )
    )
    assert len(problems) == 6


def test_the_role_name_appears_in_every_problem_and_no_credential_can() -> None:
    """The name is included because the operator is holding four URLs and needs to know which
    role is being complained about. It is not a secret - it travels in the connection handshake
    and is in `.env.example`. A password is, so the message is built from the role name and
    fixed strings only, and `RoleFacts` deliberately carries no URL for one to leak from."""
    problems = privilege_problems(replace(CONSTRAINED, is_superuser=True, owned_table_count=3))
    assert problems
    assert all("apiguard_app" in problem for problem in problems)
    assert not any("@" in problem or "postgresql" in problem for problem in problems)
    assert set(vars(CONSTRAINED)) == {
        "role_name",
        "is_superuser",
        "bypasses_rls",
        "can_create_databases",
        "can_create_roles",
        "can_create_in_schema",
        "owned_table_count",
    }
