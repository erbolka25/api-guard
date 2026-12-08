"""The Phase 4a capacity settings: their bounds, and the arithmetic behind each default.

Why the *arithmetic* is asserted and not only the bounds. Each of these five numbers was derived
from something - the largest legitimate request body, a memory budget, a verify time - and the
derivation is written down in `app/core/config.py`. A test that only checked `ge`/`le` would let
somebody change a default from 128 KiB to 8 MiB without a single failure, leaving a comment that
explains a number the code no longer uses. These tests pin the defaults to the *reason* for them,
so changing a number means updating the reason in the same commit.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.security import ARGON2_MEMORY_COST_KIB
from app.models.note import NOTE_CONTENT_MAX_LENGTH, NOTE_TITLE_MAX_LENGTH
from tests.conftest import make_settings

#: The worst-case bytes one source character can occupy inside a JSON string body. Not 4 (raw
#: UTF-8): JSON permits a client to send any character as `\uXXXX`, which is six ASCII bytes, and
#: a control character is one UTF-8 byte but still six escaped. So the per-character maximum we
#: size for is the escape form, not the encoding form.
WORST_CASE_BYTES_PER_CHARACTER = 6


def test_the_body_ceiling_covers_the_largest_legitimate_request() -> None:
    """The ceiling must fit a maximal note, including a fully ``\\uXXXX``-escaped body.

    This is the arithmetic from `Settings`, re-derived from the two constants it was derived
    from rather than from a number copied out of it. If `NOTE_CONTENT_MAX_LENGTH` is ever
    raised, this test fails and says so - which is the only reliable way the two numbers stay
    related, since nothing else in the code connects a schema bound to a middleware limit.
    """
    settings = make_settings()
    content = NOTE_CONTENT_MAX_LENGTH * WORST_CASE_BYTES_PER_CHARACTER
    title = NOTE_TITLE_MAX_LENGTH * WORST_CASE_BYTES_PER_CHARACTER
    # Keys, braces, quotes, commas, `visibility` and a `workspace_id` UUID. Generous: the real
    # envelope is under 150 bytes, and rounding up keeps the test from failing on a field added
    # later rather than on the limit becoming wrong.
    envelope = 512

    assert settings.max_request_body_bytes >= content + title + envelope, (
        "MAX_REQUEST_BODY_BYTES no longer fits a maximal note; "
        "re-derive it (the arithmetic is in app/core/config.py)"
    )
    # 128 KiB exactly, so a drift in either direction is visible rather than merely sufficient.
    assert settings.max_request_body_bytes == 131_072


def test_the_body_ceiling_does_not_silently_accommodate_a_megabyte() -> None:
    """A ceiling far above the largest legitimate body is a ceiling that bounds nothing.

    The pair with the test above: that one is the floor the control must clear to be *usable*,
    this is the roof it must stay under to be *useful*. 1 MiB is the chosen roof because at that
    size the limit stops being derived from anything - it is eight times the largest request this
    API can legitimately receive, and a number nobody can defend is a number that drifts.
    """
    assert make_settings().max_request_body_bytes <= 1_048_576


@pytest.mark.parametrize("value", [0, 1_023, 10_485_761])
def test_an_out_of_range_body_ceiling_is_refused(value: int) -> None:
    """0 and 1 KiB are outages dressed as controls; 10 MiB+ is not a ceiling.

    A limit of 0 refuses every request carrying a body - the same mistake as a rate limit of 0.
    1 KiB would refuse a legitimate note, so the floor is set where the smallest *defensible*
    deployment sits rather than at 1.
    """
    with pytest.raises(ValidationError):
        make_settings(max_request_body_bytes=value)


def test_the_hashing_cap_times_the_memory_cost_is_the_stated_budget() -> None:
    """8 x 19 456 KiB = 152 MiB. The product is the number that matters, so it is the assertion.

    `MAX_CONCURRENT_PASSWORD_HASHES` on its own means nothing: the resource being bounded is
    memory, and the memory is the cap multiplied by `ARGON2_MEMORY_KIB`. Raising the Argon2
    memory cost without lowering this cap is exactly how a parameter that is "stronger" on paper
    becomes a denial-of-service lever against yourself, which the Argon2 block has warned about
    since Phase 2a with nothing enforcing it. This is the thing that enforces it.
    """
    settings = make_settings()
    budget_mib = settings.max_concurrent_password_hashes * ARGON2_MEMORY_COST_KIB / 1024

    assert settings.max_concurrent_password_hashes == 8
    assert budget_mib == 152.0
    assert budget_mib <= 256, (
        "the worst-case resident cost of concurrent hashing exceeds the stated budget; "
        "lower MAX_CONCURRENT_PASSWORD_HASHES or re-derive the budget in app/core/config.py"
    )


@pytest.mark.parametrize("value", [0, -1, 257])
def test_an_out_of_range_hashing_cap_is_refused(value: int) -> None:
    """A cap of 0 admits nobody; 257 at 19 MiB each is ~4.9 GiB and is not a cap."""
    with pytest.raises(ValidationError):
        make_settings(max_concurrent_password_hashes=value)


def test_the_wait_ceiling_is_short_and_may_be_zero() -> None:
    """250 ms by default, and 0 is a legal configuration meaning "refuse, do not wait".

    Zero must be *allowed* and must not be the default, and both halves matter. Allowed, because
    a deployment that would rather shed load than queue is making a defensible choice and should
    not have to patch the code to make it. Not the default, because refusing on the first instant
    of contention would 503 an honest burst of nine simultaneous logins that the queue drains in
    24 ms - a control that fires on normal traffic is a control somebody switches off.
    """
    settings = make_settings()
    assert settings.password_hash_wait_timeout_ms == 250
    assert make_settings(password_hash_wait_timeout_ms=0).password_hash_wait_timeout_ms == 0
    # Comfortably inside a client's patience, and far inside any sane proxy read timeout. Above
    # this, waiting stops being an absorber of bursts and becomes the attack: each waiter holds
    # a connection and a worker thread for the duration.
    assert settings.password_hash_wait_timeout_ms <= 1_000


def test_a_wait_ceiling_beyond_five_seconds_is_refused() -> None:
    with pytest.raises(ValidationError):
        make_settings(password_hash_wait_timeout_ms=5_001)


def test_the_lock_timeout_is_below_the_statement_timeout() -> None:
    """The ordering is the control, not a coincidence of two defaults.

    If `lock_timeout` were the larger of the two, a request blocked waiting for 3c-1's
    ``SELECT ... FOR UPDATE`` would hit the statement timeout first and be reported as SQLSTATE
    57014 - a slow query - instead of 55P03, a lock wait. The two conditions have completely
    different causes and completely different fixes, and they would become indistinguishable in
    the log at exactly the moment the difference matters.
    """
    settings = make_settings()
    assert settings.statement_timeout_ms == 5_000
    assert settings.lock_timeout_ms == 2_000
    assert settings.lock_timeout_ms < settings.statement_timeout_ms


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("statement_timeout_ms", 99),
        ("statement_timeout_ms", 120_001),
        ("lock_timeout_ms", 49),
        ("lock_timeout_ms", 120_001),
    ],
)
def test_an_out_of_range_database_timeout_is_refused(field: str, value: int) -> None:
    """Both floors exist because 0 means **no timeout** in PostgreSQL, not "time out at once".

    That is the trap worth a test: `statement_timeout = 0` disables the limit entirely, so a
    field that accepted 0 would turn the safest-looking configuration value into the one that
    removes the control. The floors put the disabling value outside the range, so it cannot be
    reached from the environment at all.
    """
    with pytest.raises(ValidationError):
        make_settings(**{field: value})
