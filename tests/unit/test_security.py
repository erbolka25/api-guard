"""Argon2id password hashing (OWASP API2 / T2.1, ASVS 5.0 V11.4.2 + Appendix C)."""

from __future__ import annotations

import pytest
from argon2 import PasswordHasher

from app.core.security import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    hash_password,
    needs_rehash,
    verify_password,
)

PASSWORD = "correct horse battery staple"


def test_hash_is_not_the_plaintext_and_is_argon2id() -> None:
    digest = hash_password(PASSWORD)
    assert PASSWORD not in digest
    # The variant matters: argon2i and argon2d are also valid Argon2 and would be accepted by
    # the library, but only the hybrid id variant is what we committed to.
    assert digest.startswith("$argon2id$")


def test_hash_encodes_the_parameters_we_configured() -> None:
    """A regression guard: the PHC string carries the cost parameters, so this fails loudly
    if someone replaces our explicit config with the library defaults."""
    digest = hash_password(PASSWORD)
    assert f"m={ARGON2_MEMORY_COST_KIB}" in digest
    assert f"t={ARGON2_TIME_COST}" in digest
    assert f"p={ARGON2_PARALLELISM}" in digest


def test_same_password_hashed_twice_gives_different_hashes() -> None:
    """Proves per-hash salting.

    Without a unique salt, identical passwords produce identical hashes, so a leaked table
    instantly reveals which accounts share a password and lets one cracking attempt cover all
    of them (and makes precomputed rainbow tables viable).
    """
    first, second = hash_password(PASSWORD), hash_password(PASSWORD)
    assert first != second
    # Both still verify: the salt is stored inside each hash, not kept separately.
    assert verify_password(first, PASSWORD)
    assert verify_password(second, PASSWORD)


def test_verify_accepts_the_correct_password() -> None:
    assert verify_password(hash_password(PASSWORD), PASSWORD) is True


@pytest.mark.parametrize(
    "wrong",
    [
        "correct horse battery stapl",  # one character short
        "Correct horse battery staple",  # case differs
        "correct horse battery staple ",  # trailing space
        "",  # empty
        "totally different",
    ],
)
def test_verify_rejects_a_wrong_password(wrong: str) -> None:
    assert verify_password(hash_password(PASSWORD), wrong) is False


@pytest.mark.parametrize(
    "malformed",
    [
        "",
        "not-a-hash",
        "$argon2id$",
        "$argon2id$v=19$m=19456,t=2,p=1$truncated",
        "$2b$12$abcdefghijklmnopqrstuv",  # a bcrypt hash: valid, but not ours
        "$argon2id$v=19$m=19456,t=2,p=1$!!!invalid-base64!!!$!!!also-invalid!!!",
        "plaintext-password-stored-by-mistake",
    ],
)
def test_verify_returns_false_for_a_malformed_hash_without_raising(malformed: str) -> None:
    """A corrupt stored hash must be a failed login, not a 500.

    argon2-cffi signals this with InvalidHashError, which derives from ValueError rather than
    from Argon2Error - so a handler that only caught Argon2Error would let it escape. An
    exception here would also be an oracle: it distinguishes "wrong password" from "this
    account's hash is broken".
    """
    assert verify_password(malformed, PASSWORD) is False


def test_current_hash_does_not_need_rehashing() -> None:
    assert needs_rehash(hash_password(PASSWORD)) is False


def test_needs_rehash_is_true_when_parameters_are_raised() -> None:
    """Simulates the upgrade path: a hash stored under weaker parameters than we now use.

    This is what lets the cost be raised as hardware gets faster without a mass password reset:
    on each successful login the stored hash is re-made with current parameters.
    """
    weaker = PasswordHasher(
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        hash_len=32,
        salt_len=16,
    ).hash(PASSWORD)

    # Still a valid credential - raising parameters must not lock existing users out.
    assert verify_password(weaker, PASSWORD) is True
    assert needs_rehash(weaker) is True


def test_needs_rehash_is_true_for_a_malformed_hash() -> None:
    # "Needs replacing" is the safe answer for something we cannot even parse.
    assert needs_rehash("not-a-hash") is True


def test_long_password_at_the_schema_maximum_is_hashable() -> None:
    """Argon2 has no bcrypt-style 72-byte truncation, so the whole password is used."""
    long_password = "p" * 128
    digest = hash_password(long_password)
    assert verify_password(digest, long_password) is True
    # If input were silently truncated, a different password sharing a prefix would verify.
    assert verify_password(digest, "p" * 127) is False
