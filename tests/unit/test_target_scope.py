"""The scope control: what this tool may and may not be pointed at.

These are the most important tests in `api_guard/`. Everything else in the package produces a
finding; this module decides whether a socket may be opened at all, and `CLAUDE.md`'s first hard
rule - localhost only, never an external host, not even to verify something - is enforced here or
nowhere.

**No test in this file performs a real DNS lookup or opens a real socket.** The resolver is
injected, and every refusal that could reach the network is written so the refusal happens
*before* resolution. That is not only for speed: a test suite that resolved `example.com` to
check that `example.com` is refused would be sending traffic to establish that it must not.
"""

from __future__ import annotations

import ipaddress
import socket
from datetime import date
from pathlib import Path

import pytest

from api_guard.target_scope import (
    ALLOWED_SCHEMES,
    BUILT_IN_HOSTS,
    LOCAL_LAB,
    MIN_FIELD_LENGTH,
    PROFILES,
    REQUIRED_FIELDS,
    Profile,
    ScopeEntry,
    ScopeRefusal,
    built_in_entry,
    host_of,
    load_scope_file,
    normalise_base_url,
    resolve_target,
)

TODAY = date(2026, 12, 11)


def resolver_returning(*addresses: str):
    """A stand-in for `socket.getaddrinfo` that answers with exactly these addresses.

    Shaped like the real thing - a list of 5-tuples whose last element is the sockaddr - because
    a fake that returned bare strings would let the production code index the wrong element and
    still pass. It records its calls so a test can assert resolution did NOT happen.
    """
    calls: list[str] = []

    def resolve(host: str, port: object = None):  # noqa: ARG001 - the signature is the contract
        calls.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses
        ]

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


def resolver_that_fails():
    def resolve(host: str, port: object = None):
        raise OSError("Name or service not known")

    return resolve


def never_called_resolver():
    def resolve(host: str, port: object = None):  # pragma: no cover - that is the assertion
        raise AssertionError(
            f"the scope control resolved {host!r}; this refusal must happen before any lookup"
        )

    return resolve


def scope_entry(base_url: str, *, expires: date | None = date(2099, 1, 1)) -> ScopeEntry:
    return ScopeEntry(
        base_url=normalise_base_url(base_url),
        authorized_by="the owner, in writing",
        purpose="the isolated lab",
        expires=expires,
        source="test",
    )


# --------------------------------------------------------------------- the built-in allow-list


@pytest.mark.parametrize(
    ("target", "addresses"),
    [
        ("http://127.0.0.1:8000", ()),
        ("http://127.0.0.1", ()),
        ("https://127.0.0.1:8443", ()),
        ("http://[::1]:8000", ()),
        ("http://localhost:8000", ("127.0.0.1", "::1")),
    ],
)
def test_a_loopback_target_is_in_scope(target: str, addresses: tuple[str, ...]) -> None:
    entry = resolve_target(
        target,
        today=TODAY,
        resolver=resolver_returning(*addresses) if addresses else never_called_resolver(),
    )
    assert entry.source == "built-in"
    assert entry.expires is None


def test_a_loopback_address_that_is_not_127_0_0_1_still_needs_a_scope_entry() -> None:
    """`127.0.0.2` IS loopback and the profile rule would pass it. The allow-list refuses it
    anyway, and that is the design rather than an oversight.

    Two independent gates, and the narrow one first: the built-in list is three *names* that
    need no human authorisation, not "anything that turns out to be loopback". A second lab
    instance on a second loopback address is authorised by writing an entry for it - which is
    one line, dated and signed, and is the whole friction being asked for.
    """
    with pytest.raises(ScopeRefusal, match="not an authorised target"):
        resolve_target("http://127.0.0.2:8002", today=TODAY, resolver=never_called_resolver())

    entry = resolve_target(
        "http://127.0.0.2:8002",
        scope_entries=[scope_entry("http://127.0.0.2:8002")],
        today=TODAY,
        resolver=never_called_resolver(),
    )
    assert entry.base_url == "http://127.0.0.2:8002"


def test_the_built_in_allow_list_is_three_hosts_and_this_test_fails_if_it_grows() -> None:
    """An equality assertion, not a containment one.

    The failure this guards against is not a host being removed - that breaks every other test
    in the file. It is a host being *added*, which breaks nothing and is exactly how a tool whose
    only safety property is where it points stops being localhost-only.
    """
    assert set(BUILT_IN_HOSTS) == {"127.0.0.1", "localhost", "::1"}
    assert set(ALLOWED_SCHEMES) == {"http", "https"}


def test_there_is_exactly_one_profile_and_it_requires_loopback() -> None:
    assert set(PROFILES) == {"local-lab"}
    assert PROFILES["local-lab"] is LOCAL_LAB
    assert LOCAL_LAB.require_loopback is True


# ------------------------------------------------------------------------- refusals, by shape


@pytest.mark.parametrize(
    "target",
    [
        "http://example.com",
        "https://example.com",
        "http://api.example.com:8000",
        "http://93.184.216.34",  # a public literal: refused without a lookup
        "http://10.0.0.5",  # RFC1918, private but NOT loopback
        "http://192.168.1.10",
        "http://172.16.0.1",
        "http://169.254.169.254",  # the cloud metadata address
        "http://[2001:db8::1]",
        "http://0.0.0.0",  # noqa: S104 - the string under test, not a bind address
        "http://[fd00::1]",  # a unique-local address is not loopback either
    ],
)
def test_a_host_that_is_not_loopback_is_refused_with_no_scope_entry(target: str) -> None:
    with pytest.raises(ScopeRefusal, match="not an authorised target"):
        resolve_target(target, today=TODAY, resolver=never_called_resolver())


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1@evil.example/",
        "http://user:pass@127.0.0.1:8000",
        "http://localhost@example.com",
    ],
)
def test_userinfo_is_refused_rather_than_stripped(target: str) -> None:
    """`http://127.0.0.1@evil.example/` has host `evil.example` and reads as loopback.

    The one place a URL can lie to a human about where it goes, so it is refused outright.
    """
    with pytest.raises(ScopeRefusal, match="userinfo"):
        resolve_target(target, today=TODAY, resolver=never_called_resolver())


@pytest.mark.parametrize(
    "target",
    [
        "file:///etc/passwd",
        "file://C:/Windows/win.ini",
        "ftp://127.0.0.1",
        "gopher://127.0.0.1:70",
        "ws://127.0.0.1:8000",
        "127.0.0.1:8000",  # no scheme at all
        "localhost",
        "//127.0.0.1:8000",
    ],
)
def test_a_scheme_this_tool_does_not_speak_is_refused(target: str) -> None:
    with pytest.raises(ScopeRefusal, match="is not allowed|names no host"):
        resolve_target(target, today=TODAY, resolver=never_called_resolver())


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("http://127.0.0.0/8", "looks like a CIDR range"),
        ("http://10.0.0.0/8", "looks like a CIDR range"),
        ("http://10.0.0.0/999", "looks like a CIDR range"),
        ("http://[2001:db8::]/32", "looks like a CIDR range"),
        ("http://*.internal", "wildcard"),
        ("http://*.localhost:8000", "wildcard"),
        ("http://127.0.0.1,example.com", "list"),
    ],
)
def test_a_set_of_hosts_is_not_a_target(target: str, expected: str) -> None:
    """No CIDR, no wildcards, no lists: each is a way to approve hosts nobody has looked at."""
    with pytest.raises(ScopeRefusal, match=expected):
        resolve_target(target, today=TODAY, resolver=never_called_resolver())


def test_a_cidr_range_is_refused_for_being_one_and_not_for_having_a_path() -> None:
    """The message is the test. Both of these are refused either way - the first version of the
    module refused a CIDR range for "having a path", which is true and tells the person nothing
    about the mistake they made. A refusal that misnames the problem gets argued with."""
    with pytest.raises(ScopeRefusal, match="sixteen million targets approved by one line"):
        resolve_target("http://10.0.0.0/8", today=TODAY, resolver=never_called_resolver())
    with pytest.raises(ScopeRefusal, match="not a path"):
        resolve_target("http://10.0.0.1/v1/notes", today=TODAY, resolver=never_called_resolver())


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("http://127.0.0.1:8000/api/v1", "not a path"),
        ("http://127.0.0.1:8000/?x=1", "query string or a fragment"),
        ("http://127.0.0.1:8000/#frag", "query string or a fragment"),
        ("", "empty target"),
        ("   ", "empty target"),
    ],
)
def test_a_target_is_a_base_url_and_nothing_more(target: str, expected: str) -> None:
    with pytest.raises(ScopeRefusal, match=expected):
        resolve_target(target, today=TODAY, resolver=never_called_resolver())


def test_an_unusable_port_is_refused() -> None:
    with pytest.raises(ScopeRefusal, match="port"):
        resolve_target("http://127.0.0.1:not-a-port", today=TODAY, resolver=never_called_resolver())


# ------------------------------------------------------------ refusals that need the resolver


def test_every_resolved_address_must_be_loopback_not_merely_one_of_them() -> None:
    """The DNS-rebinding bypass, and the reason this module resolves at all.

    A name with two answers - one loopback, one not - passes any check that looks at the first
    address and then connects to whichever the client picks. One non-loopback answer is enough
    for a connection to leave this machine.
    """
    entries = [scope_entry("http://lab.test:8000")]
    with pytest.raises(ScopeRefusal, match="203.0.113.7 is not loopback"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_returning("127.0.0.1", "203.0.113.7"),
        )


def test_the_order_of_the_answers_does_not_change_the_verdict() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    with pytest.raises(ScopeRefusal, match="not loopback"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_returning("203.0.113.7", "127.0.0.1"),
        )


def test_a_name_that_resolves_entirely_to_loopback_is_allowed_if_it_is_authorised() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    entry = resolve_target(
        "http://lab.test:8000",
        scope_entries=entries,
        today=TODAY,
        resolver=resolver_returning("127.0.0.1", "::1"),
    )
    assert entry.source == "test"
    assert entry.authorized_by == "the owner, in writing"


def test_localhost_pointed_somewhere_else_in_the_hosts_file_is_refused() -> None:
    """`localhost` is on the built-in list as a NAME, and it is still resolved.

    On a machine where somebody has repointed it, this tool must refuse rather than trust the
    name it was taught to trust. That is the whole argument for resolving instead of comparing
    strings, applied to the one name the allow-list ships with.
    """
    with pytest.raises(ScopeRefusal, match="not loopback"):
        resolve_target(
            "http://localhost:8000", today=TODAY, resolver=resolver_returning("203.0.113.9")
        )


def test_a_name_that_does_not_resolve_is_refused_rather_than_attempted() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    with pytest.raises(ScopeRefusal, match="does not resolve"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_that_fails(),
        )


def test_a_name_resolving_to_nothing_at_all_is_refused() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    with pytest.raises(ScopeRefusal, match="no addresses at all"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_returning(),
        )


def test_an_ipv6_scope_id_is_not_treated_as_part_of_the_address() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    entry = resolve_target(
        "http://lab.test:8000",
        scope_entries=entries,
        today=TODAY,
        resolver=resolver_returning("::1%eth0"),
    )
    assert entry.base_url == "http://lab.test:8000"


def test_an_answer_that_is_not_an_address_is_an_offender_not_a_pass() -> None:
    entries = [scope_entry("http://lab.test:8000")]
    with pytest.raises(ScopeRefusal, match="not an IP address"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_returning("not-an-address"),
        )


def test_a_literal_address_performs_no_lookup_at_all() -> None:
    """The ordinary path - the default target is an IP literal - has no DNS window to race."""
    resolver = resolver_returning("127.0.0.1")
    resolve_target("http://127.0.0.1:8000", today=TODAY, resolver=resolver)
    assert resolver.calls == []  # type: ignore[attr-defined]


def test_the_shape_checks_run_before_the_network_ones() -> None:
    """A refusal costs no lookup, and names the real problem rather than a host nobody read."""
    resolver = resolver_returning("127.0.0.1")
    with pytest.raises(ScopeRefusal, match="not a path"):
        resolve_target("http://lab.test:8000/admin", today=TODAY, resolver=resolver)
    assert resolver.calls == []  # type: ignore[attr-defined]


# --------------------------------------------------------------------------------- expiry


def test_an_expired_scope_entry_is_refused() -> None:
    entries = [scope_entry("http://lab.test:8000", expires=date(2026, 12, 10))]
    with pytest.raises(ScopeRefusal, match="authorised until 2026-12-10"):
        resolve_target(
            "http://lab.test:8000",
            scope_entries=entries,
            today=TODAY,
            resolver=never_called_resolver(),
        )


def test_an_entry_expiring_today_is_still_in_force() -> None:
    entries = [scope_entry("http://lab.test:8000", expires=TODAY)]
    entry = resolve_target(
        "http://lab.test:8000",
        scope_entries=entries,
        today=TODAY,
        resolver=resolver_returning("127.0.0.1"),
    )
    assert entry.expires == TODAY


def test_expiry_is_checked_before_the_loopback_rule_so_a_stale_entry_costs_no_lookup() -> None:
    resolver = resolver_returning("127.0.0.1")
    entries = [scope_entry("http://lab.test:8000", expires=date(2000, 1, 1))]
    with pytest.raises(ScopeRefusal, match="authorised until"):
        resolve_target(
            "http://lab.test:8000", scope_entries=entries, today=TODAY, resolver=resolver
        )
    assert resolver.calls == []  # type: ignore[attr-defined]


def test_the_built_in_entries_never_expire_and_say_so() -> None:
    entry = built_in_entry("http://127.0.0.1:8000")
    assert entry.is_built_in is True
    assert "never expires" in entry.describe()


# ------------------------------------------------------------------------- the scope file


def write_scope(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "scope.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_a_missing_scope_file_is_empty_and_not_an_error(tmp_path: Path) -> None:
    """Not having one is the normal state: the built-in loopback targets need no file."""
    assert load_scope_file(tmp_path / "absent.toml") == ()


def test_a_scope_file_that_cannot_be_parsed_is_a_refusal(tmp_path: Path) -> None:
    """The asymmetry with a missing file is deliberate: something was MEANT to be authorised
    and this tool cannot tell what, and guessing is the one thing it must not do."""
    path = write_scope(tmp_path, "this is not = = toml")
    with pytest.raises(ScopeRefusal, match="cannot be read as TOML"):
        load_scope_file(path)


def test_a_complete_entry_is_parsed(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner (D8), 2026-12-11"
        purpose = "the deliberately vulnerable lab app"
        expires = 2027-01-31
        """,
    )
    (entry,) = load_scope_file(path)
    assert entry.base_url == "http://127.0.0.1:8001"
    assert entry.expires == date(2027, 1, 31)
    assert entry.source == str(path)


def test_an_expiry_written_as_a_string_is_accepted(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the lab"
        expires = "2027-01-31"
        """,
    )
    (entry,) = load_scope_file(path)
    assert entry.expires == date(2027, 1, 31)


@pytest.mark.parametrize("field", REQUIRED_FIELDS)
def test_every_required_field_is_required(tmp_path: Path, field: str) -> None:
    fields = {
        "base_url": '"http://127.0.0.1:8001"',
        "authorized_by": '"the repository owner"',
        "purpose": '"the lab"',
        "expires": '"2027-01-31"',
    }
    del fields[field]
    body = "\n".join(f"{name} = {value}" for name, value in fields.items())
    path = write_scope(tmp_path, f"[[target]]\n{body}\n")
    with pytest.raises(ScopeRefusal, match=f"missing {field}|missing .*{field}"):
        load_scope_file(path)


@pytest.mark.parametrize("value", ['""', '"  "', '"ab"'])
def test_a_token_authoriser_does_not_satisfy_the_field(tmp_path: Path, value: str) -> None:
    path = write_scope(
        tmp_path,
        f"""
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = {value}
        purpose = "the lab"
        expires = "2027-01-31"
        """,
    )
    with pytest.raises(ScopeRefusal, match="empty or token authorized_by"):
        load_scope_file(path)
    assert MIN_FIELD_LENGTH == 3


def test_an_unreadable_expiry_is_a_refusal(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the lab"
        expires = "whenever"
        """,
    )
    with pytest.raises(ScopeRefusal, match="unreadable expires"):
        load_scope_file(path)


def test_a_non_date_expiry_is_a_refusal(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the lab"
        expires = 2027
        """,
    )
    with pytest.raises(ScopeRefusal, match="non-date expires"):
        load_scope_file(path)


def test_the_same_target_authorised_twice_is_a_refusal(tmp_path: Path) -> None:
    """Two records for one target means two expiry dates and two authorisers, and nothing says
    which is in force. Refused rather than resolved by order, because 'the last one wins' is a
    rule nobody reading the file would know."""
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the lab"
        expires = "2027-01-31"

        [[target]]
        base_url = "http://127.0.0.1:8001/"
        authorized_by = "somebody else"
        purpose = "something else"
        expires = "2099-01-01"
        """,
    )
    with pytest.raises(ScopeRefusal, match="authorised twice"):
        load_scope_file(path)


def test_a_single_target_table_is_accepted_as_well_as_a_list(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        """
        [target]
        base_url = "http://127.0.0.1:8001"
        authorized_by = "the repository owner"
        purpose = "the lab"
        expires = "2027-01-31"
        """,
    )
    assert len(load_scope_file(path)) == 1


def test_targets_must_be_a_list_of_tables(tmp_path: Path) -> None:
    path = write_scope(tmp_path, 'target = "http://127.0.0.1:8001"\n')
    with pytest.raises(ScopeRefusal, match="must be a list of tables"):
        load_scope_file(path)


def test_an_entry_in_a_scope_file_is_still_subject_to_the_loopback_rule(tmp_path: Path) -> None:
    """A scope file authorises a target; it does not exempt one.

    This is the test that makes the profile load-bearing. Writing a signed, dated, purposeful
    entry for an external host must not be enough - otherwise the scope file is a documented way
    around the one rule the tool has.
    """
    path = write_scope(
        tmp_path,
        """
        [[target]]
        base_url = "http://staging.example.com"
        authorized_by = "somebody who really wanted this"
        purpose = "a perfectly good reason"
        expires = "2099-01-01"
        """,
    )
    entries = load_scope_file(path)
    with pytest.raises(ScopeRefusal, match="not loopback"):
        resolve_target(
            "http://staging.example.com",
            scope_entries=entries,
            today=TODAY,
            resolver=resolver_returning("203.0.113.7"),
        )


def test_a_profile_without_the_loopback_rule_is_not_reachable_from_the_cli() -> None:
    """`Profile` can be constructed with `require_loopback=False` - and nothing exports one.

    The test exists to state the gap honestly rather than to pretend the dataclass forbids it:
    the protection is that `PROFILES` holds one entry and `--profile` chooses from `PROFILES`,
    so there is no spelling of a run that turns the rule off. If an external profile ever appears
    in that dict, `test_there_is_exactly_one_profile_and_it_requires_loopback` goes red.
    """
    permissive = Profile(name="anywhere", require_loopback=False)
    assert permissive.name not in PROFILES
    entry = resolve_target(
        "http://example.com",
        profile=permissive,
        scope_entries=[scope_entry("http://example.com")],
        today=TODAY,
        resolver=never_called_resolver(),
    )
    assert entry.base_url == "http://example.com"


# ------------------------------------------------------- the committed example scope file


def test_the_committed_example_scope_file_parses_and_every_entry_is_complete() -> None:
    """`lab/scope.example.toml` is the template a person copies to `lab/scope.toml`.

    A template that does not parse is worse than no template: the person who copies it gets a
    refusal about TOML, decides the scope control is broken, and the next thing they try is
    whatever looks like a way around it. Nothing resolves it - the file names a host that only
    exists in somebody's hosts file - so this asserts the record, not the target.
    """
    entries = load_scope_file(Path("lab/scope.example.toml"))
    assert entries, "the example file authorises nothing, so it shows nothing"
    for entry in entries:
        assert entry.expires is not None
        assert len(entry.authorized_by) >= MIN_FIELD_LENGTH
        assert len(entry.purpose) >= MIN_FIELD_LENGTH
        assert entry.base_url == normalise_base_url(entry.base_url)


def test_the_example_scope_file_authorises_no_external_host() -> None:
    """The one thing a committed example must never do is model the mistake.

    Each entry is either an IP literal, which must be loopback on its face, or a name, which
    must be refused the moment it answers with anything that is not. The resolver is injected
    either way, so this test asserts the FILE and performs no lookup of its own.

    The split is not cosmetic: an IP literal never reaches the resolver at all, so a single
    loop that handed every entry a hostile resolver would have "passed" for the literal while
    testing nothing about it. The first version of this test did exactly that and went red.
    """
    entries = load_scope_file(Path("lab/scope.example.toml"))
    literals = names = 0
    for entry in entries:
        host = host_of(entry.base_url)
        allowed = resolve_target(
            entry.base_url,
            scope_entries=[entry],
            today=TODAY,
            resolver=resolver_returning("127.0.0.1"),
        )
        assert allowed.base_url == entry.base_url
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            names += 1
            with pytest.raises(ScopeRefusal, match="not loopback"):
                resolve_target(
                    entry.base_url,
                    scope_entries=[entry],
                    today=TODAY,
                    resolver=resolver_returning("203.0.113.7"),
                )
        else:
            literals += 1
            assert address.is_loopback, f"{host} is in the example file and is not loopback"
    assert literals and names, (
        "the example file no longer shows both shapes (an address and a name), so one half of "
        "this test is now vacuous"
    )


# ------------------------------------------------------------------------- normalisation


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("http://127.0.0.1:8000/", "http://127.0.0.1:8000"),
        ("  http://127.0.0.1:8000  ", "http://127.0.0.1:8000"),
        ("HTTP://LOCALHOST:8000", "http://localhost:8000"),
        ("http://127.0.0.1", "http://127.0.0.1"),
        ("http://[::1]:8000", "http://[::1]:8000"),
        ("https://127.0.0.1:443", "https://127.0.0.1:443"),
    ],
)
def test_normalisation_reduces_a_target_to_scheme_host_and_port(raw: str, expected: str) -> None:
    assert normalise_base_url(raw) == expected


def test_host_of_lowercases_and_unwraps() -> None:
    assert host_of("http://[::1]:8000") == "::1"
    assert host_of("http://LOCALHOST:8000") == "localhost"


def test_describe_names_the_authoriser_and_the_expiry() -> None:
    described = scope_entry("http://127.0.0.1:8001", expires=date(2027, 1, 31)).describe()
    assert "http://127.0.0.1:8001" in described
    assert "the owner, in writing" in described
    assert "expires 2027-01-31" in described
