"""Which targets this tool may send a request to. **The safety control of the whole CLI.**

Everything else in `api_guard/` is a check that produces a finding. This module is the reason the
tool is safe to own: it decides, before any socket is opened, whether a target is one we are
allowed to touch. If it is wrong, every rule in `CLAUDE.md` about scope is decoration.

THE RULE
--------
`localhost`, `127.0.0.1`, `::1` or the isolated lab, and nothing else. Never an external host -
not even to "verify" something. That is a project rule, not a configuration option, and the
`local-lab` profile implements it as *every resolved address must be loopback*.

WHY RESOLUTION AND NOT A STRING COMPARISON
------------------------------------------
A host check that compares the **name** is a check an attacker writes the answer to. Two shapes:

  * **A name that points somewhere else.** `db.internal.example.com` can have an `A` record of
    `203.0.113.7`; `evil.test` can have one of `127.0.0.1` today and a different one tomorrow.
    Whoever controls the zone controls where "an approved-looking name" goes. So the name is
    resolved and the *addresses* are what must be loopback.
  * **A name with more than one answer.** A rebinding-style record returns several addresses,
    or alternates between them. Checking the first one and connecting to another is the classic
    bypass, so **every** address `getaddrinfo` returns must be loopback, not merely one of them.

WHAT THIS DOES NOT CLOSE, SAID PLAINLY
--------------------------------------
There is a window between the check and the connection: a name whose answer changes in that
instant resolves to loopback here and to something else when the HTTP client resolves it again.
Closing it properly means pinning the resolved address and connecting to the literal while
sending the original `Host` header - which this tool does not do.

What makes the gap small rather than interesting: **the built-in default target is a literal IP
address**, so the ordinary path performs no DNS at all and has no window. A name can only enter
through a scope-file entry that somebody wrote down, dated and signed, and under the `local-lab`
profile it must *also* resolve entirely to loopback. The residual risk is named here and in
`docs/FINDINGS.md` rather than papered over.

DELIBERATE OMISSIONS
--------------------
No CIDR ranges, no wildcards, no IP lists, **one base URL per entry**. Each of those is a way to
authorise hosts nobody has looked at: `10.0.0.0/8` is sixteen million targets approved by one
line, and `*.internal` approves a name created next year by somebody who never read this file.
The cost is that authorising a second target means writing a second entry, which is the correct
amount of friction.

No redirect following anywhere in this tool. A `3xx` is **reported** as a finding and never
fetched, because following one would let the *target* choose the next target - which is the
scope control handing its decision to the thing it is checking.
"""

from __future__ import annotations

import ipaddress
import socket
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

#: Hosts that need no scope-file entry. The whole built-in allow-list, and it is three names.
#:
#: `localhost` is here as a name and is still resolved: on a normal machine it answers
#: `127.0.0.1` and `::1`, and on a machine where somebody has pointed it elsewhere in `hosts`
#: this tool must refuse rather than trust the name it was taught to trust.
BUILT_IN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: Schemes a check may speak. `file:`, `gopher:`, `ftp:` and friends are refused by absence.
ALLOWED_SCHEMES = frozenset({"http", "https"})

#: A scope entry's `authorized_by` and `purpose` must be at least this long. A field that can be
#: satisfied with one character is a field somebody fills in to get past the check; the point of
#: these two is that a human wrote down who said yes and what for.
MIN_FIELD_LENGTH = 3

#: The fields every scope-file entry must carry. Missing any one of them refuses the entry -
#: the entry is an authorisation record, and a record missing its authoriser is not one.
REQUIRED_FIELDS = ("base_url", "authorized_by", "purpose", "expires")

DEFAULT_SCOPE_FILE = Path("lab") / "scope.toml"


class ScopeRefusal(Exception):
    """A target is out of scope, or a scope file cannot be trusted. Always a refusal.

    Carries a human-readable reason and no remediation advice: "how to get this host approved"
    is not a question this tool should be answering, because the answer is "you do not".
    """


@dataclass(frozen=True)
class Profile:
    """A named set of rules. Exactly one exists, and that is the point.

    `require_loopback` is not configurable per run: it is a property of the profile, so turning
    it off means asking for a profile that does not exist. A `--allow-external` flag would be a
    documented way to break the one rule this module is for.
    """

    name: str
    require_loopback: bool


LOCAL_LAB = Profile(name="local-lab", require_loopback=True)

#: One profile. A second one - "staging", say - would need its own authorisation story and its
#: own answer to "what stops this from being pointed at production", and there is no user for it.
#: An unused profile is a documented way to leave the loopback rule behind (the same argument
#: decision D16 makes about an unused streaming exemption).
PROFILES = {LOCAL_LAB.name: LOCAL_LAB}


@dataclass(frozen=True)
class ScopeEntry:
    """One authorised target: where it is, who approved it, what for, and until when."""

    base_url: str
    authorized_by: str
    purpose: str
    expires: date | None
    source: str

    @property
    def is_built_in(self) -> bool:
        return self.expires is None

    def describe(self) -> str:
        when = "never expires" if self.expires is None else f"expires {self.expires.isoformat()}"
        return f"{self.base_url}  [{self.source}; authorised by {self.authorized_by}; {when}]"


def normalise_base_url(raw: str) -> str:
    """Reduce a base URL to `scheme://host[:port]`, refusing anything that is not one.

    Every refusal below is a *parser-confusion* defence rather than tidiness. The checks are
    separate so the message names the actual problem, and they run in this order because an
    unparsable URL has no host to talk about.
    """
    candidate = raw.strip()
    if not candidate:
        raise ScopeRefusal("empty target")

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:  # a malformed IPv6 literal, for one
        raise ScopeRefusal(f"{raw!r} is not a URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeRefusal(
            f"scheme {scheme or '(none)'!r} is not allowed; this tool speaks only "
            f"{sorted(ALLOWED_SCHEMES)}"
        )

    # Userinfo: `http://127.0.0.1@evil.example/` has host `evil.example`, and reads to a human
    # as if it were loopback. The one place a URL can lie about where it goes, so it is refused
    # outright rather than stripped - a target carrying a credential is also a target whose
    # credential would land in a report.
    if "@" in parts.netloc:
        raise ScopeRefusal(
            "a target may not contain userinfo (`user:pass@host`): the host is what follows the "
            "'@', so such a URL reads as one host and connects to another"
        )

    host = parts.hostname
    if not host:
        raise ScopeRefusal(f"{raw!r} names no host")
    host = host.lower()

    # A wildcard or a comma-separated list is not a host, and each is a way to approve targets
    # nobody has looked at. Refused by shape, before resolution.
    #
    # `/` is deliberately NOT checked here, and the first version of this loop did check for it:
    # `urlsplit` puts everything from the slash onwards in `path`, so a host can never contain
    # one and that branch was dead code. The visible cost of the dead branch was the message -
    # `http://10.0.0.0/8` was refused for "having a path", which does not name the mistake the
    # person actually made. The CIDR case is now detected below, where the slash really is.
    for bad, what in (("*", "a wildcard"), (",", "a list")):
        if bad in host:
            raise ScopeRefusal(
                f"{host!r} looks like {what}; a scope entry is exactly one host, never a set"
            )

    if parts.path not in ("", "/"):
        if _looks_like_a_prefix_length(host, parts.path):
            raise ScopeRefusal(
                f"{host}{parts.path} looks like a CIDR range; a scope entry is exactly one "
                "host, never a set. 10.0.0.0/8 is sixteen million targets approved by one line, "
                "and nobody has looked at any of them."
            )
        raise ScopeRefusal(
            f"a target is a base URL, not a path: {parts.path!r} must be empty or '/'"
        )
    if parts.query or parts.fragment:
        raise ScopeRefusal("a target may not carry a query string or a fragment")

    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeRefusal(f"{raw!r} has an unusable port: {exc}") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ScopeRefusal(f"port {port} is out of range")

    # Re-bracket an IPv6 literal so the normalised form is a valid URL again.
    rendered_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{rendered_host}" + (f":{port}" if port is not None else "")


def _looks_like_a_prefix_length(host: str, path: str) -> bool:
    """Is this `address/bits` - a CIDR range wearing a URL's clothes?

    An IP literal followed by a path of nothing but digits. Deliberately not a parse with
    `ipaddress.ip_network`: the job here is to RECOGNISE the mistake so the refusal can name it,
    not to decide whether the range is well formed. `http://10.0.0.0/8` and `http://10.0.0.0/999`
    are the same mistake and get the same answer.
    """
    suffix = path.lstrip("/")
    if not suffix.isdigit():
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def host_of(base_url: str) -> str:
    host = urlsplit(base_url).hostname
    if host is None:  # unreachable for a normalised URL; kept so a caller cannot get None
        raise ScopeRefusal(f"{base_url!r} names no host")
    return host.lower()


def _addresses(host: str, resolver=socket.getaddrinfo) -> tuple[str, ...]:
    """Every address `host` resolves to, deduplicated and in a stable order.

    An IP literal is returned as itself without a lookup: there is nothing to resolve, and
    calling the resolver would make the common path depend on DNS for no reason.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return (host,)

    try:
        infos = resolver(host, None)
    except OSError as exc:
        raise ScopeRefusal(
            f"{host!r} does not resolve ({exc}), so this tool cannot establish that it is "
            "loopback and refuses rather than trying"
        ) from exc

    found: list[str] = []
    for info in infos:
        sockaddr = info[4]
        address = str(sockaddr[0])
        # An IPv6 scope id ("fe80::1%eth0") is not part of the address.
        address = address.split("%", 1)[0]
        if address not in found:
            found.append(address)
    if not found:
        raise ScopeRefusal(f"{host!r} resolved to no addresses at all")
    return tuple(found)


def _require_every_address_is_loopback(host: str, resolver=socket.getaddrinfo) -> tuple[str, ...]:
    addresses = _addresses(host, resolver=resolver)
    offenders = []
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            offenders.append(f"{address} (not an IP address)")
            continue
        if not parsed.is_loopback:
            offenders.append(address)
    if offenders:
        raise ScopeRefusal(
            f"{host!r} resolves to {', '.join(addresses)}, and "
            f"{', '.join(offenders)} is not loopback. The local-lab profile requires EVERY "
            "resolved address to be loopback: one non-loopback answer is enough for a "
            "connection to leave this machine, whichever answer was checked."
        )
    return addresses


def built_in_entry(base_url: str) -> ScopeEntry:
    return ScopeEntry(
        base_url=base_url,
        authorized_by="built-in (loopback)",
        purpose="the local reference API or the local lab",
        expires=None,
        source="built-in",
    )


def _entry_from_table(table: object, index: int, source: str) -> ScopeEntry:
    if not isinstance(table, dict):
        raise ScopeRefusal(f"{source}: target #{index} is not a table")
    missing = [field for field in REQUIRED_FIELDS if field not in table]
    if missing:
        raise ScopeRefusal(
            f"{source}: target #{index} is missing {', '.join(missing)}. Every field is "
            "required: an authorisation record without its authoriser, its purpose or its "
            "expiry date is not an authorisation record."
        )

    base_url = table["base_url"]
    if not isinstance(base_url, str):
        raise ScopeRefusal(f"{source}: target #{index} has a non-string base_url")

    for field in ("authorized_by", "purpose"):
        value = table[field]
        if not isinstance(value, str) or len(value.strip()) < MIN_FIELD_LENGTH:
            raise ScopeRefusal(
                f"{source}: target #{index} has an empty or token {field}. At least "
                f"{MIN_FIELD_LENGTH} characters, because the point of the field is that a human "
                "wrote down who said yes and what for."
            )

    raw_expiry = table["expires"]
    if isinstance(raw_expiry, date):
        expires = raw_expiry
    elif isinstance(raw_expiry, str):
        try:
            expires = date.fromisoformat(raw_expiry.strip())
        except ValueError as exc:
            raise ScopeRefusal(
                f"{source}: target #{index} has an unreadable expires ({raw_expiry!r}); use a "
                "TOML date or YYYY-MM-DD"
            ) from exc
    else:
        raise ScopeRefusal(f"{source}: target #{index} has a non-date expires")

    return ScopeEntry(
        base_url=normalise_base_url(base_url),
        authorized_by=table["authorized_by"].strip(),
        purpose=table["purpose"].strip(),
        expires=expires,
        source=source,
    )


def load_scope_file(path: Path) -> tuple[ScopeEntry, ...]:
    """Parse a scope file. A missing file is empty, not an error; a broken one is a refusal.

    The asymmetry is deliberate. Not having a scope file is the normal state - the built-in
    loopback targets need none - so a missing file must not stop a run. A file that *exists* and
    cannot be parsed is different: something was meant to be authorised and this tool cannot tell
    what, and guessing is the one thing it must not do.
    """
    if not path.exists():
        return ()
    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ScopeRefusal(f"{path} cannot be read as TOML: {exc}") from exc

    targets = document.get("target", [])
    if isinstance(targets, dict):  # a single [target] table rather than [[target]]
        targets = [targets]
    if not isinstance(targets, list):
        raise ScopeRefusal(f"{path}: 'target' must be a list of tables")

    entries = [
        _entry_from_table(table, index, str(path)) for index, table in enumerate(targets, start=1)
    ]
    seen: dict[str, int] = {}
    for index, entry in enumerate(entries, start=1):
        if entry.base_url in seen:
            raise ScopeRefusal(
                f"{path}: {entry.base_url} is authorised twice (targets #{seen[entry.base_url]} "
                f"and #{index}). Two records for one target means two expiry dates and two "
                "authorisers, and nothing says which one is in force."
            )
        seen[entry.base_url] = index
    return tuple(entries)


def resolve_target(
    raw_target: str,
    *,
    profile: Profile = LOCAL_LAB,
    scope_entries: Sequence[ScopeEntry] = (),
    today: date | None = None,
    resolver=socket.getaddrinfo,
) -> ScopeEntry:
    """Decide whether `raw_target` may be contacted, and return the entry that authorises it.

    Raises `ScopeRefusal` otherwise. Nothing in this package opens a socket without having been
    handed the entry this function returns, which is what makes the control hard to forget: a
    check cannot acquire a client without a resolved target.

    The checks run shape-first and network-last, so a refusal costs no DNS lookup and names the
    real problem: a URL with a path is refused for having a path, not for a host that was never
    examined.
    """
    base_url = normalise_base_url(raw_target)
    host = host_of(base_url)

    entry = _authorising_entry(base_url, host, scope_entries)

    if entry.expires is not None:
        current = today or date.today()
        if entry.expires < current:
            raise ScopeRefusal(
                f"{base_url} was authorised until {entry.expires.isoformat()} and today is "
                f"{current.isoformat()}. An expired authorisation is refused rather than "
                "renewed automatically: the date is there so somebody has to look again."
            )

    if profile.require_loopback:
        _require_every_address_is_loopback(host, resolver=resolver)

    return entry


def _authorising_entry(
    base_url: str, host: str, scope_entries: Iterable[ScopeEntry]
) -> ScopeEntry:
    for entry in scope_entries:
        if entry.base_url == base_url:
            return entry
    if host in BUILT_IN_HOSTS:
        return built_in_entry(base_url)
    raise ScopeRefusal(
        f"{base_url} is not an authorised target. The built-in targets are "
        f"{sorted(BUILT_IN_HOSTS)} on any port; anything else needs an entry in a scope file "
        "naming base_url, authorized_by, purpose and expires."
    )
