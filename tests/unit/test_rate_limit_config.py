"""Settings-level tests for the rate-limit policy: bounds, refusals, and the wiring.

Separate from ``test_rate_limit.py``, which tests the limiter's behaviour. These test that the
*configuration* reaches it, and that configurations which would quietly disable or break the
control are refused at start-up rather than discovered in production.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import InsecureConfigurationError
from app.core.rate_limit import InMemoryRateLimiter
from app.main import create_app
from tests.conftest import make_settings

# ------------------------------------------------------------------ the policy resolves


def test_the_policy_carries_every_configured_rule() -> None:
    policy = make_settings(
        login_rate_limit_per_ip=7,
        login_rate_limit_per_ip_window_seconds=11,
        login_rate_limit_per_email=3,
        login_rate_limit_per_email_window_seconds=13,
        register_rate_limit_per_ip=2,
        register_rate_limit_per_ip_window_seconds=17,
        refresh_rate_limit_per_ip=19,
        refresh_rate_limit_per_ip_window_seconds=23,
    ).rate_limit_policy

    assert (policy.login_ip.limit, policy.login_ip.window_seconds) == (7, 11)
    assert (policy.login_email.limit, policy.login_email.window_seconds) == (3, 13)
    assert (policy.register_ip.limit, policy.register_ip.window_seconds) == (2, 17)
    assert (policy.refresh_ip.limit, policy.refresh_ip.window_seconds) == (19, 23)


def test_the_defaults_put_the_tightest_limit_on_registration() -> None:
    """Not a style assertion: it pins the reasoning behind the chosen numbers.

    Registration is the rarest legitimate action per address (nobody signs up six times an
    hour) and the one that still leaks whether an address exists, via the 409 of accepted risk
    R1. Refresh is the most frequent legitimate action and shares a NAT address across every
    client behind it. If someone later "tidies" these to one uniform number, the trade-offs
    that justified them are gone, and this test is what says so.
    """
    policy = make_settings().rate_limit_policy
    register_per_hour = policy.register_ip.limit / policy.register_ip.window_seconds
    refresh_per_hour = policy.refresh_ip.limit / policy.refresh_ip.window_seconds
    login_per_hour = policy.login_ip.limit / policy.login_ip.window_seconds

    assert register_per_hour < login_per_hour < refresh_per_hour


def test_the_configured_entry_cap_reaches_the_limiter() -> None:
    """The memory bound is only a bound if the configured value is the one in force.

    The limiter enforces its own cap (covered in test_rate_limit.py); this asserts the number
    travels from Settings into the object the application actually uses, which is the join
    where a bound silently becomes a default.
    """
    app = create_app(make_settings(rate_limit_max_entries=250))
    limiter = app.state.rate_limiter

    assert isinstance(limiter, InMemoryRateLimiter)
    assert limiter._max_entries == 250  # noqa: SLF001 - asserting the wiring, not the API


def test_each_app_gets_its_own_limiter() -> None:
    """Per-app state is what lets the tests prove the *configured* limit is what fires.

    A module-global limiter would also leak counts between tests, so one test's attempts would
    throttle the next - the kind of failure that looks like flakiness and gets fixed by
    deleting an assertion.
    """
    first = create_app(make_settings())
    second = create_app(make_settings())

    assert first.state.rate_limiter is not second.state.rate_limiter


# ------------------------------------------------------------------ bounds


@pytest.mark.parametrize(
    "override",
    [
        {"login_rate_limit_per_ip": 0},
        {"login_rate_limit_per_ip": -1},
        {"login_rate_limit_per_email": 0},
        {"register_rate_limit_per_ip": 0},
        {"refresh_rate_limit_per_ip": 0},
        {"login_rate_limit_per_ip_window_seconds": 0},
        {"login_rate_limit_per_email_window_seconds": 0},
        {"register_rate_limit_per_ip_window_seconds": 0},
        {"refresh_rate_limit_per_ip_window_seconds": 0},
        {"rate_limit_max_entries": 0},
        {"rate_limit_max_entries": 99},
    ],
)
def test_a_nonsensical_limit_is_refused_at_startup(override: dict[str, int]) -> None:
    """A limit of 0 refuses the first request too - an outage dressed as a control.

    A window of 0 is the opposite failure: it divides the timeline into instants, so every
    request is alone in its window and nothing is ever limited. The control would report
    healthy while permitting everything, which is the worse of the two because nobody
    investigates a system that is not complaining.
    """
    with pytest.raises(ValidationError):
        make_settings(**override)


# ------------------------------------------------------------------ production refusals


def test_production_refuses_to_start_with_rate_limiting_disabled(strong_secret: str) -> None:
    """The flag is a development convenience and a production vulnerability.

    A control that can be switched off with one environment variable will be switched off with
    one environment variable - during an incident, by somebody debugging a 429, at 3am - and
    nothing would ever report that guessing had become unbounded. Refusing to boot is the only
    moment that decision is visible.
    """
    with pytest.raises(InsecureConfigurationError, match="RATE_LIMIT_ENABLED must be true"):
        make_settings(
            environment="production", secret_key=strong_secret, rate_limit_enabled=False
        )


def test_development_may_disable_rate_limiting() -> None:
    """Deliberately allowed, so poking at the API by hand does not trip a limit.

    Unlike the Argon2 floor (decision D3), which applies in *every* environment: a weak hashing
    parameter buys a developer nothing but faster tests and weakens a stored credential, while
    a disabled limiter locally protects a database of fake users from nobody. The asymmetry is
    the reason the two are treated differently, and this test records that it is a choice.
    """
    assert make_settings(rate_limit_enabled=False).rate_limit_policy.enabled is False


# ------------------------------------------------------------------ trusted proxies


@pytest.mark.parametrize(
    "proxies",
    [
        ["not-an-ip"],
        ["10.0.0.1", "nginx"],
        ["10.0.0.256"],
        ["10.0.0.0/8"],  # a CIDR range: not supported, and silently matching nothing
        ["example.com"],
    ],
)
def test_an_unparseable_trusted_proxy_refuses_to_start(proxies: list[str]) -> None:
    """A typo here fails *safe*, which is exactly why it must be refused rather than tolerated.

    The operator who added the entry believes ``X-Forwarded-For`` is honoured. It is not, so
    every request behind that proxy is attributed to the proxy's own address and the entire
    internet shares one bucket - the per-IP limits then throttle all legitimate users together.
    That is a self-inflicted outage whose cause is a silently ignored string in a config file,
    and the only cheap moment to catch it is start-up.

    A CIDR range is in the list on purpose. It is the most plausible mistake, because it is
    what the equivalent setting accepts in several other frameworks.
    """
    with pytest.raises(InsecureConfigurationError, match="TRUSTED_PROXIES"):
        make_settings(trusted_proxies=proxies)


def test_the_refusal_does_not_echo_the_offending_value() -> None:
    """A misconfigured proxy address is not a secret, and the habit still matters.

    Error messages in this project name the problem, never the value - because the one place
    that rule gets broken is where someone decided a particular value was harmless. This
    setting is read from the same environment as ``SECRET_KEY`` and ``DATABASE_URL``, and a
    paste into the wrong variable is exactly how a secret reaches an error message.
    """
    with pytest.raises(InsecureConfigurationError) as raised:
        make_settings(trusted_proxies=["super-secret-looking-value"])

    assert "super-secret-looking-value" not in str(raised.value)


@pytest.mark.parametrize(
    "proxies",
    [[], ["10.0.0.1"], ["127.0.0.1", "10.0.0.1"], ["::1"], ["2001:db8::1"]],
)
def test_valid_proxy_lists_are_accepted(proxies: list[str]) -> None:
    assert make_settings(trusted_proxies=proxies).trusted_proxy_set == frozenset(proxies)


def test_the_default_trusts_no_proxy() -> None:
    """The default that makes ``X-Forwarded-For`` unreadable, and therefore unspoofable.

    A limiter that believes the header has no per-IP limit at all: the attacker increments it
    per request and lands in a fresh bucket every time, while the control reports healthy.
    """
    assert make_settings().trusted_proxy_set == frozenset()
