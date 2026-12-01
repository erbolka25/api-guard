"""Constants and helpers shared by the rate-limit integration tests.

A plain module, not a conftest, for the reason recorded in ``auth_helpers.py``: pytest collects
*fixtures* from conftest files, and importing a fixture by name across test modules looks like
it works and then fails lint as a redefinition.

The limits below are deliberately tiny and deliberately **all different from each other**. Tiny
so a test can reach them in a handful of requests; different so that a test which trips "a"
limit cannot pass while tripping the wrong one - if every rule were 5 per 60s, a bug that
enforced the register rule on the login route would be invisible.
"""

from __future__ import annotations

# Per-IP login allowance is generous relative to the per-email one, so a test that wants the
# per-email rule to fire can get there without the per-IP rule firing first.
LOGIN_IP_LIMIT = 5
LOGIN_IP_WINDOW = 60
LOGIN_EMAIL_LIMIT = 2
LOGIN_EMAIL_WINDOW = 120
REGISTER_IP_LIMIT = 2
REGISTER_IP_WINDOW = 90
REFRESH_IP_LIMIT = 3
REFRESH_IP_WINDOW = 30

# The one body every refusal carries.
RATE_LIMITED_DETAIL = "Too many requests"

TEST_LIMITS: dict[str, int] = {
    "login_rate_limit_per_ip": LOGIN_IP_LIMIT,
    "login_rate_limit_per_ip_window_seconds": LOGIN_IP_WINDOW,
    "login_rate_limit_per_email": LOGIN_EMAIL_LIMIT,
    "login_rate_limit_per_email_window_seconds": LOGIN_EMAIL_WINDOW,
    "register_rate_limit_per_ip": REGISTER_IP_LIMIT,
    "register_rate_limit_per_ip_window_seconds": REGISTER_IP_WINDOW,
    "refresh_rate_limit_per_ip": REFRESH_IP_LIMIT,
    "refresh_rate_limit_per_ip_window_seconds": REFRESH_IP_WINDOW,
}

# A trusted-proxy peer address, and a client address it might forward for. Documentation
# ranges (RFC 5737 / RFC 1918) so nothing here resembles a real host.
PROXY_PEER = "10.0.0.1"
FORWARDED_CLIENT = "203.0.113.9"


def nth_email(index: int) -> str:
    """A distinct address per attempt, for tests that want the per-IP rule in isolation.

    Without distinct addresses the per-email rule (limit 2) fires long before the per-IP rule
    (limit 5), and the test would pass while measuring the wrong control.
    """
    return f"attempt{index}@example.com"
