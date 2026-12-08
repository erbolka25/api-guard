"""The hashing cap over HTTP: a saturated server answers 503, on **every** login path.

The unit tests in `tests/unit/test_hashing_concurrency.py` prove the semaphore holds. These
prove the three things only a real request can show:

1. the N+1th concurrent login gets **503 with Retry-After** and the generic body, not a 500 and
   not a 401;
2. the **unknown-email path is capped too**, which is the whole reason the slot lives inside
   `verify_password`. If the dummy verify bypassed the cap, response time under load would be an
   account-existence oracle again - and a sharper one than the microsecond signal D4 closes,
   because an attacker can *create* the condition themselves and read it off a status code;
3. a **rate-limited** request never reaches the semaphore, which is the ordering 2c-2 chose and
   this phase had to preserve.

Nothing sleeps. A fake hasher blocks on a `threading.Event` until the test releases it, so "N
hashes are in flight" is a state waited for rather than a duration guessed at.

Why these requests run on **threads**, and on the ``concurrent_api`` fixture
---------------------------------------------------------------------------
Concurrency is the subject, so there is no arrangement without it. The suite's usual `db_session`
cannot serve one: it is a single `Session` on a single connection, and two simultaneous requests
through it fail with *"This session is provisioning a new connection; concurrent operations are
not permitted"* - SQLAlchemy correctly refusing, not a bug in the application. A login for an
unknown address really does query the database (the `SELECT ... FROM users` that establishes the
address is unknown happens *before* the dummy verify), so there is no way to route around it.

`concurrent_api` gives every request its own connection, transaction and session, each rolled
back when the request ends. Nothing in this file writes anything - an unknown-email login records
no audit row by design, and a registration refused by the cap raises before a row is built - and
the per-request rollback keeps that true by construction rather than by inspection.

Every login here is for an address that does not exist, which is deliberate: that is the path
that pays the dummy verify, and it is the path test 2 is about.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.core import security
from app.core.errors import (
    SERVICE_UNAVAILABLE_DETAIL,
    SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS,
)
from app.core.middleware import REQUEST_ID_HEADER
from tests.integration.auth_helpers import LOGIN_PATH, PASSWORD, login
from tests.integration.conftest import ConcurrentApi
from tests.integration.rate_limit_helpers import (
    LOGIN_IP_LIMIT,
    RATE_LIMITED_DETAIL,
    nth_email,
)

pytestmark = pytest.mark.integration

WAIT_TIMEOUT_S = 10.0

#: Deliberately 2 and not 1. With a cap of 1 a test could pass against an implementation that
#: serialised everything for some unrelated reason; with 2 the assertion is that exactly two got
#: in, which is a statement about the configured number.
CAP = 2


class BlockingHasher:
    """A hasher whose ``verify`` parks until released, recording every arrival.

    ``verified`` holds the (hash, password) pairs it was called with, which is what lets test 2
    assert that the unknown-email path really did spend a verify against the dummy hash rather
    than returning early - the same spy technique `test_login.py` uses for the timing equaliser,
    reused here because the question is the same one under load.
    """

    def __init__(self) -> None:
        self.release = threading.Event()
        self.arrived = threading.Semaphore(0)
        self.verified: list[tuple[str, str]] = []
        self.in_flight = 0
        self.peak_in_flight = 0
        self._lock = threading.Lock()

    def verify(self, password_hash: str, password: str) -> bool:
        with self._lock:
            self.verified.append((password_hash, password))
            self.in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
        self.arrived.release()
        assert self.release.wait(timeout=WAIT_TIMEOUT_S), "the hasher was never released"
        with self._lock:
            self.in_flight -= 1
        return False

    def hash(self, password: str) -> str:
        return "$argon2id$fake"

    def check_needs_rehash(self, password_hash: str) -> bool:
        return False

    def install(self, monkeypatch: pytest.MonkeyPatch) -> BlockingHasher:
        """Substitute this for the process-wide hasher. **Call after building the app.**

        The ordering is not a style preference and cost an hour the first time: `create_app()`
        calls `configure_password_hashing`, which *rebuilds* `_hasher` from the settings. A patch
        installed before the app is built is therefore thrown away by the app being built, and
        the symptom is every request completing normally while the test waits for arrivals that
        never come. `wait_for` below names that specific cause when it happens, because the
        generic message ("fewer than N requests reached the hasher") describes a dozen different
        bugs and this is the likeliest one.
        """
        monkeypatch.setattr(security, "_hasher", self)
        return self

    def wait_for(self, count: int) -> None:
        for _ in range(count):
            if not self.arrived.acquire(timeout=WAIT_TIMEOUT_S):
                installed = security._hasher is self
                pytest.fail(
                    f"fewer than {count} requests reached the hasher"
                    + (
                        ""
                        if installed
                        else " - and the fake is no longer installed: the app was built AFTER"
                        " install(), and create_app() rebuilt the real hasher over it"
                    )
                )


@pytest.fixture
def blocking_hasher() -> Iterator[BlockingHasher]:
    """A fake hasher, **not yet installed** - see ``BlockingHasher.install``.

    Deliberately not installed by the fixture. A fixture runs before the test body, and the test
    body is where the application is built; an app built afterwards would rebuild the real hasher
    over the fake. Making installation an explicit call in the test, after the build, puts the
    ordering where a reader can see it.
    """
    hasher = BlockingHasher()
    try:
        yield hasher
    finally:
        # Unconditional: a failed assertion with threads parked inside the fake would otherwise
        # make the pool shutdown block for WAIT_TIMEOUT_S per thread.
        hasher.release.set()


def _assert_is_the_capacity_refusal(response) -> None:
    """The one 503, asserted whole rather than by its status code.

    Every field is part of the control. The **status** must be 503 and not 429: 429 says the
    caller sent too many, which is false here and would tell an honest client to back off while
    somebody else saturates the hasher. `Retry-After` must be present, because without it a
    well-behaved client retries immediately and a response that exists to shed load generates
    it. The **body** must be the generic one with a request id, like every other error, and must
    name neither the hasher nor the queue.
    """
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"] == str(SERVICE_UNAVAILABLE_RETRY_AFTER_SECONDS)
    body = response.json()
    assert set(body) == {"detail", "request_id"}
    assert body["detail"] == SERVICE_UNAVAILABLE_DETAIL
    assert body["request_id"] == response.headers[REQUEST_ID_HEADER]
    for leak in ("argon2", "hash", "semaphore", "capacity", "queue"):
        assert leak not in response.text.lower(), f"the 503 body mentions {leak!r}"


def test_the_login_past_the_cap_gets_503_with_retry_after(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CAP logins occupy the slots; the next one is refused with 503 rather than queued forever.

    The per-IP login limit is raised well above the number of requests so the *rate limiter* is
    not what refuses anything here - otherwise this test could pass on a 429 relabelled, and the
    thing under test would never have run.
    """
    api = concurrent_api(
        max_concurrent_password_hashes=CAP,
        password_hash_wait_timeout_ms=0,
        login_rate_limit_per_ip=100,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)

    with ThreadPoolExecutor(max_workers=CAP) as pool:
        holders = [
            pool.submit(login, client, nth_email(index), PASSWORD) for index in range(CAP)
        ]
        blocking_hasher.wait_for(CAP)

        refused = login(client, nth_email(99), PASSWORD)
        _assert_is_the_capacity_refusal(refused)

        blocking_hasher.release.set()
        for future in holders:
            # The admitted requests still complete normally: a 401, because the hasher says no.
            assert future.result(timeout=WAIT_TIMEOUT_S).status_code == 401

    assert blocking_hasher.peak_in_flight == CAP, (
        f"{blocking_hasher.peak_in_flight} hashes were in flight with a cap of {CAP}"
    )


def test_the_unknown_email_path_is_capped_too(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reason the slot lives in ``verify_password`` and not at the call site.

    Every login in this file is for an address that does not exist, so the hasher calls recorded
    by the spy are **all** dummy verifies - the equalising work on the unknown-email path. They
    are what fills the slots, and the refusal below is therefore a refusal of that path.

    If the dummy verify were uncapped, this test's refused request would be a 401 instead of a
    503. That difference is the oracle: under load, "fast 401" would mean no such account and
    "503" would mean there is one. A naive cap on the real verify alone reintroduces the exact
    leak D4 and the equaliser exist to close, which is why this test asserts on the *dummy* path
    rather than on a registered user's.
    """
    api = concurrent_api(
        max_concurrent_password_hashes=1,
        password_hash_wait_timeout_ms=0,
        login_rate_limit_per_ip=100,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = pool.submit(login, client, nth_email(1), PASSWORD)
        blocking_hasher.wait_for(1)

        _assert_is_the_capacity_refusal(login(client, nth_email(2), PASSWORD))

        blocking_hasher.release.set()
        assert holder.result(timeout=WAIT_TIMEOUT_S).status_code == 401

    # The spy: one verify happened, and it was against the dummy hash with the submitted
    # password - the equaliser doing its job, inside the cap.
    assert len(blocking_hasher.verified) == 1
    stored_hash, submitted = blocking_hasher.verified[0]
    assert submitted == PASSWORD
    assert stored_hash == security.dummy_password_hash()


def test_a_rate_limited_request_never_reaches_the_semaphore(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ordering 2c-2 chose, preserved: the cheap check still runs before the expensive one.

    A limit checked *after* the cap would mean a refused request had already queued for a hashing
    slot - so an attacker's rejected traffic would be competing for the resource the cap exists
    to protect, and the limiter would be bounding guessing while doing nothing about consumption.
    That is the exact mistake the login route's comment warns about, one layer down.

    Asserted on the **spy**, not on the status code. A 429 could be produced by a route that
    acquired a slot, hashed, and then noticed the limit; only the absence of a hasher call proves
    nothing was spent. The same technique `test_rate_limit.py` uses, because the same question is
    being asked about a new resource.
    """
    api = concurrent_api(
        login_rate_limit_per_ip=LOGIN_IP_LIMIT,
        max_concurrent_password_hashes=1,
        password_hash_wait_timeout_ms=0,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)
    # Released up front: this test wants the fake only as a **spy**, not as a block. Blocking
    # would park the first sequential login forever, and the thing being measured here is
    # whether a request the limiter refused called the hasher at all.
    blocking_hasher.release.set()

    for index in range(LOGIN_IP_LIMIT):
        assert login(client, nth_email(index), PASSWORD).status_code == 401

    spent_before = len(blocking_hasher.verified)
    refused = login(client, nth_email(LOGIN_IP_LIMIT), PASSWORD)

    assert refused.status_code == 429
    assert refused.json()["detail"] == RATE_LIMITED_DETAIL
    assert len(blocking_hasher.verified) == spent_before, (
        "a rate-limited request still spent a hashing slot"
    )


def test_a_waiting_login_is_served_rather_than_refused(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With a wait ceiling, contention is absorbed instead of refused.

    The half that keeps the cap from being a throughput ceiling. If this failed while the first
    test passed, the deployment would 503 an honest burst of simultaneous logins - the shape of
    control that gets switched off during an incident and never switched back on.
    """
    api = concurrent_api(
        max_concurrent_password_hashes=1,
        password_hash_wait_timeout_ms=5_000,
        login_rate_limit_per_ip=100,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(login, client, nth_email(1), PASSWORD)
        blocking_hasher.wait_for(1)
        waiting = pool.submit(login, client, nth_email(2), PASSWORD)

        blocking_hasher.release.set()
        assert first.result(timeout=WAIT_TIMEOUT_S).status_code == 401
        assert waiting.result(timeout=WAIT_TIMEOUT_S).status_code == 401, (
            "a request that only had to wait was refused"
        )

    assert len(blocking_hasher.verified) == 2
    assert blocking_hasher.peak_in_flight == 1


def test_registration_past_the_cap_gets_the_same_503(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Registration hashes, so registration is capped - and answers identically.

    The handler is registered for the whole application rather than written at the login call
    site, so this is really a test that the *second* hashing endpoint inherited the behaviour
    without being told. A `try/except` in the login route would have left this one answering 500.
    """
    api = concurrent_api(
        max_concurrent_password_hashes=1,
        password_hash_wait_timeout_ms=0,
        login_rate_limit_per_ip=100,
        register_rate_limit_per_ip=100,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)

    with ThreadPoolExecutor(max_workers=1) as pool:
        holder = pool.submit(login, client, nth_email(1), PASSWORD)
        blocking_hasher.wait_for(1)

        refused = client.post(
            "/api/v1/auth/register",
            json={"email": nth_email(2), "password": PASSWORD},
        )
        _assert_is_the_capacity_refusal(refused)

        blocking_hasher.release.set()
        assert holder.result(timeout=WAIT_TIMEOUT_S).status_code == 401


def test_the_503_is_not_vacuous(
    concurrent_api: Callable[..., ConcurrentApi],
    blocking_hasher: BlockingHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """**A cap with room refuses nothing.** The probe, run as a test.

    The same arrangement as the first test with a cap of CAP+1, so the extra request has a slot
    waiting for it. It must get the ordinary 401. Without this, every 503 above could be produced
    by a route that answered 503 on the third request for any reason at all.
    """
    api = concurrent_api(
        max_concurrent_password_hashes=CAP + 1,
        password_hash_wait_timeout_ms=0,
        login_rate_limit_per_ip=100,
    )
    client = api.client
    blocking_hasher.install(monkeypatch)

    with ThreadPoolExecutor(max_workers=CAP + 1) as pool:
        futures = [
            pool.submit(login, client, nth_email(index), PASSWORD) for index in range(CAP + 1)
        ]
        blocking_hasher.wait_for(CAP + 1)
        blocking_hasher.release.set()
        statuses = [future.result(timeout=WAIT_TIMEOUT_S).status_code for future in futures]

    assert statuses == [401] * (CAP + 1), (
        f"the cap refused work it had room for: {statuses}"
    )
    assert blocking_hasher.peak_in_flight == CAP + 1


def test_the_login_path_is_the_one_being_exercised(client: TestClient) -> None:
    """A sanity check with the real hasher: an unknown email is a 401 and not something else.

    Cheap, and it is the floor under every test above. All of them substitute the hasher, so if
    `POST /auth/login` had started answering 404 for an unknown address - or 422, or 500 - they
    would keep passing while asserting statuses on a route that no longer did what they assume.
    """
    response = client.post(LOGIN_PATH, json={"email": nth_email(0), "password": PASSWORD})
    assert response.status_code == 401, response.text
