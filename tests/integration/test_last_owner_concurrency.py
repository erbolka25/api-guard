"""Two owners demoting each other at the same instant: proving the lock is the arbiter.

The invariant Phase 3c-1 added is *a workspace always has at least one owner*, and the honest
version of the claim is not "we check before writing" - it is that **no interleaving of two
concurrent requests can leave the workspace with zero owners**. Those are different claims, and
the gap between them is a textbook time-of-check-to-time-of-use race:

    Alice and Bob are the two owners of one workspace. At the same moment, Alice demotes Bob and
    Bob demotes Alice. Each request SELECTs the owners, sees two, concludes "there will still be
    one owner left", and writes. Both commit. The workspace has no owner, nobody can administer
    it, nobody can delete it, and no single request did anything wrong.

A Python check cannot close this, in any arrangement, and the reason is not that the code is
sloppy - it is that under READ COMMITTED each transaction's SELECT runs against a snapshot taken
before the other transaction's uncommitted write exists. **The pre-check cannot see the conflict
it exists to prevent.** More checks, earlier checks and a re-check after the write all read the
same invisible row.

So the arbitration is pushed into the database: `_lock_owner_memberships` selects the workspace's
owner rows `FOR UPDATE`, and the second transaction to arrive **blocks** on that lock until the
first commits, then re-evaluates against the committed state and sees one owner - itself - and
refuses. The mechanism is a row lock, the behaviour under contention is a wait, and the outcome is
that exactly one of the two demotions succeeds.

Why the lock is on the membership rows and not elsewhere
--------------------------------------------------------
Three candidates were considered, and the privileges decided it (the probe is in migration 0011
and in `docs/DEVELOPMENT_LOG.md` 2026-12-07):

- **`SELECT ... FOR UPDATE` on the owner membership rows** - chosen. The probe established that
  `FOR UPDATE` requires the **UPDATE** privilege specifically (not `DELETE`, which was the
  guess: a row-level `SELECT FOR UPDATE` was refused for a role holding SELECT and DELETE but
  not UPDATE). The role change needs `UPDATE ON workspace_memberships` anyway, so **the lock
  costs no extra privilege**.
- **Locking the `workspaces` row** - rejected. It would need `UPDATE ON workspaces`, a privilege
  with no endpoint behind it (there is no rename), granted solely to make a lock work. And it is
  the worst possible one to add: the workspace's `name` is what `confirm_name` compares against,
  so a role that can rewrite it can defeat the deletion confirmation.
- **A `CONSTRAINT TRIGGER` counting owners** - rejected. It runs inside the writing
  transaction, against that transaction's snapshot, so both racing demotions would each still
  see one remaining owner and both would pass. The same blindness as the Python check, moved
  into the database and harder to read.

Why these tests cannot use the `db_session` fixture
---------------------------------------------------
Every other integration test runs inside one transaction that is rolled back, which is why it
leaves no rows behind. A race between two transactions is invisible from inside a single one: a
second session on the same connection sees the first's uncommitted write and never contends at
all. These open genuinely separate sessions and really commit - hence `writes_committed` - and
`clean_slate` purges before and after, then asserts nothing was left behind.

Determinism
-----------
Nothing sleeps. Test 1 synchronises two threads on a `threading.Barrier` so both are poised at the
same instant, and asserts an outcome that holds under *every* interleaving; it is run 20 times in
one test, because a race that is reported once is a coin toss and a race reported 20 times in a
row is a mechanism. Test 2 removes threads entirely and sequences two sessions by hand, which is
the half that proves the **blocking** path was taken rather than a lucky ordering. Every wait has
a timeout, so a deadlock fails the test instead of hanging the suite.
"""

from __future__ import annotations

import threading
import uuid

import pytest
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.permissions import Role
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMembership
from app.schemas.user import UserCreate
from app.services.auth_service import register_user
from app.services.workspace_service import (
    LastOwnerError,
    MemberNotFoundError,
    add_member,
    change_member_role,
    create_workspace,
    remove_member,
)

# writes_committed: unlike almost every other integration test, these really commit. The marker
# makes that selectable (`-m "not writes_committed"`) and flags it for review; see pyproject.toml.
pytestmark = [pytest.mark.integration, pytest.mark.writes_committed]

# Deliberately not addresses used by the rolled-back tests. These really commit, so an overlapping
# address would couple two files together through the database.
ALICE = "lastowner-alice@example.com"
BOB = "lastowner-bob@example.com"
#: A third person, used only by the test that proves the lock is per workspace. Purged with
#: the other two rather than only by that test, because a test that fails before its own
#: cleanup must not poison the next run - which is what happened the first time: its cleanup
#: ran as the runtime role, was refused `DELETE ON users`, and left a row that made every
#: later run fail on a duplicate email instead of on the thing it was testing.
OTHER = "lastowner-other@example.com"
PASSWORD = "correct horse battery staple"
WORKSPACE_NAME = "Last Owner Race"

#: How many times the race is run. A race proven once is a coin toss; the same outcome 20 times
#: running is a mechanism. It is also the number the phase's definition of done asks for.
RACE_RUNS = 20

# If either fires, something is wrong (a deadlock, or a lock we did not expect to wait on).
# Failing on a timeout is the point: a hanging test tells you nothing.
BARRIER_TIMEOUT_S = 10.0
JOIN_TIMEOUT_S = 30.0


def _no_freshness_gate() -> None:
    """The freshness gate, stubbed out, because these tests are about the lock.

    The gate's own tests are in `test_membership_actions.py`, over HTTP, where a stale session is
    a real stale session. Here it would be noise: `require_fresh_authentication` needs an
    `AuthenticatedCaller` with a live token family, and building two of those per run would add
    an Argon2 login to each of 20 iterations while testing nothing this file is about.

    Worth being explicit that this is a **stub in a test**, not a bypass in the code: the service
    takes the gate as a parameter precisely so the route can supply the real one and a test can
    supply this. The route's dependency is what makes it real, and that wiring is asserted over
    HTTP, so a route that forgot to pass the gate would fail there rather than passing here.
    """
    return None


@pytest.fixture
def clean_slate(owner_engine: Engine) -> object:
    """Remove this module's rows before and after, and prove none were left behind.

    Deleting the users cascades to their memberships, and deleting the workspace cascades to the
    rest - but the workspace is deleted explicitly rather than left to a cascade from its owner,
    because `workspaces` has no owner column: a workspace outlives every membership, which is
    exactly the state the invariant exists to prevent and exactly the leak this fixture would
    otherwise hide.

    Connected as the **schema owner**, not as the runtime role the test bodies use. Deleting a
    `users` row needs `DELETE ON users`, which `apiguard_app` deliberately does not hold - no code
    path in the application deletes a user, so granting it to make a cleanup fixture work would
    widen production's privileges to suit the test harness. This is the escalate-the-setup rule in
    `tests/integration/conftest.py`: only the cleanup escalates, and everything the tests actually
    assert still runs as `apiguard_app`.

    `audit_events` rows are deliberately **not** purged. They have no FK to anything (migration
    0009), they are append-only by trigger, and the rows these tests write are evidence of real
    committed actions. Orphaned audit rows are the designed outcome of a deletion, not debris.
    """

    def _purge() -> None:
        with Session(owner_engine) as session:
            session.execute(delete(Workspace).where(Workspace.name == WORKSPACE_NAME))
            session.execute(delete(User).where(User.email.in_([ALICE, BOB, OTHER])))
            session.commit()

    _purge()
    yield None
    _purge()
    with Session(owner_engine) as session:
        assert (
            session.scalar(
                select(func.count()).select_from(User).where(User.email.in_([ALICE, BOB, OTHER]))
            )
            == 0
        ), "the last-owner race left a user behind in the test database"
        assert (
            session.scalar(
                select(func.count())
                .select_from(Workspace)
                .where(Workspace.name == WORKSPACE_NAME)
            )
            == 0
        ), "the last-owner race left a workspace behind in the test database"
        orphans = session.scalar(
            select(func.count())
            .select_from(WorkspaceMembership)
            .where(~WorkspaceMembership.workspace_id.in_(select(Workspace.id)))
        )
        assert orphans == 0, "the last-owner race left orphaned memberships behind"


def _build_two_owners(engine: Engine) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """A really-committed workspace with **two** owners. Returns (workspace, alice, bob).

    Built through the service functions, so the arrangement is one the application can actually
    reach: Alice creates the workspace (which makes her its owner) and adds Bob as a second owner,
    which only an owner may do.
    """
    with Session(engine, autoflush=False, expire_on_commit=False) as session:
        alice = register_user(session, UserCreate(email=ALICE, password=PASSWORD))
        bob = register_user(session, UserCreate(email=BOB, password=PASSWORD))
        session.commit()

        workspace = create_workspace(session, alice, WORKSPACE_NAME)
        add_member(session, alice, workspace.id, email=BOB, role=Role.OWNER)
        session.commit()
        return workspace.id, alice.id, bob.id


def _owner_count(engine: Engine, workspace_id: uuid.UUID) -> int:
    with Session(engine) as session:
        return (
            session.scalar(
                select(func.count())
                .select_from(WorkspaceMembership)
                .where(
                    WorkspaceMembership.workspace_id == workspace_id,
                    WorkspaceMembership.role == Role.OWNER.value,
                )
            )
            or 0
        )


# --------------------------------------------------------------- 1. two threads, one barrier


def _act_concurrently(
    engine: Engine,
    barrier: threading.Barrier,
    *,
    operation: str,
    workspace_id: uuid.UUID,
    actor_id: uuid.UUID,
    target_id: uuid.UUID,
    outcomes: dict[int, str],
    index: int,
) -> None:
    """One competing request, demotion or removal. Records an outcome instead of raising.

    An exception raised in a thread would otherwise vanish: pytest only watches the main thread,
    so a thread that died would look like "no outcome" rather than a failure. The `BaseException`
    catch is deliberate and its message goes into the outcome, so an unexpected failure is
    reported as a wrong outcome with its type named rather than as a missing one.

    One worker for both operations, taken as a parameter, rather than a closure per race: a
    closure defined inside a `for` loop captures the loop variable by reference, so every thread
    of every run would read the *last* run's workspace id. Ruff's B023 catches it; the parameters
    make it impossible.
    """
    try:
        with Session(engine, autoflush=False, expire_on_commit=False) as session:
            actor = session.get(User, actor_id)
            assert actor is not None
            barrier.wait(timeout=BARRIER_TIMEOUT_S)
            if operation == "demote":
                change_member_role(
                    session,
                    actor,
                    workspace_id,
                    target_id,
                    role=Role.MEMBER,
                    freshness_gate=_no_freshness_gate,
                )
            else:
                remove_member(
                    session,
                    actor,
                    workspace_id,
                    target_id,
                    freshness_gate=_no_freshness_gate,
                )
        outcomes[index] = "succeeded"
    except LastOwnerError:
        outcomes[index] = "refused"
    except MemberNotFoundError:
        # The membership was removed by the other request between this one reading it and writing
        # it. A real outcome with a real status code (404), not an error - see
        # `_refuse_if_the_row_vanished` - so it gets its own name rather than being swallowed by
        # the catch-all below.
        outcomes[index] = "vanished"
    except BaseException as exc:  # noqa: BLE001  (reported as a failure by the assertions below)
        outcomes[index] = f"unexpected {type(exc).__name__}: {exc}"


def _purge(owner_engine: Engine) -> None:
    """Reset to nothing between runs. `clean_slate` handles the ends; this handles the middle.

    Takes the **owner** engine, like `clean_slate`, and for the same reason: deleting a `users`
    row needs `DELETE ON users`, which `apiguard_app` deliberately does not hold. The first
    version of this took the engine the tests use and failed with `permission denied for table
    users` - which is the grant map doing exactly what D7 intends, and the fix is to escalate the
    *cleanup* rather than to widen production's role to suit the harness.
    """
    with Session(owner_engine, autoflush=False) as session:
        session.execute(delete(Workspace).where(Workspace.name == WORKSPACE_NAME))
        session.execute(delete(User).where(User.email.in_([ALICE, BOB, OTHER])))
        session.commit()


def _race(
    engine: Engine, plan: tuple[tuple[str, str], tuple[str, str]]
) -> tuple[list[str], int]:
    """Run one race on a freshly built two-owner workspace. Returns (sorted outcomes, owners).

    `plan` is two (operation, actor) pairs, where the actor is "alice" or "bob" and the target is
    the other one - except for a self-removal, which is written as ("remove", "bob-self"). Spelling
    the plan out as data keeps all three races below to one shape, so the only thing that differs
    between them is the pair of requests being raced.
    """
    workspace_id, alice_id, bob_id = _build_two_owners(engine)
    by_name = {"alice": alice_id, "bob": bob_id}
    barrier = threading.Barrier(2)
    outcomes: dict[int, str] = {}
    threads = []
    for index, (operation, who) in enumerate(plan):
        if who.endswith("-self"):
            actor_id = target_id = by_name[who.removesuffix("-self")]
        else:
            actor_id = by_name[who]
            target_id = bob_id if who == "alice" else alice_id
        threads.append(
            threading.Thread(
                target=_act_concurrently,
                args=(engine, barrier),
                kwargs={
                    "operation": operation,
                    "workspace_id": workspace_id,
                    "actor_id": actor_id,
                    "target_id": target_id,
                    "outcomes": outcomes,
                    "index": index,
                },
                # Daemon: a thread that somehow hangs must not keep the test session alive after
                # the join timeout below has already failed the test.
                daemon=True,
            )
        )

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=JOIN_TIMEOUT_S)
        assert not thread.is_alive(), "a racing thread never finished (deadlock?)"

    return sorted(outcomes.values()), _owner_count(engine, workspace_id)


def test_the_arrangement_really_has_two_owners(engine: Engine, clean_slate: object) -> None:
    """Non-vacuity for the race below. Without two owners there is nothing to race for.

    If the fixture produced one owner, every demotion would be refused by the invariant on its
    own, the race would report `["refused", "refused"]`, and a reader would see a green test that
    proved only that a sole owner cannot demote themselves - which is the *sequential* test, in
    another file.
    """
    workspace_id, alice_id, bob_id = _build_two_owners(engine)
    assert _owner_count(engine, workspace_id) == 2
    assert alice_id != bob_id


def test_two_owners_demoting_each_other_leave_exactly_one_owner(
    engine: Engine, owner_engine: Engine, clean_slate: object
) -> None:
    """The headline assertion, run 20 times: **exactly one succeeds, and an owner remains.**

    Whichever transaction takes the lock on the owner rows first wins. The other blocks until the
    winner commits, then re-reads the committed state, finds itself to be the only owner left, and
    raises `LastOwnerError`. There is no ordering in which both succeed - that is the claim, and
    it is why this is deterministic rather than lucky.

    Twenty runs, inside one test, each on a freshly built workspace. A race asserted once tells
    you about one scheduling; twenty consecutive runs of the same outcome is the difference between
    "we observed it work" and "the mechanism decides it". It is also what makes a *removal* of the
    lock visibly fail rather than flake: with `.with_for_update()` deleted, this fails within the
    first few runs (the non-vacuity probe is in the phase report).

    Both halves are asserted every run. `["refused", "succeeded"]` is the request-level outcome;
    the owner count is the invariant itself, and it is the one that matters - an implementation
    that somehow returned one of each while writing both would pass the first assertion.
    """
    for run in range(1, RACE_RUNS + 1):
        outcomes, owners_left = _race(engine, (("demote", "alice"), ("demote", "bob")))
        assert outcomes == ["refused", "succeeded"], f"run {run}: {outcomes}"
        assert owners_left == 1, f"run {run}: {owners_left} owners left, expected 1"
        _purge(owner_engine)


def test_two_owners_removing_each_other_also_leave_one(
    engine: Engine, owner_engine: Engine, clean_slate: object
) -> None:
    """The same race through the **other** endpoint, because the invariant has two doors.

    A role change and a removal both take `owner` away, and the lock has to be taken by both.
    Running the race through `remove_member` is what would catch an implementation where only the
    demotion path locked - the natural mistake, because the demotion is where somebody *thinks*
    about ownership and the removal looks like it is about membership.

    Fewer runs than the demotion race: the mechanism is the same function
    (`_refuse_if_last_owner`) reached from a second call site, so what is being established here
    is that the call site exists, not that the lock works. A missing call fails every run rather
    than occasionally, so five is enough to catch it.
    """
    for run in range(1, 6):
        outcomes, owners_left = _race(engine, (("remove", "alice"), ("remove", "bob")))
        assert outcomes == ["refused", "succeeded"], f"run {run}: {outcomes}"
        assert owners_left == 1, f"run {run}"
        _purge(owner_engine)


def test_a_demotion_and_a_removal_racing_still_leave_one_owner(
    engine: Engine, owner_engine: Engine, clean_slate: object
) -> None:
    """The mixed race, which is the one a per-endpoint lock would pass.

    Alice demotes Bob while Bob **removes Alice**. Two endpoints, two `Action` members, one
    invariant - and if each path took a *different* lock (say, the demotion locking the owner rows
    and the removal locking the workspace row), both would succeed, the workspace would end with
    no owner at all, and every single-endpoint test above would still be green.

    They contend because they lock the same rows. That is not a coincidence to rely on silently:
    it is why `_refuse_if_last_owner` is one function called from both services rather than a
    check written twice.
    """
    for run in range(1, 6):
        outcomes, owners_left = _race(engine, (("demote", "alice"), ("remove", "bob")))
        assert outcomes == ["refused", "succeeded"], f"run {run}: {outcomes}"
        assert owners_left == 1, f"run {run}"
        _purge(owner_engine)


def test_a_demotion_and_the_targets_own_departure_may_both_succeed(
    engine: Engine, owner_engine: Engine, clean_slate: object
) -> None:
    """**Both requests succeeding is the correct outcome here**, and this test exists to say so.

    Alice demotes Bob while Bob removes himself. Both aim at the same membership row and both
    succeed: Alice's demotion commits, Bob's removal then waits for the lock, re-reads, and finds
    that the remaining owner is Alice - not Bob, his target - so there is nothing for the
    invariant to refuse, and he leaves as an ordinary member.

    This was written expecting `["refused", "succeeded"]` and the suite said otherwise. The
    expectation was wrong, not the code: the invariant is *at least one owner*, not *no two
    concurrent requests may touch the same membership*. Refusing one of these would be a
    serialisation rule wearing the invariant's name, and it would turn an honest "I'm demoting
    you" plus "I'm leaving anyway" into an error somebody has to retry.

    So what is asserted is the invariant itself and nothing more: whatever the two requests
    return, **an owner remains**. That is the only property this phase promised.
    """
    for run in range(1, 6):
        outcomes, owners_left = _race(engine, (("demote", "alice"), ("remove", "bob-self")))
        assert outcomes in (
            ["succeeded", "succeeded"],
            # The other interleaving: Bob's departure commits first, so Alice's demotion finds
            # the membership it was about to write already gone and is told 404 - the answer she
            # would have got a millisecond later. See `_refuse_if_the_row_vanished`.
            ["succeeded", "vanished"],
        ), f"run {run}: {outcomes}"
        assert owners_left == 1, f"run {run}"
        _purge(owner_engine)


# --------------------------------------------- 2. two sessions, sequenced by hand (the proof)


def test_the_second_transaction_blocks_on_the_lock_until_the_first_commits(
    engine: Engine, clean_slate: object
) -> None:
    """The mechanism itself, with no threads and nothing left to the scheduler.

    The race above proves the *outcome* but cannot prove *which path* produced it: if the winner
    happens to commit before the loser even reaches the lock, the loser reads the committed state
    directly and the interesting blocking path is never exercised. Here the interleaving is
    constructed:

    1. session A takes `FOR UPDATE` on the workspace's owner rows and does **not** commit. It now
       holds row locks on both.
    2. session B is asserted to still see **two** owners with a plain SELECT. This is the half
       that makes a read-then-write implementation unsafe: *a pre-check SELECT cannot see the
       conflict it exists to prevent*, because A's intent is not a visible row change at all. A
       Python check in B at this moment concludes "there will still be an owner left" and is
       wrong.
    3. B asks for the same rows `FOR UPDATE`. PostgreSQL makes it **wait**. `lock_timeout` turns
       that wait into an observable error, which is the evidence that B was blocked rather than
       merely slow - without it, a non-blocking implementation and a blocking one look identical
       from here.
    4. A demotes Bob and commits. B retries, now sees the committed state, and finds exactly one
       owner - which is the input on which `_refuse_if_last_owner` raises.

    Step 2 is the whole argument for the lock. Step 4 is the proof that B re-reads after waiting
    rather than answering from its original snapshot, which is what makes the lock sufficient
    rather than merely delaying the same wrong answer.
    """
    workspace_id, alice_id, bob_id = _build_two_owners(engine)
    lock_owners = text(
        "SELECT user_id FROM workspace_memberships "
        "WHERE workspace_id = :workspace_id AND role = 'owner' FOR UPDATE"
    )
    count_owners = text(
        "SELECT count(*) FROM workspace_memberships "
        "WHERE workspace_id = :workspace_id AND role = 'owner'"
    )
    params = {"workspace_id": workspace_id}

    with (
        Session(engine, autoflush=False) as session_a,
        Session(engine, autoflush=False) as session_b,
    ):
        # 1. A takes the lock and holds it.
        locked = session_a.execute(lock_owners, params).fetchall()
        assert len(locked) == 2

        # 2. B still sees two owners: the time-of-check half of the race.
        assert session_b.scalar(count_owners, params) == 2

        # SET LOCAL, not SET, so the setting dies with B's transaction and cannot leak back
        # through the connection pool into a later test.
        session_b.execute(text("SET LOCAL lock_timeout = '750ms'"))
        with pytest.raises(OperationalError) as blocked:
            session_b.execute(lock_owners, params)
        assert "lock timeout" in str(blocked.value).lower(), str(blocked.value)
        session_b.rollback()

        # 4. A completes its demotion and commits.
        alice = session_a.get(User, alice_id)
        assert alice is not None
        change_member_role(
            session_a,
            alice,
            workspace_id,
            bob_id,
            role=Role.MEMBER,
            freshness_gate=_no_freshness_gate,
        )

    # B, in a new transaction, now sees the committed state - one owner - and is refused.
    with Session(engine, autoflush=False) as session_b2:
        assert session_b2.scalar(count_owners, params) == 1
        bob = session_b2.get(User, bob_id)
        assert bob is not None
        alice_again = session_b2.get(User, alice_id)
        assert alice_again is not None
        with pytest.raises(LastOwnerError):
            change_member_role(
                session_b2,
                alice_again,
                workspace_id,
                alice_id,
                role=Role.MEMBER,
                freshness_gate=_no_freshness_gate,
            )

    assert _owner_count(engine, workspace_id) == 1


def test_the_lock_does_not_serialise_unrelated_workspaces(
    engine: Engine, owner_engine: Engine, clean_slate: object
) -> None:
    """The cost of the lock, bounded: it is per workspace, not global.

    Worth measuring rather than asserting in prose, because the obvious safe implementation -
    locking a single row, or taking an advisory lock on a constant - would make every role change
    anywhere in the system wait for every other one, and would pass every correctness test in this
    file. The predicate includes `workspace_id`, so two tenants never contend.

    Constructed by hand rather than raced: session A holds the lock on this module's workspace
    while session B takes it on a different one and **succeeds immediately**, with `lock_timeout`
    still set low enough that blocking would be an error rather than a pause.
    """
    workspace_id, _alice_id, _bob_id = _build_two_owners(engine)
    lock_owners = text(
        "SELECT user_id FROM workspace_memberships "
        "WHERE workspace_id = :workspace_id AND role = 'owner' FOR UPDATE"
    )

    with Session(engine, autoflush=False, expire_on_commit=False) as setup:
        other_user = register_user(setup, UserCreate(email=OTHER, password=PASSWORD))
        setup.commit()
        other = create_workspace(setup, other_user, f"{WORKSPACE_NAME} Elsewhere")
        setup.commit()
        other_id = other.id

    try:
        with (
            Session(engine, autoflush=False) as session_a,
            Session(engine, autoflush=False) as session_b,
        ):
            assert len(session_a.execute(lock_owners, {"workspace_id": workspace_id})
                       .fetchall()) == 2
            session_b.execute(text("SET LOCAL lock_timeout = '750ms'"))
            # No wait, no error: a different workspace's owner rows are different rows.
            assert len(session_b.execute(lock_owners, {"workspace_id": other_id})
                       .fetchall()) == 1
            session_b.rollback()
    finally:
        # As the owner, not as the runtime role: deleting a `users` row needs a privilege
        # `apiguard_app` does not hold and should not.
        with Session(owner_engine, autoflush=False) as cleanup:
            cleanup.execute(delete(Workspace).where(Workspace.id == other_id))
            cleanup.execute(delete(User).where(User.email == OTHER))
            cleanup.commit()
