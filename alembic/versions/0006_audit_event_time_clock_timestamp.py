"""audit events: record when the event happened, not when its transaction began

``event_time`` defaulted to ``now()``, which in PostgreSQL is ``transaction_timestamp()`` - the
moment the *transaction* started, identical for every statement inside it. For almost every
column in this project that is the right choice, because it makes a row's timestamp consistent
with everything else written alongside it.

For an audit trail it is wrong, and the test suite is what showed it. Two consequences:

1. **Two audit rows written in one transaction are indistinguishable in time.** Today at most
   one row is written per request, so production ordering happens to be fine. Phase 3 changes
   that - one workspace action will touch several resources and write several events - and at
   that point "when did this happen" would answer "whenever the request began" for all of them,
   and the order they are displayed in would be decided by the tiebreak.
2. **The tiebreak is a random UUID.** ``ORDER BY event_time DESC, id DESC`` is *stable*, which
   is all keyset pagination needs to avoid duplicating or skipping rows - but when the
   timestamps are equal the resulting order is arbitrary rather than chronological. A user
   reading their own security history would see events in an order that has nothing to do with
   the order they occurred in, which is precisely the question they are trying to answer.

``clock_timestamp()`` returns the actual wall clock at the moment the statement runs, so rows
written in one transaction get distinct, increasing values and the recorded time means "when
this happened".

What is given up, stated so it is a choice rather than an oversight: ``clock_timestamp()`` is
not transaction-consistent, so it is non-deterministic within a transaction and two rows written
microseconds apart really do differ. That is the correct trade here - an audit event's time is a
fact about the world, not about our transaction boundaries - and it is why this default is
changed on *this* table and nowhere else. ``refresh_tokens.created_at`` and the rest keep
``now()``.

Neither function is monotonic across the cluster's clock being adjusted, and neither is commit
order. Ordering by a timestamp is therefore approximate under clock adjustment, which is a known
limit of every timestamp column in this schema rather than something this migration introduces.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-01 10:45:00.000000

"""
from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = '0006'
down_revision: Union[str, Sequence[str], None] = '0005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.execute(
        "ALTER TABLE audit_events "
        "ALTER COLUMN event_time SET DEFAULT clock_timestamp()"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("ALTER TABLE audit_events ALTER COLUMN event_time SET DEFAULT now()")
