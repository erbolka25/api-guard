"""audit events: append-only, enforced by a trigger

Creates ``audit_events`` (Phase 2c-3).

Security-relevant choices, in case this migration is reviewed on its own:

- **Append-only is enforced in the database**, by a trigger that raises on ``UPDATE``,
  ``DELETE`` *and* ``TRUNCATE``. Not by a convention in the service layer: the service layer is
  what gets a bug, and "we only ever insert" is a statement about today's code, not about the
  table.
- The trigger is ``FOR EACH STATEMENT``, not ``FOR EACH ROW``. Two reasons, and the second is
  the important one. A row-level trigger does not fire when a statement matches no rows, so
  ``DELETE FROM audit_events WHERE false`` would succeed - harmless, but it means "did the
  delete succeed?" stops being a reliable signal. And ``TRUNCATE`` **does not fire row-level
  triggers at all**, so a row-level trigger alone would leave the single fastest way to erase
  the entire table completely unguarded.
- **What the trigger does not stop:** a role with ``SUPERUSER``, or the table's owner, can
  ``ALTER TABLE audit_events DISABLE TRIGGER ALL``, ``DROP TRIGGER``, or ``DROP TABLE``. As of
  2026-12-01 the application connects as exactly such a role, so the trigger currently stops
  application bugs and ordinary SQL injection and does not stop an attacker who can issue DDL.
  Phase 4c (least-privilege roles) is the other half: a runtime role with only ``INSERT`` and
  ``SELECT`` here, not owning the table, cannot disable a trigger on it. Two independent
  mechanisms, one of which exists today.
- ``actor_user_id`` is ``ON DELETE SET NULL``, never ``CASCADE``. Cascading would make account
  deletion an evidence-destruction tool - the exact property an audit trail exists to deny -
  and ``RESTRICT`` would make a lawful erasure request unsatisfiable once a user had done
  anything at all. ``SET NULL`` keeps the event and drops the attribution, which is the loss we
  accept. Reasoned at length in ``app/models/audit.py``.
- ``workspace_id`` deliberately has **no foreign key**: ``workspaces`` does not exist until
  Phase 3. A column with no constraint is a known, temporary weakness. It is here now because
  re-attributing history later is far harder than adding a constraint later.
- The ``CHECK`` constraint on ``event_type`` is the database refusing an event type nobody
  designed. Without it a typo (``'login_suceeded'``) inserts cleanly, never matches the
  security-events filter, and becomes an audit event that exists and is invisible - worse than
  a missing row, because the table looks complete. The value list is duplicated in
  ``app/models/audit.py`` by necessity (a migration must not import application code, or it
  stops working the day the code moves on) and a test asserts the two agree.
- ``ix_audit_events_actor_time`` is ``(actor_user_id, event_time DESC, id DESC)``: exactly the
  shape of the keyset query behind ``GET /users/me/security-events``
  (``WHERE actor_user_id = :me AND (event_time, id) < (:ts, :id) ORDER BY event_time DESC, id
  DESC``). With it, each page is an index scan that stops after ``limit`` rows no matter how
  deep the user pages. Without it, every page is a scan of all that user's events.
- ``event_time`` has a **server default**, so the recorded time is the database's clock - the
  one clock every writer shares. A Python default would make the relative order of two events
  depend on whether the two processes agreed about the time, and the keyset cursor orders by
  exactly this column, so disagreement would surface as rows served twice or skipped.
- No IP address, no user agent, no email, no token, no digest. Reasoned in
  ``app/models/audit.py``; ``metadata`` is constrained by a per-event-type Pydantic allow-list
  in ``app/services/audit_service.py``, so it cannot become a dumping ground.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-01 10:10:48.880712

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


# revision identifiers, used by Alembic.
revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# The function raises unconditionally: it is only ever attached to operations we refuse.
# TG_OP is included so the error says which operation was attempted, which is the difference
# between a useful log line and "something went wrong".
APPEND_ONLY_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION
        'audit_events is append-only: % is not permitted', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

APPEND_ONLY_TRIGGER = """
CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
"""


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('audit_events',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('actor_user_id', sa.UUID(), nullable=True),
    sa.Column('workspace_id', sa.UUID(), nullable=True),
    sa.Column('event_type', sa.String(length=50), nullable=False),
    sa.Column('resource_type', sa.String(length=50), nullable=True),
    sa.Column('resource_id', sa.UUID(), nullable=True),
    sa.Column('event_time', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('metadata', postgresql.JSONB(astext_type=sa.Text()), server_default='{}', nullable=False),
    sa.CheckConstraint("event_type IN ('user_registered', 'login_succeeded', 'login_failed', 'logout', 'refresh_reuse_detected')", name=op.f('ck_audit_events_event_type_allowed')),
    sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], name=op.f('fk_audit_events_actor_user_id_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_audit_events'))
    )

    # The keyset index. Written as raw SQL because the DESC ordering on two columns is the
    # whole point and op.create_index() cannot express it portably.
    op.execute(
        "CREATE INDEX ix_audit_events_actor_time "
        "ON audit_events (actor_user_id, event_time DESC, id DESC)"
    )

    op.execute(APPEND_ONLY_FUNCTION)
    op.execute(APPEND_ONLY_TRIGGER)


def downgrade() -> None:
    """Downgrade schema."""
    # Order matters: the trigger depends on the function, and both go before the table so a
    # downgrade cannot leave a function referencing a table that no longer exists.
    op.execute("DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS audit_events_append_only()")
    op.drop_table('audit_events')
