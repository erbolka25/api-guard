"""refresh token families: a row per login session, carrying auth_time

Creates ``refresh_token_families`` (Phase 2c-4) and turns ``refresh_tokens.family_id`` into a
real foreign key.

Why the table exists at all
---------------------------
A "family" was previously implied rather than stored: ``refresh_tokens.family_id`` was a bare
UUID shared by a rotation chain, with no parent row. The step-up freshness gate needs a
**session-level** fact - ``auth_time``, the moment the password was verified - and a session
had nowhere to keep one. Put on the token rows, ``auth_time`` would have to be copied forward
by rotation, and rotation is exactly the code path that must never be able to change it.

The fail-open trap this migration walks into, and what is done about it
----------------------------------------------------------------------
The old revocation predicate was *"a family is revoked when no live token row remains"*. That
answered **revoked** for a family whose rows had been deleted by cleanup - fail-closed, by
accident. The natural new predicate, ``refresh_token_families.revoked_at IS NOT NULL``, is
**fail-open** in the same case: the parent row outlives its tokens and reads as alive.

Two deliberate choices keep the new check fail-closed, and both live in
``app/services/token_service.py`` rather than here:

- a ``family_id`` that names no row reads as **revoked**, so a forged ``fid`` and a purged
  family both refuse;
- cleanup deletes a family as soon as it has no token rows left, so a parent never outlives its
  chain.

The backfill, and the one thing it cannot know
----------------------------------------------
Existing families are reconstructed from the rows that imply them:

- ``auth_time`` and ``created_at`` are set to ``MIN(created_at)`` of the family's tokens. For
  every family this schema has ever produced that *is* the login instant, because a family's
  first token is written in the login transaction. It is still a **reconstruction, not a
  record**: a family whose first token was purged before this migration ran gets the oldest
  surviving token's timestamp, which is later than the real verification. Later means *less*
  fresh, so the error is in the safe direction.
- ``revoked_at`` is set only when **every** token in the family is revoked
  (``COUNT(*) = COUNT(revoked_at)``), which is precisely the old predicate. Existing sessions
  therefore keep answering the same way after this migration as before it.
- ``GROUP BY family_id, user_id`` rather than ``GROUP BY family_id``: a family that somehow
  spanned two users would produce two rows with the same primary key and this migration would
  **fail loudly** instead of silently picking one owner.

The ``ON DELETE CASCADE`` on ``refresh_tokens.family_id`` overlaps with the existing cascade
from ``users``: deleting a user now reaches the token rows by two paths. That is harmless (both
delete the same rows) and it is deliberate - neither path is quietly load-bearing for the other.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-01 16:20:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0007'
down_revision: Union[str, Sequence[str], None] = '0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


BACKFILL = """
INSERT INTO refresh_token_families (id, user_id, auth_time, created_at, revoked_at)
SELECT family_id,
       user_id,
       MIN(created_at),
       MIN(created_at),
       CASE WHEN COUNT(*) = COUNT(revoked_at) THEN MAX(revoked_at) END
  FROM refresh_tokens
 GROUP BY family_id, user_id
"""


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('refresh_token_families',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('auth_time', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name='fk_refresh_token_families_user_id_users', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_refresh_token_families'))
    )
    op.create_index(op.f('ix_refresh_token_families_user_id'), 'refresh_token_families', ['user_id'], unique=False)

    # Before the foreign key, not after: the constraint below is what would reject a family
    # that this statement failed to create, and a migration that adds the constraint first
    # would simply refuse to run on any database with existing sessions.
    op.execute(BACKFILL)

    op.create_foreign_key(
        'fk_refresh_tokens_family_id_refresh_token_families',
        'refresh_tokens', 'refresh_token_families',
        ['family_id'], ['id'],
        ondelete='CASCADE',
    )


def downgrade() -> None:
    """Downgrade schema.

    Dropping the table loses every ``auth_time``, which cannot be reconstructed from the token
    rows for families created *after* this migration (their first token's ``created_at`` is
    still a good approximation, but a re-upgrade would be guessing). Downgrading therefore
    makes every session permanently stale-on-re-upgrade rather than silently fresh - the safe
    direction, and worth knowing before running it.
    """
    op.drop_constraint(
        'fk_refresh_tokens_family_id_refresh_token_families', 'refresh_tokens', type_='foreignkey'
    )
    op.drop_index(op.f('ix_refresh_token_families_user_id'), table_name='refresh_token_families')
    op.drop_table('refresh_token_families')
