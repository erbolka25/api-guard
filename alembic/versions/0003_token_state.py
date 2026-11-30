"""token state: refresh tokens + access token deny-list

Creates ``refresh_tokens`` and ``revoked_access_tokens`` (Phase 2c-1).

Security-relevant choices, in case this migration is reviewed on its own:

- ``refresh_tokens.token_hash`` stores a **SHA-256 digest**, never the token. A database leak
  (a backup, a read-only SQL injection, an over-broad grant) therefore yields nothing a client
  could replay. SHA-256 rather than Argon2id is deliberate and is the opposite of the choice
  made for passwords: the input is 256 bits of CSPRNG output with no plausible subspace to
  enumerate, so a slow hash would multiply an already-infinite cost - and, decisively, Argon2's
  per-hash salt makes the digest non-deterministic, which would make ``WHERE token_hash = ...``
  impossible. The reasoning is written out in ``app/core/security.py``.
- ``uq_refresh_tokens_token_hash`` is a correctness guarantee, not only an index: two rows
  sharing a digest would make rotation ambiguous about which row to revoke.
- ``revoked_at`` is a **nullable timestamp, not a boolean**. NULL means live. The conditional
  update that performs rotation (``... WHERE revoked_at IS NULL``) is what makes two concurrent
  refreshes of the same token resolve to exactly one winner, in the database rather than in
  application code.
- ``ix_refresh_tokens_family_id`` exists because revoking a family is not a rare administrative
  action: it runs on every logout and on every reuse detection - precisely when the system is
  under attack and least wants a sequential scan.
- ``ix_refresh_tokens_user_id`` exists because PostgreSQL does **not** index a foreign key
  column automatically. Without it, deleting a user requires a sequential scan of this table to
  find the rows to cascade.
- There is deliberately **no index on either ``expires_at``**. The only query that filters on it
  is the cleanup DELETE, which removes a large fraction of the table when it runs; PostgreSQL
  picks a sequential scan for that anyway, so an index would add write cost to every token
  issued and buy no read.
- ``ON DELETE CASCADE`` on ``user_id`` so that deleting a user cannot be blocked by, or leave
  behind, their live sessions. ``ON DELETE SET NULL`` on the self-referential
  ``replaced_by_id``, so cleaning up an old link never cascades into deleting a newer, live
  token.
- ``revoked_access_tokens`` uses the ``jti`` **as its primary key**: no surrogate id, so the
  same jti cannot be denied twice, and the hot path (read on every authenticated request) is
  the PK index. ``expires_at`` is what makes the deny-list self-limiting - once a denied token
  would have expired anyway, normal ``exp`` verification refuses it without this table's help,
  so the row can be deleted.
- Neither table stores an IP address or user agent. Data minimisation, reasoned in
  ``app/models/token.py``.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-30 20:38:51.735363

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('revoked_access_tokens',
    sa.Column('jti', sa.String(length=32), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('jti', name=op.f('pk_revoked_access_tokens'))
    )
    op.create_table('refresh_tokens',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('family_id', sa.UUID(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('replaced_by_id', sa.UUID(), nullable=True),
    sa.ForeignKeyConstraint(['replaced_by_id'], ['refresh_tokens.id'], name='fk_refresh_tokens_replaced_by_id_refresh_tokens', ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name='fk_refresh_tokens_user_id_users', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_refresh_tokens')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_refresh_tokens_token_hash'))
    )
    op.create_index(op.f('ix_refresh_tokens_family_id'), 'refresh_tokens', ['family_id'], unique=False)
    op.create_index(op.f('ix_refresh_tokens_user_id'), 'refresh_tokens', ['user_id'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_refresh_tokens_user_id'), table_name='refresh_tokens')
    op.drop_index(op.f('ix_refresh_tokens_family_id'), table_name='refresh_tokens')
    op.drop_table('refresh_tokens')
    op.drop_table('revoked_access_tokens')
