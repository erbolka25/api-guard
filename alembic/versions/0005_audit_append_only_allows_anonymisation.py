"""audit append-only: permit the FK's anonymising UPDATE, and nothing else

Fixes a conflict introduced by 0004 and found by the test suite rather than by review.

The conflict
------------
``audit_events.actor_user_id`` is ``ON DELETE SET NULL``, chosen so that deleting a user keeps
the record of what they did while dropping the attribution. **A referential ``SET NULL`` action
is implemented as an ``UPDATE``**, and 0004's trigger refuses every ``UPDATE`` on this table.
So from 0004 onwards, deleting a user who had ever done anything failed with
``audit_events is append-only: UPDATE is not permitted`` - which is exactly the ``ON DELETE
RESTRICT`` behaviour that ``app/models/audit.py`` explicitly rejects, arrived at by accident
through a different mechanism.

This is not a detail of PostgreSQL. It is the direct collision of two requirements that cannot
both hold without qualification: *rows can never change* and *we can remove the actor from old
rows*. Anonymisation **is** a mutation.

The resolution
--------------
The ``UPDATE`` trigger becomes row-level and permits exactly one transition:

- every other column byte-identical (``IS NOT DISTINCT FROM``, so NULLs compare equal), and
- ``actor_user_id`` going from non-NULL to NULL - never the reverse, so attribution can be
  dropped and never invented or moved, and
- **no ``users`` row with that id exists.**

That last condition is what keeps the carve-out narrow, and it is the reason this is acceptable
at all. Without it, anyone able to run ``UPDATE`` on this table could anonymise history at will
- erasing *who* from every row while leaving *what* intact, which is most of the value of an
audit trail. With it, the only way to reach the permitted transition is for the user to already
be gone, and deleting a user is a far larger, far louder act than editing a log line.

What the permitted transition still cannot do: change the event type, the time, the resource,
the workspace, or the metadata. It cannot resurrect attribution. It cannot delete a row.

``DELETE`` and ``TRUNCATE`` remain refused unconditionally, and stay statement-level - a
row-level trigger would not fire for ``TRUNCATE`` at all, nor for a ``DELETE`` matching no rows.

The alternative that was rejected
---------------------------------
Drop the foreign key and let ``actor_user_id`` be a plain UUID with no constraint, like
``workspace_id``. Immutability would then be absolute and no carve-out would exist - at the cost
that a deleted user's id stays in the audit table forever, which makes erasure of attribution
impossible rather than merely unimplemented. That is a defensible design and it is the opposite
trade; it is recorded in ``docs/THREAT_MODEL.md`` alongside the retention risk, because the
choice between them is a policy question and not a technical one.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-01 10:30:00.000000

"""
from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Refuses DELETE and TRUNCATE. Statement-level, so it also covers a DELETE matching no rows and
# TRUNCATE (which does not fire row-level triggers at all).
REJECT_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_events_reject_write() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION
        'audit_events is append-only: % is not permitted', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

# Refuses every UPDATE except the anonymising one performed by the foreign key's ON DELETE SET
# NULL action, and only once the referenced user is actually gone.
ANONYMISE_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_events_allow_only_anonymisation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.actor_user_id IS NOT NULL
       AND NEW.actor_user_id IS NULL
       AND NEW.id = OLD.id
       AND NEW.event_type = OLD.event_type
       AND NEW.event_time = OLD.event_time
       AND NEW.workspace_id IS NOT DISTINCT FROM OLD.workspace_id
       AND NEW.resource_type IS NOT DISTINCT FROM OLD.resource_type
       AND NEW.resource_id IS NOT DISTINCT FROM OLD.resource_id
       AND NEW.metadata = OLD.metadata
       AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id)
    THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'audit_events is append-only: UPDATE is only permitted to drop the actor of a deleted user'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""


def upgrade() -> None:
    """Upgrade schema."""
    op.execute("DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS audit_events_append_only()")

    op.execute(REJECT_FUNCTION)
    op.execute(ANONYMISE_FUNCTION)

    op.execute(
        "CREATE TRIGGER audit_events_no_delete "
        "BEFORE DELETE OR TRUNCATE ON audit_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_write()"
    )
    op.execute(
        "CREATE TRIGGER audit_events_no_update "
        "BEFORE UPDATE ON audit_events "
        "FOR EACH ROW EXECUTE FUNCTION audit_events_allow_only_anonymisation()"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events")
    op.execute("DROP TRIGGER IF EXISTS audit_events_no_delete ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS audit_events_allow_only_anonymisation()")
    op.execute("DROP FUNCTION IF EXISTS audit_events_reject_write()")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION
                'audit_events is append-only: % is not permitted', TG_OP
                USING ERRCODE = 'restrict_violation';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER audit_events_append_only "
        "BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only()"
    )
