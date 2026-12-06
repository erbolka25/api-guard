"""ORM models.

Imported here so that ``Base.metadata`` is fully populated by the time Alembic's env.py
reads it. A model that is never imported is invisible to autogenerate, which silently
produces an empty migration.
"""

from app.models.audit import AUDIT_EVENT_TYPES, AuditEvent, AuditEventType
from app.models.note import (
    NOTE_CONTENT_MAX_LENGTH,
    NOTE_TITLE_MAX_LENGTH,
    VISIBILITY_VALUES,
    Note,
)
from app.models.token import RefreshToken, RefreshTokenFamily, RevokedAccessToken
from app.models.user import User
from app.models.workspace import ROLE_VALUES, Workspace, WorkspaceMembership

__all__ = [
    "AUDIT_EVENT_TYPES",
    "NOTE_CONTENT_MAX_LENGTH",
    "NOTE_TITLE_MAX_LENGTH",
    "ROLE_VALUES",
    "VISIBILITY_VALUES",
    "AuditEvent",
    "AuditEventType",
    "Note",
    "RefreshToken",
    "RefreshTokenFamily",
    "RevokedAccessToken",
    "User",
    "Workspace",
    "WorkspaceMembership",
]
