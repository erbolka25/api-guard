"""User routes. Phase 2b: the caller's own profile only."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import CurrentUser
from app.schemas.user import UserRead

router = APIRouter(prefix="/users", tags=["users"])


@router.get(
    "/me",
    # The same three-field allow-list the registration response uses. Reusing UserRead rather
    # than writing a second "profile" model is deliberate: two output models for one resource
    # drift, and the one nobody is thinking about is where password_hash or
    # is_platform_admin eventually surfaces (OWASP API3 / T3.3). FastAPI serialises THROUGH
    # this model, so a column added to User later cannot appear here by default.
    response_model=UserRead,
    summary="The authenticated caller's own profile",
)
def read_current_user(current_user: CurrentUser) -> UserRead:
    """Return the caller's own record.

    Note there is no ``/users/{id}`` route in this phase, and that is the point: "me" is
    resolved from the verified token, never from a path parameter, so there is no identifier
    for a caller to change. An endpoint that took an id would need an object-level
    authorization check to be safe (OWASP API1 / T1.1), and that machinery lands in Phase 3
    along with the cross-tenant tests that prove it. Until then the API offers no way to ask
    about another user at all, which is the strongest version of that control.
    """
    return UserRead.model_validate(current_user)
