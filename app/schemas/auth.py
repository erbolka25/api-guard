"""Login request and token response schemas.

Separate from ``app/schemas/user.py`` because these are not a view of the user resource: the
input is a credential that is never stored, and the output is a credential that is never read
back. Keeping them apart means a field added to the user schemas can never appear in a token
response, and vice versa.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.schemas.user import PASSWORD_MAX_LENGTH


class LoginRequest(BaseModel):
    """Login input.

    Note which bound is here and which is deliberately **not**:

    - ``max_length`` on the password **is** enforced, for the same reason as on registration:
      Argon2's cost is proportional to its input and the verification happens *before* the
      caller is authenticated, so an unbounded password is unbounded work an anonymous client
      can demand (T4.2). This bound is about the request, not about the account.
    - ``min_length`` is deliberately **absent**, even though registration requires 12. A
      minimum on login would lock out every user whose password predates the current policy -
      the policy is about what we let people *choose*, not about what we let them *prove*. It
      would also turn a short guess into a 422 while a wrong guess of legal length returns 401,
      which hands an attacker a free bit about the policy and breaks the identical-response
      rule we are otherwise careful about.

    ``extra="forbid"`` for the usual reason (API3): a client sending
    ``{"email": ..., "password": ..., "is_platform_admin": true}`` gets a 422 rather than a
    silently ignored field.

    The email is NOT normalised here, unlike ``UserCreate``. Normalisation happens in the
    service, so that a caller typing ``Erbol@Example.com`` reaches the same stored row - and
    so that there is exactly one place where the lookup form is decided.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: EmailStr = Field(max_length=254)
    password: str = Field(max_length=PASSWORD_MAX_LENGTH)


class TokenResponse(BaseModel):
    """OAuth 2.0 bearer-token response shape (RFC 6749 §5.1).

    We are not an OAuth server, but the field names are the ones every HTTP client, test tool
    and code generator already understands, so inventing our own would be churn with no
    benefit.

    ``expires_in`` is a duration in seconds rather than an absolute timestamp, on purpose:
    an absolute ``exp`` would make the client's answer depend on its own clock being right,
    and a client with a skewed clock would either discard valid tokens or keep expired ones.
    The server's ``exp`` claim is still the authority - this field is a hint for the client's
    refresh scheduling, not something the API trusts when a token comes back.

    Deliberately absent: anything about the user. A login response carrying the user's id,
    email or flags is how an endpoint acquires a second, unversioned view of a resource that
    nobody remembers to keep in sync with ``UserRead``. The client can call
    ``GET /api/v1/users/me`` with the token it just received.
    """

    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: str = "bearer"  # noqa: S105 - the RFC's literal value, not a credential
    expires_in: int
