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


# An opaque refresh token is `secrets.token_urlsafe(32)` -> 43 base64url characters. The bound
# below is generous rather than exact (a client may send a stale token from an older format),
# but it is a bound: without one, the digest call and the index lookup would accept a
# multi-megabyte body, and the cheapest denial of service is the one you allow by omission
# (T4.2). It is NOT a validity check - a wrong-length token is a 401 like any other.
REFRESH_TOKEN_MAX_LENGTH = 512


class RefreshRequest(BaseModel):
    """What POST /auth/refresh accepts.

    The token arrives in the JSON body rather than in an ``Authorization`` header, because it
    is not a credential for *this* request - it is the thing being exchanged. Putting it in the
    header would also mean two different credential types sharing one header, and code that has
    to guess which it received.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    refresh_token: str = Field(min_length=1, max_length=REFRESH_TOKEN_MAX_LENGTH)


class LogoutRequest(BaseModel):
    """What POST /auth/logout accepts, alongside a valid access token in the header.

    Both credentials are needed, and each does a different job. The **access token** says who
    is asking, so that one user cannot log another out. The **refresh token** says which
    session to end: a user may have several (phone, laptop, a CI job), and "log out" has to
    mean one of them rather than all of them. Ending every session on every logout would be a
    surprising and occasionally destructive default.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    refresh_token: str = Field(min_length=1, max_length=REFRESH_TOKEN_MAX_LENGTH)


class TokenPairResponse(BaseModel):
    """The login and refresh response: an access token plus its refresh token.

    Field names follow the OAuth 2.0 bearer-token response (RFC 6749 §5.1). We are not an
    OAuth server, but these are the names every HTTP client, test tool and code generator
    already understands, so inventing our own would be churn with no benefit.

    ``expires_in`` is a duration in seconds rather than an absolute timestamp, and it describes
    the **access** token only. A duration keeps the client's behaviour from depending on its
    own clock being right - a skewed clock would otherwise discard valid tokens or keep expired
    ones. The server's ``exp`` claim remains the authority; this field is a hint for the
    client's refresh scheduling, not something the API trusts when a token comes back.

    The refresh token's lifetime is deliberately **not** reported. A client can do nothing
    useful with it: its correct behaviour is to refresh when the access token expires and to
    re-login if that fails. Publishing it would tell an attacker who found one exactly how long
    it is worth keeping.

    Deliberately absent: anything about the user. A login response carrying the user's id,
    email or flags is how an endpoint acquires a second, unversioned view of a resource that
    nobody remembers to keep in sync with ``UserRead``. The client can call
    ``GET /api/v1/users/me`` with the access token it just received.
    """

    model_config = ConfigDict(extra="forbid")

    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 - the RFC's literal value, not a credential
    expires_in: int
