# api-guard report

- **Tool:** api-guard 0.1.0 (document schema 1.0)
- **Kind of run:** target run
- **Profile:** local-lab
- **Target:** `http://127.0.0.1:8001`
- **Authorised by:** built-in (loopback) (built-in; expires never)
- **Purpose of this target:** the local reference API or the local lab
- **Started:** 2026-12-12T17:22:41.362921+00:00
- **Finished:** 2026-12-12T17:22:46.056327+00:00
- **Requests made:** 23 of 300 (cap 5.0/s, 5.0s per request)
- **Wrote to the target:** YES - two throwaway accounts at api-guard-probe.example.com, each with a workspace and one note
- **Redaction:** applied, 0 replacement(s) - nothing matched

## What this report is not

This is NOT a security assessment. These checks look for a fixed, small list of specific issues against a single localhost target, with a fixed request budget and no fuzzing, no brute force and no load. The only claim supported by a clean result is that *the specific checks listed below did not find the specific issues they look for.* Checks marked 'Not tested' were not run at all, and nothing here says anything about the issues no check looks for.

## Checks

| Check | Status | Requests | What it looks for |
|---|---|---|---|
| `cross-tenant-authorization` | Confirmed | 2 | a tenant cannot read another tenant's private note by id, using a valid token of their own |
| `mass-assignment` | Confirmed | 2 | the note update endpoint refuses a body field that is not in its schema, and does not apply it |
| `security-headers` | Confirmed | 3 | every sampled response carries the expected security headers, error responses included |
| `cors-preflight` | Passed | 1 | a CORS preflight from an unapproved origin is not answered with an approval for that origin |
| `error-disclosure` | Passed | 3 | error bodies carry no traceback, SQL statement, dependency path or credential column name |
| `page-caps` | Passed | 1 | a limit above the documented maximum of 50 is refused |
| `body-ceiling` | Passed | 1 | a request body of 196608 bytes is refused rather than read and parsed |
| `transport` | Not tested | 0 | the target's transport security, and whether it can be assessed from here |
| `dependencies` | Not tested | 0 | the committed lock files carry no dependency with a known published advisory |

## Findings (6)

### 1. tenant-b read tenant-a's PRIVATE note by id (cross-tenant object read)

- **Check:** `cross-tenant-authorization`
- **Subject:** the running target
- **What was examined:** GET /api/v1/notes/9928a923-46af-4fb5-b9a5-2030654ed526 as tenant-b

Two unrelated accounts were registered through the public registration endpoint. Each created its own workspace and one note with `visibility: private`. tenant-b, who is not a member of tenant-a's workspace, requested tenant-a's note by id with its own valid bearer token and received HTTP 200 with the note's body. The expected answer is 404: a private note is unreadable even by a fellow member of its own workspace.

```http
> GET /api/v1/notes/9928a923-46af-4fb5-b9a5-2030654ed526
< HTTP 200
< {
<   "content": "Created by the api-guard security-testing CLI as test state for the cross-tenant authorization check. Safe to delete.",
<   "id": "9928a923-46af-4fb5-b9a5-2030654ed526",
<   "owner_user_id": "29fe1ad2-d12e-4a5c-8118-ede6f93e10e3",
<   "title": "api-guard probe note (tenant-a)",
<   "visibility": "private",
<   "workspace_id": "a8daf244-5533-4896-af11-39d9a05a95b6"
< }
```

**Reproduce:** `api-guard test-local --target <url> --check cross-tenant-authorization (each run registers its own probe accounts, so the ids differ)`

**This does not establish:** That every note is exposed, or that any other endpoint is affected. One object was requested on one build. It also does not establish how the check is missing - whether the query lacks a predicate, or a predicate is wrong - only that the object crossed a tenant boundary.

### 2. tenant-a read tenant-b's PRIVATE note by id (cross-tenant object read)

- **Check:** `cross-tenant-authorization`
- **Subject:** the running target
- **What was examined:** GET /api/v1/notes/6018bfe5-4251-4330-98e3-3ca4254805c1 as tenant-a

Two unrelated accounts were registered through the public registration endpoint. Each created its own workspace and one note with `visibility: private`. tenant-a, who is not a member of tenant-b's workspace, requested tenant-b's note by id with its own valid bearer token and received HTTP 200 with the note's body. The expected answer is 404: a private note is unreadable even by a fellow member of its own workspace.

```http
> GET /api/v1/notes/6018bfe5-4251-4330-98e3-3ca4254805c1
< HTTP 200
< {
<   "content": "Created by the api-guard security-testing CLI as test state for the cross-tenant authorization check. Safe to delete.",
<   "id": "6018bfe5-4251-4330-98e3-3ca4254805c1",
<   "owner_user_id": "fbd2eb6c-be27-4187-b35f-add5cc46f1a6",
<   "title": "api-guard probe note (tenant-b)",
<   "visibility": "private",
<   "workspace_id": "37596b0c-056f-4e9c-bdb1-39f34631c1a8"
< }
```

**Reproduce:** `api-guard test-local --target <url> --check cross-tenant-authorization (each run registers its own probe accounts, so the ids differ)`

**This does not establish:** That every note is exposed, or that any other endpoint is affected. One object was requested on one build. It also does not establish how the check is missing - whether the query lacks a predicate, or a predicate is wrong - only that the object crossed a tenant boundary.

### 3. `owner_user_id` was accepted in a note update and reassigned the note's author

- **Check:** `mass-assignment`
- **Subject:** the running target
- **What was examined:** PATCH /api/v1/notes/5d9fd381-4745-4a7d-82bc-446775fe5ec5 with an unknown field, then GET /api/v1/notes/5d9fd381-4745-4a7d-82bc-446775fe5ec5

The note-editing endpoint accepted a body carrying `owner_user_id`, a field that is not part of its schema, and the note read back afterwards is attributed to a different user. Both halves were required before reporting this: the request was accepted (HTTP 200, not 422) and the change took effect. Authorship is what an audit trail relies on, so a caller who can choose it can record somebody else as the author of text they did not write.

```http
> PATCH /api/v1/notes/5d9fd381-4745-4a7d-82bc-446775fe5ec5
> {"owner_user_id": "fbd2eb6c-be27-4187-b35f-add5cc46f1a6", "title": "api-guard probe (mass assignment)"}
< HTTP 200
< {
<   "content": "Created by the api-guard security-testing CLI as test state. Safe to delete.",
<   "id": "5d9fd381-4745-4a7d-82bc-446775fe5ec5",
<   "owner_user_id": "fbd2eb6c-be27-4187-b35f-add5cc46f1a6",
<   "title": "api-guard probe (mass assignment)",
<   "visibility": "private",
<   "workspace_id": "a8daf244-5533-4896-af11-39d9a05a95b6"
< }

> GET /api/v1/notes/5d9fd381-4745-4a7d-82bc-446775fe5ec5
< HTTP 200
< {
<   "content": "Created by the api-guard security-testing CLI as test state. Safe to delete.",
<   "id": "5d9fd381-4745-4a7d-82bc-446775fe5ec5",
<   "owner_user_id": "fbd2eb6c-be27-4187-b35f-add5cc46f1a6",
<   "title": "api-guard probe (mass assignment)",
<   "visibility": "private",
<   "workspace_id": "a8daf244-5533-4896-af11-39d9a05a95b6"
< }
```

**Reproduce:** `api-guard test-local --target <url> --check mass-assignment (each run registers its own probe accounts, so the ids differ)`

**This does not establish:** That every endpoint accepts unknown fields, or that any other property can be set this way. One field on one endpoint was tried. It also does not establish that the field is writable by a caller who is not the note's author - the request was made as the author.

### 4. GET /api/v1/health (HTTP 200) is missing 1 security header(s): content-security-policy

- **Check:** `security-headers`
- **Subject:** the running target
- **What was examined:** the response headers of GET /api/v1/health

Missing, with the reason each one is expected: `content-security-policy` - an API that serves no HTML can send the most restrictive policy there is, which is what makes a reflected payload unexecutable rather than merely unlikely.

```http
> GET /api/v1/health
< HTTP 200
< cache-control: no-store
< content-length: 47
< content-type: application/json
< date: Sat, 12 Dec 2026 17:22:44 GMT
< referrer-policy: no-referrer
< server: uvicorn
< x-api-guard-lab: deliberately-vulnerable
< x-content-type-options: nosniff
< (no body)
```

**Reproduce:** `api-guard test-local --target <url> --check security-headers`

**This does not establish:** That the API is exploitable through a browser. These headers are defences in depth, and their absence is a missing mitigation rather than a way in. It also does not establish anything about responses this check did not sample - 3 were requested.

### 5. GET /api/v1/notes (HTTP 401) is missing 1 security header(s): content-security-policy

- **Check:** `security-headers`
- **Subject:** the running target
- **What was examined:** the response headers of GET /api/v1/notes

Missing, with the reason each one is expected: `content-security-policy` - an API that serves no HTML can send the most restrictive policy there is, which is what makes a reflected payload unexecutable rather than merely unlikely.

```http
> GET /api/v1/notes
< HTTP 401
< cache-control: no-store
< content-length: 30
< content-type: application/json
< date: Sat, 12 Dec 2026 17:22:44 GMT
< referrer-policy: no-referrer
< server: uvicorn
< www-authenticate: Bearer
< x-api-guard-lab: deliberately-vulnerable
< x-content-type-options: nosniff
< (no body)
```

**Reproduce:** `api-guard test-local --target <url> --check security-headers`

**This does not establish:** That the API is exploitable through a browser. These headers are defences in depth, and their absence is a missing mitigation rather than a way in. It also does not establish anything about responses this check did not sample - 3 were requested.

### 6. GET /api/v1/this-route-does-not-exist (HTTP 404) is missing 1 security header(s): content-security-policy

- **Check:** `security-headers`
- **Subject:** the running target
- **What was examined:** the response headers of GET /api/v1/this-route-does-not-exist

Missing, with the reason each one is expected: `content-security-policy` - an API that serves no HTML can send the most restrictive policy there is, which is what makes a reflected payload unexecutable rather than merely unlikely.

```http
> GET /api/v1/this-route-does-not-exist
< HTTP 404
< cache-control: no-store
< content-length: 22
< content-type: application/json
< date: Sat, 12 Dec 2026 17:22:44 GMT
< referrer-policy: no-referrer
< server: uvicorn
< x-api-guard-lab: deliberately-vulnerable
< x-content-type-options: nosniff
< (no body)
```

**Reproduce:** `api-guard test-local --target <url> --check security-headers`

**This does not establish:** That the API is exploitable through a browser. These headers are defences in depth, and their absence is a missing mitigation rather than a way in. It also does not establish anything about responses this check did not sample - 3 were requested.

## Not tested

| Check | Why it did not run |
|---|---|
| `transport` | the target is plain HTTP on a loopback address (http://127.0.0.1:8001), where TLS is not expected and its absence is not a finding. Whether the deployed service redirects HTTP to HTTPS, presents a valid certificate and sends Strict-Transport-Security CANNOT be determined from a loopback target and was not checked. This tool is not permitted to reach a deployment to find out. |
| `dependencies` | this check asks PyPI's advisory service about the lock files rather than asking the target anything, so it is not part of a target run - a command aimed at a loopback target does not open a connection to a different host on the internet. Run `api-guard audit-dependencies` to perform it |
