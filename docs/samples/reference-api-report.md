# api-guard report

- **Tool:** api-guard 0.1.0 (document schema 1.0)
- **Kind of run:** target run
- **Profile:** local-lab
- **Target:** `http://127.0.0.1:8000`
- **Authorised by:** built-in (loopback) (built-in; expires never)
- **Purpose of this target:** the local reference API or the local lab
- **Started:** 2026-12-12T17:22:48.269787+00:00
- **Finished:** 2026-12-12T17:22:52.829075+00:00
- **Requests made:** 22 of 300 (cap 5.0/s, 5.0s per request)
- **Wrote to the target:** YES - two throwaway accounts at api-guard-probe.example.com, each with a workspace and one note
- **Redaction:** applied, 0 replacement(s) - nothing matched

## What this report is not

This is NOT a security assessment. These checks look for a fixed, small list of specific issues against a single localhost target, with a fixed request budget and no fuzzing, no brute force and no load. The only claim supported by a clean result is that *the specific checks listed below did not find the specific issues they look for.* Checks marked 'Not tested' were not run at all, and nothing here says anything about the issues no check looks for.

## Checks

| Check | Status | Requests | What it looks for |
|---|---|---|---|
| `cross-tenant-authorization` | Passed | 2 | a tenant cannot read another tenant's private note by id, using a valid token of their own |
| `mass-assignment` | Passed | 1 | the note update endpoint refuses a body field that is not in its schema, and does not apply it |
| `security-headers` | Passed | 3 | every sampled response carries the expected security headers, error responses included |
| `cors-preflight` | Passed | 1 | a CORS preflight from an unapproved origin is not answered with an approval for that origin |
| `error-disclosure` | Passed | 3 | error bodies carry no traceback, SQL statement, dependency path or credential column name |
| `page-caps` | Passed | 1 | a limit above the documented maximum of 50 is refused |
| `body-ceiling` | Passed | 1 | a request body of 196608 bytes is refused rather than read and parsed |
| `transport` | Not tested | 0 | the target's transport security, and whether it can be assessed from here |
| `dependencies` | Not tested | 0 | the committed lock files carry no dependency with a known published advisory |

## Findings (0)

No check that ran produced a finding. That is not a clean bill of health: it means these specific scenarios, on this build, behaved as they should. See **Not tested** below for what did not run, and the statement above for what this report is not.

## Not tested

| Check | Why it did not run |
|---|---|
| `transport` | the target is plain HTTP on a loopback address (http://127.0.0.1:8000), where TLS is not expected and its absence is not a finding. Whether the deployed service redirects HTTP to HTTPS, presents a valid certificate and sends Strict-Transport-Security CANNOT be determined from a loopback target and was not checked. This tool is not permitted to reach a deployment to find out. |
| `dependencies` | this check asks PyPI's advisory service about the lock files rather than asking the target anything, so it is not part of a target run - a command aimed at a loopback target does not open a connection to a different host on the internet. Run `api-guard audit-dependencies` to perform it |
