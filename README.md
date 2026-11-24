# API Guard

A secure-by-design FastAPI reference API (multi-tenant Notes) plus a small, bounded security-testing CLI that checks it for OWASP API Top 10 issues.

> **Status: work in progress** (Phase 0 — threat model and planning). See [docs/ROADMAP.md](docs/ROADMAP.md).

## What this project is (and is not)

This is a **defensive learning project**. It exists to practise building an API that resists common API attacks, and to write tests that prove the controls work.

It is **not** a penetration-testing service or a general-purpose scanner:

- The CLI only targets `localhost` or the isolated Docker lab in [`lab/`](lab/README.md).
- It has no brute-force, password spraying, DoS, evasion, persistence or exfiltration features, and none will be added.
- Passing its checks does **not** mean an application is "secure". It means the specific checks it runs did not find the specific issues they look for.

## Docs

- [Threat model](docs/THREAT_MODEL.md)
- [OWASP API Top 10 / ASVS mapping](docs/OWASP_MAPPING.md)
- [Roadmap](docs/ROADMAP.md)
- [Development log](docs/DEVELOPMENT_LOG.md)
