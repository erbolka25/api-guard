# Sample reports

**Real output, not illustrations.** Both documents in this directory were produced by running the
tool, on the date below, against the two targets the project runs it against. Nothing here was
written or tidied by hand - `tests/unit/test_sample_reports.py` asserts each Markdown file is
byte-for-byte what the renderer produces from the JSON beside it, so a hand edit is a red test.

They exist because the only thing most readers will ever see of a security tool is its output,
and "here is what it says" is a stronger claim than any description of what it checks. The pair
is also the project's clearest single artifact: the same seven checks against a hardened API and
against a deliberately vulnerable one.

| File | Target | Result |
|---|---|---|
| `reference-api-results.json` · `reference-api-report.md` | the reference API on `127.0.0.1:8000` | 7 Passed, 2 Not tested, **0 findings**, exit 0 |
| `lab-results.json` · `lab-report.md` | the deliberately vulnerable lab on `127.0.0.1:8001` | 3 **Confirmed**, 4 Passed, 2 Not tested, **6 findings**, exit 1 |

The four checks with no planted bug (`cors-preflight`, `error-disclosure`, `page-caps`,
`body-ceiling`) Pass against **both**. That is the control group: a check that fired against both
would be detecting which application it was pointed at rather than the bug.

## How they were produced

```powershell
# the reference API, as README.md starts it
.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header

# the lab, in another terminal
$env:API_GUARD_LAB_I_UNDERSTAND_THIS_IS_VULNERABLE = "yes, this app is deliberately vulnerable"
.venv\Scripts\python.exe -m lab.vulnerable_app --port 8001

.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8000 --out docs\samples\reference-api-results.json
.venv\Scripts\api-guard.exe report --input docs\samples\reference-api-results.json --out docs\samples\reference-api-report.md
.venv\Scripts\api-guard.exe test-local --target http://127.0.0.1:8001 --out docs\samples\lab-results.json
.venv\Scripts\api-guard.exe report --input docs\samples\lab-results.json --out docs\samples\lab-report.md
```

**Produced 2026-12-12**, api-guard 0.1.0, document schema 1.0. They are evidence about that day:
no test re-runs the tool, so a sample does not prove anything about today's code beyond the
shape it still has to validate against. The live proof of the pairing is
`tests/integration/test_cli_checks_against_the_lab.py`, which runs on every push.

**The accounts in them are real rows that were created on those targets** (accepted risk R16).
Each run registers two throwaway accounts at `api-guard-probe.example.com` - a domain RFC 2606
reserves, so it can never be registered and accepts no mail - and the header line "Wrote to the
target" in both reports records that it happened. The ids and addresses are left in deliberately:
they are the trace an operator needs in order to clean up, and they are not credentials. The
tokens and passwords those accounts used are not here, by construction and then by a sweep over
the whole document.
