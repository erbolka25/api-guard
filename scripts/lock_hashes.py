"""Regenerate a pip lock file with `--hash` pins (Phase 7, deferred from Phase 1).

WHAT A HASH PIN BUYS, AND WHAT IT DOES NOT
------------------------------------------
A version pin (`fastapi==0.165.0`) says *which release* to install. It does not say *which
bytes*: the index is still trusted to hand back the right artifact for that name and version.
A hash pin names the bytes, so a tampered, re-uploaded or substituted artifact fails to install
rather than installing quietly.

This is the control that makes `pip-audit` mean something. An advisory scan answers "is this
version known-vulnerable?"; it cannot answer "is this *file* the one the maintainer published?"
pip-audit says so itself on every `--no-deps` run. Without hashes the two controls leave the
same gap open: a malicious artifact published under an already-audited version number passes
both.

What it does NOT buy: the hashes here are whatever PyPI served when this script ran. They prove
every later install matches *that* observation - which is the property we want, because it turns
a silent substitution into a failed install - but they are not an independent attestation that
the artifact is honest. Provenance (who publishes it, PyPI attestation, the repository) is a
separate check, recorded per dependency in `pyproject.toml`.

WHY EVERY FILE OF EVERY VERSION, NOT THE ONE WE INSTALLED
---------------------------------------------------------
`pip hash` on a local download would record the artifacts *this machine* selected - Windows
wheels, CPython 3.13, this architecture. CI runs on Linux. A lock carrying only Windows hashes
makes `--require-hashes` fail on every other platform, which is indistinguishable from the
attack it exists to stop, so the first person to hit it would be tempted to delete the control.
So this asks the index for *all* distribution files of each pinned version and records every
sha256. `psycopg-binary` alone carries dozens; that is the correct size for this file.

WHY THIS TALKS TO PyPI
----------------------
It must: the hashes are facts about files held by the index. This is a generation-time script
run by hand on the day a dependency changes - the same act as `pip install` - and not part of
any `api-guard` command. The CLI's localhost-only rule is a rule about *testing traffic* and is
untouched by it (the one scanning exception is decision D21, and this is not even that: it is
not a check and produces no finding).

It lives in a top-level `scripts/` directory rather than in `app/scripts/`, which is where this
project's other maintenance commands live, for one reason: `pyproject.toml`'s
`packages.find.include` is `["app*", "api_guard*"]`, so a module under `app/` ships inside the
installed wheel. A build-time tool that opens a connection to PyPI has no business being
importable from the deployed application. Run it by path.

USAGE
    .venv\\Scripts\\python.exe scripts\\lock_hashes.py requirements.lock
    .venv\\Scripts\\python.exe scripts\\lock_hashes.py requirements.lock --check

`--check` writes nothing and exits 1 if the file on disk is not what this script would produce,
which is what CI runs to catch a hand-edited or stale hash.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx2

# The index's JSON API. `follow_redirects` is left at httpx2's default of False everywhere in
# this project (decision D17); the per-version endpoint does not redirect, and a redirect here
# would mean the index is not answering the question we asked, which should be an error rather
# than a silent second request.
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"

# A requirement line is `name==version`; comments and blank lines are carried through untouched
# so the file keeps the notes that explain it.
TIMEOUT = 30.0


def _requirements(text: str) -> list[tuple[str, str]]:
    """Every `name==version` pair, in file order."""
    pairs: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Re-running this on an already-hashed lock is the normal case, so the continuation
        # lines it wrote last time are skipped rather than mistaken for requirements.
        if line.startswith("--hash="):
            continue
        # A pinned line that already carries hashes ends in a backslash; take only the pin.
        head = line.split("\\")[0].strip()
        if "==" not in head:
            raise SystemExit(f"not an exact pin, which --require-hashes forbids: {raw!r}")
        name, _, version = head.partition("==")
        pairs.append((name.strip(), version.strip()))
    return pairs


#: Separates the hand-written preamble from everything this script generates.
#:
#: It exists so that re-running the script is **idempotent**, which `--check` depends on
#: entirely. Without it, `_header` carried the generated explanation through as if a human had
#: written it, `render` appended a second copy, and every `--check` reported the file as stale
#: - a verifier that always fails is as useless as one that always passes, and harder to notice.
GENERATED_MARKER = "# ---------------------------------------------------------- generated below"

#: Written immediately after the marker, and regenerated from scratch each run.
GENERATED_NOTE = [
    "# Every pin below carries a --hash for EVERY distribution file of that version, not only",
    "# the one this machine installed: CI runs on Linux and the dev venv is Windows, so a",
    "# platform-specific hash set would make --require-hashes fail everywhere else - which is",
    "# indistinguishable from the attack it exists to stop, and is how the control gets deleted.",
    "#",
    "# Regenerate with:  python scripts/lock_hashes.py requirements.lock",
    "# Verify with:      python scripts/lock_hashes.py requirements.lock --check",
]


def _header(text: str) -> list[str]:
    """The hand-written preamble: leading comment lines, up to the generated marker.

    Deliberately not filtered beyond that. An earlier draft stripped the `TODO(phase-7)` note
    this phase discharges, by matching its indentation - which would silently eat any other
    comment indented the same way, and put the script in charge of a line a human should delete
    in a reviewable diff. The note is removed by hand, once, in the commit that adds the hashes.
    """
    out: list[str] = []
    for raw in text.splitlines():
        if raw.startswith(GENERATED_MARKER):
            break
        if raw.strip() and not raw.startswith("#"):
            break
        out.append(raw)
    while out and not out[-1].strip():
        out.pop()
    return out


def _hashes_for(client: httpx2.Client, name: str, version: str) -> list[str]:
    """Every sha256 the index holds for this exact version, sorted for a stable diff."""
    response = client.get(PYPI_JSON.format(name=name, version=version))
    if response.status_code != 200:
        raise SystemExit(
            f"{name}=={version}: the index answered HTTP {response.status_code}. "
            "No hashes were written."
        )
    files = response.json().get("urls", [])
    digests = sorted(
        {
            f["digests"]["sha256"]
            for f in files
            # A yanked file can still be the one an install picks, so its hash belongs here.
            if "sha256" in f.get("digests", {})
        }
    )
    if not digests:
        raise SystemExit(f"{name}=={version}: the index lists no files with a sha256.")
    return digests


def render(text: str) -> str:
    """The lock file, rewritten with a `--hash` pin per distribution file."""
    lines = _header(text)
    lines.append(GENERATED_MARKER)
    lines.extend(GENERATED_NOTE)
    lines.append("")

    with httpx2.Client(follow_redirects=False, timeout=TIMEOUT) as client:
        for name, version in _requirements(text):
            digests = _hashes_for(client, name, version)
            lines.append(f"{name}=={version} \\")
            for i, digest in enumerate(digests):
                end = "" if i == len(digests) - 1 else " \\"
                lines.append(f"    --hash=sha256:{digest}{end}")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path, help="the lock file to rewrite in place")
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if the file is not what this script would produce",
    )
    args = parser.parse_args(argv)

    text = args.lock.read_text(encoding="utf-8")
    rendered = render(text)

    if args.check:
        if text == rendered:
            print(f"{args.lock}: hashes are current.")
            return 0
        print(f"{args.lock}: NOT current. Regenerate it with this script.", file=sys.stderr)
        return 1

    # Written without a byte-order mark, for the reason recorded in requirements-audit.lock.
    args.lock.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"{args.lock}: rewritten with hashes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
