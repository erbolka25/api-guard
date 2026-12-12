"""Serve the lab on loopback, with **no way to ask for any other host**.

    python -m lab.vulnerable_app [--port 8001]

There is deliberately no `--host`. The previous version of this page documented
`uvicorn --host 127.0.0.1 ...` and explained that the address was written out rather than relied
on - which is a sentence asking the reader to be careful, and the reader is who you are protecting
against. Here the address is not an argument, so there is nothing to type wrongly, nothing to copy
out of a tutorial and nothing to override in a shell profile.

Binding loopback is still only half of it. The application refuses every request whose peer is
not a loopback address (containment property 5), so even a port forward or a proxy in front of
this process gets HTTP 403 rather than a knowingly vulnerable API.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from lab.vulnerable_app.main import (
    DEFAULT_PORT,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    LOOPBACK_HOST,
    LabRefused,
    create_vulnerable_app,
)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m lab.vulnerable_app",
        description=(
            "Serve the DELIBERATELY VULNERABLE api-guard lab on "
            f"{LOOPBACK_HOST}. There is no --host option, and that is the point. Requires "
            f"{LAB_OPT_IN_VARIABLE} to be set to exactly: {LAB_OPT_IN_PHRASE}"
        ),
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help="loopback port (default: %(default)s)"
    )
    args = parser.parse_args(argv)

    try:
        application = create_vulnerable_app()
    except LabRefused as refusal:
        # A refusal to start is not a crash, so it prints the reason and exits 3 rather than
        # showing a traceback that reads like a bug in the lab.
        print(f"refused: {refusal}", file=sys.stderr)
        return 3

    # Imported here rather than at module scope so that `--help` and a refusal both work without
    # a server dependency being loaded at all.
    import uvicorn

    print(
        "serving the DELIBERATELY VULNERABLE lab on "
        f"http://{LOOPBACK_HOST}:{args.port} - loopback clients only",
        file=sys.stderr,
    )
    uvicorn.run(application, host=LOOPBACK_HOST, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
