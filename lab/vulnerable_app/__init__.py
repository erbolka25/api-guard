"""A DELIBERATELY VULNERABLE stand-alone application. Read `lab/vulnerable_app/README.md`.

Three bugs are planted in it on purpose, and its only reason to exist is to answer the one
question a security tool cannot answer about itself: **can it find anything at all?** A checker
that has only ever been run against a correctly built API has been proved to produce no false
positives and nothing else.

It imports nothing from `app`, has no database and reads no configuration: its whole state is a
few dictionaries in one process (owner's call, 2026-12-11). Treating it as a real service would be
a security incident. It refuses to build without an explicit opt-in, refuses to build when
`ENVIRONMENT` names production, refuses every request from a non-loopback peer, and marks every
response it serves.
"""

from lab.vulnerable_app.main import (
    DEFAULT_PORT,
    LAB_MARKER_HEADER,
    LAB_MARKER_VALUE,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    LOOPBACK_CLIENTS,
    LOOPBACK_HOST,
    MAX_BODY_BYTES,
    OMITTED_SECURITY_HEADER,
    PLANTED_BUGS,
    SECURITY_HEADERS,
    LabRefused,
    PlantedBug,
    create_vulnerable_app,
)

__all__ = [
    "DEFAULT_PORT",
    "LAB_MARKER_HEADER",
    "LAB_MARKER_VALUE",
    "LAB_OPT_IN_PHRASE",
    "LAB_OPT_IN_VARIABLE",
    "LOOPBACK_CLIENTS",
    "LOOPBACK_HOST",
    "MAX_BODY_BYTES",
    "OMITTED_SECURITY_HEADER",
    "PLANTED_BUGS",
    "SECURITY_HEADERS",
    "LabRefused",
    "PlantedBug",
    "create_vulnerable_app",
]
