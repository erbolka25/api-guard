"""A DELIBERATELY VULNERABLE build of the reference API. Read `lab/vulnerable_app/README.md`.

Three bugs are planted in it on purpose, and its only reason to exist is to answer the one
question a security tool cannot answer about itself: **can it find anything at all?** A checker
that has only ever been run against a correctly built API has been proved to produce no false
positives and nothing else.

Treating this application as a real service would be a security incident. It refuses to build
without an explicit opt-in, refuses to build in production, and marks every response it serves.
"""

from lab.vulnerable_app.main import (
    LAB_MARKER_HEADER,
    LAB_MARKER_VALUE,
    LAB_OPT_IN_PHRASE,
    LAB_OPT_IN_VARIABLE,
    PLANTED_BUGS,
    LabRefused,
    PlantedBug,
    create_vulnerable_app,
)

__all__ = [
    "LAB_MARKER_HEADER",
    "LAB_MARKER_VALUE",
    "LAB_OPT_IN_PHRASE",
    "LAB_OPT_IN_VARIABLE",
    "PLANTED_BUGS",
    "LabRefused",
    "PlantedBug",
    "create_vulnerable_app",
]
