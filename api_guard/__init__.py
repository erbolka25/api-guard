"""The API Guard CLI: bounded, localhost-only security checks against the reference API.

This package is deliberately separate from `app/`. `app/` is the thing under test and must not
import anything from here - a reference API that imported its own test tool would ship the tool.
The dependency runs one way, and nothing in `api_guard/` is imported by the application either:
the two meet only over HTTP, which is the same interface a real client has.

The version is read from the installed distribution rather than written here. Two declarations of
one fact are two things that can disagree, and the report header prints this number as the
provenance of its own results.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("api-guard")
except PackageNotFoundError:  # pragma: no cover - a source tree with nothing installed
    # Not a crash and not a lie: a report that says `0.0.0+unknown` tells its reader the tool
    # could not establish its own version, which is better than inventing one that looks real.
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
