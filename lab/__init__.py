"""The isolated lab. **Not part of the installed package.**

`pyproject.toml`'s `[tool.setuptools.packages.find]` includes `app*` and `api_guard*` and nothing
else, so nothing under `lab/` is ever installed by `pip install -e .` or shipped in a wheel. That
is deliberate and it is the first of the lab's containment properties: the deliberately
vulnerable application cannot arrive on a machine as a side effect of installing this project.

This file exists only so that `tests/integration/` can import `lab.vulnerable_app`.
"""
