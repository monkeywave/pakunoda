"""Tests for the optional Volatility 3 adapter (`pakunoda.volatility3`).

Deliberately NOT named `volatility3`: this is a package under `tests.unit`, and
a sibling package with that name is a shadowing hazard for the real
`volatility3` the adapter imports. Roadmap R42 tracks this module's coverage,
which was 0 % until these tests existed -- it is excluded from the coverage
gate in pyproject.toml, and that exclusion was never meant as an excuse.
"""
