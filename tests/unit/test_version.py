"""Guard the single-source version: ``src/pakunoda/__init__.py``.

pyproject.toml once carried a static ``version`` that drifted from
``__version__`` (0.9.8 vs 0.9.7), so the wheel, ``pakunoda --version`` and
the ISF producer stamp disagreed. These tests fail if pyproject stops
delegating the version, or if the build backend (hatchling) would produce a
version other than ``__version__``.

The installed distribution metadata is deliberately NOT consulted: a stale
editable install reports whatever version it was installed at.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from packaging.version import Version

import pakunoda

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised only on Python 3.10
    tomllib = pytest.importorskip("tomli")

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSION_SOURCE = "src/pakunoda/__init__.py"


def _pyproject() -> dict[str, Any]:
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        data: dict[str, Any] = tomllib.load(handle)
    return data


def test_pyproject_delegates_version_to_init_module() -> None:
    pyproject = _pyproject()
    assert "version" in pyproject["project"].get("dynamic", [])
    assert pyproject["tool"]["hatch"]["version"]["path"] == VERSION_SOURCE


def test_build_backend_resolves_dunder_version() -> None:
    pytest.importorskip("hatchling")
    from hatchling.metadata.core import ProjectMetadata
    from hatchling.plugin.manager import PluginManager

    metadata = ProjectMetadata(str(REPO_ROOT), PluginManager())
    assert metadata.version == pakunoda.__version__


def test_dunder_version_is_canonical_pep440() -> None:
    assert str(Version(pakunoda.__version__)) == pakunoda.__version__
