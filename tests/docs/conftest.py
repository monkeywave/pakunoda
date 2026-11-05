"""Make the docs tooling in ``docs/_tools`` importable; it is not a package under src."""

from __future__ import annotations

import sys
from pathlib import Path

DOCS_TOOLS = Path(__file__).resolve().parents[2] / "docs" / "_tools"
if str(DOCS_TOOLS) not in sys.path:
    sys.path.insert(0, str(DOCS_TOOLS))
