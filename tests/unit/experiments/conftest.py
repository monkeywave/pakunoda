"""Make ``experiments/`` importable for every test in this package.

The scripts under ``experiments/`` are not a package -- they are top-level
modules run from that directory -- so ``import pub_tables`` only resolves once
``experiments/`` is on ``sys.path``. pytest loads this conftest before importing
any test module beside it, which is early enough for module-level imports in
those tests. ``src/`` is added too: several experiment scripts import
``pakunoda`` and not every checkout installs it in editable mode.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPERIMENTS_DIR = REPO_ROOT / "experiments"

# ``experiments/`` is not tracked in git (local working set only), so a fresh
# clone has no scripts to import: skip collecting this package instead of
# failing with ModuleNotFoundError.
collect_ignore_glob = [] if EXPERIMENTS_DIR.is_dir() else ["test_*.py"]

# Each insert goes to the front, so the resulting order is src, dev, experiments:
# the tracked copies in ``dev/`` (derivation scripts + Vol3 parity harness) win
# over the untracked originals in ``experiments/``.
for _path in (REPO_ROOT / "experiments", REPO_ROOT / "dev", REPO_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
