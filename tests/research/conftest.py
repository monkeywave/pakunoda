"""Shared fixtures for research algorithm integration tests.

These tests require real memory dumps and are gated on the
PAKUNODA_TEST_DUMP environment variable. They are skipped in CI
unless dumps are available.

Usage::

    PAKUNODA_TEST_DUMP=1 pytest tests/research/ -m real_dump
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from pakunoda.arch.registry import AARCH64, X86_64, canonical_arch_name

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DUMPS_DIR = _PROJECT_ROOT / "experiments" / "dumps" / "acquired"
_MANIFEST_PATH = _PROJECT_ROOT / "experiments" / "dumps" / "manifest.json"
_GROUND_TRUTH_DIR = _PROJECT_ROOT / "experiments" / "ground_truth" / "data"


# ---------------------------------------------------------------------------
# DumpDescriptor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DumpDescriptor:
    """Typed metadata for a single memory dump + paired artifacts."""

    vm_name: str
    distro: str
    kernel_version: str
    architecture: str
    dump_format: str
    dump_path: Path
    dump_size_bytes: int
    isf_path: Path | None
    gt_isf_path: Path | None
    ps_at_dump_path: Path | None
    vol3_pslist_task_count: int | None
    btf_available: bool | None
    ground_truth_path: Path | None  # pre-computed GT JSON

    @property
    def has_ground_truth_isf(self) -> bool:
        return self.gt_isf_path is not None and self.gt_isf_path.exists()

    @property
    def has_ps_at_dump(self) -> bool:
        return self.ps_at_dump_path is not None and self.ps_at_dump_path.exists()

    @property
    def has_precomputed_gt(self) -> bool:
        return self.ground_truth_path is not None and self.ground_truth_path.exists()

    @property
    def canonical_architecture(self) -> str | None:
        """Canonical name for this descriptor's architecture claim, or None.

        Routed through the arch registry instead of compared against a tuple of
        names, so every recognised spelling (``amd64``, ``i686``, ``arm64``)
        collapses onto the name its `ArchDefinition` carries, and a claim the
        registry does not recognise gives None rather than passing as some
        other architecture. A new port therefore arrives as a new
        `ArchDefinition` without any edit here.
        """
        return canonical_arch_name(self.architecture)

    @property
    def is_x86_64(self) -> bool:
        return self.canonical_architecture == X86_64.name

    @property
    def is_arm64(self) -> bool:
        return self.canonical_architecture == AARCH64.name


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------


def _resolve_path(raw: str | None, base: Path) -> Path | None:
    """Resolve a manifest path relative to project root."""
    if not raw:
        return None
    p = base / raw if not Path(raw).is_absolute() else Path(raw)
    return p if p.exists() else None


def _find_gt_isf(dump_path: Path) -> Path | None:
    """Look for a .gt.isf.json file alongside the dump's ISF."""
    stem = dump_path.stem
    # Strip common suffixes to get the base name
    for suffix in ("_lime.lime", "_lime", ".lime", ".raw"):
        if stem.endswith(suffix.replace(".", "")):
            stem = stem[: -len(suffix.replace(".", ""))]
            break
    # Try multiple naming conventions
    parent = dump_path.parent
    for candidate_name in [
        f"{stem}.gt.isf.json",
        f"{dump_path.stem}.gt.isf.json",
    ]:
        candidate = parent / candidate_name
        if candidate.exists():
            return candidate
    return None


def _load_descriptor_from_meta(meta_path: Path) -> DumpDescriptor | None:
    """Load a DumpDescriptor from a .meta.json file."""
    try:
        meta = json.loads(meta_path.read_text())
    except (json.JSONDecodeError, OSError):
        return None

    vm_name = meta.get("vm_name", meta_path.stem.replace(".meta", ""))
    dump_path_raw = meta.get("dump_path")
    if not dump_path_raw:
        return None

    dump_path = _resolve_path(dump_path_raw, _PROJECT_ROOT)
    if dump_path is None:
        return None

    isf_path = _resolve_path(meta.get("isf_path"), _PROJECT_ROOT)
    ps_path = _resolve_path(meta.get("ps_at_dump_path"), _PROJECT_ROOT)
    gt_isf_path = _find_gt_isf(dump_path)
    gt_path = _GROUND_TRUTH_DIR / f"{vm_name}.gt.json"

    return DumpDescriptor(
        vm_name=vm_name,
        distro=meta.get("distro", "unknown"),
        kernel_version=meta.get("kernel_version", ""),
        # No default architecture: guessing "x86_64" for a descriptor that
        # never stated one made the corpus's x86_32 and arm64 images
        # indistinguishable from a malformed .meta.json, and hid the omission
        # from every check downstream. An empty claim resolves to no
        # architecture, which is what the validation asserts against.
        architecture=meta.get("architecture", ""),
        dump_format=meta.get("dump_format", "lime"),
        dump_path=dump_path,
        dump_size_bytes=meta.get("dump_size_bytes", 0),
        isf_path=isf_path,
        gt_isf_path=gt_isf_path,
        ps_at_dump_path=ps_path,
        vol3_pslist_task_count=meta.get("vol3_pslist_task_count"),
        btf_available=meta.get("btf_available"),
        ground_truth_path=gt_path if gt_path.exists() else None,
    )


def load_all_descriptors() -> list[DumpDescriptor]:
    """Load all DumpDescriptors from .meta.json files in the dumps directory."""
    if not _DUMPS_DIR.exists():
        return []

    descriptors: list[DumpDescriptor] = []
    for meta_path in sorted(_DUMPS_DIR.glob("*.meta.json")):
        desc = _load_descriptor_from_meta(meta_path)
        if desc is not None:
            descriptors.append(desc)

    return descriptors


# ---------------------------------------------------------------------------
# Ground truth loading
# ---------------------------------------------------------------------------


def load_ground_truth(desc: DumpDescriptor) -> dict[str, Any] | None:
    """Load pre-computed ground truth JSON for a dump."""
    if desc.ground_truth_path is None or not desc.ground_truth_path.exists():
        return None
    try:
        return dict(json.loads(desc.ground_truth_path.read_text()))
    except (json.JSONDecodeError, OSError):
        return None


# ---------------------------------------------------------------------------
# pytest hooks
# ---------------------------------------------------------------------------


def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    """Auto-skip @pytest.mark.real_dump tests when PAKUNODA_TEST_DUMP is unset."""
    if os.environ.get("PAKUNODA_TEST_DUMP"):
        return

    skip_marker = pytest.mark.skip(
        reason="PAKUNODA_TEST_DUMP not set — skipping real-dump tests"
    )
    for item in items:
        if "real_dump" in item.keywords:
            item.add_marker(skip_marker)


# ---------------------------------------------------------------------------
# Session-scoped fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def dump_inventory() -> list[DumpDescriptor]:
    """All available dump descriptors from experiments/dumps/acquired/."""
    return load_all_descriptors()


@pytest.fixture(scope="session")
def x86_dumps(dump_inventory: list[DumpDescriptor]) -> list[DumpDescriptor]:
    """x86_64 dumps only."""
    return [d for d in dump_inventory if d.is_x86_64]


@pytest.fixture(scope="session")
def arm64_dumps(dump_inventory: list[DumpDescriptor]) -> list[DumpDescriptor]:
    """ARM64 dumps only."""
    return [d for d in dump_inventory if d.is_arm64]


@pytest.fixture(scope="session")
def dumps_with_gt_isf(dump_inventory: list[DumpDescriptor]) -> list[DumpDescriptor]:
    """Dumps that have a .gt.isf.json ground-truth file."""
    return [d for d in dump_inventory if d.has_ground_truth_isf]


@pytest.fixture(scope="session")
def ground_truth_store(
    dump_inventory: list[DumpDescriptor],
) -> dict[str, dict[str, Any]]:
    """All pre-computed ground truth data, keyed by vm_name."""
    store: dict[str, dict[str, Any]] = {}
    for desc in dump_inventory:
        gt = load_ground_truth(desc)
        if gt is not None:
            store[desc.vm_name] = gt
    return store
