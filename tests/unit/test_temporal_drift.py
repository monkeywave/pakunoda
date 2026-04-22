"""Unit tests for experiments/temporal_drift.py — temporal drift study functions."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

import pytest

# experiments/ is not a package — add src/ and experiments/ to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "experiments"))

from temporal_drift import (  # noqa: E402
    group_layouts_by_version,
    jaccard,
    pairwise_consecutive_jaccard,
    per_struct_decay_rate,
    stable_core_fields,
)

# We need FieldRecord and StructLayout to build test fixtures.
from pakunoda.research.hmm.training.extractor import StructLayout
from pakunoda.research.hmm.alphabet import FieldRecord, FieldTypeSymbol


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _field(name: str, offset: int = 0, size: int = 8) -> FieldRecord:
    """Create a minimal FieldRecord for testing."""
    return FieldRecord(
        name=name,
        offset=offset,
        size=size,
        symbol=FieldTypeSymbol.PTR,
        type_detail="void *",
    )


def _layout(
    struct_name: str,
    kernel_version: str,
    field_names: list[str],
    distro: str = "ubuntu",
) -> StructLayout:
    """Create a minimal StructLayout for testing."""
    fields = tuple(_field(n, offset=i * 8) for i, n in enumerate(field_names))
    return StructLayout(
        struct_name=struct_name,
        kernel_version=kernel_version,
        distro=distro,
        total_size=len(field_names) * 8,
        fields=fields,
    )


# ---------------------------------------------------------------------------
# Jaccard tests
# ---------------------------------------------------------------------------


class TestJaccard:
    def test_identical_sets(self) -> None:
        assert jaccard({"a", "b", "c"}, {"a", "b", "c"}) == 1.0

    def test_disjoint_sets(self) -> None:
        assert jaccard({"a", "b"}, {"c", "d"}) == 0.0

    def test_partial_overlap(self) -> None:
        # intersection=1, union=3
        result = jaccard({"a", "b"}, {"b", "c"})
        assert result == pytest.approx(1 / 3)

    def test_both_empty(self) -> None:
        assert jaccard(set(), set()) == 1.0


# ---------------------------------------------------------------------------
# group_layouts_by_version tests
# ---------------------------------------------------------------------------


class TestGroupLayoutsByVersion:
    def test_unions_distros(self) -> None:
        """Fields from different distros with the same major.minor are unioned."""
        layouts = {
            "task_struct": [
                _layout("task_struct", "5.4.0-generic", ["pid", "comm"], distro="ubuntu"),
                _layout("task_struct", "5.4.10-el8", ["pid", "tgid"], distro="centos"),
            ],
        }
        groups = group_layouts_by_version(layouts, "task_struct")
        assert (5, 4) in groups
        assert groups[(5, 4)] == {"pid", "comm", "tgid"}

    def test_skips_zero_zero(self) -> None:
        """Layouts with unparseable version (0,0) are excluded."""
        layouts = {
            "task_struct": [
                _layout("task_struct", "", ["pid"]),
                _layout("task_struct", "5.4.0", ["pid", "comm"]),
            ],
        }
        groups = group_layouts_by_version(layouts, "task_struct")
        assert (0, 0) not in groups
        assert (5, 4) in groups


# ---------------------------------------------------------------------------
# stable_core_fields tests
# ---------------------------------------------------------------------------


class TestStableCoreFields:
    def test_intersection(self) -> None:
        groups = {
            (5, 4): {"pid", "comm", "mm"},
            (5, 15): {"pid", "comm", "cred"},
            (6, 1): {"pid", "comm", "nsproxy"},
        }
        core = stable_core_fields(groups)
        assert core == {"pid", "comm"}

    def test_empty_groups(self) -> None:
        assert stable_core_fields({}) == set()

    def test_single_version(self) -> None:
        groups = {(5, 4): {"pid", "comm"}}
        assert stable_core_fields(groups) == {"pid", "comm"}


# ---------------------------------------------------------------------------
# per_struct_decay_rate tests
# ---------------------------------------------------------------------------


class TestPerStructDecayRate:
    def test_with_two_points(self) -> None:
        """With exactly two points, numpy.polyfit should return a slope."""
        pairs = [
            {"jaccard": 0.95},
            {"jaccard": 0.90},
        ]
        try:
            import numpy  # noqa: F401
        except ImportError:
            pytest.skip("numpy not available")

        rate = per_struct_decay_rate(pairs)
        assert rate is not None
        # slope = (0.90 - 0.95) / 1 = -0.05
        assert rate == pytest.approx(-0.05, abs=1e-6)

    def test_fewer_than_two_points(self) -> None:
        assert per_struct_decay_rate([{"jaccard": 0.95}]) is None
        assert per_struct_decay_rate([]) is None
