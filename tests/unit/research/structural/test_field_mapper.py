"""Tests for FieldMapper (WS8: conservation-data field name mapping)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pakunoda.research.structural.field_mapper import FieldMapper


@pytest.fixture()
def conservation_dir(tmp_path: Path) -> Path:
    """Create a temp conservation directory with test data."""
    data = [
        {
            "field_name": "stack",
            "majority_type": "pointer",
            "conservation_tier": "core",
            "presence_ratio": 0.99,
            "type_stability": 0.98,
            "offset_mean": 0.0,
            "offset_std": 0.0,
            "offset_cv": 0.0,
            "majority_size": 8,
        },
        {
            "field_name": "pid",
            "majority_type": "u32",
            "conservation_tier": "core",
            "presence_ratio": 0.99,
            "type_stability": 0.97,
            "offset_mean": 1200.0,
            "offset_std": 5.0,
            "offset_cv": 0.004,
            "majority_size": 4,
        },
        {
            "field_name": "flags",
            "majority_type": "u32",
            "conservation_tier": "variable",
            "presence_ratio": 0.80,
            "type_stability": 0.60,
            "offset_mean": 16.0,
            "offset_std": 8.0,
            "offset_cv": 0.5,
            "majority_size": 4,
        },
    ]
    (tmp_path / "task_struct_conservation.json").write_text(json.dumps(data))
    return tmp_path


class TestFieldMapperCoreFields:
    """Core/stable fields with low offset_cv are mapped."""

    def test_maps_core_fields(self, conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {0: "pointer", 1200: "u32"},
            },
        }
        mapper = FieldMapper(conservation_dir=conservation_dir)
        _, overrides = mapper.map_fields(labeled)

        assert "task_struct" in overrides
        assert overrides["task_struct"][0] == "stack"
        assert overrides["task_struct"][1200] == "pid"


class TestFieldMapperSkipsVariable:
    """Variable-tier fields or high offset_cv are NOT mapped."""

    def test_skips_variable_tier(self, conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {0: "pointer", 16: "u32", 1200: "u32"},
            },
        }
        mapper = FieldMapper(conservation_dir=conservation_dir)
        _, overrides = mapper.map_fields(labeled)

        ts_overrides = overrides.get("task_struct", {})
        # "flags" at offset 16 is variable tier -> NOT mapped
        assert 16 not in ts_overrides
        # "stack" and "pid" are core -> mapped
        assert 0 in ts_overrides
        assert 1200 in ts_overrides


class TestFieldMapperMissingFile:
    """Missing conservation file is handled gracefully."""

    def test_no_conservation_file(self, conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "unknown_struct": {
                "kind": "struct",
                "size": 100,
                "fields": {0: "pointer"},
            },
        }
        mapper = FieldMapper(conservation_dir=conservation_dir)
        _, overrides = mapper.map_fields(labeled)
        # No conservation file for "unknown_struct" -> no overrides
        assert "unknown_struct" not in overrides


class TestFieldMapperAnonymousSkipped:
    """Anonymous chain names (chain_*) are skipped."""

    def test_skips_chain_prefix(self, conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "chain_0x500_42nodes": {
                "kind": "struct",
                "size": 3656,
                "fields": {0: "pointer"},
            },
        }
        mapper = FieldMapper(conservation_dir=conservation_dir)
        _, overrides = mapper.map_fields(labeled)
        assert "chain_0x500_42nodes" not in overrides


class TestFieldMapperOverridesFormat:
    """Output format is correct."""

    def test_returns_tuple(self, conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {0: "pointer"},
            },
        }
        mapper = FieldMapper(conservation_dir=conservation_dir)
        result = mapper.map_fields(labeled)
        assert isinstance(result, tuple)
        assert len(result) == 2
        types, overrides = result
        assert isinstance(types, dict)
        assert isinstance(overrides, dict)


# ---------------------------------------------------------------------------
# Production document shape: {"struct_name", "scores", "summary"}
# ---------------------------------------------------------------------------

_REAL_RESULTS_DIR = (
    Path(__file__).resolve().parents[4] / "experiments" / "conservation" / "results"
)

_ENTRY_KEYS = frozenset(
    {
        "field_name",
        "presence_ratio",
        "type_stability",
        "majority_type",
        "offset_mean",
        "offset_std",
        "offset_cv",
        "majority_size",
        "size_stability",
        "conservation_tier",
    }
)


@pytest.fixture()
def production_conservation_dir(tmp_path: Path) -> Path:
    """Conservation dir using the real on-disk document shape (scores nested)."""
    document = {
        "struct_name": "task_struct",
        "scores": [
            {
                "field_name": "stack",
                "majority_type": "pointer",
                "conservation_tier": "core",
                "presence_ratio": 0.99,
                "type_stability": 0.98,
                "offset_mean": 0.0,
                "offset_std": 0.0,
                "offset_cv": 0.0,
                "majority_size": 8,
                "size_stability": 1.0,
            },
            {
                "field_name": "flags",
                "majority_type": "u32",
                "conservation_tier": "rare",
                "presence_ratio": 0.10,
                "type_stability": 0.20,
                "offset_mean": 16.0,
                "offset_std": 0.0,
                "offset_cv": 0.0,
                "majority_size": 4,
                "size_stability": 1.0,
            },
        ],
        "summary": {"tier_counts": {"core": 1, "rare": 1}},
    }
    (tmp_path / "task_struct_conservation.json").write_text(json.dumps(document))
    return tmp_path


class TestFieldMapperDocumentShapes:
    """Both the nested production document and a bare entry list are accepted."""

    def test_loads_nested_scores(self, production_conservation_dir: Path) -> None:
        mapper = FieldMapper(conservation_dir=production_conservation_dir)
        entries = mapper._load_conservation("task_struct")
        assert [e["field_name"] for e in entries] == ["stack", "flags"]

    def test_loads_bare_list(self, conservation_dir: Path) -> None:
        mapper = FieldMapper(conservation_dir=conservation_dir)
        entries = mapper._load_conservation("task_struct")
        assert [e["field_name"] for e in entries] == ["stack", "pid", "flags"]

    def test_tier_filter_still_filters(self, production_conservation_dir: Path) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "task_struct": {"kind": "struct", "size": 4096, "fields": {0: "pointer", 16: "u32"}},
        }
        mapper = FieldMapper(conservation_dir=production_conservation_dir)
        _, overrides = mapper.map_fields(labeled)
        # core field kept, rare field dropped -- a "returns nothing" regression fails here
        assert overrides["task_struct"] == {0: "stack"}

    def test_non_dict_entries_are_skipped(self, tmp_path: Path) -> None:
        document = {"struct_name": "task_struct", "scores": ["comm", 42, None]}
        (tmp_path / "task_struct_conservation.json").write_text(json.dumps(document))
        mapper = FieldMapper(conservation_dir=tmp_path)
        assert mapper._load_conservation("task_struct") == []

    def test_unexpected_shape_is_empty(self, tmp_path: Path) -> None:
        (tmp_path / "task_struct_conservation.json").write_text(json.dumps("nope"))
        mapper = FieldMapper(conservation_dir=tmp_path)
        assert mapper._load_conservation("task_struct") == []


@pytest.mark.skipif(
    not _REAL_RESULTS_DIR.is_dir(), reason="conservation results not present in this checkout"
)
class TestFieldMapperRealConservationData:
    """Contract tests against the checked-in conservation results.

    The synthetic fixture above uses a bare list; production files nest the
    entries under "scores". These tests pin the real shape so the loader can
    never again return the wrong level of the document.
    """

    def test_every_result_file_yields_entry_dicts(self) -> None:
        paths = sorted(_REAL_RESULTS_DIR.glob("*_conservation.json"))
        assert paths, "no *_conservation.json files found"
        mapper = FieldMapper()
        total = 0
        for path in paths:
            struct_name = path.stem.replace("_conservation", "")
            entries = mapper._load_conservation(struct_name)
            assert entries, f"no entries loaded for {struct_name}"
            for entry in entries:
                assert isinstance(entry, dict), f"{struct_name}: entry is {type(entry).__name__}"
                assert _ENTRY_KEYS <= set(entry), f"{struct_name}: missing keys"  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
                assert entry["conservation_tier"] in ("core", "stable", "variable", "rare")
            total += len(entries)
        assert total > len(paths), "suspiciously few conservation entries"

    def test_map_fields_on_real_data_does_not_raise(self) -> None:
        """Regression: HMM-named types reached _load_conservation and crashed."""
        labeled: dict[str, dict[str, Any]] = {
            "task_struct": {"fields": {0: "pointer"}},
        }
        _, overrides = FieldMapper().map_fields(labeled)
        assert isinstance(overrides, dict)

    def test_chain_named_types_still_skipped_on_real_data(self) -> None:
        labeled: dict[str, dict[str, Any]] = {
            "chain_0x500_42nodes": {"fields": {0: "pointer"}},
            "task_struct": {"fields": {0: "pointer"}},
        }
        _, overrides = FieldMapper().map_fields(labeled)
        assert "chain_0x500_42nodes" not in overrides
