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
