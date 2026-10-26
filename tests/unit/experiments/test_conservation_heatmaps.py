"""Tests for ``experiments/conservation_heatmaps.py``.

The script was written against an obsolete conservation schema (``fields`` /
``presence`` / ``tier`` / ``num_versions``) and could not run against the documents
``train_hmm_models.py`` actually writes. Synthetic fixtures alone would not have
caught that, so the contract tests below read the checked-in result files and pin
their real shape and their real numbers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import conservation_heatmaps as ch
import pytest

if TYPE_CHECKING:
    from pathlib import Path

_RESULTS_DIR = ch.RESULTS_DIR

#: Keys every entry of a conservation document's ``scores`` list carries.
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

#: Ground truth read off the checked-in ``task_struct_conservation.json``.
_TASK_STRUCT_COLUMNS = 457
_TASK_STRUCT_TIERS = {"core": 98, "stable": 11, "variable": 148, "rare": 200}

#: ``train_hmm_models.py`` aligned this many kernel versions; see load_version_count.
_TASK_STRUCT_VERSIONS = 116
_MOUNT_VERSIONS = 91


def _document(
    struct_name: str,
    entries: list[dict[str, Any]],
    summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a conservation document in the shape train_hmm_models.py writes."""
    return {"struct_name": struct_name, "scores": entries, "summary": summary or {}}


def _entry(name: str, **overrides: Any) -> dict[str, Any]:
    """Build one conservation entry with every real key present."""
    entry: dict[str, Any] = {
        "field_name": name,
        "presence_ratio": 1.0,
        "type_stability": 1.0,
        "majority_type": "pointer",
        "offset_mean": 0.0,
        "offset_std": 0.0,
        "offset_cv": 0.0,
        "majority_size": 8,
        "size_stability": 1.0,
        "conservation_tier": "core",
    }
    entry.update(overrides)
    return entry


# ---------------------------------------------------------------------------
# Data preparation (no matplotlib needed)
# ---------------------------------------------------------------------------


class TestDocumentAccessors:
    """The accessors read the production keys, not the obsolete ones."""

    def test_entries_come_from_scores(self) -> None:
        document = _document("cred", [_entry("uid"), _entry("gid")])
        assert [e["field_name"] for e in ch.struct_entries(document)] == ["uid", "gid"]

    def test_total_columns_prefers_summary(self) -> None:
        document = _document("cred", [_entry("uid")], {"total_columns": 30})
        assert ch.total_columns(document) == 30

    def test_total_columns_falls_back_to_entry_count(self) -> None:
        document = _document("cred", [_entry("uid"), _entry("gid")])
        assert ch.total_columns(document) == 2

    def test_tier_counts_zero_fill_every_tier(self) -> None:
        document = _document("cred", [], {"tier_counts": {"core": 3}})
        assert ch.tier_counts(document) == {"core": 3, "stable": 0, "variable": 0, "rare": 0}

    def test_anchors_come_from_summary(self) -> None:
        document = _document("cred", [], {"anchors": ["uid", "gid"]})
        assert ch.struct_anchors(document) == frozenset({"uid", "gid"})

    def test_anchors_absent_is_empty(self) -> None:
        assert ch.struct_anchors(_document("cred", [])) == frozenset()

    def test_sort_by_size_is_widest_first(self) -> None:
        all_data = {
            "small": _document("small", [], {"total_columns": 2}),
            "big": _document("big", [], {"total_columns": 457}),
            "mid": _document("mid", [], {"total_columns": 30}),
        }
        assert ch.sort_by_size(all_data) == ("big", "mid", "small")


class TestPrepareStructHeatmap:
    """The heatmap rows are built from presence_ratio / type_stability / tier."""

    def test_rows_and_tiers(self) -> None:
        document = _document(
            "cred",
            [
                _entry("uid", presence_ratio=0.9, type_stability=0.8),
                _entry("gid", presence_ratio=0.1, type_stability=0.2, conservation_tier="rare"),
            ],
            {"anchors": ["uid"]},
        )
        heatmap = ch.prepare_struct_heatmap(document, version_count=7)
        assert heatmap.field_names == ("uid", "gid")
        assert heatmap.presence == (0.9, 0.1)
        assert heatmap.type_stability == (0.8, 0.2)
        assert heatmap.tiers == ("core", "rare")
        assert heatmap.anchors == frozenset({"uid"})
        assert heatmap.version_count == 7

    def test_title_names_the_version_count(self) -> None:
        heatmap = ch.prepare_struct_heatmap(_document("cred", []), version_count=116)
        assert heatmap.title == "cred Field Conservation (116 kernel versions)"

    def test_title_omits_an_unknown_version_count(self) -> None:
        """A guessed N on a paper figure is worse than no N."""
        heatmap = ch.prepare_struct_heatmap(_document("cred", []))
        assert heatmap.title == "cred Field Conservation"
        assert "version" not in heatmap.title


class TestPrepareOtherFigures:
    def test_tier_distribution_orders_and_counts(self) -> None:
        all_data = {
            "small": _document("small", [], {"total_columns": 2, "tier_counts": {"core": 2}}),
            "big": _document("big", [], {"total_columns": 9, "tier_counts": {"rare": 9}}),
        }
        distribution = ch.prepare_tier_distribution(all_data)
        assert distribution.struct_names == ("big", "small")
        assert distribution.counts["core"] == (0, 2)
        assert distribution.counts["rare"] == (9, 0)

    def test_offset_drift_uses_offset_std(self) -> None:
        document = _document(
            "cred", [_entry("uid", offset_std=0.0), _entry("gid", offset_std=512.0)]
        )
        drift = ch.prepare_offset_drift(document)
        assert drift.field_names == ("uid", "gid")
        assert drift.offset_stds == (0.0, 512.0)

    def test_type_composition_groups_by_majority_type(self) -> None:
        document = _document(
            "cred",
            [
                _entry("uid", majority_type="u32"),
                _entry("gid", majority_type="u32", conservation_tier="rare"),
                _entry("cap", majority_type="pointer"),
            ],
        )
        composition = ch.prepare_type_composition(document)
        assert composition.type_names == ("u32", "pointer")
        assert composition.counts["core"] == (1, 1)
        assert composition.counts["rare"] == (1, 0)

    def test_type_composition_labels_a_missing_type(self) -> None:
        document = _document("cred", [_entry("uid", majority_type=None)])
        assert ch.prepare_type_composition(document).type_names == ("unknown",)

    def test_summary_table_row_shape(self) -> None:
        all_data = {
            "cred": _document(
                "cred", [], {"total_columns": 30, "tier_counts": {"core": 12}, "anchors": ["uid"]}
            )
        }
        table = ch.prepare_summary_table(all_data)
        assert table.headers == (
            "Struct",
            "Columns",
            "Core",
            "Stable",
            "Variable",
            "Rare",
            "Anchors",
        )
        assert table.rows == (("cred", "30", "12", "0", "0", "0", "1"),)


class TestLoadVersionCount:
    """The version count is sourced from the paired HMM model or not shown at all."""

    def _model(self, tmp_path: Path, **fields: Any) -> Path:
        payload = {"struct_name": "cred", "length": 30, "num_training_profiles": 116}
        payload.update(fields)
        (tmp_path / "cred.json").write_text(json.dumps(payload))
        return tmp_path

    def test_reads_num_training_profiles(self, tmp_path: Path) -> None:
        assert ch.load_version_count("cred", 30, self._model(tmp_path)) == 116

    def test_width_mismatch_yields_none(self, tmp_path: Path) -> None:
        """A model describing a different alignment must not label this figure."""
        assert ch.load_version_count("cred", 31, self._model(tmp_path)) is None

    def test_missing_model_yields_none(self, tmp_path: Path) -> None:
        assert ch.load_version_count("cred", 30, tmp_path) is None

    def test_unreadable_model_yields_none(self, tmp_path: Path) -> None:
        (tmp_path / "cred.json").write_text("{not json")
        assert ch.load_version_count("cred", 30, tmp_path) is None

    def test_absent_depth_yields_none(self, tmp_path: Path) -> None:
        model = self._model(tmp_path, num_training_profiles=0)
        assert ch.load_version_count("cred", 30, model) is None


# ---------------------------------------------------------------------------
# Contract tests against the checked-in conservation results
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _RESULTS_DIR.is_dir(), reason="conservation results not present in this checkout"
)
class TestRealConservationData:
    """Pin the on-disk schema and numbers the figures are drawn from."""

    def test_loads_every_result_file(self) -> None:
        all_data = ch.load_all_conservations()
        paths = sorted(_RESULTS_DIR.glob("*_conservation.json"))
        assert len(all_data) == len(paths) == 15
        assert "conservation_summary" not in all_data

    def test_every_document_has_the_production_shape(self) -> None:
        for name, document in ch.load_all_conservations().items():
            entries = ch.struct_entries(document)
            assert entries, f"{name}: no entries"
            for entry in entries:
                assert set(entry) >= _ENTRY_KEYS, f"{name}: missing keys"
                assert entry["conservation_tier"] in ch.TIER_ORDER
            assert ch.total_columns(document) == len(entries), name
            assert sum(ch.tier_counts(document).values()) == len(entries), name

    def test_load_conservation_single_file(self) -> None:
        document = ch.load_conservation("task_struct")
        assert document is not None
        assert document["struct_name"] == "task_struct"

    def test_load_conservation_missing_struct(self) -> None:
        assert ch.load_conservation("no_such_struct") is None

    def test_task_struct_heatmap_has_every_field_row(self) -> None:
        """A figure that renders with the wrong row count is the failure mode here."""
        document = ch.load_conservation("task_struct")
        assert document is not None
        heatmap = ch.prepare_struct_heatmap(document)
        assert len(heatmap.field_names) == _TASK_STRUCT_COLUMNS
        assert len(heatmap.presence) == _TASK_STRUCT_COLUMNS
        assert len(heatmap.type_stability) == _TASK_STRUCT_COLUMNS
        assert len(heatmap.tiers) == _TASK_STRUCT_COLUMNS
        assert all(0.0 <= value <= 1.0 for value in heatmap.presence)

    def test_task_struct_rendered_tiers_match_the_summary(self) -> None:
        document = ch.load_conservation("task_struct")
        assert document is not None
        heatmap = ch.prepare_struct_heatmap(document)
        drawn = {tier: heatmap.tiers.count(tier) for tier in ch.TIER_ORDER}
        assert drawn == _TASK_STRUCT_TIERS
        assert ch.tier_counts(document) == _TASK_STRUCT_TIERS

    def test_task_struct_type_composition_covers_every_field(self) -> None:
        document = ch.load_conservation("task_struct")
        assert document is not None
        composition = ch.prepare_type_composition(document)
        total = sum(sum(counts) for counts in composition.counts.values())
        assert total == _TASK_STRUCT_COLUMNS

    def test_summary_table_reports_task_struct_correctly(self) -> None:
        table = ch.prepare_summary_table(ch.load_all_conservations())
        row = next(r for r in table.rows if r[0] == "task_struct")
        assert row[1] == str(_TASK_STRUCT_COLUMNS)
        assert row[2:6] == tuple(str(_TASK_STRUCT_TIERS[t]) for t in ch.TIER_ORDER)

    def test_tier_distribution_matches_the_summary_file(self) -> None:
        """The heatmap script and conservation_summary.json must agree per struct."""
        combined = json.loads(
            (_RESULTS_DIR / "conservation_summary.json").read_text(encoding="utf-8")
        )
        all_data = ch.load_all_conservations()
        distribution = ch.prepare_tier_distribution(all_data)
        for index, name in enumerate(distribution.struct_names):
            expected = combined[name]["tier_counts"]
            for tier in ch.TIER_ORDER:
                assert distribution.counts[tier][index] == expected.get(tier, 0), (name, tier)


@pytest.mark.skipif(not ch.HMM_MODEL_DIR.is_dir(), reason="HMM models not present in this checkout")
class TestRealVersionCounts:
    """The version count is per-struct, which is why it cannot be hardcoded."""

    def test_task_struct(self) -> None:
        assert ch.load_version_count("task_struct", _TASK_STRUCT_COLUMNS) == _TASK_STRUCT_VERSIONS

    def test_mount_spans_fewer_versions(self) -> None:
        assert ch.load_version_count("mount", 44) == _MOUNT_VERSIONS

    def test_a_wrong_column_count_is_rejected(self) -> None:
        assert ch.load_version_count("task_struct", _TASK_STRUCT_COLUMNS + 1) is None


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _RESULTS_DIR.is_dir(), reason="conservation results not present in this checkout"
)
class TestRendering:
    """The renderers write into --out-dir and never touch the tracked figures."""

    def test_main_writes_every_figure_into_out_dir(self, tmp_path: Path) -> None:
        pytest.importorskip("matplotlib")
        pytest.importorskip("numpy")
        out_dir = tmp_path / "figures"
        ch.main(["--out-dir", str(out_dir)])
        written = {path.name for path in out_dir.glob("*.png")}
        assert "task_struct_conservation.png" in written
        assert "tier_distribution.png" in written
        assert "summary_table.png" in written
        assert "task_struct_offset_drift.png" in written
        assert "task_struct_type_composition.png" in written

    def test_main_leaves_the_tracked_figures_alone(self, tmp_path: Path) -> None:
        pytest.importorskip("matplotlib")
        pytest.importorskip("numpy")
        tracked = ch.HEATMAP_DIR
        before = (
            {p.name: p.stat().st_mtime_ns for p in tracked.glob("*.png")}
            if (tracked.is_dir())
            else {}
        )
        ch.main(["--out-dir", str(tmp_path / "figures")])
        after = (
            {p.name: p.stat().st_mtime_ns for p in tracked.glob("*.png")}
            if (tracked.is_dir())
            else {}
        )
        assert before == after

    def test_out_dir_defaults_to_the_tracked_location(self) -> None:
        assert ch.parse_args([]).out_dir == ch.HEATMAP_DIR
