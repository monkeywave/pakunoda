"""Unit tests for experiments/pub_tables.py — JSON output mode."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# experiments/ is not a package — add it to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "experiments"))

# experiments/ is not tracked in git, so a fresh clone lacks pub_tables.
pub_tables = pytest.importorskip("pub_tables", reason="experiments/ absent (not tracked in git)")
generate_paper_tables_json = pub_tables.generate_paper_tables_json

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _write_consensus(tmp_path: Path) -> None:
    """Write a minimal consensus.json to tmp_path."""
    consensus = {
        "per_struct": {
            "task_struct": {
                "ground_truth_rank": 1,
                "ground_truth_equivalence_class_rank": 1,
                "ground_truth_score": 500,
                "best_score": 500,
                "total_profiles_scored": 100,
            },
        },
    }
    (tmp_path / "consensus.json").write_text(json.dumps(consensus))


def _write_cv(tmp_path: Path) -> None:
    """Write a minimal cv.json to tmp_path."""
    cv = {
        "lovo": [
            {
                "fold": "ubuntu",
                "train_profiles": 90,
                "test_profiles": 10,
                "discrimination": {
                    "task_struct": {
                        "gap": 5.2,
                        "null_source": "empirical",
                    },
                },
                "train_time_s": 12.5,
            },
        ],
        "temporal": {
            "fold": "temporal",
            "split_at_major": 5,
            "train_profiles": 80,
            "test_profiles": 20,
            "discrimination": {
                "task_struct": {
                    "gap": 4.1,
                    "null_source": "empirical",
                },
            },
            "train_time_s": 8.0,
        },
        "lovo_bootstrap_ci": {
            "task_struct": {
                "mean": 5.0,
                "ci_low": 3.5,
                "ci_high": 6.5,
            },
        },
        "global_top_k": {
            "num_models": 15,
            "overall": {
                "rank_1_fraction": 0.85,
                "num_layouts_scored": 1000,
            },
            "per_struct": {
                "task_struct": {
                    "rank_1_fraction": 0.90,
                    "mean_tied_class_size": 1.2,
                    "num_layouts_scored": 500,
                },
            },
        },
        "permutation_test": {
            "observed_rank_1_fraction": 0.85,
            "p_value": 0.001,
            "num_permutations": 1000,
        },
    }
    (tmp_path / "cv.json").write_text(json.dumps(cv))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestGeneratePaperTablesJsonWithConsensus:
    def test_consensus_present(self, tmp_path: Path) -> None:
        _write_consensus(tmp_path)
        result = generate_paper_tables_json(tmp_path)
        assert "table_consensus" in result
        assert "task_struct" in result["table_consensus"]
        ts = result["table_consensus"]["task_struct"]
        assert ts["ground_truth_rank"] == 1
        assert ts["total_profiles_scored"] == 100


class TestGeneratePaperTablesJsonWithCv:
    def test_cv_present(self, tmp_path: Path) -> None:
        _write_cv(tmp_path)
        result = generate_paper_tables_json(tmp_path)
        assert "table_cv" in result
        cv_out = result["table_cv"]
        assert "folds" in cv_out
        assert len(cv_out["folds"]) == 1
        assert cv_out["folds"][0]["fold"] == "ubuntu"
        assert "bootstrap_ci" in cv_out
        assert "global_top_k" in cv_out
        assert "permutation_test" in cv_out


class TestJsonOutputSortKeys:
    def test_keys_are_sorted(self, tmp_path: Path) -> None:
        """The main() function writes JSON with sort_keys=True.

        We verify the dict itself is structured correctly — the actual
        sorted serialization is handled by json.dumps(sort_keys=True)
        in main(). Here we check that the returned dict can be serialized
        with sort_keys without error, and keys come out sorted.
        """
        _write_consensus(tmp_path)
        _write_cv(tmp_path)
        result = generate_paper_tables_json(tmp_path)
        serialized = json.dumps(result, sort_keys=True, indent=2)
        reloaded = json.loads(serialized)
        # Top-level keys should be sorted
        assert list(reloaded.keys()) == sorted(reloaded.keys())


class TestTimingValuesExcluded:
    def test_no_train_time_in_folds(self, tmp_path: Path) -> None:
        """train_time_s is a wall-clock value and must not appear in output."""
        _write_cv(tmp_path)
        result = generate_paper_tables_json(tmp_path)
        serialized = json.dumps(result)
        assert "train_time_s" not in serialized

    def test_no_train_time_in_temporal(self, tmp_path: Path) -> None:
        _write_cv(tmp_path)
        result = generate_paper_tables_json(tmp_path)
        temporal = result["table_cv"].get("temporal", {})
        assert "train_time_s" not in temporal
