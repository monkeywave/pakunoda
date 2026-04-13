"""Regression tests for experiments/profile_selection.py.

Focus: FU-2 (empty-string substring bug) and the tied_with_best_count
equivalence-class disclosure field.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_MODULE_PATH = (
    Path(__file__).resolve().parents[3]
    / "experiments"
    / "profile_selection.py"
)


def _load_profile_selection():
    """Load experiments/profile_selection.py as a module (not on sys.path)."""
    spec = importlib.util.spec_from_file_location(
        "pakunoda_profile_selection", _MODULE_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["pakunoda_profile_selection"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def ps():  # noqa: D401
    return _load_profile_selection()


def _make_score(ps, kernel_version: str, mismatch: int, match: int, total: float,
                fp: tuple[int, ...] = ()):
    """Build a ProfileScore with minimal fields for ranking tests."""
    return ps.ProfileScore(
        kernel_version=kernel_version,
        distro="Debian",
        filename=f"{kernel_version}.json.xz",
        total_score=total,
        num_fields=100,
        match_count=match,
        partial_count=0,
        mismatch_count=mismatch,
        struct_size=14016,
        forensic_fingerprint=fp,
    )


class TestAnalyzeResultsEmptyGroundTruth:
    """FU-2: empty ground_truth_version must NOT silently match rank 1."""

    def test_empty_gt_version_yields_gt_rank_minus_one(self, ps):
        results = [
            _make_score(ps, "4.14.0-rt-amd64", mismatch=0, match=2, total=4.1875),
            _make_score(ps, "5.15.0-173", mismatch=1, match=2, total=4.0),
            _make_score(ps, "6.14.0-37", mismatch=2, match=2, total=3.8),
        ]
        analyzed = ps.analyze_results(results, ground_truth_version="")
        assert analyzed["ground_truth_rank"] == -1, (
            "Empty gt_version previously matched every profile via substring "
            "and produced a silent gt_rank=1."
        )
        assert analyzed["ground_truth_score"] is None
        # best_version is still reported (ranking is independent of gt search)
        assert analyzed["best_version"] == "4.14.0-rt-amd64"

    def test_nonempty_gt_version_still_matches(self, ps):
        results = [
            _make_score(ps, "4.14.0-rt-amd64", mismatch=0, match=2, total=4.1875),
            _make_score(ps, "5.15.0-173", mismatch=1, match=2, total=4.0),
        ]
        analyzed = ps.analyze_results(results, ground_truth_version="5.15.0-173")
        assert analyzed["ground_truth_rank"] == 2
        assert analyzed["ground_truth_score"] == 4.0


class TestTiedWithBestCount:
    """FU-2 disclosure: paper tables must report equivalence-class size."""

    def test_counts_profiles_tied_at_best(self, ps):
        # Three profiles at the same (mismatch, match, score) — all tied with best
        results = [
            _make_score(ps, "4.14.0-1-rt", mismatch=0, match=2, total=4.1875),
            _make_score(ps, "4.14.0-2-rt", mismatch=0, match=2, total=4.1875),
            _make_score(ps, "4.14.0-3-rt", mismatch=0, match=2, total=4.1875),
            _make_score(ps, "5.15.0-173", mismatch=1, match=2, total=4.0),
        ]
        analyzed = ps.analyze_results(results, ground_truth_version="5.15.0-173")
        # Two profiles tied with the best (rank 2 and rank 3; best itself excluded)
        assert analyzed["tied_with_best_count"] == 2

    def test_lone_best_reports_zero_ties(self, ps):
        results = [
            _make_score(ps, "6.14.0-37", mismatch=0, match=10, total=50.0),
            _make_score(ps, "6.8.0", mismatch=2, match=5, total=20.0),
        ]
        analyzed = ps.analyze_results(results, ground_truth_version="6.14.0-37")
        assert analyzed["tied_with_best_count"] == 0
        assert analyzed["ground_truth_rank"] == 1

    def test_empty_result_set(self, ps):
        analyzed = ps.analyze_results([], ground_truth_version="6.14.0-37")
        assert analyzed["tied_with_best_count"] == 0
        assert analyzed["ground_truth_rank"] == -1
        assert analyzed["best_version"] is None


class TestBaselineBannerMatchGuard:
    """FU-2: baseline_banner_match('') must not match every profile."""

    def test_empty_banner_returns_no_matches(self, ps):
        profiles = [
            {"filename": "a.json.xz", "kernel_version": "4.14.0-rt"},
            {"filename": "b.json.xz", "kernel_version": "5.15.0-173"},
            {"filename": "c.json.xz", "kernel_version": "6.14.0-37"},
        ]
        assert ps.baseline_banner_match(profiles, "") == []

    def test_nonempty_banner_matches_substring(self, ps):
        profiles = [
            {"filename": "a.json.xz", "kernel_version": "4.14.0-rt"},
            {"filename": "b.json.xz", "kernel_version": "5.15.0-173"},
        ]
        matches = ps.baseline_banner_match(profiles, "5.15")
        assert matches == ["b.json.xz"]
