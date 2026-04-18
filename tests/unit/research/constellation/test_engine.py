"""Tests for ConstellationEngine (D5 MVE)."""
from __future__ import annotations

import pytest

from pakunoda.research.constellation.engine import (
    _clustered_bayesian,
    _combine_constellations,
    _compute_tier,
)


class TestClusteredBayesian:
    """Test the clustered Bayesian aggregation logic."""

    def test_empty_signals(self) -> None:
        assert _clustered_bayesian({}) == 0.0

    def test_single_strong_signal(self) -> None:
        result = _clustered_bayesian({"btf_magic": 0.95})
        assert result > 0.9

    def test_two_correlated_signals_dont_double_count(self) -> None:
        """Signals in the same cluster (same prefix) use max, not product."""
        one = _clustered_bayesian({"btf_magic": 0.8})
        two = _clustered_bayesian({"btf_magic": 0.8, "btf_size": 0.6})
        # Two btf_ signals cluster together — max is 0.8, same as one signal
        assert abs(one - two) < 0.01

    def test_independent_clusters_combine(self) -> None:
        """Signals from different clusters increase confidence."""
        one = _clustered_bayesian({"btf_magic": 0.8})
        two = _clustered_bayesian({"btf_magic": 0.8, "linux_banner": 0.7})
        assert two > one

    def test_all_zeros(self) -> None:
        result = _clustered_bayesian({"a": 0.0, "b": 0.0})
        assert result == 0.0

    def test_capped_at_099(self) -> None:
        result = _clustered_bayesian(
            {"a_1": 0.99, "b_1": 0.99, "c_1": 0.99}
        )
        assert result <= 0.99


class TestCombineConstellations:
    """Test weighted constellation combination."""

    def test_empty(self) -> None:
        assert _combine_constellations({}) == 0.0

    def test_single_constellation(self) -> None:
        result = _combine_constellations({"A": 0.9})
        assert 0.8 < result <= 0.99

    def test_a_dominates(self) -> None:
        """Constellation A (weight=10) should dominate over J (weight=1.5)."""
        a_only = _combine_constellations({"A": 0.9, "B": 0.0, "J": 0.0})
        j_only = _combine_constellations({"A": 0.0, "B": 0.0, "J": 0.9})
        assert a_only > j_only


class TestComputeTier:
    """Test ISF completeness tier computation."""

    def test_constellation_a_gives_tier_1(self) -> None:
        assert _compute_tier({"A": 0.9, "B": 0.0, "J": 0.0}) == 1

    def test_no_detection_gives_tier_0(self) -> None:
        assert _compute_tier({"A": 0.0, "B": 0.0, "J": 0.0}) == 0

    def test_low_confidence_below_threshold(self) -> None:
        assert _compute_tier({"A": 0.2, "B": 0.0, "J": 0.0}) == 0

    def test_b_alone_gives_tier_4(self) -> None:
        """Constellation B alone doesn't meet tier 2/3 requirements."""
        result = _compute_tier({"A": 0.0, "B": 0.8, "J": 0.0})
        assert result == 4

    def test_a_and_b_gives_tier_1(self) -> None:
        """A is sufficient for tier 1, regardless of B."""
        assert _compute_tier({"A": 0.9, "B": 0.9, "J": 0.5}) == 1
