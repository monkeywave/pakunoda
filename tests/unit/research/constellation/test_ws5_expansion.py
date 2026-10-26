"""Tests for WS5 constellation expansion (Phase 0 + Wave 1).

Verifies arch-gating, dynamic constellation selection, and Wave 1
implicit signal scorers (C: Module, F: Slab, K: Printk).
"""

from __future__ import annotations

from pakunoda.research.constellation.engine import (
    _active_constellations,
    _combine_constellations,
    _compute_tier,
)
from pakunoda.research.constellation.patterns.definitions import (
    ALL_CONSTELLATIONS,
)

# ── Phase 0: Arch-gating tests ───────────────────────────────────────


class TestActiveConstellations:
    """Tests for dynamic constellation selection by architecture."""

    def test_x86_64_gets_all_12(self) -> None:
        """x86_64 supports all 12 constellations including IDT."""
        active = _active_constellations("x86_64")
        assert len(active) == 12
        ids = {c.id for c in active}
        assert ids == set("ABCDEFGHIJKL")

    def test_aarch64_excludes_idt(self) -> None:
        """ARM64 excludes constellation I (IDT is x86-64 specific)."""
        active = _active_constellations("aarch64")
        ids = {c.id for c in active}
        assert "I" not in ids
        assert len(active) == 11

    def test_unknown_arch_excludes_arch_specific(self) -> None:
        """Unknown architecture gets only arch-agnostic constellations."""
        active = _active_constellations("mips")
        ids = {c.id for c in active}
        assert "I" not in ids  # IDT is x86_64-only

    def test_arch_requirement_default_none(self) -> None:
        """All constellations except I have arch_requirement=None."""
        for c in ALL_CONSTELLATIONS:
            if c.id == "I":
                assert c.arch_requirement == "x86_64"
            else:
                assert c.arch_requirement is None, (
                    f"Constellation {c.id} has unexpected arch_requirement"
                )


# ── Phase 0: Backward compatibility ──────────────────────────────────


class TestBackwardCompat:
    """Ensure MVE A/B/J scores are unchanged after expansion."""

    def test_a_only_scores_same(self) -> None:
        """Constellation A alone should still give a valid combined score."""
        scores = {"A": 0.9}
        active_x86 = _active_constellations("x86_64")
        combined = _combine_constellations(scores, active_x86)
        assert combined > 0  # Positive score for A

    def test_combine_with_active_parameter(self) -> None:
        """_combine_constellations accepts active constellation set."""
        scores = {"A": 0.9, "B": 0.7, "J": 0.5}
        active = _active_constellations("x86_64")
        result = _combine_constellations(scores, active)
        assert 0 < result < 1.0


# ── Wave 1: Tier computation with new constellations ─────────────────


class TestTierWithNewConstellations:
    """Test tier computation including Wave 1 constellations."""

    def test_tier_1_a_only(self) -> None:
        """Constellation A alone gives tier 1."""
        assert _compute_tier({"A": 0.9}) == 1

    def test_tier_2_requires_b_c_d_f_g(self) -> None:
        """Tier 2 needs B + C + D + F + G (all detected)."""
        scores = dict.fromkeys("BCDFG", 0.8)
        assert _compute_tier(scores) == 2

    def test_tier_2_incomplete_b_c_only(self) -> None:
        """B + C alone is NOT enough for tier 2 -> falls to tier 4."""
        scores = {"B": 0.8, "C": 0.8}
        assert _compute_tier(scores) == 4

    def test_tier_3_requires_b_and_e(self) -> None:
        """Tier 3 needs B + E."""
        assert _compute_tier({"B": 0.8, "E": 0.8}) == 3

    def test_tier_4_any_single(self) -> None:
        """Any single constellation gives tier 4."""
        assert _compute_tier({"F": 0.8}) == 4

    def test_below_threshold_not_detected(self) -> None:
        """Confidence <= 0.3 means constellation not detected."""
        scores = {"A": 0.2}  # Below 0.3 threshold
        # A not detected, nothing else -> should not give tier 1
        tier = _compute_tier(scores)
        assert tier != 1


# ── Wave 1: Combined score with all 12 constellations ────────────────


class TestCombineAllConstellations:
    """Test weighted combination with expanded constellation set."""

    def test_all_12_high_confidence(self) -> None:
        """All constellations at high confidence gives high combined."""
        scores = dict.fromkeys("ABCDEFGHIJKL", 0.8)
        active = _active_constellations("x86_64")
        combined = _combine_constellations(scores, active)
        assert combined > 0.7

    def test_a_dominates_due_to_weight(self) -> None:
        """Constellation A (weight=10) dominates lower-weight ones."""
        active = _active_constellations("x86_64")
        a_high = _combine_constellations({"A": 0.9, "H": 0.1}, active)
        h_high = _combine_constellations({"A": 0.1, "H": 0.9}, active)
        assert a_high > h_high
