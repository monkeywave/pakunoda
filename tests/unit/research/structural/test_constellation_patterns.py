"""Tests for constellation pattern definitions."""

from __future__ import annotations

from pakunoda.research.constellation.patterns.definitions import (
    ALL_CONSTELLATIONS,
    ISF_TIER_REQUIREMENTS,
    ConstellationPattern,
)


class TestConstellationPatterns:
    def test_all_12_defined(self) -> None:
        assert len(ALL_CONSTELLATIONS) == 12

    def test_all_have_required_fields(self) -> None:
        for c in ALL_CONSTELLATIONS:
            assert isinstance(c, ConstellationPattern)
            assert len(c.id) == 1
            assert c.weight > 0
            assert len(c.signals) > 0
            assert len(c.name) > 0

    def test_ids_are_a_through_l(self) -> None:
        ids = [c.id for c in ALL_CONSTELLATIONS]
        assert ids == list("ABCDEFGHIJKL")

    def test_kernel_footprint_heaviest(self) -> None:
        weights = {c.id: c.weight for c in ALL_CONSTELLATIONS}
        assert weights["A"] == 10.0
        assert max(weights.values()) == 10.0

    def test_isf_tiers(self) -> None:
        assert 1 in ISF_TIER_REQUIREMENTS
        assert ISF_TIER_REQUIREMENTS[1] == ("A",)
        assert 4 in ISF_TIER_REQUIREMENTS

    def test_all_signals_have_scanner(self) -> None:
        for c in ALL_CONSTELLATIONS:
            for signal in c.signals:
                assert signal.scanner, f"Signal {signal.name} in {c.id} has no scanner"

    def test_all_constellations_have_descriptions(self) -> None:
        for c in ALL_CONSTELLATIONS:
            assert len(c.description) > 0, f"Constellation {c.id} has no description"

    def test_tier_2_requires_multiple(self) -> None:
        tier_2 = ISF_TIER_REQUIREMENTS[2]
        assert len(tier_2) > 1
        assert "B" in tier_2

    def test_tier_4_is_empty(self) -> None:
        # Tier 4 = any single constellation, so requirement tuple is empty
        assert ISF_TIER_REQUIREMENTS[4] == ()
