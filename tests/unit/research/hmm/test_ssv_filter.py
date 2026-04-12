"""Tests for pakunoda.research.hmm.ssv_filter — SSV pre-filter scoring."""

from __future__ import annotations

import array
import math
import struct

import pytest

from pakunoda.research.hmm.alphabet import ALPHABET_SIZE, FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.ssv_filter import (
    NEG_INF,
    _NUM_SYMBOLS,
    _SYMBOL_INDEX,
    build_score_matrix,
    classify_region_to_indices,
    ssv_scan,
    ssv_threshold_for_model,
)


# ── Helpers ───────────────────────────────────────────────────────────


def _make_model(
    length: int,
    dominant_symbols: list[FieldTypeSymbol],
    *,
    emission_value: float = -1.0,
    background_value: float = -4.0,
) -> ProfileHMMModel:
    """Build a small synthetic ProfileHMMModel with known emissions.

    Each match position *j* (1-indexed) has a dominant symbol from
    *dominant_symbols[j-1]* with ``emission_value``; all other symbols
    get ``background_value``.  Background distribution is uniform.
    """
    all_syms = [s.value for s in FieldTypeSymbol]

    # Uniform background.
    bg_log = -math.log2(ALPHABET_SIZE)
    background = {s: bg_log for s in all_syms}

    # Emissions: dummy at index 0, then one per match state.
    dummy: dict[str, float] = {s: NEG_INF for s in all_syms}
    emissions: list[dict[str, float]] = [dummy]
    for j in range(length):
        row: dict[str, float] = {}
        dom = dominant_symbols[j].value
        for s in all_syms:
            row[s] = emission_value if s == dom else background_value
        emissions.append(row)

    # Insert emissions / transitions — not used by SSV, fill with stubs.
    insert_emissions = [dict(background) for _ in range(length + 1)]
    trans_keys = ("MM", "MI", "MD", "IM", "II", "DM", "DD")
    stub_trans = {k: -1.0 for k in trans_keys}
    transitions = [dict(stub_trans) for _ in range(length + 1)]

    return ProfileHMMModel(
        struct_name="test_struct",
        length=length,
        emissions=tuple(emissions),
        insert_emissions=tuple(insert_emissions),
        transitions=tuple(transitions),
        background=background,
        gumbel_lambda=0.0,
        gumbel_mu=0.0,
        anchor_states=(),
        score_threshold=0.5,
        num_training_profiles=3,
        training_kernel_versions=("6.1.0",),
    )


# Kernel VA range for x86_64.
_VA_LO = 0xFFFF_8000_0000_0000
_VA_HI = 0xFFFF_FFFF_FFFF_FFFF


def _pack_slots(*values: int, endian: str = "<") -> bytes:
    """Pack a sequence of 64-bit values into raw bytes."""
    return b"".join(struct.pack(f"{endian}Q", v) for v in values)


# ── build_score_matrix ────────────────────────────────────────────────


class TestBuildScoreMatrix:
    def test_matrix_shape_is_m_plus_one_rows(self) -> None:
        model = _make_model(5, [FieldTypeSymbol.PTR] * 5)
        matrix = build_score_matrix(model)
        assert len(matrix) == model.length + 1

    def test_each_row_has_num_symbols_elements(self) -> None:
        model = _make_model(3, [FieldTypeSymbol.PTR] * 3)
        matrix = build_score_matrix(model)
        for row in matrix:
            assert len(row) == _NUM_SYMBOLS

    def test_dummy_row_is_all_zeros(self) -> None:
        model = _make_model(3, [FieldTypeSymbol.PTR] * 3)
        matrix = build_score_matrix(model)
        assert all(v == 0.0 for v in matrix[0])

    def test_score_equals_emission_minus_background(self) -> None:
        """For the dominant symbol, score = emission - background."""
        emission_val = -1.0
        bg_uniform = -math.log2(ALPHABET_SIZE)
        model = _make_model(
            2,
            [FieldTypeSymbol.PTR, FieldTypeSymbol.INT32],
            emission_value=emission_val,
            background_value=-6.0,
        )
        matrix = build_score_matrix(model)

        ptr_idx = _SYMBOL_INDEX[FieldTypeSymbol.PTR.value]
        expected = emission_val - bg_uniform
        assert matrix[1][ptr_idx] == pytest.approx(expected)

        int32_idx = _SYMBOL_INDEX[FieldTypeSymbol.INT32.value]
        assert matrix[2][int32_idx] == pytest.approx(expected)

    def test_non_dominant_score_uses_background(self) -> None:
        """Non-dominant symbols also compute emission - background."""
        bg_uniform = -math.log2(ALPHABET_SIZE)
        bg_val = -6.0
        model = _make_model(1, [FieldTypeSymbol.PTR], background_value=bg_val)
        matrix = build_score_matrix(model)

        # A non-dominant symbol at position 1 has emission = bg_val.
        int8_idx = _SYMBOL_INDEX[FieldTypeSymbol.INT8.value]
        expected = bg_val - bg_uniform
        assert matrix[1][int8_idx] == pytest.approx(expected)


# ── classify_region_to_indices ────────────────────────────────────────


class TestClassifyRegionToIndices:
    def test_all_zeros_gives_padding_index(self) -> None:
        data = _pack_slots(0, 0, 0)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)
        expected_idx = _SYMBOL_INDEX[FieldTypeSymbol.PADDING.value]
        assert all(v == expected_idx for v in indices)

    def test_kernel_va_gives_ptr_index(self) -> None:
        va = 0xFFFF_8800_0000_1000
        data = _pack_slots(va, va)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)
        expected_idx = _SYMBOL_INDEX[FieldTypeSymbol.PTR.value]
        assert all(v == expected_idx for v in indices)

    def test_small_integers_classified_correctly(self) -> None:
        data = _pack_slots(42, 300, 100_000)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)
        assert indices[0] == _SYMBOL_INDEX[FieldTypeSymbol.INT8.value]
        assert indices[1] == _SYMBOL_INDEX[FieldTypeSymbol.INT16.value]
        assert indices[2] == _SYMBOL_INDEX[FieldTypeSymbol.INT32.value]

    def test_output_length_matches_slot_count(self) -> None:
        data = _pack_slots(0, 0, 0, 0, 0)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)
        assert len(indices) == 5

    def test_non_va_large_value_gives_unknown(self) -> None:
        """A value with upper bits set but outside VA range -> UNKNOWN."""
        value = 0x0001_0000_0000_0001  # upper bits set, not in VA range
        data = _pack_slots(value)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)
        assert indices[0] == _SYMBOL_INDEX[FieldTypeSymbol.UNKNOWN.value]

    def test_big_endian_classification(self) -> None:
        va = 0xFFFF_8800_0000_1000
        data = struct.pack(">Q", va)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI, endian_prefix=">")
        assert indices[0] == _SYMBOL_INDEX[FieldTypeSymbol.PTR.value]


# ── ssv_scan ──────────────────────────────────────────────────────────


class TestSsvScan:
    def test_perfect_match_produces_survivor(self) -> None:
        """A region whose symbols perfectly match the model's dominant
        emissions should appear as a survivor with a high score."""
        dominant = [FieldTypeSymbol.PTR, FieldTypeSymbol.PADDING, FieldTypeSymbol.INT32]
        model = _make_model(3, dominant)
        matrix = build_score_matrix(model)

        # Build data that matches the pattern exactly.
        va = 0xFFFF_8800_0000_1000
        data = _pack_slots(va, 0, 42_000)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)

        survivors = ssv_scan(indices, matrix, model.length, threshold=-100.0)
        assert len(survivors) >= 1
        slot_offset, score = survivors[0]
        assert slot_offset == 0
        assert score > 0.0

    def test_random_data_scores_lower_than_match(self) -> None:
        dominant = [FieldTypeSymbol.PTR] * 4
        model = _make_model(4, dominant)
        matrix = build_score_matrix(model)

        # Perfect match: 4 kernel VAs.
        va = 0xFFFF_8800_0000_1000
        match_data = _pack_slots(va, va, va, va)
        match_indices = classify_region_to_indices(match_data, _VA_LO, _VA_HI)
        match_survivors = ssv_scan(match_indices, matrix, model.length, threshold=-1000.0)
        match_score = match_survivors[0][1]

        # Mismatch: 4 small integers (model expects PTR).
        mismatch_data = _pack_slots(1, 2, 3, 4)
        mismatch_indices = classify_region_to_indices(mismatch_data, _VA_LO, _VA_HI)
        mismatch_survivors = ssv_scan(
            mismatch_indices, matrix, model.length, threshold=-1000.0,
        )
        mismatch_score = mismatch_survivors[0][1]

        assert match_score > mismatch_score

    def test_empty_input_no_survivors(self) -> None:
        model = _make_model(3, [FieldTypeSymbol.PTR] * 3)
        matrix = build_score_matrix(model)
        empty_indices = array.array("B")
        survivors = ssv_scan(empty_indices, matrix, model.length, threshold=-1000.0)
        assert survivors == []

    def test_step_parameter_reduces_candidates(self) -> None:
        """With step=8, fewer candidates are evaluated than step=1."""
        dominant = [FieldTypeSymbol.PTR] * 2
        model = _make_model(2, dominant)
        matrix = build_score_matrix(model)

        va = 0xFFFF_8800_0000_1000
        # 16 slots total — enough room for many candidates.
        data = _pack_slots(*([va] * 16))
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)

        survivors_step1 = ssv_scan(indices, matrix, model.length, threshold=-1000.0, step=1)
        survivors_step8 = ssv_scan(indices, matrix, model.length, threshold=-1000.0, step=8)

        assert len(survivors_step1) > len(survivors_step8)

    def test_threshold_filters_low_scores(self) -> None:
        dominant = [FieldTypeSymbol.PTR] * 3
        model = _make_model(3, dominant)
        matrix = build_score_matrix(model)

        # Build data that does NOT match (small ints vs expected PTR).
        data = _pack_slots(1, 2, 3)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)

        # With a very high threshold, nothing should survive.
        survivors = ssv_scan(indices, matrix, model.length, threshold=1000.0)
        assert survivors == []

    def test_survivor_offset_correct_for_later_match(self) -> None:
        """When the match pattern appears at a non-zero offset, the
        reported slot_offset should reflect that position."""
        dominant = [FieldTypeSymbol.PTR, FieldTypeSymbol.PADDING]
        model = _make_model(2, dominant)
        matrix = build_score_matrix(model)

        va = 0xFFFF_8800_0000_1000
        # slot 0: small int (mismatch), slot 1: PTR, slot 2: PADDING (match at offset 1).
        data = _pack_slots(99, va, 0)
        indices = classify_region_to_indices(data, _VA_LO, _VA_HI)

        # Use a moderate threshold so only the matching offset survives.
        survivors = ssv_scan(indices, matrix, model.length, threshold=0.0)
        offsets = [s[0] for s in survivors]
        assert 1 in offsets


# ── ssv_threshold_for_model ───────────────────────────────────────────


class TestSsvThresholdForModel:
    def test_returns_positive_value(self) -> None:
        model = _make_model(5, [FieldTypeSymbol.PTR] * 5)
        threshold = ssv_threshold_for_model(model)
        assert threshold > 0.0

    def test_scales_with_fraction(self) -> None:
        model = _make_model(5, [FieldTypeSymbol.PTR] * 5)
        t_low = ssv_threshold_for_model(model, fraction=0.1)
        t_high = ssv_threshold_for_model(model, fraction=0.9)
        assert t_high > t_low

    def test_fraction_zero_gives_zero(self) -> None:
        model = _make_model(3, [FieldTypeSymbol.PTR] * 3)
        assert ssv_threshold_for_model(model, fraction=0.0) == 0.0

    def test_longer_model_higher_threshold(self) -> None:
        """A longer model (more positions) should produce a higher
        max-possible score and thus a higher threshold at the same fraction."""
        short_model = _make_model(2, [FieldTypeSymbol.PTR] * 2)
        long_model = _make_model(8, [FieldTypeSymbol.PTR] * 8)
        t_short = ssv_threshold_for_model(short_model, fraction=0.3)
        t_long = ssv_threshold_for_model(long_model, fraction=0.3)
        assert t_long > t_short
