"""Tests for pakunoda.research.hmm.model — HMM training and serialization."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from pakunoda.research.hmm.alphabet import ALPHABET_SIZE, FieldRecord, FieldTypeSymbol
from pakunoda.research.hmm.model import (
    NEG_INF,
    HMMTrainer,
    ProfileHMMModel,
    _log2_safe,
    _log2_sum_exp,
)
from pakunoda.research.hmm.training.alignment import AlignedColumn, StructMSA


# ── Helpers ───────────────────────────────────────────────────────────


_VERSIONS: tuple[str, ...] = ("5.15.0", "6.1.0", "6.6.0")


def _field_record(
    name: str,
    offset: int,
    size: int,
    symbol: FieldTypeSymbol,
) -> FieldRecord:
    """Shorthand for building a FieldRecord."""
    return FieldRecord(
        name=name,
        offset=offset,
        size=size,
        symbol=symbol,
        type_detail=f"test_{symbol.name.lower()}",
    )


def _make_column(
    name: str,
    index: int,
    symbols: dict[str, FieldTypeSymbol | None],
    offset: int = 0,
    size: int = 8,
) -> AlignedColumn:
    """Build an AlignedColumn from a version->symbol mapping."""
    records: dict[str, FieldRecord | None] = {}
    for ver, sym in symbols.items():
        if sym is None:
            records[ver] = None
        else:
            records[ver] = _field_record(name, offset, size, sym)
    return AlignedColumn(canonical_name=name, column_index=index, records=records)


def _make_msa(
    struct_name: str,
    columns: list[AlignedColumn],
    versions: tuple[str, ...] = _VERSIONS,
) -> StructMSA:
    """Wrap columns into a StructMSA."""
    return StructMSA(
        struct_name=struct_name,
        columns=tuple(columns),
        kernel_versions=versions,
    )


def _small_task_struct_msa() -> StructMSA:
    """A synthetic 6-column MSA mimicking a mini task_struct across 3 versions.

    Columns: state(INT32), tasks(LIST_HEAD), mm(PTR), pid(INT32), comm(CHAR_ARRAY), cred(PTR)
    """
    versions = _VERSIONS
    all_present = {v: True for v in versions}

    col_defs: list[tuple[str, int, int, FieldTypeSymbol]] = [
        ("state", 0, 4, FieldTypeSymbol.INT32),
        ("tasks", 8, 16, FieldTypeSymbol.LIST_HEAD),
        ("mm", 24, 8, FieldTypeSymbol.PTR),
        ("pid", 32, 4, FieldTypeSymbol.INT32),
        ("comm", 40, 16, FieldTypeSymbol.CHAR_ARRAY),
        ("cred", 56, 8, FieldTypeSymbol.PTR),
    ]

    columns: list[AlignedColumn] = []
    for idx, (name, offset, size, sym) in enumerate(col_defs):
        syms = {v: sym for v in versions}
        columns.append(_make_column(name, idx, syms, offset=offset, size=size))

    return _make_msa("task_struct", columns)


def _ptr_heavy_msa() -> StructMSA:
    """MSA where most fields are PTR — used for anchor-state preference tests."""
    versions = _VERSIONS
    col_defs: list[tuple[str, FieldTypeSymbol]] = [
        ("next", FieldTypeSymbol.PTR),
        ("prev", FieldTypeSymbol.PTR),
        ("parent", FieldTypeSymbol.PTR),
        ("child", FieldTypeSymbol.PTR),
        ("flags", FieldTypeSymbol.INT32),
        ("list", FieldTypeSymbol.LIST_HEAD),
        ("refcount", FieldTypeSymbol.ATOMIC),
    ]
    columns: list[AlignedColumn] = []
    for idx, (name, sym) in enumerate(col_defs):
        syms = {v: sym for v in versions}
        columns.append(_make_column(name, idx, syms, offset=idx * 8, size=8))
    return _make_msa("ptr_heavy", columns)


# ── Log-space helpers ────────────────────────────────────────────────


class TestLogHelpers:
    def test_log2_safe_positive(self) -> None:
        assert _log2_safe(1.0) == 0.0
        assert _log2_safe(2.0) == pytest.approx(1.0)

    def test_log2_safe_zero(self) -> None:
        assert _log2_safe(0.0) == NEG_INF

    def test_log2_safe_negative(self) -> None:
        assert _log2_safe(-1.0) == NEG_INF

    def test_log2_sum_exp_identity(self) -> None:
        # log2(2^a + 2^(-inf)) == a
        assert _log2_sum_exp(3.0, NEG_INF) == 3.0
        assert _log2_sum_exp(NEG_INF, 5.0) == 5.0

    def test_log2_sum_exp_equal_args(self) -> None:
        # log2(2^a + 2^a) == a + 1
        result = _log2_sum_exp(3.0, 3.0)
        assert result == pytest.approx(4.0)


# ── HMMTrainer.train() ──────────────────────────────────────────────


class TestHMMTrainerTrain:
    """Tests for training a model from a small synthetic MSA."""

    def test_train_returns_profile_hmm_model(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert isinstance(model, ProfileHMMModel)

    def test_model_struct_name_matches_msa(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.struct_name == "task_struct"

    def test_model_length_equals_msa_width(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.length == msa.width == 6

    def test_model_training_metadata(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.num_training_profiles == 3
        assert model.training_kernel_versions == _VERSIONS

    def test_emissions_shape(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        # emissions[0..M], so length = M+1
        assert len(model.emissions) == model.length + 1
        # Each entry is a dict with ALPHABET_SIZE keys
        for j in range(1, model.length + 1):
            assert len(model.emissions[j]) == ALPHABET_SIZE

    def test_insert_emissions_shape(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert len(model.insert_emissions) == model.length + 1
        for j in range(model.length + 1):
            assert len(model.insert_emissions[j]) == ALPHABET_SIZE

    def test_transitions_shape(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert len(model.transitions) == model.length + 1
        expected_keys = {"MM", "MI", "MD", "IM", "II", "DM", "DD"}
        for j in range(model.length + 1):
            assert set(model.transitions[j].keys()) == expected_keys

    def test_dummy_emissions_are_neg_inf(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        # Index 0 is the dummy — all emissions should be -inf
        for val in model.emissions[0].values():
            assert val == NEG_INF

    def test_dominant_emission_matches_input_symbol(self) -> None:
        """In a fully-occupied MSA, the symbol with highest emission at each
        position should be the one we put in."""
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        expected_symbols = ["4", "L", "P", "4", "C", "P"]  # INT32, LIST_HEAD, PTR, ...
        for j, expected_val in enumerate(expected_symbols, start=1):
            best_sym = max(model.emissions[j], key=model.emissions[j].get)  # type: ignore[arg-type]
            assert best_sym == expected_val, (
                f"Position {j}: expected dominant symbol '{expected_val}', got '{best_sym}'"
            )


# ── Model properties ────────────────────────────────────────────────


class TestModelProperties:
    def test_gumbel_params_default_to_zero(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.gumbel_lambda == 0.0
        assert model.gumbel_mu == 0.0

    def test_score_threshold_proportional_to_length(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.score_threshold == pytest.approx(0.1 * model.length)


# ── Background distribution ─────────────────────────────────────────


class TestBackgroundDistribution:
    def test_background_keys_cover_alphabet(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        expected_keys = {s.value for s in FieldTypeSymbol}
        assert set(model.background.keys()) == expected_keys

    def test_background_sums_to_one_in_probability_space(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        total = sum(2.0 ** lp for lp in model.background.values())
        assert total == pytest.approx(1.0, abs=1e-9)

    def test_observed_symbols_have_higher_background(self) -> None:
        """Symbols that actually appear in the MSA should have higher
        background probability than symbols that only get pseudocounts."""
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        observed = {FieldTypeSymbol.INT32.value, FieldTypeSymbol.LIST_HEAD.value,
                    FieldTypeSymbol.PTR.value, FieldTypeSymbol.CHAR_ARRAY.value}
        unobserved_vals = [v for v in model.background if v not in observed]
        for obs_sym in observed:
            for unobs_sym in unobserved_vals:
                assert model.background[obs_sym] > model.background[unobs_sym]


# ── Anchor states ────────────────────────────────────────────────────


class TestAnchorStates:
    def test_anchor_states_are_within_model_range(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        for idx in model.anchor_states:
            assert 1 <= idx <= model.length

    def test_anchor_states_sorted(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert list(model.anchor_states) == sorted(model.anchor_states)

    def test_ptr_heavy_msa_prefers_ptr_anchors(self) -> None:
        """When PTR/LIST_HEAD are the dominant type at most positions,
        anchor states should land on those positions."""
        msa = _ptr_heavy_msa()
        model = HMMTrainer().train(msa)
        # Columns 0-3 are PTR (match states 1-4), col 5 is LIST_HEAD (state 6)
        ptr_or_list_states = {1, 2, 3, 4, 6}
        for anchor in model.anchor_states:
            assert anchor in ptr_or_list_states, (
                f"Anchor state {anchor} is not a PTR/LIST_HEAD position"
            )

    def test_anchor_count_capped_at_five(self) -> None:
        msa = _ptr_heavy_msa()
        model = HMMTrainer().train(msa)
        assert len(model.anchor_states) <= 5


# ── Serialization round-trip ─────────────────────────────────────────


class TestSerializationRoundTrip:
    def test_to_json_returns_dict(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        data = model.to_json()
        assert isinstance(data, dict)
        assert data["struct_name"] == "task_struct"
        assert data["length"] == model.length

    def test_from_json_round_trip(self) -> None:
        msa = _small_task_struct_msa()
        original = HMMTrainer().train(msa)
        data = original.to_json()
        restored = ProfileHMMModel.from_json(data)

        assert restored.struct_name == original.struct_name
        assert restored.length == original.length
        assert restored.num_training_profiles == original.num_training_profiles
        assert restored.training_kernel_versions == original.training_kernel_versions
        assert restored.anchor_states == original.anchor_states
        assert restored.gumbel_lambda == original.gumbel_lambda
        assert restored.gumbel_mu == original.gumbel_mu
        assert restored.score_threshold == original.score_threshold
        assert restored.ga_threshold == original.ga_threshold
        assert restored.tc_threshold == original.tc_threshold
        assert restored.nc_threshold == original.nc_threshold

    def test_from_json_emissions_match(self) -> None:
        msa = _small_task_struct_msa()
        original = HMMTrainer().train(msa)
        restored = ProfileHMMModel.from_json(original.to_json())
        for j in range(original.length + 1):
            assert restored.emissions[j] == original.emissions[j]

    def test_from_json_transitions_match(self) -> None:
        msa = _small_task_struct_msa()
        original = HMMTrainer().train(msa)
        restored = ProfileHMMModel.from_json(original.to_json())
        for j in range(original.length + 1):
            assert restored.transitions[j] == original.transitions[j]

    def test_save_load_file_round_trip(self, tmp_path: Path) -> None:
        msa = _small_task_struct_msa()
        original = HMMTrainer().train(msa)
        file_path = tmp_path / "models" / "task_struct.json"

        original.save(file_path)
        assert file_path.exists()

        loaded = ProfileHMMModel.load(file_path)
        assert loaded.struct_name == original.struct_name
        assert loaded.length == original.length
        assert loaded.background == original.background
        assert loaded.anchor_states == original.anchor_states

    def test_saved_file_is_valid_json(self, tmp_path: Path) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        file_path = tmp_path / "model.json"
        model.save(file_path)

        raw = file_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        assert data["struct_name"] == "task_struct"
        assert isinstance(data["emissions"], list)

    def test_save_creates_parent_directories(self, tmp_path: Path) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        deep_path = tmp_path / "a" / "b" / "c" / "model.json"
        model.save(deep_path)
        assert deep_path.exists()


# ── MSA with gaps ────────────────────────────────────────────────────


class TestTrainingWithGaps:
    """Verify training handles MSA columns where some versions have gaps."""

    def test_gap_column_still_produces_valid_emissions(self) -> None:
        """A column where one version has a gap should still train."""
        versions = _VERSIONS
        columns = [
            _make_column("field_a", 0, {
                "5.15.0": FieldTypeSymbol.PTR,
                "6.1.0": FieldTypeSymbol.PTR,
                "6.6.0": None,  # gap
            }),
            _make_column("field_b", 1, {
                "5.15.0": FieldTypeSymbol.INT32,
                "6.1.0": FieldTypeSymbol.INT32,
                "6.6.0": FieldTypeSymbol.INT32,
            }),
        ]
        msa = _make_msa("gapped_struct", columns, versions)
        model = HMMTrainer().train(msa)

        assert model.length == 2
        # Position 1 (field_a): PTR should still dominate despite one gap
        best_sym = max(model.emissions[1], key=model.emissions[1].get)  # type: ignore[arg-type]
        assert best_sym == FieldTypeSymbol.PTR.value


# ── Gathering threshold fields ─────────────────────────────────────


class TestGatheringThresholds:
    """Verify GA/TC/NC threshold fields and effective_threshold logic."""

    def test_default_thresholds_are_zero(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.ga_threshold == 0.0
        assert model.tc_threshold == 0.0
        assert model.nc_threshold == 0.0

    def test_effective_threshold_falls_back_to_score_threshold(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        assert model.effective_threshold == model.score_threshold

    def test_effective_threshold_prefers_ga_when_set(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        import dataclasses
        updated = dataclasses.replace(model, ga_threshold=500.0)
        assert updated.effective_threshold == 500.0

    def test_ga_zero_uses_score_threshold(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        import dataclasses
        updated = dataclasses.replace(model, ga_threshold=0.0)
        assert updated.effective_threshold == model.score_threshold

    def test_serialization_includes_thresholds(self) -> None:
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        data = model.to_json()
        assert "ga_threshold" in data
        assert "tc_threshold" in data
        assert "nc_threshold" in data

    def test_backwards_compat_missing_thresholds(self) -> None:
        """Old model JSON files without GA/TC/NC should load with defaults."""
        msa = _small_task_struct_msa()
        model = HMMTrainer().train(msa)
        data = model.to_json()
        # Simulate old format by removing the new keys
        del data["ga_threshold"]
        del data["tc_threshold"]
        del data["nc_threshold"]
        restored = ProfileHMMModel.from_json(data)
        assert restored.ga_threshold == 0.0
        assert restored.tc_threshold == 0.0
        assert restored.nc_threshold == 0.0
        assert restored.effective_threshold == restored.score_threshold
