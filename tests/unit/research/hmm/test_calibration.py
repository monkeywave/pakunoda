"""Tests for pakunoda.research.hmm.calibration."""

from __future__ import annotations

import dataclasses
import math
import random

import pytest

from pakunoda.research.hmm.alphabet import ALPHABET_SIZE, FieldTypeSymbol
from pakunoda.research.hmm.calibration import (
    GumbelParameters,
    _fit_gumbel,
    calibrate_from_memory,
    calibrate_model,
    compute_gathering_thresholds,
)
from pakunoda.research.hmm.model import ProfileHMMModel, _log2_safe

# ── Helpers ───────────────────────────────────────────────────────────

_ALL_SYMBOL_VALUES: tuple[str, ...] = tuple(s.value for s in FieldTypeSymbol)


def _uniform_background() -> dict[str, float]:
    """Uniform background distribution in log2 space."""
    log_p = _log2_safe(1.0 / ALPHABET_SIZE)
    return {sym: log_p for sym in _ALL_SYMBOL_VALUES}


def _dummy_emissions(length: int) -> tuple[dict[str, float], ...]:
    """Simple emissions: match state *j* strongly emits PTR."""
    neg_inf = float("-inf")
    dummy: dict[str, float] = {sym: neg_inf for sym in _ALL_SYMBOL_VALUES}
    states: list[dict[str, float]] = [dummy]
    for _ in range(length):
        em = {sym: _log2_safe(0.01 / (ALPHABET_SIZE - 1)) for sym in _ALL_SYMBOL_VALUES}
        em[FieldTypeSymbol.PTR.value] = _log2_safe(0.99)
        states.append(em)
    return tuple(states)


def _dummy_transitions(length: int) -> tuple[dict[str, float], ...]:
    """Transitions heavily favoring match-to-match."""
    result: list[dict[str, float]] = []
    for _ in range(length + 1):
        result.append({
            "MM": _log2_safe(0.95),
            "MI": _log2_safe(0.03),
            "MD": _log2_safe(0.02),
            "IM": _log2_safe(0.90),
            "II": _log2_safe(0.10),
            "DM": _log2_safe(0.90),
            "DD": _log2_safe(0.10),
        })
    return tuple(result)


def _make_model(length: int = 4) -> ProfileHMMModel:
    """Create a small uncalibrated ProfileHMMModel for testing."""
    bg = _uniform_background()
    return ProfileHMMModel(
        struct_name="test_struct",
        length=length,
        emissions=_dummy_emissions(length),
        insert_emissions=tuple(dict(bg) for _ in range(length + 1)),
        transitions=_dummy_transitions(length),
        background=bg,
        gumbel_lambda=0.0,
        gumbel_mu=0.0,
        anchor_states=(1,),
        score_threshold=0.1 * length,
        num_training_profiles=5,
        training_kernel_versions=("6.1.0",),
    )


# ── GumbelParameters ─────────────────────────────────────────────────


class TestGumbelParameters:
    def test_frozen_immutability(self) -> None:
        params = GumbelParameters(lambda_=1.5, mu=3.0)
        with pytest.raises(dataclasses.FrozenInstanceError):
            params.lambda_ = 2.0  # type: ignore[misc]
        with pytest.raises(dataclasses.FrozenInstanceError):
            params.mu = 4.0  # type: ignore[misc]

    def test_construction_and_access(self) -> None:
        params = GumbelParameters(lambda_=0.5, mu=-2.0)
        assert params.lambda_ == 0.5
        assert params.mu == -2.0


# ── _fit_gumbel ──────────────────────────────────────────────────────


class TestFitGumbel:
    def test_known_scores_produce_finite_parameters(self) -> None:
        scores = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        params = _fit_gumbel(scores)
        assert math.isfinite(params.lambda_)
        assert math.isfinite(params.mu)
        assert params.lambda_ > 0.0

    def test_known_scores_moments(self) -> None:
        """Verify method of moments: mu < mean (shifted left by Euler-Mascheroni)."""
        scores = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        params = _fit_gumbel(scores)
        mean = sum(scores) / len(scores)
        assert params.mu < mean

    def test_zero_variance_scores(self) -> None:
        """All identical scores yield lambda=1.0 and mu=mean."""
        scores = [5.0, 5.0, 5.0, 5.0]
        params = _fit_gumbel(scores)
        assert params.lambda_ == 1.0
        assert params.mu == 5.0


# ── calibrate_model ──────────────────────────────────────────────────


class TestCalibrateModel:
    def test_returns_nonzero_gumbel_params(self) -> None:
        model = _make_model(length=3)
        calibrated = calibrate_model(model, num_samples=10, seed=123)
        assert calibrated.gumbel_lambda != 0.0
        assert calibrated.gumbel_mu != 0.0

    def test_original_model_unchanged(self) -> None:
        model = _make_model(length=3)
        calibrate_model(model, num_samples=10, seed=42)
        assert model.gumbel_lambda == 0.0
        assert model.gumbel_mu == 0.0

    def test_score_threshold_positive(self) -> None:
        model = _make_model(length=4)
        calibrated = calibrate_model(model, num_samples=10, seed=42)
        assert calibrated.score_threshold > 0.0

    def test_seed_reproducibility(self) -> None:
        model = _make_model(length=3)
        a = calibrate_model(model, num_samples=10, seed=99)
        b = calibrate_model(model, num_samples=10, seed=99)
        assert a.gumbel_lambda == b.gumbel_lambda
        assert a.gumbel_mu == b.gumbel_mu

    def test_different_seeds_differ(self) -> None:
        model = _make_model(length=3)
        a = calibrate_model(model, num_samples=15, seed=1)
        b = calibrate_model(model, num_samples=15, seed=2)
        assert a.gumbel_lambda != b.gumbel_lambda or a.gumbel_mu != b.gumbel_mu

    def test_preserves_other_model_fields(self) -> None:
        model = _make_model(length=3)
        calibrated = calibrate_model(model, num_samples=10, seed=42)
        assert calibrated.struct_name == model.struct_name
        assert calibrated.length == model.length
        assert calibrated.emissions == model.emissions
        assert calibrated.anchor_states == model.anchor_states


# ── calibrate_from_memory ───────────────────────────────────────────


def _make_fake_memory(size: int = 8192, seed: int = 42) -> bytes:
    """Generate fake memory data with some pointer-like patterns."""
    import struct as _struct

    rng = random.Random(seed)
    slots: list[bytes] = []
    va_lo = 0xFFFF_8000_0000_0000
    va_hi = 0xFFFF_FFFF_FFFF_FFFF

    for _ in range(size // 8):
        r = rng.random()
        if r < 0.2:
            # Zero (padding)
            slots.append(_struct.pack("<Q", 0))
        elif r < 0.4:
            # Pointer-like value
            ptr = rng.randint(va_lo, va_hi)
            slots.append(_struct.pack("<Q", ptr))
        elif r < 0.6:
            # Small int
            slots.append(_struct.pack("<Q", rng.randint(0, 255)))
        else:
            # Random large value
            slots.append(_struct.pack("<Q", rng.randint(0, 2**64 - 1)))

    return b"".join(slots[:size // 8])


class TestCalibrateFromMemory:
    def test_returns_nonzero_gumbel_params(self) -> None:
        model = _make_model(length=3)
        mem = _make_fake_memory(4096)
        calibrated = calibrate_from_memory(
            model,
            mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=10,
            seed=42,
        )
        assert calibrated.gumbel_lambda != 0.0
        assert calibrated.gumbel_mu != 0.0

    def test_original_model_unchanged(self) -> None:
        model = _make_model(length=3)
        mem = _make_fake_memory(4096)
        calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=10,
        )
        assert model.gumbel_lambda == 0.0

    def test_too_small_memory_returns_unchanged(self) -> None:
        model = _make_model(length=3)
        mem = b"\x00" * 8  # way too small
        result = calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
        )
        assert result.gumbel_lambda == 0.0

    def test_seed_reproducibility(self) -> None:
        model = _make_model(length=3)
        mem = _make_fake_memory(4096)
        a = calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=15, seed=99,
        )
        b = calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=15, seed=99,
        )
        assert a.gumbel_lambda == b.gumbel_lambda
        assert a.gumbel_mu == b.gumbel_mu

    def test_preserves_other_fields(self) -> None:
        model = _make_model(length=3)
        mem = _make_fake_memory(4096)
        calibrated = calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=10,
        )
        assert calibrated.struct_name == model.struct_name
        assert calibrated.length == model.length
        assert calibrated.score_threshold == model.score_threshold

    def test_different_from_synthetic_calibration(self) -> None:
        """Empirical calibration should differ from synthetic."""
        model = _make_model(length=3)
        mem = _make_fake_memory(4096)
        synthetic = calibrate_model(model, num_samples=20, seed=42)
        empirical = calibrate_from_memory(
            model, mem,
            va_lo=0xFFFF_8000_0000_0000,
            va_hi=0xFFFF_FFFF_FFFF_FFFF,
            num_samples=20, seed=42,
        )
        # They should produce different Gumbel parameters because
        # real memory has different symbol composition than i.i.d. random.
        assert (
            synthetic.gumbel_lambda != empirical.gumbel_lambda
            or synthetic.gumbel_mu != empirical.gumbel_mu
        )


# ── compute_gathering_thresholds ────────────────────────────────────


class TestComputeGatheringThresholds:
    def test_clean_separation(self) -> None:
        """When TPs and FPs don't overlap, GA is midway."""
        model = _make_model(length=3)
        result = compute_gathering_thresholds(
            model,
            tp_scores=[100.0, 200.0, 300.0],
            fp_scores=[10.0, 20.0, 30.0],
        )
        assert result.tc_threshold == 100.0  # min TP
        assert result.nc_threshold == 30.0   # max FP
        assert result.ga_threshold == (100.0 + 30.0) / 2.0

    def test_overlapping_scores_uses_percentile(self) -> None:
        """When TP/FP overlap, GA uses 5th percentile of TPs."""
        model = _make_model(length=3)
        tp_scores = list(range(50, 150))  # 50..149
        fp_scores = list(range(0, 100))   # 0..99, overlaps TPs
        result = compute_gathering_thresholds(model, tp_scores, fp_scores)
        assert result.tc_threshold == 50.0   # min TP
        assert result.nc_threshold == 99.0   # max FP
        # TC (50) <= NC (99), so uses 5th percentile fallback
        assert result.ga_threshold >= 50.0

    def test_empty_fp_scores(self) -> None:
        """With no false positives, NC=0 and GA is midway to TC."""
        model = _make_model(length=3)
        result = compute_gathering_thresholds(
            model,
            tp_scores=[500.0, 600.0],
            fp_scores=[],
        )
        assert result.nc_threshold == 0.0
        assert result.tc_threshold == 500.0
        assert result.ga_threshold == 250.0  # (500 + 0) / 2

    def test_empty_tp_scores_raises(self) -> None:
        model = _make_model(length=3)
        with pytest.raises(ValueError, match="true positive"):
            compute_gathering_thresholds(model, tp_scores=[], fp_scores=[10.0])

    def test_preserves_other_fields(self) -> None:
        model = _make_model(length=3)
        result = compute_gathering_thresholds(
            model,
            tp_scores=[100.0],
            fp_scores=[10.0],
        )
        assert result.struct_name == model.struct_name
        assert result.length == model.length
        assert result.gumbel_lambda == model.gumbel_lambda

    def test_original_unchanged(self) -> None:
        model = _make_model(length=3)
        compute_gathering_thresholds(
            model,
            tp_scores=[100.0],
            fp_scores=[10.0],
        )
        assert model.ga_threshold == 0.0

    def test_effective_threshold_uses_ga(self) -> None:
        model = _make_model(length=3)
        result = compute_gathering_thresholds(
            model,
            tp_scores=[100.0, 200.0],
            fp_scores=[10.0, 20.0],
        )
        assert result.effective_threshold == result.ga_threshold
        assert result.effective_threshold > 0.0

    def test_single_tp_score(self) -> None:
        model = _make_model(length=3)
        result = compute_gathering_thresholds(
            model,
            tp_scores=[150.0],
            fp_scores=[10.0, 20.0],
        )
        assert result.tc_threshold == 150.0
        assert result.nc_threshold == 20.0
        assert result.ga_threshold == (150.0 + 20.0) / 2.0


# ── D4: calibrate_bounded_null ──────────────────────────────────────


class TestCalibrateBoundedNull:
    """Tests for offset-bounded null calibration (D4 Viterbi)."""

    def test_returns_gumbel_parameters(self) -> None:
        from pakunoda.research.hmm.calibration import calibrate_bounded_null

        model = _make_model(length=4)
        memory = bytes(random.Random(99).getrandbits(8) for _ in range(4096))
        params = calibrate_bounded_null(
            model, memory, va_lo=0xFFFF800000000000,
            va_hi=0xFFFFFFFFFFFFFFFF, num_samples=20, seed=42,
        )
        assert isinstance(params, GumbelParameters)
        assert math.isfinite(params.lambda_)
        assert math.isfinite(params.mu)

    def test_exclude_ranges_respected(self) -> None:
        from pakunoda.research.hmm.calibration import calibrate_bounded_null

        model = _make_model(length=4)
        mem_size = 1024
        memory = bytes(random.Random(77).getrandbits(8) for _ in range(mem_size))
        params = calibrate_bounded_null(
            model, memory, va_lo=0xFFFF800000000000,
            va_hi=0xFFFFFFFFFFFFFFFF, num_samples=10, seed=42,
            exclude_ranges=[(0, mem_size)],
        )
        assert params.lambda_ == 1.0 and params.mu == 0.0

    def test_small_memory_returns_default(self) -> None:
        from pakunoda.research.hmm.calibration import calibrate_bounded_null

        model = _make_model(length=100)
        memory = b"\x00" * 16
        params = calibrate_bounded_null(
            model, memory, va_lo=0xFFFF800000000000,
            va_hi=0xFFFFFFFFFFFFFFFF, num_samples=10, seed=42,
        )
        assert params.lambda_ == 1.0
        assert params.mu == 0.0


class TestScoreBoundedWindow:
    """Tests for offset-bounded window scoring (D4 Viterbi)."""

    def test_returns_three_values(self) -> None:
        from pakunoda.research.hmm.calibration import (
            calibrate_bounded_null,
            score_bounded_window,
        )

        model = calibrate_model(_make_model(length=4), num_samples=30)
        query = [FieldTypeSymbol.PTR] * 4
        null_params = GumbelParameters(lambda_=0.5, mu=2.0)
        bit_score, evalue, confidence = score_bounded_window(
            query, model, null_params,
        )
        assert isinstance(bit_score, float)
        assert isinstance(evalue, float)
        assert isinstance(confidence, float)
        assert 0.0 <= confidence <= 1.0

    def test_strong_match_has_low_evalue(self) -> None:
        from pakunoda.research.hmm.calibration import score_bounded_window

        model = calibrate_model(_make_model(length=4), num_samples=30)
        query = [FieldTypeSymbol.PTR] * 4
        null_params = GumbelParameters(lambda_=0.5, mu=-5.0)
        bit_score, evalue, confidence = score_bounded_window(
            query, model, null_params,
        )
        assert bit_score > 0
        assert evalue < 1.0
