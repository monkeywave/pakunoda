"""Comprehensive tests for pakunoda.research.hmm.viterbi."""

from __future__ import annotations

import math

import pytest

from pakunoda.research.hmm.alphabet import FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.viterbi import (
    NEG_INF,
    StateStep,
    StateType,
    ViterbiResult,
    compute_evalue,
    compute_null_score,
    evalue_to_confidence,
    viterbi,
)

# ── Helpers ───────────────────────────────────────────────────────────

_ALL_SYMBOL_VALUES: tuple[str, ...] = tuple(s.value for s in FieldTypeSymbol)


def _uniform_background() -> dict[str, float]:
    """Uniform background in log2 space: log2(1/N) for each symbol."""
    n = len(_ALL_SYMBOL_VALUES)
    log_prob = math.log2(1.0 / n)
    return {sym: log_prob for sym in _ALL_SYMBOL_VALUES}


def _strong_emission(dominant: str, bg: dict[str, float]) -> dict[str, float]:
    """Emission dict that strongly favours *dominant* symbol.

    The dominant symbol gets log2(0.9), all others share log2(0.1/(N-1)).
    """
    n = len(_ALL_SYMBOL_VALUES)
    weak = math.log2(0.1 / (n - 1))
    result = {sym: weak for sym in _ALL_SYMBOL_VALUES}
    result[dominant] = math.log2(0.9)
    return result


def _default_transitions() -> dict[str, float]:
    """High M->M probability transitions (log2 space)."""
    return {
        "MM": math.log2(0.9),
        "MI": math.log2(0.05),
        "MD": math.log2(0.05),
        "IM": math.log2(0.9),
        "II": math.log2(0.1),
        "DM": math.log2(0.9),
        "DD": math.log2(0.1),
    }


def _build_tiny_model(
    match_symbols: list[str],
    *,
    gumbel_lambda: float = 0.0,
    gumbel_mu: float = 0.0,
) -> ProfileHMMModel:
    """Build a tiny ProfileHMMModel (M = len(match_symbols)).

    Each match state strongly emits the corresponding symbol from
    *match_symbols* (symbol .value strings like "P", "4", "L").
    """
    m = len(match_symbols)
    bg = _uniform_background()

    # Index 0 is dummy (NEG_INF for all symbols).
    dummy_emission: dict[str, float] = {sym: NEG_INF for sym in _ALL_SYMBOL_VALUES}
    emissions = [dummy_emission] + [_strong_emission(s, bg) for s in match_symbols]
    insert_emissions = [dict(bg) for _ in range(m + 1)]
    transitions = [_default_transitions() for _ in range(m + 1)]

    return ProfileHMMModel(
        struct_name="test_struct",
        length=m,
        emissions=tuple(emissions),
        insert_emissions=tuple(insert_emissions),
        transitions=tuple(transitions),
        background=bg,
        gumbel_lambda=gumbel_lambda,
        gumbel_mu=gumbel_mu,
        anchor_states=(1,),
        score_threshold=0.1 * m,
        num_training_profiles=1,
        training_kernel_versions=("6.1.0",),
    )


# Map symbol value back to FieldTypeSymbol for convenience.
_VALUE_TO_SYMBOL: dict[str, FieldTypeSymbol] = {s.value: s for s in FieldTypeSymbol}


def _query_from_values(values: list[str]) -> list[FieldTypeSymbol]:
    """Convert a list of symbol value strings to FieldTypeSymbol list."""
    return [_VALUE_TO_SYMBOL[v] for v in values]


# ── ViterbiResult dataclass ──────────────────────────────────────────


class TestViterbiResult:
    """Tests for the ViterbiResult dataclass."""

    def test_match_fraction_full_match(self) -> None:
        result = ViterbiResult(
            bit_score=10.0,
            null_score=-5.0,
            raw_score=10.0,
            state_path=(),
            query_start=0,
            query_end=2,
            model_start=1,
            model_end=3,
            matched_positions=3,
        )
        assert result.match_fraction == pytest.approx(1.0)

    def test_match_fraction_partial_match(self) -> None:
        result = ViterbiResult(
            bit_score=5.0,
            null_score=-3.0,
            raw_score=5.0,
            state_path=(),
            query_start=0,
            query_end=3,
            model_start=1,
            model_end=4,
            matched_positions=2,
        )
        assert result.match_fraction == pytest.approx(0.5)

    def test_match_fraction_zero_range(self) -> None:
        result = ViterbiResult(
            bit_score=0.0,
            null_score=0.0,
            raw_score=0.0,
            state_path=(),
            query_start=0,
            query_end=0,
            model_start=0,
            model_end=0,
            matched_positions=0,
        )
        # model_end - model_start + 1 = 1, matched = 0 -> 0.0
        assert result.match_fraction == pytest.approx(0.0)


# ── StateStep and StateType ──────────────────────────────────────────


class TestStateStepAndStateType:
    def test_state_type_values(self) -> None:
        assert StateType.MATCH.value == "M"
        assert StateType.INSERT.value == "I"
        assert StateType.DELETE.value == "D"
        assert StateType.BEGIN.value == "B"
        assert StateType.END.value == "E"

    def test_state_step_frozen(self) -> None:
        step = StateStep(
            state_type=StateType.MATCH,
            model_pos=1,
            query_pos=0,
            symbol=FieldTypeSymbol.PTR,
            score=2.5,
        )
        with pytest.raises(AttributeError):
            step.score = 0.0  # type: ignore[misc]

    def test_state_step_delete_has_no_symbol(self) -> None:
        step = StateStep(
            state_type=StateType.DELETE,
            model_pos=2,
            query_pos=-1,
            symbol=None,
            score=0.0,
        )
        assert step.symbol is None
        assert step.query_pos == -1


# ── viterbi() ────────────────────────────────────────────────────────


class TestViterbi:
    """Tests for the main viterbi() function."""

    def test_perfect_match_positive_bit_score(self) -> None:
        """A perfect-match query (M=3) should produce a positive bit score."""
        symbols = ["P", "4", "L"]  # PTR, INT32, LIST_HEAD
        model = _build_tiny_model(symbols)
        query = _query_from_values(symbols)

        result = viterbi(query, model)

        assert result.bit_score > 0.0

    def test_wrong_query_scores_lower_than_correct(self) -> None:
        """An all-wrong query should score lower than the correct query."""
        correct_symbols = ["P", "4", "L"]
        model = _build_tiny_model(correct_symbols)

        correct_query = _query_from_values(correct_symbols)
        correct_result = viterbi(correct_query, model)

        # Use symbols that differ at every position.
        wrong_symbols = ["?", "?", "?"]  # UNKNOWN at every position
        wrong_query = _query_from_values(wrong_symbols)
        wrong_result = viterbi(wrong_query, model)

        assert correct_result.bit_score > wrong_result.bit_score

    def test_result_has_correct_fields(self) -> None:
        """ViterbiResult from viterbi() has all expected fields populated."""
        symbols = ["P", "L", "4"]
        model = _build_tiny_model(symbols)
        query = _query_from_values(symbols)

        result = viterbi(query, model)

        assert isinstance(result.bit_score, float)
        assert isinstance(result.null_score, float)
        assert isinstance(result.raw_score, float)
        assert isinstance(result.state_path, tuple)
        assert len(result.state_path) > 0
        assert isinstance(result.query_start, int)
        assert isinstance(result.query_end, int)
        assert isinstance(result.model_start, int)
        assert isinstance(result.model_end, int)
        assert isinstance(result.matched_positions, int)
        assert result.matched_positions > 0

    def test_state_path_contains_match_states(self) -> None:
        """State path for a perfect match should contain MATCH states."""
        symbols = ["P", "4", "L"]
        model = _build_tiny_model(symbols)
        query = _query_from_values(symbols)

        result = viterbi(query, model)

        match_steps = [s for s in result.state_path if s.state_type is StateType.MATCH]
        assert len(match_steps) >= 1

    def test_empty_query_returns_zero_score(self) -> None:
        """An empty query should return a zero-score empty result."""
        model = _build_tiny_model(["P", "4", "L"])
        result = viterbi([], model)

        assert result.bit_score == 0.0
        assert result.matched_positions == 0
        assert result.state_path == ()

    def test_empty_model_returns_zero_score(self) -> None:
        """A model with length=0 should return a zero-score empty result."""
        model = ProfileHMMModel(
            struct_name="empty",
            length=0,
            emissions=({sym: NEG_INF for sym in _ALL_SYMBOL_VALUES},),
            insert_emissions=(_uniform_background(),),
            transitions=(_default_transitions(),),
            background=_uniform_background(),
            gumbel_lambda=0.0,
            gumbel_mu=0.0,
            anchor_states=(),
            score_threshold=0.0,
            num_training_profiles=0,
            training_kernel_versions=(),
        )
        query = [FieldTypeSymbol.PTR]
        result = viterbi(query, model)

        assert result.bit_score == 0.0
        assert result.matched_positions == 0

    def test_perfect_match_high_match_fraction(self) -> None:
        """A perfect-match query should produce a high match fraction."""
        symbols = ["P", "4", "L"]
        model = _build_tiny_model(symbols)
        query = _query_from_values(symbols)

        result = viterbi(query, model)

        assert result.match_fraction >= 0.5

    def test_garbage_query_lower_match_fraction(self) -> None:
        """A garbage query should produce a lower match fraction than a perfect one."""
        symbols = ["P", "4", "L"]
        model = _build_tiny_model(symbols)

        perfect_result = viterbi(_query_from_values(symbols), model)

        # Use a long garbage query to dilute match fraction.
        garbage = _query_from_values(["?", "_", "?", "_", "?"])
        garbage_result = viterbi(garbage, model)

        assert perfect_result.match_fraction >= garbage_result.match_fraction

    def test_longer_query_still_aligns(self) -> None:
        """A query longer than the model should still find a local alignment."""
        symbols = ["P", "4", "L"]
        model = _build_tiny_model(symbols)

        # Pad the correct symbols with noise on both sides.
        query_values = ["?", "_", "P", "4", "L", "_", "?"]
        query = _query_from_values(query_values)

        result = viterbi(query, model)

        assert result.bit_score > 0.0
        assert result.matched_positions >= 1


# ── compute_evalue() ─────────────────────────────────────────────────


class TestComputeEvalue:
    """Tests for E-value computation with Gumbel parameters."""

    def test_uncalibrated_model_returns_inf(self) -> None:
        """A model with lambda=0 should return infinite E-value."""
        model = _build_tiny_model(["P"], gumbel_lambda=0.0, gumbel_mu=0.0)
        result = compute_evalue(10.0, model, database_size=1000)
        assert result == float("inf")

    def test_known_gumbel_params(self) -> None:
        """Verify E-value formula with known Gumbel parameters."""
        lam = 0.7
        mu = 5.0
        model = _build_tiny_model(["P"], gumbel_lambda=lam, gumbel_mu=mu)
        bit_score = 20.0
        db_size = 10_000

        result = compute_evalue(bit_score, model, database_size=db_size)

        # Manual computation: P(S >= x) = 1 - exp(-exp(-lam*(x - mu)))
        exponent = -lam * (bit_score - mu)
        expected_survival = 1.0 - math.exp(-math.exp(exponent))
        expected_evalue = db_size * expected_survival

        assert result == pytest.approx(expected_evalue, rel=1e-9)

    def test_high_score_gives_low_evalue(self) -> None:
        """A very high bit score should give an E-value near zero."""
        model = _build_tiny_model(["P"], gumbel_lambda=0.7, gumbel_mu=5.0)
        result = compute_evalue(100.0, model, database_size=1000)
        assert result < 1e-10

    def test_low_score_gives_high_evalue(self) -> None:
        """A score at mu should give a substantial E-value."""
        model = _build_tiny_model(["P"], gumbel_lambda=0.7, gumbel_mu=5.0)
        result = compute_evalue(5.0, model, database_size=10_000)
        assert result > 1.0

    def test_overflow_guard_large_exponent(self) -> None:
        """Very low score (large positive exponent) should not raise overflow."""
        model = _build_tiny_model(["P"], gumbel_lambda=0.7, gumbel_mu=5.0)
        result = compute_evalue(-2000.0, model, database_size=1000)
        assert result == pytest.approx(1000.0)  # P ~= 1.0 => E = db_size

    def test_overflow_guard_small_exponent(self) -> None:
        """Very high score (large negative exponent) should return ~0."""
        model = _build_tiny_model(["P"], gumbel_lambda=0.7, gumbel_mu=5.0)
        result = compute_evalue(2000.0, model, database_size=1000)
        assert result == pytest.approx(0.0, abs=1e-15)


# ── evalue_to_confidence() ───────────────────────────────────────────


class TestEvalueToConfidence:
    """Tests for E-value to confidence threshold mapping."""

    def test_zero_evalue_gives_very_strong(self) -> None:
        assert evalue_to_confidence(0.0) >= 0.95

    def test_tiny_evalue_gives_strong(self) -> None:
        assert evalue_to_confidence(1e-12) >= 0.95

    def test_small_evalue_gives_good_evidence(self) -> None:
        # E = 1e-3 falls in (1e-5, 0.01] => 0.7 (good evidence)
        assert evalue_to_confidence(1e-3) == pytest.approx(0.7)

    def test_moderate_evalue_gives_moderate_evidence(self) -> None:
        # E = 0.5 falls in (0.01, 1] => 0.5 (moderate evidence)
        assert evalue_to_confidence(0.5) == pytest.approx(0.5)

    def test_large_evalue_10_gives_marginal(self) -> None:
        # E = 10 falls in (1, 10] but threshold is > 10 => 0.1? No.
        # evalue > 10 => 0.1; but 10 is NOT > 10, so 10 falls into > 1 => 0.3
        assert evalue_to_confidence(10.0) == pytest.approx(0.3)

    def test_large_evalue_above_10_gives_marginal(self) -> None:
        # E = 50 falls in (10, 100] => 0.1
        assert evalue_to_confidence(50.0) == pytest.approx(0.1)

    def test_very_large_evalue_no_evidence(self) -> None:
        assert evalue_to_confidence(200.0) == pytest.approx(0.0)

    def test_confidence_monotonically_decreases(self) -> None:
        """Confidence should decrease (or stay same) as E-value increases."""
        evalues = [0.0, 1e-12, 1e-8, 1e-3, 0.05, 2.0, 50.0, 500.0]
        confidences = [evalue_to_confidence(e) for e in evalues]
        for i in range(len(confidences) - 1):
            assert confidences[i] >= confidences[i + 1]


# ── compute_null_score() ─────────────────────────────────────────────


class TestComputeNullScore:
    def test_null_score_sums_background(self) -> None:
        """Null score should be the sum of background log-probs."""
        model = _build_tiny_model(["P", "4"])
        query = _query_from_values(["P", "4"])
        score = compute_null_score(query, model)

        expected = model.background["P"] + model.background["4"]
        assert score == pytest.approx(expected)

    def test_null_score_subsequence(self) -> None:
        """Null score with start/end should only sum the subsequence."""
        model = _build_tiny_model(["P", "4", "L"])
        query = _query_from_values(["P", "4", "L"])
        score = compute_null_score(query, model, start=1, end=2)

        expected = model.background["4"]
        assert score == pytest.approx(expected)
