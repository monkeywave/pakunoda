"""Viterbi algorithm for Profile HMM decoding.

Finds the optimal alignment of a memory byte sequence (represented as
FieldTypeSymbol observations) to a trained Profile HMM struct model.
Uses Plan7-style local alignment so the match can begin and end at any
model position.

Input:  list[FieldTypeSymbol] query + ProfileHMMModel
Output: ViterbiResult with bit score, state path, and alignment bounds
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any

from pakunoda.research.hmm.alphabet import FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NEG_INF: float = float("-inf")


# ---------------------------------------------------------------------------
# State types
# ---------------------------------------------------------------------------

class StateType(Enum):
    """HMM state types in the Plan7 architecture."""

    MATCH = "M"
    INSERT = "I"
    DELETE = "D"
    BEGIN = "B"
    END = "E"


# ---------------------------------------------------------------------------
# Traceback step
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StateStep:
    """One step in a Viterbi traceback path."""

    state_type: StateType
    model_pos: int  # which model position (1..M)
    query_pos: int  # which query position (0..L-1), or -1 for silent states
    symbol: FieldTypeSymbol | None  # observed symbol (None for delete states)
    score: float  # cumulative log-odds score at this step


# ---------------------------------------------------------------------------
# Viterbi result
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ViterbiResult:
    """Result of Viterbi decoding."""

    bit_score: float  # total log-odds bit score
    null_score: float  # null model score
    raw_score: float  # raw Viterbi score (before null subtraction)
    state_path: tuple[StateStep, ...]
    query_start: int  # first query position used
    query_end: int  # last query position used
    model_start: int  # first model position matched
    model_end: int  # last model position matched
    matched_positions: int  # number of match states in path

    @property
    def match_fraction(self) -> float:
        """Fraction of model positions in match state."""
        total = self.model_end - self.model_start + 1
        return self.matched_positions / total if total > 0 else 0.0


# ---------------------------------------------------------------------------
# Backpointer origin
# ---------------------------------------------------------------------------

_ORIGIN_BEGIN = 0
_ORIGIN_MATCH = 1
_ORIGIN_INSERT = 2
_ORIGIN_DELETE = 3


# ---------------------------------------------------------------------------
# Main Viterbi function
# ---------------------------------------------------------------------------

def viterbi(query: list[FieldTypeSymbol], model: ProfileHMMModel) -> ViterbiResult:
    """Run Viterbi algorithm for local alignment of query to model.

    Implements the Plan7 architecture with local alignment (can start
    and end at any model position).

    Parameters
    ----------
    query : list[FieldTypeSymbol]
        Classified field type symbols from memory (L symbols).
    model : ProfileHMMModel
        Trained Profile HMM (M match states).

    Returns
    -------
    ViterbiResult
        Optimal alignment with bit score.

    Complexity
    ----------
    Time: O(L * M)
    Space: O(L * M) with full traceback.
    """
    num_states = model.length  # M
    query_len = len(query)  # L

    if query_len == 0 or num_states == 0:
        return _empty_result()

    # Allocate DP tables: (M+1) x (L+1), initialised to NEG_INF.
    v_m, v_i, v_d = _allocate_dp_tables(num_states, query_len)

    # Backpointer tables: same shape, stores origin constant.
    bp_m, bp_i, bp_d = _allocate_bp_tables(num_states, query_len)

    # Fill DP tables.
    _fill_dp_tables(
        query, model, num_states, query_len,
        v_m, v_i, v_d, bp_m, bp_i, bp_d,
    )

    # Find best termination point.
    best_score, best_j, best_i = _find_best_end(v_m, num_states, query_len)

    if best_score == NEG_INF:
        return _empty_result()

    # Traceback.
    path = _traceback(
        query, best_j, best_i,
        v_m, v_i, v_d, bp_m, bp_i, bp_d,
    )

    # Scores are already in log-odds space (emit - background in each cell),
    # so the raw Viterbi score IS the bit score.
    query_start, query_end = _alignment_bounds(path)
    null_score = compute_null_score(query, model, query_start, query_end + 1)

    model_start, model_end = _model_bounds(path)
    matched = sum(1 for s in path if s.state_type is StateType.MATCH)

    return ViterbiResult(
        bit_score=best_score,
        null_score=null_score,
        raw_score=best_score,
        state_path=tuple(path),
        query_start=query_start,
        query_end=query_end,
        model_start=model_start,
        model_end=model_end,
        matched_positions=matched,
    )


# ---------------------------------------------------------------------------
# DP table allocation
# ---------------------------------------------------------------------------

def _allocate_dp_tables(
    num_states: int, query_len: int,
) -> tuple[list[list[float]], list[list[float]], list[list[float]]]:
    """Allocate three (M+1) x (L+1) tables filled with NEG_INF."""
    def _table() -> list[list[float]]:
        return [[NEG_INF] * (query_len + 1) for _ in range(num_states + 1)]

    return _table(), _table(), _table()


def _allocate_bp_tables(
    num_states: int, query_len: int,
) -> tuple[list[list[int]], list[list[int]], list[list[int]]]:
    """Allocate three (M+1) x (L+1) backpointer tables."""
    def _table() -> list[list[int]]:
        return [[_ORIGIN_BEGIN] * (query_len + 1) for _ in range(num_states + 1)]

    return _table(), _table(), _table()


# ---------------------------------------------------------------------------
# DP fill
# ---------------------------------------------------------------------------

def _fill_dp_tables(
    query: list[FieldTypeSymbol],
    model: ProfileHMMModel,
    num_states: int,
    query_len: int,
    v_m: list[list[float]],
    v_i: list[list[float]],
    v_d: list[list[float]],
    bp_m: list[list[int]],
    bp_i: list[list[int]],
    bp_d: list[list[int]],
) -> None:
    """Fill the DP and backpointer tables in O(L * M)."""
    for i in range(1, query_len + 1):
        sym_val = query[i - 1].value

        for j in range(1, num_states + 1):
            _fill_match_cell(
                model, j, i, sym_val, v_m, v_i, v_d, bp_m,
            )
            _fill_insert_cell(
                model, j, i, sym_val, v_m, v_i, bp_i,
            )
            _fill_delete_cell(
                model, j, i, v_m, v_d, bp_d,
            )


def _fill_match_cell(
    model: ProfileHMMModel,
    j: int, i: int,
    sym_val: str,
    v_m: list[list[float]],
    v_i: list[list[float]],
    v_d: list[list[float]],
    bp_m: list[list[int]],
) -> None:
    """Compute V_M[j][i] and its backpointer.

    Uses log-odds emission: ``emit - background`` so that each
    informative match adds positive bits to the score.
    """
    # Log-odds emission: positive when model favours this symbol over null.
    emit_logodds = model.emissions[j][sym_val] - model.background[sym_val]

    # Candidates: M_{j-1}->M_j, I_{j-1}->M_j, D_{j-1}->M_j, Begin->M_j
    prev_j = j - 1
    transitions = model.transitions[prev_j]
    candidates = (
        (v_m[prev_j][i - 1] + transitions["MM"], _ORIGIN_MATCH),
        (v_i[prev_j][i - 1] + transitions["IM"], _ORIGIN_INSERT),
        (v_d[prev_j][i - 1] + transitions["DM"], _ORIGIN_DELETE),
        (0.0, _ORIGIN_BEGIN),  # local alignment start (free entry)
    )

    best_val, best_origin = max(candidates, key=lambda c: c[0])
    v_m[j][i] = emit_logodds + best_val
    bp_m[j][i] = best_origin


def _fill_insert_cell(
    model: ProfileHMMModel,
    j: int, i: int,
    sym_val: str,
    v_m: list[list[float]],
    v_i: list[list[float]],
    bp_i: list[list[int]],
) -> None:
    """Compute V_I[j][i] and its backpointer."""
    # Insert emissions are background-derived, so log-odds ≈ 0.
    emit_logodds = model.insert_emissions[j][sym_val] - model.background[sym_val]
    transitions = model.transitions[j]

    candidates = (
        (v_m[j][i - 1] + transitions["MI"], _ORIGIN_MATCH),
        (v_i[j][i - 1] + transitions["II"], _ORIGIN_INSERT),
    )

    best_val, best_origin = max(candidates, key=lambda c: c[0])
    v_i[j][i] = emit_logodds + best_val
    bp_i[j][i] = best_origin


def _fill_delete_cell(
    model: ProfileHMMModel,
    j: int, i: int,
    v_m: list[list[float]],
    v_d: list[list[float]],
    bp_d: list[list[int]],
) -> None:
    """Compute V_D[j][i] and its backpointer."""
    prev_j = j - 1
    transitions = model.transitions[prev_j]

    candidates = (
        (v_m[prev_j][i] + transitions["MD"], _ORIGIN_MATCH),
        (v_d[prev_j][i] + transitions["DD"], _ORIGIN_DELETE),
    )

    best_val, best_origin = max(candidates, key=lambda c: c[0])
    v_d[j][i] = best_val
    bp_d[j][i] = best_origin


# ---------------------------------------------------------------------------
# Termination
# ---------------------------------------------------------------------------

def _find_best_end(
    v_m: list[list[float]],
    num_states: int,
    query_len: int,
) -> tuple[float, int, int]:
    """Find the best-scoring match state across all (j, i)."""
    best_score = NEG_INF
    best_j = 0
    best_i = 0

    for j in range(1, num_states + 1):
        for i in range(1, query_len + 1):
            if v_m[j][i] > best_score:
                best_score = v_m[j][i]
                best_j = j
                best_i = i

    return best_score, best_j, best_i


# ---------------------------------------------------------------------------
# Traceback
# ---------------------------------------------------------------------------

def _traceback(
    query: list[FieldTypeSymbol],
    start_j: int,
    start_i: int,
    v_m: list[list[float]],
    v_i: list[list[float]],
    v_d: list[list[float]],
    bp_m: list[list[int]],
    bp_i: list[list[int]],
    bp_d: list[list[int]],
) -> list[StateStep]:
    """Follow backpointers from (start_j, start_i) to reconstruct the path."""
    path: list[StateStep] = []
    j = start_j
    i = start_i
    current_state = _ORIGIN_MATCH  # we always end in a match state

    while j >= 1 and i >= 0:
        if current_state == _ORIGIN_MATCH:
            if i < 1:
                break
            step = StateStep(
                state_type=StateType.MATCH,
                model_pos=j,
                query_pos=i - 1,
                symbol=query[i - 1],
                score=v_m[j][i],
            )
            path.append(step)
            origin = bp_m[j][i]
            if origin == _ORIGIN_BEGIN:
                break
            j -= 1
            i -= 1
            current_state = origin

        elif current_state == _ORIGIN_INSERT:
            if i < 1:
                break
            step = StateStep(
                state_type=StateType.INSERT,
                model_pos=j,
                query_pos=i - 1,
                symbol=query[i - 1],
                score=v_i[j][i],
            )
            path.append(step)
            origin = bp_i[j][i]
            # Insert doesn't advance model position, only query.
            i -= 1
            current_state = origin

        elif current_state == _ORIGIN_DELETE:
            step = StateStep(
                state_type=StateType.DELETE,
                model_pos=j,
                query_pos=-1,
                symbol=None,
                score=v_d[j][i],
            )
            path.append(step)
            origin = bp_d[j][i]
            # Delete doesn't consume a query symbol.
            j -= 1
            current_state = origin

        else:
            break

    path.reverse()
    return path


# ---------------------------------------------------------------------------
# Alignment bound helpers
# ---------------------------------------------------------------------------

def _alignment_bounds(path: list[StateStep]) -> tuple[int, int]:
    """Return (first_query_pos, last_query_pos) from the state path."""
    query_positions = [s.query_pos for s in path if s.query_pos >= 0]
    if not query_positions:
        return 0, 0
    return min(query_positions), max(query_positions)


def _model_bounds(path: list[StateStep]) -> tuple[int, int]:
    """Return (first_model_pos, last_model_pos) from the state path."""
    model_positions = [s.model_pos for s in path]
    if not model_positions:
        return 0, 0
    return min(model_positions), max(model_positions)


# ---------------------------------------------------------------------------
# Empty result
# ---------------------------------------------------------------------------

def _empty_result() -> ViterbiResult:
    """Return a zero-score empty result for degenerate inputs."""
    return ViterbiResult(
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


# ---------------------------------------------------------------------------
# Null model score
# ---------------------------------------------------------------------------

def compute_null_score(
    query: list[FieldTypeSymbol],
    model: ProfileHMMModel,
    start: int = 0,
    end: int | None = None,
) -> float:
    """Compute null model score for a query subsequence.

    The null model assigns each symbol a background probability.
    Score is the sum of log2(background[symbol]) over the subsequence.

    Parameters
    ----------
    query : list[FieldTypeSymbol]
        Full query sequence.
    model : ProfileHMMModel
        Model containing background probabilities.
    start : int
        Start index (inclusive).
    end : int | None
        End index (exclusive). Defaults to len(query).

    Returns
    -------
    float
        Log2-space null model score.
    """
    if end is None:
        end = len(query)
    return sum(model.background[q.value] for q in query[start:end])


# ---------------------------------------------------------------------------
# E-value computation
# ---------------------------------------------------------------------------

def compute_evalue(
    bit_score: float,
    model: ProfileHMMModel,
    database_size: int,
) -> float:
    """Compute E-value from bit score using calibrated Gumbel parameters.

    E-value = database_size * P(S >= bit_score)
    P(S >= x) = 1 - exp(-exp(-lambda * (x - mu)))

    If model is not calibrated (lambda=0), return infinity.

    Parameters
    ----------
    bit_score : float
        Log-odds bit score from Viterbi alignment.
    model : ProfileHMMModel
        Model with calibrated gumbel_lambda and gumbel_mu.
    database_size : int
        Number of candidate positions in the search database.

    Returns
    -------
    float
        Expected number of false positives at this score or better.
    """
    lam = model.gumbel_lambda
    mu = model.gumbel_mu

    if lam == 0.0:
        return float("inf")

    # P(S >= x) = 1 - exp(-exp(-lambda * (x - mu)))
    exponent = -lam * (bit_score - mu)

    # Guard against overflow in the inner exp.
    if exponent > 700:
        # exp(exponent) would overflow; P ~= 1.0
        return float(database_size)
    if exponent < -700:
        # exp(exponent) ~= 0; P ~= 0.0
        return 0.0

    survival_prob = 1.0 - math.exp(-math.exp(exponent))
    return database_size * survival_prob


# ---------------------------------------------------------------------------
# E-value to confidence mapping
# ---------------------------------------------------------------------------

def evalue_to_confidence(evalue: float) -> float:
    """Map E-value to pakunoda's 0.0-1.0 confidence scale.

    Thresholds (conservative, inspired by HMMER practice):

    - E > 100   -> 0.0  (no evidence)
    - E > 10    -> 0.1  (marginal hint)
    - E > 1     -> 0.3  (weak evidence)
    - E > 0.01  -> 0.5  (moderate evidence)
    - E > 1e-5  -> 0.7  (good evidence)
    - E > 1e-10 -> 0.85 (strong evidence)
    - E <= 1e-10 -> 0.95 (very strong evidence)

    Parameters
    ----------
    evalue : float
        E-value from compute_evalue().

    Returns
    -------
    float
        Confidence in [0.0, 0.95].
    """
    if evalue > 100:
        return 0.0
    if evalue > 10:
        return 0.1
    if evalue > 1:
        return 0.3
    if evalue > 0.01:
        return 0.5
    if evalue > 1e-5:
        return 0.7
    if evalue > 1e-10:
        return 0.85
    return 0.95
