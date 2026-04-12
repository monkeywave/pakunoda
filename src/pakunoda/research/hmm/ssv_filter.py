"""SSV (Single Segment Viterbi) pre-filter for fast struct scanning.

Inspired by HMMER3's SSV filter stage.  Scores memory regions against
Profile HMMs using only match-state diagonal emissions (no insert/delete
transitions), rejecting ~95% of candidate offsets before expensive
full Viterbi evaluation.

This is O(M) per candidate position vs O(M*L) for full Viterbi.
Pure Python — no numpy dependency.
"""

from __future__ import annotations

import array
import struct as _struct
from typing import TYPE_CHECKING

from pakunoda.research.hmm.alphabet import FieldTypeSymbol

if TYPE_CHECKING:
    from pakunoda.research.hmm.model import ProfileHMMModel

# ---------------------------------------------------------------------------
# Symbol index mapping
# ---------------------------------------------------------------------------

# Map symbol string values to integer indices for array-based scoring.
_SYMBOL_INDEX: dict[str, int] = {
    s.value: i for i, s in enumerate(FieldTypeSymbol)
}
_NUM_SYMBOLS: int = len(FieldTypeSymbol)

NEG_INF: float = float("-inf")


# ---------------------------------------------------------------------------
# Score matrix construction
# ---------------------------------------------------------------------------


def build_score_matrix(model: ProfileHMMModel) -> list[array.array[float]]:
    """Build match-state emission score matrix (log-odds vs background).

    Returns ``score_matrix[j]`` = array of float scores for each symbol,
    where *j* is 1-indexed (j=0 is an unused dummy row).

    Score = ``emission[j][sym] - background[sym]`` (log2 space).

    Non-informative symbols (UNKNOWN, PADDING) are forced to 0.0 to
    prevent random/zero-filled memory from accumulating positive scores.
    These symbols appear frequently in raw memory but carry no
    discriminative signal for struct detection.
    """
    # Symbols that should NOT contribute to SSV score.
    # UNKNOWN and PADDING dominate random/empty memory and would cause
    # massive false-positive rates if allowed to accumulate positive scores.
    _ZERO_SYMBOLS = frozenset({"?", "_"})

    matrix: list[array.array[float]] = []

    # Position 0 (dummy — states are 1-indexed).
    matrix.append(array.array("d", [0.0] * _NUM_SYMBOLS))

    for j in range(1, model.length + 1):
        row = array.array("d")
        emissions = model.emissions[j]
        for sym in FieldTypeSymbol:
            if sym.value in _ZERO_SYMBOLS:
                row.append(0.0)  # non-informative: force zero
            else:
                emit = emissions.get(sym.value, NEG_INF)
                bg = model.background.get(sym.value, NEG_INF)
                if emit == NEG_INF or bg == NEG_INF:
                    row.append(0.0)
                else:
                    row.append(emit - bg)  # log-odds score
        matrix.append(row)

    return matrix


# ---------------------------------------------------------------------------
# Bulk region classification
# ---------------------------------------------------------------------------


def classify_region_to_indices(
    data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = "<",
) -> array.array[int]:
    """Classify an entire memory region into symbol indices.

    Returns an array of ``uint8`` symbol indices (0–17), one per 8-byte
    slot.  This is a vectorised version of
    :meth:`FieldTypeClassifier.classify_slot` optimised for bulk
    pre-filtering — it only distinguishes PADDING, PTR, INT8/16/32,
    and UNKNOWN (enough for SSV scoring).

    Parameters
    ----------
    data:
        Raw memory bytes (length should be a multiple of 8).
    va_lo:
        Lowest valid kernel virtual address (inclusive).
    va_hi:
        Highest valid kernel virtual address (inclusive).
    endian_prefix:
        ``struct`` format prefix (``"<"`` or ``">"``).
    """
    fmt = f"{endian_prefix}Q"
    slot_count = len(data) // 8
    indices = array.array("B")  # unsigned byte — compact

    idx_padding = _SYMBOL_INDEX["_"]
    idx_ptr = _SYMBOL_INDEX["P"]
    idx_int8 = _SYMBOL_INDEX["1"]
    idx_int16 = _SYMBOL_INDEX["2"]
    idx_int32 = _SYMBOL_INDEX["4"]
    idx_unknown = _SYMBOL_INDEX["?"]

    for i in range(slot_count):
        value = _struct.unpack_from(fmt, data, i * 8)[0]

        if value == 0:
            indices.append(idx_padding)
        elif va_lo <= value <= va_hi:
            indices.append(idx_ptr)
        elif (value >> 32) == 0:
            if value < 256:
                indices.append(idx_int8)
            elif value < 65536:
                indices.append(idx_int16)
            else:
                indices.append(idx_int32)
        else:
            indices.append(idx_unknown)

    return indices


# ---------------------------------------------------------------------------
# SSV diagonal scan
# ---------------------------------------------------------------------------


def select_top_positions(
    score_matrix: list[array.array[float]],
    model_length: int,
    top_k: int = 50,
) -> list[tuple[int, int, float]]:
    """Select the top-K highest-scoring (position, symbol, score) triples.

    These are the most informative match positions for partial SSV.
    Scoring only K positions instead of M gives O(K) per candidate.

    Returns ``(model_pos_1indexed, best_symbol_idx, best_score)``,
    sorted by score descending, truncated to *top_k*.
    """
    candidates: list[tuple[int, int, float]] = []
    for j in range(1, model_length + 1):
        row = score_matrix[j]
        best_sym = 0
        best_val = row[0]
        for s in range(1, len(row)):
            if row[s] > best_val:
                best_val = row[s]
                best_sym = s
        if best_val > 0:
            candidates.append((j, best_sym, best_val))

    candidates.sort(key=lambda c: c[2], reverse=True)
    return candidates[:top_k]


def ssv_scan(
    symbol_indices: array.array[int],
    score_matrix: list[array.array[float]],
    model_length: int,
    threshold: float,
    step: int = 1,
    top_positions: list[tuple[int, int, float]] | None = None,
) -> list[tuple[int, float]]:
    """Scan symbol index array for high-scoring diagonal alignments.

    If *top_positions* is provided (from :func:`select_top_positions`),
    only those K positions are scored — partial SSV, O(K) per candidate.
    Otherwise, all M positions are scored — full SSV, O(M) per candidate.

    Returns ``(slot_offset, score)`` for positions meeting *threshold*.

    Parameters
    ----------
    symbol_indices:
        Array of symbol indices from :func:`classify_region_to_indices`.
    score_matrix:
        Emission score matrix from :func:`build_score_matrix`.
    model_length:
        ``M`` — number of match states in the model.
    threshold:
        Minimum diagonal score to pass the filter.
    step:
        Step in slots between candidates (default 1).
    top_positions:
        If given, only score these K positions (partial SSV).
    """
    n_slots = len(symbol_indices)
    survivors: list[tuple[int, float]] = []
    max_start = n_slots - model_length
    if max_start < 0:
        return survivors

    if top_positions is not None:
        # Partial SSV: O(K) per candidate.
        for start in range(0, max_start + 1, step):
            score = 0.0
            for j, _best_sym, _best_score in top_positions:
                sym_idx = symbol_indices[start + j - 1]
                score += score_matrix[j][sym_idx]
            if score >= threshold:
                survivors.append((start, score))
    else:
        # Full SSV: O(M) per candidate.
        for start in range(0, max_start + 1, step):
            score = 0.0
            for j in range(1, model_length + 1):
                sym_idx = symbol_indices[start + j - 1]
                score += score_matrix[j][sym_idx]
            if score >= threshold:
                survivors.append((start, score))

    return survivors


# ---------------------------------------------------------------------------
# Threshold computation
# ---------------------------------------------------------------------------


def ssv_threshold_for_model(
    model: ProfileHMMModel,
    fraction: float = 0.3,
    top_positions: list[tuple[int, int, float]] | None = None,
) -> float:
    """Compute SSV threshold as a fraction of the maximum possible score.

    When *top_positions* is provided (partial SSV), the max possible
    score is the sum of those K positions' best log-odds — NOT the full
    model max.  This is critical: partial SSV can only score up to the
    sum of its K selected positions.

    Parameters
    ----------
    model:
        Trained Profile HMM.
    fraction:
        Fraction of max-possible score to use as cutoff (0.0–1.0).
    top_positions:
        If provided, compute max from these K positions only.
    """
    if top_positions is not None:
        max_score = sum(best_score for _, _, best_score in top_positions)
    else:
        max_score = 0.0
        for j in range(1, model.length + 1):
            emissions = model.emissions[j]
            candidates = [
                emissions.get(s.value, NEG_INF)
                - model.background.get(s.value, NEG_INF)
                for s in FieldTypeSymbol
                if emissions.get(s.value, NEG_INF) != NEG_INF
                and model.background.get(s.value, NEG_INF) != NEG_INF
            ]
            best = max(candidates) if candidates else 0.0
            if best > 0:
                max_score += best

    return max_score * fraction
