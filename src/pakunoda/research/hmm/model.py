"""Core Profile HMM model for kernel struct detection.

Implements the Plan7 HMM architecture adapted from HMMER for struct
field sequences.  Trained from MSA (Multiple Struct Alignment) data,
this model detects kernel struct instances in raw memory dumps.

All probabilities are stored in log2 space to avoid floating-point
underflow.  Pure Python — no numpy dependency.
"""

from __future__ import annotations

import json
import logging
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pakunoda.research.hmm.alphabet import ALPHABET_SIZE, FieldTypeSymbol
from pakunoda.research.hmm.training.alignment import StructMSA

logger = logging.getLogger(__name__)

NEG_INF: float = float("-inf")

# All possible symbol string values (used as dict keys for JSON compat).
_ALL_SYMBOL_VALUES: tuple[str, ...] = tuple(s.value for s in FieldTypeSymbol)


# ---------------------------------------------------------------------------
# Log-space helpers
# ---------------------------------------------------------------------------


def _log2_safe(x: float) -> float:
    """Return log2(x), or NEG_INF when x <= 0."""
    if x <= 0.0:
        return NEG_INF
    return math.log2(x)


def _log2_sum_exp(a: float, b: float) -> float:
    """Compute log2(2^a + 2^b) numerically stable.

    Uses the identity: log2(2^a + 2^b) = a + log2(1 + 2^(b - a))
    with the larger operand factored out.
    """
    if a == NEG_INF:
        return b
    if b == NEG_INF:
        return a
    if a >= b:
        return a + math.log2(1.0 + 2.0 ** (b - a))
    return b + math.log2(1.0 + 2.0 ** (a - b))


# ---------------------------------------------------------------------------
# ProfileHMMModel
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProfileHMMModel:
    """Trained Profile HMM for one struct type.

    All probabilities are stored in LOG2 space to avoid underflow.
    States are 1-indexed: match state *j* ranges from 1 to *length*.
    Index 0 in emission/transition tuples is a dummy placeholder.
    """

    struct_name: str
    length: int  # M = number of match states

    # Emission log-probabilities: emissions[j][symbol] = log2(P(symbol | M_j))
    # Index 0 is unused (states are 1-indexed); length = M+1
    emissions: tuple[dict[str, float], ...]

    # Insert state emissions (same structure, background-weighted)
    insert_emissions: tuple[dict[str, float], ...]

    # Transition log-probabilities
    # Keys: "MM", "MI", "MD", "IM", "II", "DM", "DD"
    # transitions[j]["MM"] = log2(P(M_j -> M_{j+1}))
    transitions: tuple[dict[str, float], ...]

    # Background (null model) log-probabilities
    background: dict[str, float]  # symbol.value -> log2(P(symbol | null))

    # E-value calibration parameters
    gumbel_lambda: float
    gumbel_mu: float

    # Anchor states (indices of most discriminative match positions)
    anchor_states: tuple[int, ...]

    # Score threshold for reporting hits (heuristic fallback)
    score_threshold: float

    # Pfam-style gathering thresholds (set via calibration on real data)
    # GA: recommended search threshold (between worst TP and best FP)
    # TC: trusted cutoff (score of worst true positive)
    # NC: noise cutoff (score of best false positive)
    # When ga_threshold > 0, it takes precedence over score_threshold.
    ga_threshold: float = 0.0
    tc_threshold: float = 0.0
    nc_threshold: float = 0.0

    # Metadata
    num_training_profiles: int = 0
    training_kernel_versions: tuple[str, ...] = ()

    # ------------------------------------------------------------------ #
    # Serialization
    # ------------------------------------------------------------------ #

    @property
    def effective_threshold(self) -> float:
        """Return the best available threshold for hit acceptance.

        Prefers ga_threshold (empirically calibrated) over score_threshold
        (heuristic fallback).
        """
        if self.ga_threshold > 0.0:
            return self.ga_threshold
        return self.score_threshold

    def to_json(self) -> dict[str, Any]:
        """Serialize model to JSON-compatible dict."""
        return {
            "struct_name": self.struct_name,
            "length": self.length,
            "emissions": [dict(e) for e in self.emissions],
            "insert_emissions": [dict(e) for e in self.insert_emissions],
            "transitions": [dict(t) for t in self.transitions],
            "background": dict(self.background),
            "gumbel_lambda": self.gumbel_lambda,
            "gumbel_mu": self.gumbel_mu,
            "anchor_states": list(self.anchor_states),
            "score_threshold": self.score_threshold,
            "ga_threshold": self.ga_threshold,
            "tc_threshold": self.tc_threshold,
            "nc_threshold": self.nc_threshold,
            "num_training_profiles": self.num_training_profiles,
            "training_kernel_versions": list(self.training_kernel_versions),
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> ProfileHMMModel:
        """Deserialize model from JSON dict.

        Backwards-compatible: older model files without GA/TC/NC fields
        will default to 0.0 (meaning ``effective_threshold`` falls back
        to ``score_threshold``).
        """
        return cls(
            struct_name=data["struct_name"],
            length=data["length"],
            emissions=tuple(dict(e) for e in data["emissions"]),
            insert_emissions=tuple(dict(e) for e in data["insert_emissions"]),
            transitions=tuple(dict(t) for t in data["transitions"]),
            background=dict(data["background"]),
            gumbel_lambda=data["gumbel_lambda"],
            gumbel_mu=data["gumbel_mu"],
            anchor_states=tuple(data["anchor_states"]),
            score_threshold=data["score_threshold"],
            ga_threshold=data.get("ga_threshold", 0.0),
            tc_threshold=data.get("tc_threshold", 0.0),
            nc_threshold=data.get("nc_threshold", 0.0),
            num_training_profiles=data["num_training_profiles"],
            training_kernel_versions=tuple(data["training_kernel_versions"]),
        )

    def save(self, path: Path) -> None:
        """Save model to JSON file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_json(), indent=2), encoding="utf-8")
        logger.info("Saved ProfileHMM '%s' (M=%d) to %s", self.struct_name, self.length, path)

    @classmethod
    def load(cls, path: Path) -> ProfileHMMModel:
        """Load model from JSON file."""
        data = json.loads(path.read_text(encoding="utf-8"))
        model = cls.from_json(data)
        logger.info("Loaded ProfileHMM '%s' (M=%d) from %s", model.struct_name, model.length, path)
        return model


# ---------------------------------------------------------------------------
# HMMTrainer
# ---------------------------------------------------------------------------


# Transition keys used throughout the model.
_TRANSITION_KEYS: tuple[str, ...] = ("MM", "MI", "MD", "IM", "II", "DM", "DD")


class HMMTrainer:
    """Train a :class:`ProfileHMMModel` from MSA data."""

    PSEUDOCOUNT: float = 0.01  # Laplace smoothing weight

    def train(self, msa: StructMSA) -> ProfileHMMModel:
        """Train a Profile HMM from a Multiple Struct Alignment.

        Steps:
        1. Compute background frequencies from all observed symbols.
        2. For each column (match state), estimate emission probabilities.
        3. Estimate transition probabilities from gap patterns.
        4. Identify anchor states (highest information content).
        5. Package into :class:`ProfileHMMModel`.
        """
        model_length = msa.width
        logger.info(
            "Training ProfileHMM for '%s': M=%d, depth=%d",
            msa.struct_name, model_length, msa.depth,
        )

        background = self._estimate_background(msa)
        emissions = self._estimate_emissions(msa)
        insert_emissions = self._estimate_insert_emissions(background, model_length)
        transitions = self._estimate_transitions(msa)
        anchors = self._find_anchor_states(emissions, background)
        threshold = self._compute_score_threshold(model_length)

        return ProfileHMMModel(
            struct_name=msa.struct_name,
            length=model_length,
            emissions=emissions,
            insert_emissions=insert_emissions,
            transitions=transitions,
            background=background,
            gumbel_lambda=0.0,
            gumbel_mu=0.0,
            anchor_states=anchors,
            score_threshold=threshold,
            num_training_profiles=msa.depth,
            training_kernel_versions=msa.kernel_versions,
        )

    # ------------------------------------------------------------------ #
    # Background frequencies
    # ------------------------------------------------------------------ #

    def _estimate_background(self, msa: StructMSA) -> dict[str, float]:
        """Compute background symbol frequencies across entire MSA.

        Returns dict mapping symbol value -> log2(probability).
        Uses Laplace smoothing to avoid log(0).
        """
        counts: Counter[str] = Counter()
        for col in msa.columns:
            for rec in col.records.values():
                if rec is not None:
                    counts[rec.symbol.value] += 1

        total = sum(counts.values()) + self.PSEUDOCOUNT * ALPHABET_SIZE
        return {
            sym: _log2_safe((counts.get(sym, 0) + self.PSEUDOCOUNT) / total)
            for sym in _ALL_SYMBOL_VALUES
        }

    # ------------------------------------------------------------------ #
    # Match-state emissions
    # ------------------------------------------------------------------ #

    def _estimate_emissions(self, msa: StructMSA) -> tuple[dict[str, float], ...]:
        """Estimate per-position emission probabilities.

        For each column *j*:
        - Count symbol occurrences among present (non-gap) records.
        - Add pseudocounts.
        - Normalize and convert to log2.

        Returns tuple indexed ``[0..M]`` (index 0 is dummy).
        """
        dummy: dict[str, float] = {sym: NEG_INF for sym in _ALL_SYMBOL_VALUES}
        result: list[dict[str, float]] = [dummy]

        for col in msa.columns:
            result.append(self._column_emissions(col))

        return tuple(result)

    def _column_emissions(self, col: Any) -> dict[str, float]:
        """Compute emission log-probs for a single MSA column."""
        counts: Counter[str] = Counter()
        for rec in col.records.values():
            if rec is not None:
                counts[rec.symbol.value] += 1

        total = sum(counts.values()) + self.PSEUDOCOUNT * ALPHABET_SIZE
        return {
            sym: _log2_safe((counts.get(sym, 0) + self.PSEUDOCOUNT) / total)
            for sym in _ALL_SYMBOL_VALUES
        }

    # ------------------------------------------------------------------ #
    # Insert-state emissions
    # ------------------------------------------------------------------ #

    def _estimate_insert_emissions(
        self,
        background: dict[str, float],
        model_length: int,
    ) -> tuple[dict[str, float], ...]:
        """Insert states use background frequencies (uniform-ish).

        Returns tuple indexed ``[0..M]`` where every entry is a copy
        of the background distribution.
        """
        return tuple(dict(background) for _ in range(model_length + 1))

    # ------------------------------------------------------------------ #
    # Transition probabilities
    # ------------------------------------------------------------------ #

    def _estimate_transitions(self, msa: StructMSA) -> tuple[dict[str, float], ...]:
        """Estimate transition probabilities from gap patterns.

        ``transitions[j]`` represents the transition probabilities
        FROM model state *j* TO model state *j+1*.  Model states are
        1-indexed; MSA columns are 0-indexed.  The mapping is:

        - ``transitions[j]`` ↔ MSA column ``j-1`` → column ``j``
        - Index 0 and ``model_length`` are begin/end (pseudocounts only).

        Insert transitions (MI, IM, II) receive uniform pseudocounts
        since inserts are not directly observable in the MSA.
        """
        matrix = msa.to_symbol_matrix()
        model_length = msa.width
        result: list[dict[str, float]] = []

        for j in range(model_length + 1):
            result.append(self._position_transitions(j, model_length, matrix))

        return tuple(result)

    def _position_transitions(
        self,
        j: int,
        model_length: int,
        matrix: list[list[Any]],
    ) -> dict[str, float]:
        """Compute transition log-probs for position *j*.

        ``transitions[j]`` = state j → state j+1.
        State j corresponds to MSA column j-1.
        So we check MSA columns (j-1) and j.
        """
        counts: dict[str, float] = {k: self.PSEUDOCOUNT for k in _TRANSITION_KEYS}

        # Columns j-1 and j must both exist in the MSA.
        msa_col = j - 1
        if 0 <= msa_col < model_length - 1:
            self._count_observed_transitions(msa_col, matrix, counts)

        return self._normalize_transition_groups(counts)

    def _count_observed_transitions(
        self,
        j: int,
        matrix: list[list[Any]],
        counts: dict[str, float],
    ) -> None:
        """Accumulate transition counts from column *j* to *j+1*."""
        for row in matrix:
            present_j = row[j] is not None
            present_next = row[j + 1] is not None if j + 1 < len(row) else False

            if present_j and present_next:
                counts["MM"] += 1
            elif present_j and not present_next:
                counts["MD"] += 1
            elif not present_j and present_next:
                counts["DM"] += 1
            else:
                counts["DD"] += 1

    def _normalize_transition_groups(
        self,
        counts: dict[str, float],
    ) -> dict[str, float]:
        """Normalize transition counts within groups and convert to log2.

        Groups: {MM, MI, MD}, {IM, II}, {DM, DD}.
        """
        result: dict[str, float] = {}
        groups: tuple[tuple[str, ...], ...] = (
            ("MM", "MI", "MD"),
            ("IM", "II"),
            ("DM", "DD"),
        )
        for group in groups:
            total = sum(counts[k] for k in group)
            for k in group:
                result[k] = _log2_safe(counts[k] / total) if total > 0 else NEG_INF
        return result

    # ------------------------------------------------------------------ #
    # Anchor state detection
    # ------------------------------------------------------------------ #

    def _find_anchor_states(
        self,
        emissions: tuple[dict[str, float], ...],
        background: dict[str, float],
        n: int = 5,
    ) -> tuple[int, ...]:
        """Select anchor positions preferring reliably-classifiable types.

        PTR and LIST_HEAD are the most reliably detected types in raw memory,
        so we prefer positions where these are the dominant emission.
        Falls back to information-content ranking if fewer than 2 such
        positions exist.
        """
        # Only select PTR positions for anchors.  LIST_HEAD ("L") positions
        # contain pointers, but classify_slot() sees each 8-byte half as PTR,
        # not LIST_HEAD, causing a guaranteed mismatch in the pre-filter.
        # PTR-dominant positions are unambiguously detectable from a single slot.
        good_types = {"P"}  # PTR only — LIST_HEAD slots classify as PTR
        ptr_candidates: list[tuple[int, float]] = []
        ic_candidates: list[tuple[int, float]] = []

        for j in range(1, len(emissions)):
            best_sym = max(emissions[j], key=emissions[j].get)  # type: ignore[arg-type]
            bg = background.get(best_sym, NEG_INF)
            info = emissions[j][best_sym] - bg
            ic_candidates.append((j, info))
            if best_sym in good_types:
                ptr_candidates.append((j, info))

        # Prefer PTR/LIST_HEAD anchors
        ptr_candidates.sort(key=lambda c: c[1], reverse=True)
        anchors = [pos for pos, _ in ptr_candidates[:n]]

        # Fallback: if too few PTR/LIST_HEAD, supplement with IC-based
        if len(anchors) < 2:
            ic_candidates.sort(key=lambda c: c[1], reverse=True)
            for pos, _ in ic_candidates:
                if pos not in anchors:
                    anchors.append(pos)
                if len(anchors) >= n:
                    break

        return tuple(sorted(anchors[:n]))

    @staticmethod
    def _information_content(
        emission: dict[str, float],
        background: dict[str, float],
    ) -> float:
        """Compute information content (KL divergence) for one position."""
        ic = 0.0
        for sym in _ALL_SYMBOL_VALUES:
            log_p = emission.get(sym, NEG_INF)
            log_bg = background.get(sym, NEG_INF)
            if log_p == NEG_INF:
                continue
            p = 2.0 ** log_p
            log_ratio = log_p - log_bg if log_bg != NEG_INF else 0.0
            ic += p * log_ratio
        return ic

    # ------------------------------------------------------------------ #
    # Score threshold
    # ------------------------------------------------------------------ #

    @staticmethod
    def _compute_score_threshold(length: int) -> float:
        """Default score threshold for a model of given length.

        Heuristic: 0.1 * length (roughly 1 bit per 10 positions).
        """
        return 0.1 * length
