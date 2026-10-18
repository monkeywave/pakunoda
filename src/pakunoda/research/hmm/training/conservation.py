"""Per-field conservation scores from Multiple Struct Alignments.

Computes conservation metrics for each field position across kernel
versions. High-conservation fields (the "core" tier) serve as reliable
anchors for struct scanning in raw memory dumps, analogous to 16S rRNA
in phylogenetics.

Input:  StructMSA from alignment.py
Output: FieldConservation scores per column
"""

from __future__ import annotations

import logging
import math
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pakunoda.research.hmm.alphabet import FieldTypeSymbol
    from pakunoda.research.hmm.training.alignment import AlignedColumn, StructMSA

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Conservation data
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldConservation:
    """Conservation metrics for one MSA column (field position)."""

    field_name: str
    presence_ratio: float
    type_stability: float
    majority_type: FieldTypeSymbol | None
    offset_mean: float
    offset_std: float
    offset_cv: float
    majority_size: int
    size_stability: float
    conservation_tier: str


# ---------------------------------------------------------------------------
# Tier thresholds
# ---------------------------------------------------------------------------

_CORE_PRESENCE: float = 0.95
_CORE_TYPE_STABILITY: float = 0.99
_STABLE_PRESENCE: float = 0.80
_STABLE_TYPE_STABILITY: float = 0.90
_VARIABLE_PRESENCE: float = 0.30


# ---------------------------------------------------------------------------
# Conservation scorer
# ---------------------------------------------------------------------------

class ConservationScorer:
    """Compute per-field conservation metrics from MSA."""

    def score(self, msa: StructMSA) -> list[FieldConservation]:
        """Score all columns in an MSA.

        Returns FieldConservation for each column, sorted by column index.
        """
        depth = len(msa.kernel_versions)
        results = [
            self._score_column(column, depth) for column in msa.columns
        ]
        logger.info(
            "Scored %d columns for %s (depth=%d)",
            len(results), msa.struct_name, depth,
        )
        return results

    def _score_column(
        self, column: AlignedColumn, depth: int,
    ) -> FieldConservation:
        """Compute conservation metrics for a single column."""
        present = [r for r in column.records.values() if r is not None]
        count_present = len(present)
        presence_ratio = count_present / depth if depth > 0 else 0.0
        majority_type, type_stability = self._type_statistics(present)
        offset_mean, offset_std, offset_cv = self._offset_statistics(present)
        majority_size, size_stability = self._size_statistics(present)
        tier = self.classify_tier(presence_ratio, type_stability)
        return FieldConservation(
            field_name=column.canonical_name,
            presence_ratio=presence_ratio,
            type_stability=type_stability,
            majority_type=majority_type,
            offset_mean=offset_mean,
            offset_std=offset_std,
            offset_cv=offset_cv,
            majority_size=majority_size,
            size_stability=size_stability,
            conservation_tier=tier,
        )

    # ------------------------------------------------------------------ #
    # Statistical helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _type_statistics(
        present: list[Any],
    ) -> tuple[FieldTypeSymbol | None, float]:
        """Return (majority_type, type_stability) for present records."""
        if not present:
            return None, 0.0
        counts = Counter(r.symbol for r in present)
        majority_type, majority_count = counts.most_common(1)[0]
        type_stability = majority_count / len(present)
        return majority_type, type_stability

    @staticmethod
    def _offset_statistics(
        present: list[Any],
    ) -> tuple[float, float, float]:
        """Return (mean, std, coefficient_of_variation) of field offsets."""
        if not present:
            return 0.0, 0.0, 0.0
        offsets = [r.offset for r in present]
        n = len(offsets)
        mean = sum(offsets) / n
        variance = sum((o - mean) ** 2 for o in offsets) / n
        std = math.sqrt(variance)
        cv = std / mean if mean > 0.0 else 0.0
        return mean, std, cv

    @staticmethod
    def _size_statistics(present: list[Any]) -> tuple[int, float]:
        """Return (majority_size, size_stability) for present records."""
        if not present:
            return 0, 0.0
        counts = Counter(r.size for r in present)
        majority_size, majority_count = counts.most_common(1)[0]
        size_stability = majority_count / len(present)
        return majority_size, size_stability

    # ------------------------------------------------------------------ #
    # Tier classification
    # ------------------------------------------------------------------ #

    @staticmethod
    def classify_tier(presence_ratio: float, type_stability: float) -> str:
        """Assign conservation tier based on metrics.

        Tiers:
        - "core": presence >= 0.95 AND type_stability >= 0.99
          The "16S rRNA" fields: pid, comm, tasks, mm, parent
        - "stable": presence >= 0.80 AND type_stability >= 0.90
          Most common fields, minor type variation
        - "variable": presence >= 0.30
          CONFIG-dependent or architecture-dependent fields
        - "rare": presence < 0.30
          Debug-only, deprecated, or very new fields
        """
        if (
            presence_ratio >= _CORE_PRESENCE
            and type_stability >= _CORE_TYPE_STABILITY
        ):
            return "core"
        if (
            presence_ratio >= _STABLE_PRESENCE
            and type_stability >= _STABLE_TYPE_STABILITY
        ):
            return "stable"
        if presence_ratio >= _VARIABLE_PRESENCE:
            return "variable"
        return "rare"

    # ------------------------------------------------------------------ #
    # Anchor identification
    # ------------------------------------------------------------------ #

    def find_anchor_fields(
        self, scored: list[FieldConservation],
    ) -> list[str]:
        """Identify the best anchor fields for struct scanning.

        Returns field names from "core" tier, sorted by:
        1. Highest presence ratio
        2. Highest type stability
        3. Lowest offset coefficient of variation
        """
        core = [fc for fc in scored if fc.conservation_tier == "core"]
        core.sort(
            key=lambda fc: (-fc.presence_ratio, -fc.type_stability, fc.offset_cv),
        )
        return [fc.field_name for fc in core]

    # ------------------------------------------------------------------ #
    # Summary
    # ------------------------------------------------------------------ #

    def summarize(self, scored: list[FieldConservation]) -> dict[str, Any]:
        """Produce a summary dict for reporting.

        Returns a dict with total_columns, tier_counts, anchors,
        top_conserved (top 10), and most_variable (bottom 10).
        """
        tier_counts = Counter(fc.conservation_tier for fc in scored)
        anchors = self.find_anchor_fields(scored)

        by_presence = sorted(scored, key=lambda fc: -fc.presence_ratio)
        top_conserved = [_fc_to_dict(fc) for fc in by_presence[:10]]
        most_variable = [_fc_to_dict(fc) for fc in by_presence[-10:]]

        return {
            "total_columns": len(scored),
            "tier_counts": {
                "core": tier_counts.get("core", 0),
                "stable": tier_counts.get("stable", 0),
                "variable": tier_counts.get("variable", 0),
                "rare": tier_counts.get("rare", 0),
            },
            "anchors": anchors,
            "top_conserved": top_conserved,
            "most_variable": most_variable,
        }


# ---------------------------------------------------------------------------
# Serialisation helper
# ---------------------------------------------------------------------------

def _fc_to_dict(fc: FieldConservation) -> dict[str, Any]:
    """Convert a FieldConservation to a plain dict for JSON serialisation."""
    return {
        "field_name": fc.field_name,
        "presence_ratio": fc.presence_ratio,
        "type_stability": fc.type_stability,
        "majority_type": fc.majority_type.value if fc.majority_type else None,
        "offset_mean": fc.offset_mean,
        "offset_std": fc.offset_std,
        "offset_cv": fc.offset_cv,
        "majority_size": fc.majority_size,
        "size_stability": fc.size_stability,
        "conservation_tier": fc.conservation_tier,
    }
