"""Multiple Struct Alignment (MSA) from ISF struct layouts.

Builds aligned field-position matrices from struct layouts extracted
across multiple kernel versions.  Unlike biological MSAs that require
expensive dynamic-programming alignment, kernel struct fields have
stable **names** — so we use field-name anchoring for O(n) alignment.

The resulting :class:`StructMSA` is the primary input to Profile HMM
parameter estimation.
"""

from __future__ import annotations

import logging
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.research.hmm.alphabet import FieldRecord, FieldTypeSymbol

if TYPE_CHECKING:
    from pakunoda.research.hmm.training.extractor import StructLayout

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AlignedColumn:
    """One column in the MSA — represents a field position."""

    canonical_name: str  # field name (anchor)
    column_index: int  # position in the MSA
    records: dict[str, FieldRecord | None]  # kernel_version -> FieldRecord or None (gap)

    @property
    def occupancy(self) -> float:
        """Fraction of versions where this field is present (not None)."""
        present = sum(1 for v in self.records.values() if v is not None)
        return present / len(self.records) if self.records else 0.0

    @property
    def majority_symbol(self) -> FieldTypeSymbol | None:
        """Most common FieldTypeSymbol across versions."""
        symbols = [r.symbol for r in self.records.values() if r is not None]
        if not symbols:
            return None
        return Counter(symbols).most_common(1)[0][0]


@dataclass(frozen=True)
class StructMSA:
    """Multiple Struct Alignment for one struct type across kernel versions."""

    struct_name: str
    columns: tuple[AlignedColumn, ...]
    kernel_versions: tuple[str, ...]  # row labels, sorted

    @property
    def width(self) -> int:
        """Number of aligned positions (columns)."""
        return len(self.columns)

    @property
    def depth(self) -> int:
        """Number of kernel versions (rows)."""
        return len(self.kernel_versions)

    def get_column(self, field_name: str) -> AlignedColumn | None:
        """Look up a column by field name."""
        for col in self.columns:
            if col.canonical_name == field_name:
                return col
        return None

    def to_symbol_matrix(self) -> list[list[FieldTypeSymbol | None]]:
        """Convert to 2D matrix [version_idx][column_idx] of symbols."""
        matrix: list[list[FieldTypeSymbol | None]] = []
        for ver in self.kernel_versions:
            row: list[FieldTypeSymbol | None] = []
            for col in self.columns:
                rec = col.records.get(ver)
                row.append(rec.symbol if rec is not None else None)
            matrix.append(row)
        return matrix


# ---------------------------------------------------------------------------
# MSA builder
# ---------------------------------------------------------------------------


class MSABuilder:
    """Build Multiple Struct Alignments from extracted layouts."""

    def build(self, layouts: list[StructLayout]) -> StructMSA:
        """Align layouts for a single struct type across versions.

        Algorithm (field-name anchoring):
        1. Collect all unique field names across all versions
           (skip PADDING records).
        2. For each field name, compute its offset-rank in each version
           where it appears.
        3. Order columns by median offset-rank.
        4. Build the MSA matrix with gaps for missing fields.
        """
        if not layouts:
            return self._empty_msa()

        struct_name = layouts[0].struct_name
        kernel_versions = tuple(sorted({lay.kernel_version for lay in layouts}))
        ordered_names = self._compute_column_order(layouts)
        columns = self._build_columns(ordered_names, layouts, kernel_versions)

        return StructMSA(
            struct_name=struct_name,
            columns=columns,
            kernel_versions=kernel_versions,
        )

    # ------------------------------------------------------------------ #
    # Column ordering
    # ------------------------------------------------------------------ #

    def _compute_column_order(self, layouts: list[StructLayout]) -> list[str]:
        """Determine canonical column ordering from field names.

        For each field name:
        - Compute its rank (position among non-padding fields sorted by
          offset) in each layout.
        - Take the median rank across layouts.
        - Sort field names by median rank.
        - Break ties by the name's first appearance (earlier kernel
          version wins).
        """
        ranks, first_seen = self._collect_ranks(layouts)

        # Build (median_rank, first_version, name) tuples for sorting
        ordering: list[tuple[float, str, str]] = []
        for name, rank_list in ranks.items():
            median_rank = statistics.median(rank_list)
            ordering.append((median_rank, first_seen[name], name))

        ordering.sort()
        return [name for _, _, name in ordering]

    def _collect_ranks(
        self, layouts: list[StructLayout],
    ) -> tuple[defaultdict[str, list[int]], dict[str, str]]:
        """Collect each field's non-padding rank per layout, in kernel-version order.

        Returns ``(ranks, first_seen)``: field_name -> list of ranks across
        layouts, and field_name -> earliest kernel version (for tie-breaking).
        """
        ranks: defaultdict[str, list[int]] = defaultdict(list)
        first_seen: dict[str, str] = {}

        for layout in sorted(layouts, key=lambda lay: lay.kernel_version):
            non_padding = self._non_padding_fields(layout)
            for rank, rec in enumerate(non_padding):
                ranks[rec.name].append(rank)
                if rec.name not in first_seen:
                    first_seen[rec.name] = layout.kernel_version
        return ranks, first_seen

    # ------------------------------------------------------------------ #
    # Column construction
    # ------------------------------------------------------------------ #

    def _build_columns(
        self,
        ordered_names: list[str],
        layouts: list[StructLayout],
        kernel_versions: tuple[str, ...],
    ) -> tuple[AlignedColumn, ...]:
        """Create AlignedColumn objects from ordered names and layouts."""
        version_fields = self._index_version_fields(layouts)

        columns: list[AlignedColumn] = []
        for col_idx, name in enumerate(ordered_names):
            records: dict[str, FieldRecord | None] = {}
            for ver in kernel_versions:
                records[ver] = version_fields.get(ver, {}).get(name)
            columns.append(
                AlignedColumn(
                    canonical_name=name,
                    column_index=col_idx,
                    records=records,
                )
            )

        return tuple(columns)

    def _index_version_fields(
        self, layouts: list[StructLayout],
    ) -> dict[str, dict[str, FieldRecord]]:
        """Pre-index: version -> {field_name -> FieldRecord} of non-padding fields."""
        version_fields: dict[str, dict[str, FieldRecord]] = {}
        for layout in layouts:
            field_map: dict[str, FieldRecord] = {}
            for rec in self._non_padding_fields(layout):
                field_map[rec.name] = rec
            version_fields[layout.kernel_version] = field_map
        return version_fields

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _non_padding_fields(layout: StructLayout) -> list[FieldRecord]:
        """Return non-padding fields from a layout, sorted by offset."""
        return [
            rec
            for rec in layout.fields
            if rec.symbol != FieldTypeSymbol.PADDING
        ]

    @staticmethod
    def _empty_msa() -> StructMSA:
        """Return an empty MSA for the degenerate case."""
        return StructMSA(
            struct_name="",
            columns=(),
            kernel_versions=(),
        )
