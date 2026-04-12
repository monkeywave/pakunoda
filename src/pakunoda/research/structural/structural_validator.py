"""StructuralValidator: validate BTF types against actual memory structures.

Mode B (COMPLEMENT): After BTF parse, walk linked-list chains in memory
to verify struct sizes and field layouts match BTF declarations.

Mode C (REPLACE): When BTF is unavailable, aggregate OffsetGraph +
ChainClassifier + FieldProber results into discovered_types for ISF generation.
"""
from __future__ import annotations

import logging
from collections import Counter
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


class StructuralValidator(ResearchAlgorithmBase):
    """Validate or recover struct definitions from memory.

    When BTF is available (Mode B): walks task list and other chains
    to verify BTF sizes match real in-memory stride distances.

    When BTF is unavailable (Mode C): aggregates FieldProber's
    discovered_types dict for ISF generation via ResearchTypeTable.
    """

    @property
    def name(self) -> str:
        return "structural_validator"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "Validate BTF against memory or recover types structurally"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        if context.btf_table is not None:
            return self._mode_b_validate(context)
        return self._mode_c_recover(context)

    def _mode_b_validate(self, context: ResearchContext) -> list[ResearchResult]:
        """Mode B: Validate BTF struct sizes against chain stride distances."""
        btf_table = context.btf_table
        assert btf_table is not None

        chain_results = context.prior_research.get("chain_classifier", [])
        if not chain_results or not chain_results[0].metadata.get("chains"):
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.3,
                evidence=("no chains available for validation",),
            )]

        chains = chain_results[0].metadata["chains"]
        validation: dict[str, Any] = {}
        validated_count = 0

        # Get BTF struct sizes
        btf_sizes = {t.name: t.size for t in btf_table.structs}

        for chain in chains:
            if len(chain.nodes) < 3:
                continue

            strides = _measure_strides(chain.nodes)
            if not strides:
                continue

            # Most common stride = likely struct size
            measured_size = Counter(strides).most_common(1)[0][0]

            # Try to match against BTF structs by size
            matching_structs = [
                name for name, size in btf_sizes.items()
                if abs(size - measured_size) < 64  # Allow padding tolerance
            ]

            for struct_name in matching_structs:
                btf_size = btf_sizes[struct_name]
                mismatch = abs(btf_size - measured_size)
                validation[struct_name] = {
                    "btf_size": btf_size,
                    "measured_size": measured_size,
                    "mismatch": mismatch,
                    "chain_length": len(chain.nodes),
                    "offset_x": chain.offset_x,
                }
                if mismatch == 0:
                    validated_count += 1

        confidence = min(0.9, 0.3 + 0.15 * validated_count)

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"validated {validated_count} struct sizes against BTF",
                f"checked {len(validation)} structs total",
            ),
            validation_report=validation,
        )]

    def _mode_c_recover(self, context: ResearchContext) -> list[ResearchResult]:
        """Mode C: Aggregate structural analysis into discovered_types."""
        # Collect field prober results
        prober_results = context.prior_research.get("field_prober", [])
        if not prober_results:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no field prober results for Mode C recovery",),
            )]

        # Aggregate discovered types from field prober
        discovered_types: dict[str, dict[str, Any]] = {}
        for r in prober_results:
            if r.discovered_types:
                discovered_types.update(r.discovered_types)

        # Also check chain classifier for additional structure info
        chain_results = context.prior_research.get("chain_classifier", [])
        if chain_results:
            chains = chain_results[0].metadata.get("chains", [])
            for chain in chains:
                key = f"chain_{chain.offset_x:#x}_{len(chain.nodes)}nodes"
                if key not in discovered_types:
                    discovered_types[key] = {
                        "kind": "struct",
                        "size": 0,  # Unknown without prober
                        "fields": {},
                        "instance_count": len(chain.nodes),
                        "is_doubly_linked": getattr(
                            chain, "is_doubly_linked", False,
                        ),
                        "list_offset": chain.offset_x,
                    }

        # Check init_task_finder for symbol discoveries
        init_task_results = context.prior_research.get("init_task_finder", [])
        discovered_symbols: dict[str, int] = {}
        for r in init_task_results:
            if r.discovered_symbols:
                discovered_symbols.update(r.discovered_symbols)

        if not discovered_types:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("Mode C: no types recovered from structural analysis",),
            )]

        confidence = min(0.7, 0.2 + 0.1 * len(discovered_types))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"Mode C: recovered {len(discovered_types)} types structurally",
                f"discovered {len(discovered_symbols)} symbols",
            ),
            discovered_types=discovered_types,
            discovered_symbols=discovered_symbols,
        )]


def _measure_strides(nodes: list[int]) -> list[int]:
    """Measure stride distances between consecutive chain nodes.

    Only returns strides in the plausible struct size range (64-16384 bytes).
    """
    strides: list[int] = []
    for i in range(len(nodes) - 1):
        stride = abs(nodes[i + 1] - nodes[i])
        if 64 <= stride <= 16384:
            strides.append(stride)
    return strides
