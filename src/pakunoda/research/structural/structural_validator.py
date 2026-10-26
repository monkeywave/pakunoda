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
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.3,
                    evidence=("no chains available for validation",),
                )
            ]

        btf_sizes = {t.name: t.size for t in btf_table.structs}
        validation, validated_count = _validate_chains(
            chain_results[0].metadata["chains"],
            btf_sizes,
        )
        return [self._mode_b_result(validation, validated_count)]

    def _mode_b_result(self, validation: dict[str, Any], validated_count: int) -> ResearchResult:
        """Build the Mode B result from the chain/BTF size comparisons."""
        confidence = min(0.9, 0.3 + 0.15 * validated_count)
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"validated {validated_count} struct sizes against BTF",
                f"checked {len(validation)} structs total",
            ),
            validation_report=validation,
        )

    def _mode_c_recover(self, context: ResearchContext) -> list[ResearchResult]:
        """Mode C: Aggregate structural analysis into discovered_types."""
        prober_results = context.prior_research.get("field_prober", [])
        if not prober_results:
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.0,
                    evidence=("no field prober results for Mode C recovery",),
                )
            ]

        discovered_types = _collect_prober_types(prober_results)
        _add_chain_types(context, discovered_types)
        discovered_symbols = _collect_init_task_symbols(context)
        return [self._mode_c_result(discovered_types, discovered_symbols)]

    def _mode_c_result(
        self,
        discovered_types: dict[str, dict[str, Any]],
        discovered_symbols: dict[str, int],
    ) -> ResearchResult:
        """Build the Mode C result; an empty type set yields a low-confidence miss."""
        if not discovered_types:
            return ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("Mode C: no types recovered from structural analysis",),
            )
        confidence = min(0.7, 0.2 + 0.1 * len(discovered_types))
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"Mode C: recovered {len(discovered_types)} types structurally",
                f"discovered {len(discovered_symbols)} symbols",
            ),
            discovered_types=discovered_types,
            discovered_symbols=discovered_symbols,
        )


def _validate_chains(
    chains: list[Any],
    btf_sizes: dict[str, int],
) -> tuple[dict[str, Any], int]:
    """Compare each chain's dominant stride with BTF struct sizes.

    The most common stride is taken as the likely struct size, and every
    BTF struct within a 64-byte padding tolerance of it is recorded.
    Returns the validation report and the number of exact matches.
    """
    validation: dict[str, Any] = {}
    validated_count = 0
    for chain in chains:
        if len(chain.nodes) < 3:
            continue
        strides = _measure_strides(chain.nodes)
        if not strides:
            continue
        measured_size = Counter(strides).most_common(1)[0][0]
        matching_structs = [
            name
            for name, size in btf_sizes.items()
            if abs(size - measured_size) < 64  # Allow padding tolerance
        ]
        for struct_name in matching_structs:
            if _record_size_match(validation, chain, struct_name, btf_sizes, measured_size):
                validated_count += 1
    return validation, validated_count


def _record_size_match(
    validation: dict[str, Any],
    chain: Any,
    struct_name: str,
    btf_sizes: dict[str, int],
    measured_size: int,
) -> bool:
    """Record one struct/chain size comparison; True when it is exact."""
    btf_size = btf_sizes[struct_name]
    mismatch = abs(btf_size - measured_size)
    validation[struct_name] = {
        "btf_size": btf_size,
        "measured_size": measured_size,
        "mismatch": mismatch,
        "chain_length": len(chain.nodes),
        "offset_x": chain.offset_x,
    }
    return mismatch == 0


def _collect_prober_types(prober_results: list[ResearchResult]) -> dict[str, dict[str, Any]]:
    """Aggregate discovered types from the field prober results."""
    discovered_types: dict[str, dict[str, Any]] = {}
    for r in prober_results:
        if r.discovered_types:
            discovered_types.update(r.discovered_types)
    return discovered_types


def _add_chain_types(
    context: ResearchContext,
    discovered_types: dict[str, dict[str, Any]],
) -> None:
    """Add a placeholder struct per chain-classifier chain not already known."""
    chain_results = context.prior_research.get("chain_classifier", [])
    if not chain_results:
        return
    chains = chain_results[0].metadata.get("chains", [])
    for chain in chains:
        key = f"chain_{chain.offset_x:#x}_{len(chain.nodes)}nodes"
        if key not in discovered_types:
            discovered_types[key] = {
                "kind": "struct",
                "size": 0,  # Unknown without prober
                "fields": {},
                "instance_count": len(chain.nodes),
                "is_doubly_linked": getattr(chain, "is_doubly_linked", False),
                "list_offset": chain.offset_x,
            }


def _collect_init_task_symbols(context: ResearchContext) -> dict[str, int]:
    """Collect symbol discoveries from init_task_finder results."""
    discovered_symbols: dict[str, int] = {}
    for r in context.prior_research.get("init_task_finder", []):
        if r.discovered_symbols:
            discovered_symbols.update(r.discovered_symbols)
    return discovered_symbols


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
