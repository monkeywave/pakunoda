"""OffsetGraph: build directed graphs from pointer offsets."""
from __future__ import annotations

import logging
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# Maximum struct size to consider
_MAX_STRUCT_SIZE = 8192
# Alignment for offset scanning
_OFFSET_ALIGNMENT = 8


@dataclass(frozen=True)
class DirectedEdge:
    """An edge in the offset graph: source -> target at byte offset x."""

    source: int  # physical address of source pointer
    target: int  # value pointed to (virtual address)


@dataclass
class OffsetGraphData:
    """Collection of directed graphs, one per byte offset x."""

    # offset_x -> list of edges
    graphs: dict[int, list[DirectedEdge]] = field(
        default_factory=lambda: defaultdict(list),
    )
    # offset_x -> number of edges
    edge_counts: dict[int, int] = field(
        default_factory=lambda: defaultdict(int),
    )


class OffsetGraph(ResearchAlgorithmBase):
    """Build directed graph Gamma_x for each byte offset x.

    For each pointer P found by PointerOracle at physical address A,
    and for each aligned offset x in [0, MAX_STRUCT_SIZE), read the
    8-byte value at A+x. If that value is also a kernel VA pointer,
    add edge (A -> value) to Gamma_x.

    Linked lists appear as chains in Gamma_0 (pointer at offset 0 of
    each struct). Doubly-linked lists appear as paired chains in
    Gamma_x and Gamma_{x+8}.
    """

    @property
    def name(self) -> str:
        return "offset_graph"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "Build directed graphs from pointer offsets"

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("pointer_oracle",)

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        # Get pointer locations from PointerOracle
        oracle_results = context.prior_research.get("pointer_oracle", [])
        if not oracle_results or not oracle_results[0].metadata.get("pointer_locations"):
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no pointer locations available from pointer_oracle",),
            )]

        pointer_locations: list[int] = oracle_results[0].metadata["pointer_locations"]

        arch = context.arch
        # A7: use arch.is_kernel_va so ARM64 KASAN_SW_TAGS / MTE tagged
        # pointers are recognized after top-byte masking.
        is_kernel_va = arch.is_kernel_va
        dump = context.dump
        endian_prefix = "<" if arch.endianness.value == "<" else ">"
        unpack_fmt = f"{endian_prefix}Q"

        graph_data = OffsetGraphData()

        # For a sample of pointer locations, probe nearby offsets
        # Adaptive sampling: scale with dump size for balance of speed vs coverage
        dump_size_mb = len(context.dump) // (1024 * 1024)
        sample_size = min(len(pointer_locations), max(500, dump_size_mb * 2))
        sample = pointer_locations[:sample_size]

        for ptr_phys in sample:
            max_probe = min(_MAX_STRUCT_SIZE, len(dump) - ptr_phys)
            for offset_x in range(0, max_probe, _OFFSET_ALIGNMENT):
                try:
                    raw = dump.read_chunk(ptr_phys + offset_x, 8)
                    value = struct.unpack(unpack_fmt, raw)[0]
                except Exception:
                    continue

                if is_kernel_va(value):
                    edge = DirectedEdge(source=ptr_phys, target=value)
                    graph_data.graphs[offset_x].append(edge)
                    graph_data.edge_counts[offset_x] += 1

        # Find offsets with significant edge counts (potential struct fields)
        significant_offsets = {
            x: count for x, count in graph_data.edge_counts.items()
            if count >= 3  # At least 3 edges = likely not random
        }

        if not significant_offsets:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("no significant offset patterns found",),
                metadata={"total_offsets_checked": len(graph_data.edge_counts)},
            )]

        top_offset = max(significant_offsets, key=significant_offsets.get)  # type: ignore[arg-type]
        top_count = significant_offsets[top_offset]
        confidence = min(0.8, 0.2 + 0.05 * len(significant_offsets))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"{len(significant_offsets)} offsets with >= 3 pointer edges",
                f"top offset: x={top_offset} with {top_count} edges",
            ),
            metadata={
                "graph_data": graph_data,
                "significant_offsets": significant_offsets,
                "sample_size": len(sample),
            },
        )]
