"""OffsetGraph: build directed graphs from pointer offsets."""
from __future__ import annotations

import logging
import random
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
    """An edge in the offset graph: source_va -> target_va at byte offset x.

    Both source and target are virtual addresses. The graph must live
    entirely in VA space so that ChainClassifier can walk adjacency
    (target of one edge = source of another).
    """

    source: int  # virtual address of source pointer location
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

    For each pointer P found by PointerOracle, translate its physical
    address to a virtual address using page_offset_base from
    DirectMappingCalibrator. Then for each aligned offset x in
    [0, MAX_STRUCT_SIZE), read the 8-byte value at phys(P)+x. If that
    value is also a kernel VA pointer, add edge (VA(P) -> value) to
    Gamma_x.

    The entire graph lives in VA space so that ChainClassifier can walk
    chains by matching target → source across edges.

    Linked lists appear as chains in Gamma_x where x is the list_head
    offset within the container struct. Doubly-linked lists appear as
    paired chains in Gamma_x and Gamma_{x+8}.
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
        return ("pointer_oracle", "direct_mapping")

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        # Get pointer locations from PointerOracle
        oracle_results = context.prior_research.get("pointer_oracle", [])
        if not oracle_results or not oracle_results[0].metadata.get("pointer_locations"):
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no pointer locations available from pointer_oracle",),
            )]

        pointer_locations_pa: list[int] = oracle_results[0].metadata["pointer_locations"]

        # Get page_offset_base from DirectMappingCalibrator for PA→VA translation.
        # Without this, we cannot build a consistent VA-space graph.
        page_offset_base = context.page_offset_base
        if page_offset_base is None:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=(
                    "page_offset_base not available from direct_mapping; "
                    "cannot translate PA pointer locations to VA space",
                ),
            )]

        arch = context.arch
        is_kernel_va = arch.is_kernel_va
        dump = context.dump
        endian_prefix = arch.endianness.value
        unpack_fmt = f"{endian_prefix}Q"

        graph_data = OffsetGraphData()

        # Adaptive sampling: scale with dump size for balance of speed vs coverage.
        # Use stratified random sampling rather than taking first N.
        dump_size_mb = len(context.dump) // (1024 * 1024)
        sample_size = min(len(pointer_locations_pa), max(500, dump_size_mb * 2))
        if len(pointer_locations_pa) > sample_size:
            rng = random.Random(42)
            sample_pa = rng.sample(pointer_locations_pa, sample_size)
        else:
            sample_pa = pointer_locations_pa

        for ptr_phys in sample_pa:
            # Translate physical address to virtual address for the graph
            ptr_va = ptr_phys + page_offset_base

            # Read the entire probe region once (bulk), then unpack
            # individual slots — avoids 1024 separate read_chunk calls.
            max_probe = min(_MAX_STRUCT_SIZE, len(dump) - ptr_phys)
            try:
                region = dump.read_chunk(ptr_phys, max_probe)
            except Exception:
                continue

            for offset_x in range(0, len(region) - 7, _OFFSET_ALIGNMENT):
                value = struct.unpack_from(unpack_fmt, region, offset_x)[0]
                if is_kernel_va(value):
                    edge = DirectedEdge(source=ptr_va, target=value)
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
                "sample_size": len(sample_pa),
                "page_offset_base": page_offset_base,
            },
        )]
