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
    from collections.abc import Callable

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
        oracle_results = context.prior_research.get("pointer_oracle", [])
        if not oracle_results or not oracle_results[0].metadata.get("pointer_locations"):
            return [self._failure(0.0, "no pointer locations available from pointer_oracle")]

        pointer_locations_pa: list[int] = oracle_results[0].metadata["pointer_locations"]

        # Without page_offset_base we cannot build a consistent VA-space graph.
        page_offset_base = context.page_offset_base
        if page_offset_base is None:
            return [
                self._failure(
                    0.0,
                    "page_offset_base not available from direct_mapping; "
                    "cannot translate PA pointer locations to VA space",
                )
            ]

        sample_pa = _sample_pointer_locations(pointer_locations_pa, len(context.dump))
        graph_data = _build_graph_data(context, sample_pa, page_offset_base)
        return [self._summarise(graph_data, len(sample_pa), page_offset_base)]

    def _failure(self, confidence: float, evidence: str) -> ResearchResult:
        """Build a result carrying a single evidence line and no metadata."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(evidence,),
        )

    def _summarise(
        self,
        graph_data: OffsetGraphData,
        sample_count: int,
        page_offset_base: int,
    ) -> ResearchResult:
        """Report the offsets with significant edge counts (potential struct fields)."""
        significant_offsets = {
            x: count
            for x, count in graph_data.edge_counts.items()
            if count >= 3  # At least 3 edges = likely not random
        }

        if not significant_offsets:
            return ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("no significant offset patterns found",),
                metadata={"total_offsets_checked": len(graph_data.edge_counts)},
            )

        return self._significant_result(
            graph_data,
            significant_offsets,
            sample_count,
            page_offset_base,
        )

    def _significant_result(
        self,
        graph_data: OffsetGraphData,
        significant_offsets: dict[int, int],
        sample_count: int,
        page_offset_base: int,
    ) -> ResearchResult:
        """Build the success result naming the strongest offset."""
        top_offset = max(significant_offsets, key=significant_offsets.get)  # type: ignore[arg-type]
        top_count = significant_offsets[top_offset]
        confidence = min(0.8, 0.2 + 0.05 * len(significant_offsets))

        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"{len(significant_offsets)} offsets with >= 3 pointer edges",
                f"top offset: x={top_offset} with {top_count} edges",
            ),
            metadata={
                "graph_data": graph_data,
                "significant_offsets": significant_offsets,
                "sample_size": sample_count,
                "page_offset_base": page_offset_base,
            },
        )


def _sample_pointer_locations(pointer_locations_pa: list[int], dump_len: int) -> list[int]:
    """Adaptive sampling that scales with dump size, balancing speed vs coverage.

    Uses stratified random sampling (seeded) rather than taking the first N.
    """
    dump_size_mb = dump_len // (1024 * 1024)
    sample_size = min(len(pointer_locations_pa), max(500, dump_size_mb * 2))
    if len(pointer_locations_pa) > sample_size:
        rng = random.Random(42)
        return rng.sample(pointer_locations_pa, sample_size)
    return pointer_locations_pa


def _build_graph_data(
    context: ResearchContext,
    sample_pa: list[int],
    page_offset_base: int,
) -> OffsetGraphData:
    """Add an edge VA(P) -> value to Gamma_x for each kernel-VA slot x near P.

    The entire probe region is read once (bulk) and individual slots are
    unpacked from it, avoiding 1024 separate read_chunk calls.
    """
    arch = context.arch
    is_kernel_va = arch.is_kernel_va
    dump = context.dump
    unpack_fmt = f"{arch.endianness.value}Q"
    graph_data = OffsetGraphData()

    for ptr_phys in sample_pa:
        ptr_va = ptr_phys + page_offset_base
        max_probe = min(_MAX_STRUCT_SIZE, len(dump) - ptr_phys)
        try:
            region = dump.read_chunk(ptr_phys, max_probe)
        except Exception:
            continue

        _add_region_edges(region, ptr_va, unpack_fmt, is_kernel_va, graph_data)
    return graph_data


def _add_region_edges(
    region: bytes,
    ptr_va: int,
    unpack_fmt: str,
    is_kernel_va: Callable[[int], bool],
    graph_data: OffsetGraphData,
) -> None:
    """Add edge ptr_va -> value to Gamma_x for every kernel-VA slot x in region."""
    graphs = graph_data.graphs
    edge_counts = graph_data.edge_counts
    for offset_x in range(0, len(region) - 7, _OFFSET_ALIGNMENT):
        value = struct.unpack_from(unpack_fmt, region, offset_x)[0]
        if is_kernel_va(value):
            edge = DirectedEdge(source=ptr_va, target=value)
            graphs[offset_x].append(edge)
            edge_counts[offset_x] += 1
