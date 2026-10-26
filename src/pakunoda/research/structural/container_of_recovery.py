"""ContainerOfRecovery: compute list_head-to-struct-base offsets.

Linux linked lists use list_head embedded inside structs. Pointer
chain nodes point to the list_head member, not the struct start.
The container_of offset is the byte distance from struct start to
the list_head field. Subtracting it from node addresses yields
the struct base address.

This module sits between ChainClassifier and FieldProber in the
pipeline, adjusting chain node addresses from list_head VAs to
struct base VAs so that FieldProber reads at correct field offsets.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AdjustedChain:
    """A chain with node addresses corrected to struct bases."""

    offset_x: int  # original list_head offset within the struct
    nodes: tuple[int, ...]  # struct base VAs (adjusted)
    original_nodes: tuple[int, ...]  # original list_head VAs
    stride: int  # estimated struct/slab-object size
    container_of_offset: int  # bytes from struct start to list_head
    is_circular: bool
    is_doubly_linked: bool


class ContainerOfRecovery(ResearchAlgorithmBase):
    """Recover container_of offsets for linked-list chains.

    For each chain from ChainClassifier:
    1. Compute stride (slab object size) from VA differences
    2. Estimate container_of_offset from node alignment within stride
    3. Adjust node addresses: struct_base = node_va - container_of_offset
    """

    @property
    def name(self) -> str:
        return "container_of_recovery"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "Recover list_head-to-struct-base offsets (container_of)"

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("chain_classifier",)

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        chain_results = context.prior_research.get("chain_classifier", [])
        if not chain_results:
            return [self._empty_result(0.0, "no chain data available")]

        chains = chain_results[0].metadata.get("chains", [])
        if not chains:
            return [self._empty_result(0.0, "no chains to process")]

        adjusted_chains: list[AdjustedChain] = []
        for chain in chains:
            adjusted = _adjust_chain(chain, context.arch)
            if adjusted is not None:
                adjusted_chains.append(adjusted)

        if not adjusted_chains:
            return [self._empty_result(0.1, "no chains with computable stride")]
        return [self._adjusted_result(adjusted_chains)]

    def _empty_result(self, confidence: float, reason: str) -> ResearchResult:
        """Build a result carrying a single evidence line and no chains."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(reason,),
        )

    def _adjusted_result(self, adjusted_chains: list[AdjustedChain]) -> ResearchResult:
        """Build the success result listing (up to five of) the adjusted chains."""
        confidence = min(0.8, 0.3 + 0.1 * len(adjusted_chains))

        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"adjusted {len(adjusted_chains)} chains",
                *(
                    f"chain offset_x={c.offset_x}: stride={c.stride}, "
                    f"container_of={c.container_of_offset}"
                    for c in adjusted_chains[:5]
                ),
            ),
            metadata={
                "adjusted_chains": adjusted_chains,
            },
        )


def _adjust_chain(chain: Any, arch: Any) -> AdjustedChain | None:
    """Rebase one chain's nodes to struct bases, or None when it is unusable.

    A chain is unusable when it has fewer than three nodes or no
    consistent stride.
    """
    if len(chain.nodes) < 3:
        return None

    stride = _compute_stride(chain.nodes)
    if stride is None:
        return None

    page_size = getattr(arch, "page_size", 4096)
    container_of_offset = _estimate_container_of(chain.nodes, stride, page_size=page_size)
    adjusted_nodes = tuple(node - container_of_offset for node in chain.nodes)
    return AdjustedChain(
        offset_x=chain.offset_x,
        nodes=adjusted_nodes,
        original_nodes=chain.nodes,
        stride=stride,
        container_of_offset=container_of_offset,
        is_circular=chain.is_circular,
        is_doubly_linked=chain.is_doubly_linked,
    )


def _compute_stride(nodes: tuple[int, ...]) -> int | None:
    """Compute the most common absolute distance between consecutive nodes.

    Returns the slab object size, or None if no consistent stride found.
    """
    if len(nodes) < 2:
        return None

    strides: list[int] = []
    for i in range(len(nodes) - 1):
        d = abs(nodes[i + 1] - nodes[i])
        if 64 <= d <= 16384:
            strides.append(d)

    if not strides:
        return None

    most_common, count = Counter(strides).most_common(1)[0]
    # Require at least 50% agreement on the stride
    if count < len(strides) * 0.5:
        return None

    return most_common


def _estimate_container_of(
    nodes: tuple[int, ...],
    stride: int,
    page_size: int = 4096,
) -> int:
    """Estimate the container_of offset within a slab object.

    Since slab objects are contiguous in VA space, each node VA is:
        slab_base + k * stride + container_of_offset

    The container_of_offset is the remainder when dividing any node
    address by the stride, relative to the first slab page boundary.

    We use page alignment as the slab base anchor: slab pages start
    at page boundaries, so:
        container_of_offset = (node_va - page_base) % stride
    where page_base = node_va & ~(page_size - 1).

    We vote across all nodes for consistency.

    Args:
        page_size: Kernel page size (4K for x86_64, may be 16K/64K on ARM64).
    """
    page_mask = ~(page_size - 1)
    votes: Counter[int] = Counter()
    for node in nodes:
        page_base = node & page_mask
        offset_in_page = node - page_base
        candidate = offset_in_page % stride
        votes[candidate] += 1

    if not votes:
        return 0

    best_offset, _count = votes.most_common(1)[0]
    return best_offset
