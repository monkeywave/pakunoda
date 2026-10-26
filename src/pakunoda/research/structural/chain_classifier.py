"""ChainClassifier: identify linked lists from offset graphs."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# Minimum chain length to consider as a real linked list
_MIN_CHAIN_LENGTH = 3
# Maximum chain walk depth
_MAX_CHAIN_DEPTH = 1000


@dataclass(frozen=True)
class Chain:
    """A chain of pointers following offset x."""

    offset_x: int
    nodes: tuple[int, ...]  # physical addresses in order
    is_circular: bool
    is_doubly_linked: bool


class ChainClassifier(ResearchAlgorithmBase):
    """Identify linked lists from offset graphs.

    Walks each Gamma_x graph looking for chains (sequences of nodes
    where each points to the next). Chains of length >= 3 have
    effectively zero false positive probability.

    Doubly-linked lists are detected when Gamma_x and Gamma_{x+8}
    both have chains connecting the same set of nodes.
    """

    @property
    def name(self) -> str:
        return "chain_classifier"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "Identify linked lists from offset graphs"

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("offset_graph",)

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        graph_results = context.prior_research.get("offset_graph", [])
        if not graph_results:
            return [self._empty_result(0.0, "no offset graph data available")]

        graph_data = graph_results[0].metadata.get("graph_data")
        if graph_data is None:
            return [self._empty_result(0.0, "offset graph has no graph_data")]

        all_chains = _collect_chains(graph_data.graphs)
        doubly_linked_pairs = _find_doubly_linked_pairs(all_chains)
        _mark_doubly_linked(all_chains, doubly_linked_pairs)

        if not all_chains:
            return [self._empty_result(0.1, "no chains of length >= 3 found")]
        return [self._chains_result(all_chains, doubly_linked_pairs)]

    def _empty_result(self, confidence: float, reason: str) -> ResearchResult:
        """Build a result carrying a single evidence line and no chains."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(reason,),
        )

    def _chains_result(
        self,
        all_chains: list[Chain],
        doubly_linked_pairs: list[tuple[Chain, Chain]],
    ) -> ResearchResult:
        """Build the success result summarising the discovered chains."""
        longest = max(len(c.nodes) for c in all_chains)
        confidence = min(0.9, 0.4 + 0.05 * len(all_chains))

        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"found {len(all_chains)} chains (length >= {_MIN_CHAIN_LENGTH})",
                f"{len(doubly_linked_pairs)} doubly-linked list pairs",
                f"longest chain: {longest} nodes",
            ),
            metadata={
                "chains": all_chains,
                "doubly_linked_count": len(doubly_linked_pairs),
            },
        )


def _collect_chains(graphs: Any) -> list[Chain]:
    """Walk every Gamma_x graph and collect chains of length >= 3."""
    all_chains: list[Chain] = []
    for offset_x, edges in graphs.items():
        # Build source -> target adjacency
        adjacency: dict[int, int] = {}
        for edge in edges:
            adjacency[edge.source] = edge.target
        _collect_offset_chains(offset_x, adjacency, all_chains)
    return all_chains


def _collect_offset_chains(
    offset_x: int,
    adjacency: dict[int, int],
    all_chains: list[Chain],
) -> None:
    """Walk chains from each node of one offset's adjacency into ``all_chains``.

    A chain is circular when its last node points back to its first.
    Doubly-linked status is decided later by ``_mark_doubly_linked``.
    """
    visited: set[int] = set()
    for start in adjacency:
        if start in visited:
            continue
        walked = _walk_chain(start, adjacency, _MAX_CHAIN_DEPTH)
        visited.update(walked)

        if len(walked) >= _MIN_CHAIN_LENGTH:
            last = walked[-1]
            is_circular = adjacency.get(last) == walked[0]

            all_chains.append(
                Chain(
                    offset_x=offset_x,
                    nodes=tuple(walked),
                    is_circular=is_circular,
                    is_doubly_linked=False,  # checked below
                )
            )


def _find_doubly_linked_pairs(all_chains: list[Chain]) -> list[tuple[Chain, Chain]]:
    """Pair Gamma_x and Gamma_{x+8} chains connecting the same nodes."""
    chain_by_offset: dict[int, list[Chain]] = {}
    for chain in all_chains:
        chain_by_offset.setdefault(chain.offset_x, []).append(chain)

    doubly_linked_pairs: list[tuple[Chain, Chain]] = []
    for offset_x, chains in chain_by_offset.items():
        partner_offset = offset_x + 8
        if partner_offset in chain_by_offset:
            for c1 in chains:
                node_set = frozenset(c1.nodes)
                for c2 in chain_by_offset[partner_offset]:
                    if frozenset(c2.nodes) == node_set:
                        doubly_linked_pairs.append((c1, c2))
    return doubly_linked_pairs


def _mark_doubly_linked(
    all_chains: list[Chain],
    doubly_linked_pairs: list[tuple[Chain, Chain]],
) -> None:
    """Replace, in place, each paired first chain with a doubly-linked copy."""
    for c1, _c2 in doubly_linked_pairs:
        idx = all_chains.index(c1)
        all_chains[idx] = Chain(
            offset_x=c1.offset_x,
            nodes=c1.nodes,
            is_circular=c1.is_circular,
            is_doubly_linked=True,
        )


def _walk_chain(
    start: int,
    adjacency: dict[int, int],
    max_depth: int,
) -> list[int]:
    """Walk a chain from start following adjacency links."""
    chain = [start]
    visited = {start}
    current = start

    for _ in range(max_depth):
        next_node = adjacency.get(current)
        if next_node is None or next_node in visited:
            break
        chain.append(next_node)
        visited.add(next_node)
        current = next_node

    return chain
