"""Tests for ChainClassifier algorithm."""

from __future__ import annotations

from pakunoda.research.structural.chain_classifier import ChainClassifier, _walk_chain


class TestChainClassifier:
    def test_name(self) -> None:
        classifier = ChainClassifier()
        assert classifier.name == "chain_classifier"

    def test_dependencies(self) -> None:
        classifier = ChainClassifier()
        assert classifier.dependencies == ("offset_graph",)


class TestWalkChain:
    def test_simple_chain(self) -> None:
        adjacency = {1: 2, 2: 3, 3: 4}
        chain = _walk_chain(1, adjacency, max_depth=100)
        assert chain == [1, 2, 3, 4]

    def test_circular_chain(self) -> None:
        adjacency = {1: 2, 2: 3, 3: 1}
        chain = _walk_chain(1, adjacency, max_depth=100)
        assert chain == [1, 2, 3]  # stops before revisiting 1

    def test_max_depth(self) -> None:
        adjacency = {i: i + 1 for i in range(100)}
        chain = _walk_chain(0, adjacency, max_depth=5)
        assert len(chain) == 6  # start + 5 steps

    def test_no_successors(self) -> None:
        adjacency = {1: 2}
        chain = _walk_chain(2, adjacency, max_depth=100)
        assert chain == [2]

    def test_single_node_no_edges(self) -> None:
        adjacency: dict[int, int] = {}
        chain = _walk_chain(42, adjacency, max_depth=100)
        assert chain == [42]

    def test_self_loop(self) -> None:
        adjacency = {1: 1}
        chain = _walk_chain(1, adjacency, max_depth=100)
        assert chain == [1]  # visited set prevents revisiting self
