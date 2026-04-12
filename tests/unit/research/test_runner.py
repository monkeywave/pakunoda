"""Tests for research algorithm runner."""
from __future__ import annotations

from pakunoda.research.runner import _dependency_depth


class TestDependencyDepth:
    def test_no_dependencies(self) -> None:
        assert _dependency_depth("pointer_oracle") == 0
        assert _dependency_depth("direct_mapping") == 0

    def test_single_dependency(self) -> None:
        assert _dependency_depth("offset_graph") == 1

    def test_chain_depth(self) -> None:
        # pointer_oracle -> offset_graph -> chain_classifier -> field_prober
        assert _dependency_depth("chain_classifier") == 2
        assert _dependency_depth("field_prober") == 3

    def test_unknown_algorithm(self) -> None:
        assert _dependency_depth("nonexistent") == 0
