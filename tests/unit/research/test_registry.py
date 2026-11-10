"""Tests for research algorithm registry."""

from __future__ import annotations

import pytest

from pakunoda.research.registry import (
    AlgorithmMeta,
    ResearchAlgorithm,
    ResearchPhase,
    list_research_algorithms,
    list_research_groups,
    resolve_research_spec,
)


class TestResearchAlgorithm:
    def test_all_algorithms_have_cli_name(self) -> None:
        for algo in ResearchAlgorithm:
            assert algo.cli_name == algo.name.lower()

    def test_all_algorithms_have_meta(self) -> None:
        for algo in ResearchAlgorithm:
            meta = algo.meta
            assert isinstance(meta, AlgorithmMeta)
            assert isinstance(meta.phase, ResearchPhase)
            assert len(meta.description) > 0

    def test_algorithm_count(self) -> None:
        assert len(ResearchAlgorithm) >= 11  # R3(9) + R4(1) + R5(1)

    def test_dependency_chain(self) -> None:
        """pointer_oracle -> offset_graph -> chain_classifier -> container_of -> field_prober."""
        assert ResearchAlgorithm.OFFSET_GRAPH.meta.dependencies == (
            "pointer_oracle",
            "direct_mapping",
        )
        assert ResearchAlgorithm.CHAIN_CLASSIFIER.meta.dependencies == ("offset_graph",)
        assert ResearchAlgorithm.CONTAINER_OF_RECOVERY.meta.dependencies == ("chain_classifier",)
        assert ResearchAlgorithm.FIELD_PROBER.meta.dependencies == (
            "container_of_recovery",
            "direct_mapping",
        )
        assert ResearchAlgorithm.POINTER_ORACLE.meta.dependencies == ()


class TestResolveSpec:
    def test_empty_returns_all(self) -> None:
        result = resolve_research_spec("")
        assert result == frozenset(a.cli_name for a in ResearchAlgorithm)

    def test_all_returns_all(self) -> None:
        result = resolve_research_spec("all")
        assert len(result) == len(ResearchAlgorithm)

    def test_structural_group(self) -> None:
        result = resolve_research_spec("structural")
        assert "pointer_oracle" in result
        assert "offset_graph" in result
        assert "chain_classifier" in result
        assert "field_prober" in result
        assert "direct_mapping" in result
        assert "init_task_finder" in result
        assert "ssl_signatures" not in result

    def test_r3_group(self) -> None:
        result = resolve_research_spec("r3")
        assert "pointer_oracle" in result
        assert "ssl_signatures" in result
        assert "slab_validator" in result

    def test_single_algorithm(self) -> None:
        result = resolve_research_spec("pointer_oracle")
        assert result == frozenset({"pointer_oracle"})

    def test_comma_separated(self) -> None:
        result = resolve_research_spec("pointer_oracle,constellation")
        assert result == frozenset({"pointer_oracle", "constellation"})

    def test_exclusion(self) -> None:
        result = resolve_research_spec("all,-constellation")
        assert "constellation" not in result
        assert len(result) == len(ResearchAlgorithm) - 1

    def test_group_exclusion(self) -> None:
        result = resolve_research_spec("all,-r5")
        assert "constellation" not in result
        assert "pointer_oracle" in result

    def test_unknown_raises(self) -> None:
        with pytest.raises(ValueError, match="Unknown research spec token"):
            resolve_research_spec("nonexistent_algo")

    def test_whitespace_handling(self) -> None:
        result = resolve_research_spec("  pointer_oracle , constellation  ")
        assert result == frozenset({"pointer_oracle", "constellation"})


class TestHelpers:
    def test_list_algorithms_sorted(self) -> None:
        algos = list_research_algorithms()
        assert algos == sorted(algos)
        assert len(algos) == len(ResearchAlgorithm)

    def test_list_groups(self) -> None:
        groups = list_research_groups()
        assert "all" in groups
        assert "structural" in groups
        assert "r3" in groups


def test_ssl_signature_count_matches_definitions() -> None:
    """The registry and the matcher state the shipped signature count."""
    from pakunoda.research.structural.signatures.definitions import ALL_SIGNATURES
    from pakunoda.research.structural.signatures.matcher import SSLMatcher

    expected = f"({len(ALL_SIGNATURES)} signatures)"
    assert expected in ResearchAlgorithm.SSL_SIGNATURES.meta.description
    assert expected in SSLMatcher().description
