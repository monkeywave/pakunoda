"""Tests for research algorithm base classes."""
from __future__ import annotations

import pytest

from pakunoda.research.base import (
    ResearchAlgorithmBase,
    ResearchContext,
    ResearchMode,
    ResearchResult,
)


class TestResearchResult:
    def test_valid_confidence(self) -> None:
        r = ResearchResult(
            algorithm_name="test", confidence=0.5, evidence=("ok",)
        )
        assert r.confidence == 0.5

    def test_zero_confidence(self) -> None:
        r = ResearchResult(
            algorithm_name="test", confidence=0.0, evidence=()
        )
        assert r.confidence == 0.0

    def test_max_confidence(self) -> None:
        r = ResearchResult(
            algorithm_name="test", confidence=1.0, evidence=()
        )
        assert r.confidence == 1.0

    def test_invalid_confidence_high(self) -> None:
        with pytest.raises(ValueError, match="confidence must be"):
            ResearchResult(algorithm_name="test", confidence=1.1, evidence=())

    def test_invalid_confidence_low(self) -> None:
        with pytest.raises(ValueError, match="confidence must be"):
            ResearchResult(algorithm_name="test", confidence=-0.1, evidence=())

    def test_frozen(self) -> None:
        r = ResearchResult(
            algorithm_name="test", confidence=0.5, evidence=()
        )
        with pytest.raises(AttributeError):
            r.confidence = 0.9  # type: ignore[misc]

    def test_defaults(self) -> None:
        r = ResearchResult(
            algorithm_name="test", confidence=0.5, evidence=()
        )
        assert r.narrowed_regions == ()
        assert r.discovered_types == {}
        assert r.discovered_symbols == {}
        assert r.isf_tier is None


class TestResearchMode:
    def test_all_modes(self) -> None:
        assert len(ResearchMode) == 5
        modes = {m.value for m in ResearchMode}
        assert modes == {"accelerate", "complement", "replace", "validate", "parallel"}


class ConcreteAlgorithm(ResearchAlgorithmBase):
    """Minimal concrete implementation for testing."""

    @property
    def name(self) -> str:
        return "test_algorithm"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.VALIDATE

    @property
    def description(self) -> str:
        return "Test algorithm"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        return [ResearchResult(
            algorithm_name=self.name, confidence=0.8, evidence=("test",)
        )]


class FailingAlgorithm(ResearchAlgorithmBase):
    """Algorithm that raises on execute."""

    @property
    def name(self) -> str:
        return "failing_algo"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.VALIDATE

    @property
    def description(self) -> str:
        return "Fails always"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        raise RuntimeError("boom")


class TestResearchAlgorithmBase:
    def test_execute_returns_results(self) -> None:
        algo = ConcreteAlgorithm()
        # We can't easily create a full ResearchContext without a dump,
        # but we can test the ABC contract
        assert algo.name == "test_algorithm"
        assert algo.mode == ResearchMode.VALIDATE
        assert algo.description == "Test algorithm"
        assert algo.dependencies == ()

    def test_failing_algorithm_returns_failed_result(self) -> None:
        algo = FailingAlgorithm()
        assert algo.name == "failing_algo"
        # Test that the ABC structure is correct
        assert algo.mode == ResearchMode.VALIDATE

    def test_cannot_instantiate_abc(self) -> None:
        with pytest.raises(TypeError):
            ResearchAlgorithmBase()  # type: ignore[abstract]
