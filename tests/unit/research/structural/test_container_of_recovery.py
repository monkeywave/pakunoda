"""Tests for ContainerOfRecovery algorithm."""
from __future__ import annotations

import pytest

from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.structural.chain_classifier import Chain
from pakunoda.research.structural.container_of_recovery import (
    AdjustedChain,
    ContainerOfRecovery,
    _compute_stride,
    _estimate_container_of,
)

# ---------------------------------------------------------------------------
# Mocks (mirror test_pointer_oracle.py patterns)
# ---------------------------------------------------------------------------


class MockArch:
    """Minimal arch mock for testing."""

    name = "x86_64"
    page_size = 4096
    kernel_text_vaddr_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)
    kernel_va_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    class endianness:  # noqa: N801 - duck-types the arch.endianness attribute (arch.endianness.value)
        value = "<"

    @staticmethod
    def mask_pointer(value: int) -> int:
        return value

    @classmethod
    def is_kernel_va(cls, value: int) -> bool:
        lo, hi = cls.kernel_va_range
        return lo <= cls.mask_pointer(value) <= hi


class MockArch16K(MockArch):
    """ARM64-style arch with 16K pages."""

    name = "arm64"
    page_size = 16384


class MockDump:
    """Minimal dump mock."""

    def __init__(self, data: bytes = b"") -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    @property
    def format(self) -> object:
        return None

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"container_of_recovery"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


def _make_context(
    prior_research: dict[str, list[ResearchResult]] | None = None,
    arch: MockArch | None = None,
) -> ResearchContext:
    """Build a ResearchContext with sensible defaults."""
    return ResearchContext(
        dump=MockDump(),  # type: ignore[arg-type]
        arch=arch or MockArch(),  # type: ignore[arg-type]
        config=MockConfig(),  # type: ignore[arg-type]
        prior_research=prior_research or {},
    )


def _make_chain_result(chains: list[Chain]) -> ResearchResult:
    """Wrap chains in a ResearchResult like ChainClassifier emits."""
    return ResearchResult(
        algorithm_name="chain_classifier",
        confidence=0.8,
        evidence=("mock",),
        metadata={"chains": chains},
    )


# ===================================================================
# Tests for _compute_stride
# ===================================================================


class TestComputeStride:
    """Tests for _compute_stride helper."""

    def test_uniform_stride(self) -> None:
        nodes = tuple(0x1000 + i * 256 for i in range(10))
        assert _compute_stride(nodes) == 256

    def test_majority_stride_above_50_percent(self) -> None:
        # 7 gaps of 512, 2 gaps of 1024 => 512 wins (7/9 > 50%)
        nodes_list = [0x1000]
        for _ in range(7):
            nodes_list.append(nodes_list[-1] + 512)
        nodes_list.append(nodes_list[-1] + 1024)
        nodes_list.append(nodes_list[-1] + 1024)
        assert _compute_stride(tuple(nodes_list)) == 512

    def test_no_majority_returns_none(self) -> None:
        # 3 different strides with equal counts (1 each) => none > 50%
        # But 1/3 < 0.5 so None. Need more variety.
        # 5 gaps: 100, 200, 300, 400, 500 => all unique, each 1/5 < 50%
        nodes = (0x1000, 0x1064, 0x112C, 0x1258, 0x13C0, 0x1584)
        # Gaps: 100, 200, 300, 360, 452 — all different, all in [64,16384]
        result = _compute_stride(nodes)
        # Each stride appears once out of 5 -> 1/5 = 20% < 50%
        assert result is None

    def test_strides_outside_range_filtered(self) -> None:
        # All gaps < 64 => filtered out => None
        nodes = tuple(0x1000 + i * 32 for i in range(10))
        assert _compute_stride(nodes) is None

    def test_strides_above_max_filtered(self) -> None:
        # All gaps > 16384 => filtered out => None
        nodes = tuple(0x1000 + i * 20000 for i in range(5))
        assert _compute_stride(nodes) is None

    def test_single_node_returns_none(self) -> None:
        assert _compute_stride((0x1000,)) is None

    def test_two_nodes_in_range(self) -> None:
        # Distance 1024, in [64, 16384] => returned
        assert _compute_stride((0x1000, 0x1400)) == 1024

    def test_two_nodes_out_of_range(self) -> None:
        # Distance 32 < 64 => filtered => None
        assert _compute_stride((0x1000, 0x1020)) is None

    def test_empty_tuple_returns_none(self) -> None:
        assert _compute_stride(()) is None


# ===================================================================
# Tests for _estimate_container_of
# ===================================================================


class TestEstimateContainerOf:
    """Tests for _estimate_container_of helper."""

    def test_all_same_offset(self) -> None:
        # All nodes at offset 128 within stride 256, page-aligned base
        stride = 256
        base = 0x1000  # page-aligned
        offset = 128
        nodes = tuple(base + i * stride + offset for i in range(5))
        result = _estimate_container_of(nodes, stride)
        assert result == offset

    def test_mixed_offsets_returns_most_common(self) -> None:
        stride = 256
        base = 0x1000
        # 4 nodes at offset 64, 1 node at offset 128
        nodes = tuple(base + i * stride + 64 for i in range(4))
        nodes += (base + 5 * stride + 128,)
        result = _estimate_container_of(nodes, stride)
        assert result == 64

    def test_empty_nodes_returns_zero(self) -> None:
        assert _estimate_container_of((), stride=256) == 0

    def test_non_4k_page_size(self) -> None:
        stride = 512
        # 16K page boundary
        base = 0x4000  # 16384-aligned
        offset = 200
        nodes = tuple(base + i * stride + offset for i in range(5))
        result = _estimate_container_of(nodes, stride, page_size=16384)
        assert result == offset


# ===================================================================
# Tests for ContainerOfRecovery class
# ===================================================================


class TestContainerOfRecoveryProperties:
    """Test metadata properties of the algorithm."""

    def test_name(self) -> None:
        algo = ContainerOfRecovery()
        assert algo.name == "container_of_recovery"

    def test_dependencies(self) -> None:
        algo = ContainerOfRecovery()
        assert algo.dependencies == ("chain_classifier",)


class TestContainerOfRecoveryExecute:
    """Tests for _execute method."""

    def test_no_chain_classifier_results(self) -> None:
        ctx = _make_context(prior_research={})
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "no chain data" in results[0].evidence[0]

    def test_empty_chains(self) -> None:
        chain_result = ResearchResult(
            algorithm_name="chain_classifier",
            confidence=0.8,
            evidence=("mock",),
            metadata={"chains": []},
        )
        ctx = _make_context(
            prior_research={"chain_classifier": [chain_result]},
        )
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "no chains to process" in results[0].evidence[0]

    def test_chains_with_fewer_than_3_nodes_skipped(self) -> None:
        short_chain = Chain(
            offset_x=8,
            nodes=(0x1000, 0x1100),
            is_circular=False,
            is_doubly_linked=False,
        )
        chain_result = _make_chain_result([short_chain])
        ctx = _make_context(
            prior_research={"chain_classifier": [chain_result]},
        )
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)
        assert len(results) == 1
        # No chains survived => low confidence fallback
        assert results[0].confidence == pytest.approx(0.1)
        assert "no chains with computable stride" in results[0].evidence[0]

    def test_valid_chain_produces_adjusted_chain(self) -> None:
        stride = 256
        base = 0x1000  # page-aligned
        container_of_offset = 64
        node_count = 6

        nodes = tuple(
            base + i * stride + container_of_offset for i in range(node_count)
        )
        chain = Chain(
            offset_x=8,
            nodes=nodes,
            is_circular=True,
            is_doubly_linked=True,
        )
        chain_result = _make_chain_result([chain])
        ctx = _make_context(
            prior_research={"chain_classifier": [chain_result]},
        )
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)

        assert len(results) == 1
        assert results[0].confidence > 0.0
        adjusted_chains = results[0].metadata["adjusted_chains"]
        assert len(adjusted_chains) == 1

        ac = adjusted_chains[0]
        assert isinstance(ac, AdjustedChain)
        assert ac.stride == stride
        assert ac.container_of_offset == container_of_offset
        assert ac.original_nodes == nodes
        assert ac.is_circular is True
        assert ac.is_doubly_linked is True
        # Each adjusted node should be original - container_of_offset
        for orig, adj in zip(nodes, ac.nodes, strict=False):
            assert adj == orig - container_of_offset

    def test_multiple_valid_chains_increase_confidence(self) -> None:
        chains = []
        for chain_idx in range(4):
            base = 0x1000 + chain_idx * 0x10000
            stride = 256
            offset = 64
            nodes = tuple(base + i * stride + offset for i in range(5))
            chains.append(
                Chain(
                    offset_x=8 * (chain_idx + 1),
                    nodes=nodes,
                    is_circular=False,
                    is_doubly_linked=False,
                ),
            )
        chain_result = _make_chain_result(chains)
        ctx = _make_context(
            prior_research={"chain_classifier": [chain_result]},
        )
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)

        assert len(results) == 1
        # confidence = min(0.8, 0.3 + 0.1 * 4) = 0.7
        assert results[0].confidence == pytest.approx(0.7)
        assert len(results[0].metadata["adjusted_chains"]) == 4

    def test_uses_arch_page_size(self) -> None:
        """Verify that a non-default page_size from arch is respected."""
        stride = 512
        base = 0x4000  # 16K-aligned
        container_of_offset = 200
        nodes = tuple(base + i * stride + container_of_offset for i in range(5))
        chain = Chain(
            offset_x=16,
            nodes=nodes,
            is_circular=False,
            is_doubly_linked=False,
        )
        chain_result = _make_chain_result([chain])
        ctx = _make_context(
            prior_research={"chain_classifier": [chain_result]},
            arch=MockArch16K(),  # type: ignore[arg-type]
        )
        algo = ContainerOfRecovery()
        results = algo._execute(ctx)

        adjusted = results[0].metadata["adjusted_chains"]
        assert len(adjusted) == 1
        assert adjusted[0].container_of_offset == container_of_offset
