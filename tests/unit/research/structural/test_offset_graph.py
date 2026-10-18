"""Tests for OffsetGraph algorithm."""
from __future__ import annotations

import struct

import pytest

from pakunoda.research.base import ResearchContext, ResearchMode, ResearchResult
from pakunoda.research.structural.offset_graph import (
    DirectedEdge,
    OffsetGraph,
    OffsetGraphData,
)

# ---------------------------------------------------------------------------
# Mocks (following test_pointer_oracle.py patterns)
# ---------------------------------------------------------------------------

PAGE_OFFSET_BASE = 0xFFFF_8880_0000_0000


class MockArch:
    """Minimal arch mock for testing."""

    name = "x86_64"
    kernel_va_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    class endianness:  # noqa: N801 - duck-types the arch.endianness attribute (arch.endianness.value)
        value = "<"

    @classmethod
    def is_kernel_va(cls, value: int) -> bool:
        lo, hi = cls.kernel_va_range
        return lo <= value <= hi


class MockRawFormat:
    """Mock raw dump format: single contiguous range."""

    def __init__(self, size: int) -> None:
        self._size = size

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self._size)]


class MockDump:
    """Minimal dump mock with planted pointers."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._format = MockRawFormat(len(data))

    def __len__(self) -> int:
        return len(self._data)

    @property
    def format(self) -> MockRawFormat:
        return self._format

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"offset_graph"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_oracle_result(pointer_locations: list[int]) -> ResearchResult:
    """Build a mock pointer_oracle result with given PA locations."""
    return ResearchResult(
        algorithm_name="pointer_oracle",
        confidence=0.8,
        evidence=("mock",),
        metadata={"pointer_locations": pointer_locations},
    )


def _make_dm_result(page_offset_base: int | None) -> ResearchResult:
    """Build a mock direct_mapping result with given page_offset_base."""
    syms: dict[str, int] = {}
    if page_offset_base is not None:
        syms["page_offset_base"] = page_offset_base
    return ResearchResult(
        algorithm_name="direct_mapping",
        confidence=0.7,
        evidence=("mock",),
        discovered_symbols=syms,
    )


def _build_context(
    data: bytes,
    pointer_locations: list[int] | None = None,
    page_offset_base: int | None = PAGE_OFFSET_BASE,
) -> ResearchContext:
    """Build a ResearchContext with optional prior_research results."""
    prior: dict[str, list[ResearchResult]] = {}
    if pointer_locations is not None:
        prior["pointer_oracle"] = [_make_oracle_result(pointer_locations)]
    if page_offset_base is not None:
        prior["direct_mapping"] = [_make_dm_result(page_offset_base)]
    return ResearchContext(
        dump=MockDump(data),  # type: ignore[arg-type]
        arch=MockArch(),  # type: ignore[arg-type]
        config=MockConfig(),  # type: ignore[arg-type]
        prior_research=prior,
    )


# ---------------------------------------------------------------------------
# Tests: class basics
# ---------------------------------------------------------------------------


class TestOffsetGraphBasics:
    def test_name(self) -> None:
        assert OffsetGraph().name == "offset_graph"

    def test_dependencies(self) -> None:
        deps = OffsetGraph().dependencies
        assert "pointer_oracle" in deps
        assert "direct_mapping" in deps

    def test_mode_is_complement(self) -> None:
        assert OffsetGraph().mode == ResearchMode.COMPLEMENT


# ---------------------------------------------------------------------------
# Tests: _execute early exits
# ---------------------------------------------------------------------------


class TestOffsetGraphEarlyExits:
    def test_no_pointer_oracle_results(self) -> None:
        """No pointer_oracle in prior_research -> confidence 0.0."""
        data = bytes(4096)
        ctx = _build_context(data, pointer_locations=None)
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_empty_pointer_locations(self) -> None:
        """pointer_oracle present but empty list -> confidence 0.0."""
        data = bytes(4096)
        ctx = _build_context(data, pointer_locations=[])
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_no_page_offset_base(self) -> None:
        """No page_offset_base from direct_mapping -> confidence 0.0."""
        data = bytes(4096)
        # Provide pointer_oracle but no direct_mapping
        prior: dict[str, list[ResearchResult]] = {
            "pointer_oracle": [_make_oracle_result([0x100])],
            "direct_mapping": [_make_dm_result(None)],
        }
        ctx = ResearchContext(
            dump=MockDump(data),  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            prior_research=prior,
        )
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_no_direct_mapping_results_at_all(self) -> None:
        """direct_mapping key missing entirely -> confidence 0.0."""
        data = bytes(4096)
        prior: dict[str, list[ResearchResult]] = {
            "pointer_oracle": [_make_oracle_result([0x100])],
        }
        ctx = ResearchContext(
            dump=MockDump(data),  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            prior_research=prior,
        )
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0


# ---------------------------------------------------------------------------
# Tests: _execute with valid inputs
# ---------------------------------------------------------------------------


class TestOffsetGraphExecution:
    def test_valid_inputs_produce_edges_in_va_space(self) -> None:
        """Edges source and target must both be in kernel VA range."""
        size = 65536
        data = bytearray(size)
        va_lo, va_hi = MockArch.kernel_va_range

        # Plant kernel VA pointers at multiple physical offsets.
        # Each pointer location has another kernel VA at offset 0.
        ptr_pa_list: list[int] = []
        target_va = 0xFFFF_8880_DEAD_0000
        for i in range(10):
            pa = 0x1000 + i * 64  # physical addresses, aligned
            struct.pack_into("<Q", data, pa, target_va + i * 8)
            ptr_pa_list.append(pa)

        ctx = _build_context(bytes(data), pointer_locations=ptr_pa_list)
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        result = results[0]

        graph_data: OffsetGraphData | None = result.metadata.get("graph_data")
        if graph_data is not None and graph_data.graphs:
            for edges in graph_data.graphs.values():
                for edge in edges:
                    assert va_lo <= edge.source <= va_hi, (
                        f"source {edge.source:#x} not in kernel VA range"
                    )
                    assert va_lo <= edge.target <= va_hi, (
                        f"target {edge.target:#x} not in kernel VA range"
                    )

    def test_source_equals_phys_plus_page_offset_base(self) -> None:
        """Verify that source VA = physical_address + page_offset_base."""
        size = 65536
        data = bytearray(size)

        # Plant 4 pointers at different PAs, each with a kernel VA at offset 0.
        # Need >= 3 edges at offset 0 to cross the significance threshold.
        ptr_pa_list: list[int] = []
        targets: list[int] = []
        for i in range(4):
            pa = 0x1000 + i * 256
            target = 0xFFFF_9999_0000_0000 + i * 0x1000
            struct.pack_into("<Q", data, pa, target)
            ptr_pa_list.append(pa)
            targets.append(target)

        ctx = _build_context(bytes(data), pointer_locations=ptr_pa_list)
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        result = results[0]

        graph_data: OffsetGraphData | None = result.metadata.get("graph_data")
        assert graph_data is not None, "Expected graph_data in metadata"

        # The edges at offset 0 should have source == ptr_pa + page_offset_base
        edges_at_0 = graph_data.graphs.get(0, [])
        assert len(edges_at_0) >= 3, f"Expected >= 3 edges at offset 0, got {len(edges_at_0)}"

        # Verify each edge: source = PA + page_offset_base
        for edge in edges_at_0:
            expected_pa = edge.source - PAGE_OFFSET_BASE
            assert expected_pa in ptr_pa_list, (
                f"Edge source {edge.source:#x} does not correspond to any planted PA"
            )
            assert edge.target in targets, (
                f"Edge target {edge.target:#x} not in planted targets"
            )

    def test_non_kernel_va_values_not_added_as_edges(self) -> None:
        """Values that are not kernel VAs should not produce edges."""
        size = 65536
        data = bytearray(size)

        ptr_pa = 0x1000
        # Plant a user-space address (not kernel VA) at offset 0
        struct.pack_into("<Q", data, ptr_pa, 0x0000_7FFF_1234_5678)
        # Plant zero at offset 8
        struct.pack_into("<Q", data, ptr_pa + 8, 0)

        ctx = _build_context(bytes(data), pointer_locations=[ptr_pa])
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1

        graph_data = results[0].metadata.get("graph_data")
        if graph_data is not None:
            # No edges should exist at offset 0 or 8 since values are not kernel VAs
            assert len(graph_data.graphs.get(0, [])) == 0
            assert len(graph_data.graphs.get(8, [])) == 0

    def test_multiple_offsets_produce_separate_graphs(self) -> None:
        """Pointers at different offsets within same struct produce separate graphs."""
        size = 65536
        data = bytearray(size)
        target_va_1 = 0xFFFF_8880_AAAA_0000
        target_va_2 = 0xFFFF_8880_BBBB_0000

        # Plant enough pointers to exceed the significance threshold (>= 3).
        ptr_pa_list: list[int] = []
        for i in range(5):
            pa = 0x1000 + i * 256  # spread out so each is separate
            # offset 0: kernel VA target 1
            struct.pack_into("<Q", data, pa, target_va_1 + i * 0x10)
            # offset 8: kernel VA target 2
            struct.pack_into("<Q", data, pa + 8, target_va_2 + i * 0x10)
            ptr_pa_list.append(pa)

        ctx = _build_context(bytes(data), pointer_locations=ptr_pa_list)
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1

        graph_data: OffsetGraphData | None = results[0].metadata.get("graph_data")
        assert graph_data is not None

        # Both offset 0 and offset 8 should have edges
        assert len(graph_data.graphs.get(0, [])) >= 3
        assert len(graph_data.graphs.get(8, [])) >= 3

    def test_confidence_scales_with_significant_offsets(self) -> None:
        """More significant offsets -> higher confidence (up to 0.8 cap)."""
        size = 65536
        data = bytearray(size)

        # Plant pointers at many different offsets to get many significant offsets.
        ptr_pa_list: list[int] = []
        for i in range(10):
            pa = 0x1000 + i * 512
            for off_idx in range(8):  # 8 different offsets, each 8-byte aligned
                target = 0xFFFF_8880_0000_0000 + (i * 8 + off_idx) * 0x100
                struct.pack_into("<Q", data, pa + off_idx * 8, target)
            ptr_pa_list.append(pa)

        ctx = _build_context(bytes(data), pointer_locations=ptr_pa_list)
        results = OffsetGraph().execute(ctx)
        assert len(results) == 1
        # With 8+ significant offsets, confidence should be > 0.2
        assert results[0].confidence > 0.2


# ---------------------------------------------------------------------------
# Tests: DirectedEdge and OffsetGraphData dataclasses
# ---------------------------------------------------------------------------


class TestDirectedEdge:
    def test_frozen(self) -> None:
        edge = DirectedEdge(source=1, target=2)
        with pytest.raises(AttributeError):
            edge.source = 3  # type: ignore[misc]

    def test_equality(self) -> None:
        e1 = DirectedEdge(source=0xA, target=0xB)
        e2 = DirectedEdge(source=0xA, target=0xB)
        assert e1 == e2


class TestOffsetGraphData:
    def test_default_factory(self) -> None:
        gd = OffsetGraphData()
        assert len(gd.graphs) == 0
        assert len(gd.edge_counts) == 0

    def test_defaultdict_behavior(self) -> None:
        gd = OffsetGraphData()
        gd.graphs[42].append(DirectedEdge(source=1, target=2))
        assert len(gd.graphs[42]) == 1
        gd.edge_counts[42] += 1
        assert gd.edge_counts[42] == 1
