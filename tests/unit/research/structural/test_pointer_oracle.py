"""Tests for PointerOracle algorithm."""
from __future__ import annotations

import struct

import pytest

from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.structural.pointer_oracle import PointerOracle, _cluster_pages


class MockArch:
    """Minimal arch mock for testing."""

    name = "x86_64"
    kernel_text_vaddr_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)
    kernel_va_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    class endianness:
        value = "<"

    @staticmethod
    def mask_pointer(value: int) -> int:
        return value

    @classmethod
    def is_kernel_va(cls, value: int) -> bool:
        # A7: PointerOracle now calls arch.is_kernel_va instead of inline
        # va_lo<=value<=va_hi. Mock matches the production helper.
        lo, hi = cls.kernel_va_range
        return lo <= cls.mask_pointer(value) <= hi


class MockDump:
    """Minimal dump mock with planted pointers."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]

    def find(self, pattern: bytes, offset: int = 0) -> int:
        return self._data.find(pattern, offset)


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"pointer_oracle"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


def _build_dump_with_pointers(size: int = 65536, pointer_count: int = 50) -> bytes:
    """Build synthetic dump with planted kernel VA pointers."""
    data = bytearray(size)
    # Plant kernel VA pointers at known locations
    va_base = 0xFFFF_8880_0000_0000
    for i in range(pointer_count):
        offset = 4096 + i * 8  # All in same page (page 1)
        struct.pack_into("<Q", data, offset, va_base + i * 0x100)
    return bytes(data)


class TestPointerOracle:
    def test_name(self) -> None:
        oracle = PointerOracle()
        assert oracle.name == "pointer_oracle"

    def test_detects_planted_pointers(self) -> None:
        data = _build_dump_with_pointers(size=65536, pointer_count=50)
        dump = MockDump(data)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
        )
        results = PointerOracle().execute(context)
        assert len(results) == 1
        assert results[0].confidence > 0.0
        assert results[0].metadata.get("total_pointers", 0) >= 10

    def test_empty_dump_returns_zero_confidence(self) -> None:
        data = bytes(65536)  # All zeros
        dump = MockDump(data)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
        )
        results = PointerOracle().execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0


class TestClusterPages:
    def test_single_page(self) -> None:
        pages = [(10, 5)]
        clusters = _cluster_pages(pages)
        assert len(clusters) == 1

    def test_adjacent_pages_cluster(self) -> None:
        pages = [(10, 5), (11, 3), (12, 4)]
        clusters = _cluster_pages(pages)
        assert len(clusters) == 1

    def test_distant_pages_separate(self) -> None:
        pages = [(10, 5), (100, 3)]
        clusters = _cluster_pages(pages)
        assert len(clusters) == 2

    def test_empty_input(self) -> None:
        clusters = _cluster_pages([])
        assert clusters == []

    def test_gap_threshold_boundary(self) -> None:
        # Pages exactly at gap_threshold apart should cluster
        pages = [(10, 5), (26, 3)]  # gap = 16, default threshold = 16
        clusters = _cluster_pages(pages)
        assert len(clusters) == 1

    def test_gap_beyond_threshold(self) -> None:
        # Pages just beyond gap_threshold should separate
        pages = [(10, 5), (27, 3)]  # gap = 17, default threshold = 16
        clusters = _cluster_pages(pages)
        assert len(clusters) == 2
