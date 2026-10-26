"""Tests for InitTaskFinder algorithm."""

from __future__ import annotations

import struct

from pakunoda.research.base import ResearchMode
from pakunoda.research.structural.init_task_finder import InitTaskFinder, _detect_la57


class MockDump:
    """Minimal dump mock for LA57 detection tests."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset + size > len(self._data):
            raise ValueError("out of bounds")
        return self._data[offset : offset + size]


class TestInitTaskFinder:
    def test_name(self) -> None:
        finder = InitTaskFinder()
        assert finder.name == "init_task_finder"

    def test_mode(self) -> None:
        finder = InitTaskFinder()
        assert finder.mode == ResearchMode.COMPLEMENT

    def test_no_dependencies(self) -> None:
        finder = InitTaskFinder()
        assert finder.dependencies == ()

    def test_description(self) -> None:
        finder = InitTaskFinder()
        assert "swapper" in finder.description or "init_task" in finder.description


class TestDetectLA57:
    def test_normal_paging_not_la57(self) -> None:
        """Dump with only 0xFFFF-prefixed pointers -> not LA57."""
        size = 16384
        data = bytearray(size)
        center = size // 2
        # Plant normal pointers near center
        for i in range(20):
            offset = center + i * 8
            if offset + 8 <= size:
                struct.pack_into("<Q", data, offset, 0xFFFF_8880_0000_0000 + i * 0x1000)
        result = _detect_la57(MockDump(bytes(data)), center, "<")
        assert result is False

    def test_la57_detected(self) -> None:
        """Dump with majority 0xFF00-prefixed pointers -> LA57."""
        size = 16384
        data = bytearray(size)
        center = size // 2
        # Plant LA57 pointers near center
        for i in range(20):
            offset = center + i * 8
            if offset + 8 <= size:
                struct.pack_into("<Q", data, offset, 0xFF00_8880_0000_0000 + i * 0x1000)
        result = _detect_la57(MockDump(bytes(data)), center, "<")
        assert result is True

    def test_empty_region_not_la57(self) -> None:
        """All-zero dump -> not LA57."""
        data = bytes(16384)
        result = _detect_la57(MockDump(data), 8192, "<")
        assert result is False
