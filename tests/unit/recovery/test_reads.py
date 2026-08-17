"""Tests for the small shared primitives in `pakunoda.recovery._reads`.

`containing_segment` was extracted from `system_map._read_window` and
`kobject._read_window` (R36): both needed "find the `physical_ranges` segment
holding this physical address" before doing something different with the
result, so only that lookup moved here. These tests pin its three cases: a
hit, a miss, and the boundary convention (`start <= addr < end`) both original
docstrings already relied on.
"""

from __future__ import annotations

from pakunoda.recovery._reads import containing_segment


class _FakeFormat:
    """Stand-in for ``DumpFormat``: only ``physical_ranges`` is touched."""

    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _FakeDump:
    """Stand-in for ``MemoryDump``: only ``format.physical_ranges()`` is touched."""

    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self.format = _FakeFormat(ranges)


class TestContainingSegment:
    def test_returns_the_segment_holding_the_address(self) -> None:
        dump = _FakeDump([(0x1000, 0x2000), (0x5000, 0x6000)])

        assert containing_segment(dump, 0x5500) == (0x5000, 0x6000)

    def test_returns_none_for_an_address_in_no_segment(self) -> None:
        dump = _FakeDump([(0x1000, 0x2000), (0x5000, 0x6000)])

        assert containing_segment(dump, 0x3000) is None

    def test_returns_none_when_there_are_no_segments_at_all(self) -> None:
        dump = _FakeDump([])

        assert containing_segment(dump, 0x1000) is None

    def test_the_start_boundary_belongs_to_the_segment(self) -> None:
        """`start <= addr < end`: an address exactly at a segment's start is in it."""
        dump = _FakeDump([(0x1000, 0x2000)])

        assert containing_segment(dump, 0x1000) == (0x1000, 0x2000)

    def test_the_end_boundary_belongs_to_the_next_segment_not_this_one(self) -> None:
        """`start <= addr < end`: an address exactly at a segment's end is NOT in
        it -- it belongs to whichever segment starts there, or to no segment."""
        dump = _FakeDump([(0x1000, 0x2000), (0x2000, 0x3000)])

        assert containing_segment(dump, 0x2000) == (0x2000, 0x3000)

    def test_an_address_at_the_end_of_the_last_segment_matches_nothing(self) -> None:
        dump = _FakeDump([(0x1000, 0x2000)])

        assert containing_segment(dump, 0x2000) is None
