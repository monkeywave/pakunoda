"""Tests for the small shared primitives in `pakunoda.recovery._reads`.

`containing_segment` was extracted from `system_map._read_window` and
`kobject._read_window` (R36): both needed "find the `physical_ranges` segment
holding this physical address" before doing something different with the
result, so only that lookup moved here. These tests pin its three cases: a
hit, a miss, and the boundary convention (`start <= addr < end`) both original
docstrings already relied on.

`read_validated_ascii` is the shared refusal ladder the string carves in
`kernel_tables` both used verbatim (source paths and tracepoint names). Its
tests pin that every rung declines with None -- bad address, unmapped address,
out-of-bounds read, non-ASCII bytes, predicate rejection -- and that only a
readable ASCII string the predicate accepts comes back as text.
"""

from __future__ import annotations

from pakunoda.errors import OutOfBoundsError
from pakunoda.recovery._reads import containing_segment, read_validated_ascii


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


class _FakeStringDump:
    """Stand-in for ``MemoryDump``: one segment over a byte buffer at *start*.

    *segment_end* may claim more than the buffer holds, so a mapped address
    whose bytes are not actually backed exercises the out-of-bounds rung.
    """

    def __init__(
        self, data: bytes, start: int = 0x1000, segment_end: int | None = None
    ) -> None:
        self._data = data
        self._start = start
        end = start + len(data) if segment_end is None else segment_end
        self.format = _FakeFormat([(start, end)])

    def read_cstring(self, phys: int, max_len: int = 256) -> bytes:
        offset = phys - self._start
        if offset < 0 or offset >= len(self._data):
            raise OutOfBoundsError(f"read at {phys:#x} outside the buffer")
        window = self._data[offset : offset + max_len]
        null_pos = window.find(b"\x00")
        return window[:null_pos] if null_pos >= 0 else window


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


class TestReadValidatedAscii:
    def test_a_readable_string_the_predicate_accepts_is_returned(self) -> None:
        dump = _FakeStringDump(b"kernel/sched/core.c\x00")

        text = read_validated_ascii(dump, 0x1000, 256, lambda t: t.endswith(".c"))

        assert text == "kernel/sched/core.c"

    def test_a_non_positive_address_declines(self) -> None:
        dump = _FakeStringDump(b"name\x00", start=0)

        assert read_validated_ascii(dump, 0, 256, lambda t: True) is None
        assert read_validated_ascii(dump, -8, 256, lambda t: True) is None

    def test_an_address_in_no_segment_declines(self) -> None:
        dump = _FakeStringDump(b"name\x00", start=0x1000)

        assert read_validated_ascii(dump, 0x9000, 256, lambda t: True) is None

    def test_an_out_of_bounds_read_declines_rather_than_raises(self) -> None:
        # The segment claims 0x100 bytes but only 4 are backed, so the
        # address is mapped and the read itself raises -- the rung under test.
        dump = _FakeStringDump(b"stub", start=0x1000, segment_end=0x1100)

        assert read_validated_ascii(dump, 0x1080, 256, lambda t: True) is None

    def test_non_ascii_bytes_decline(self) -> None:
        dump = _FakeStringDump(b"\xffname\x00")

        assert read_validated_ascii(dump, 0x1000, 256, lambda t: True) is None

    def test_a_string_the_predicate_rejects_declines(self) -> None:
        dump = _FakeStringDump(b"not a path\x00")

        assert read_validated_ascii(dump, 0x1000, 256, lambda t: False) is None
