"""Reads and scans across physically touching LiME segments.

AVML writes RAM as back-to-back 16 MiB LiME segments whose physical extents
touch exactly, with a 32-byte ``EMiL`` header between them in the file. On the
Arch 7.2.2 AVML capture the kallsyms names array crosses one of those seams, so
a read bounded by the *segment* it starts in refused it and kallsyms was
reported missing. These tests pin the fix: a seam between touching segments is
not a boundary, a gap still is, and no container byte is ever served.
"""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import Endianness, ScanRegion
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.core.memory_dump import (
    ELFCoreFormat,
    LiMEFormat,
    MemoryDump,
    RawFormat,
    _ranges_are_disjoint,
    _SegmentTable,
    coalesce_touching_ranges,
)
from pakunoda.errors import OutOfBoundsError
from tests.conftest import lime_header

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import LimeFactory

_SEG_A = b"A"
_SEG_B = b"B"
_SEG_C = b"C"
_SEG_D = b"D"
_MAGIC = struct.pack("<I", LIME_MAGIC)
_EVERYWHERE = ScanRegion(start=0, end=0x10000, alignment=1)


def _touching(lime_dump: LimeFactory, a: bytes, b: bytes) -> MemoryDump:
    """Two segments touching at ``len(a)``: the plan's canonical shape."""
    return lime_dump((0, a), (len(a), b))


@pytest.fixture
def seamed(lime_dump: LimeFactory) -> MemoryDump:
    """Three touching segments (two seams, at 0x1000 and 0x2000), then a gap.

    Layout: A at [0, 0x1000), B at [0x1000, 0x2000), C at [0x2000, 0x2100),
    hole, D at [0x9000, 0x9100). Distinct fills name which segment answered.
    """
    return lime_dump(
        (0x0, _SEG_A * 0x1000),
        (0x1000, _SEG_B * 0x1000),
        (0x2000, _SEG_C * 0x100),
        (0x9000, _SEG_D * 0x100),
    )


# ── coalesce_touching_ranges ─────────────────────────────────────────


class TestCoalesceTouchingRanges:
    def test_touching_neighbours_merge(self) -> None:
        assert coalesce_touching_ranges([(0, 0x10), (0x10, 0x20), (0x20, 0x30)]) == [
            (0, 0x30)
        ]

    def test_a_gap_keeps_ranges_apart(self) -> None:
        assert coalesce_touching_ranges([(0, 0x10), (0x11, 0x20)]) == [
            (0, 0x10),
            (0x11, 0x20),
        ]

    def test_file_order_is_kept_and_never_sorted(self) -> None:
        """Only consecutive entries merge; out-of-order touching ones do not."""
        ranges = [(0x9000, 0xA000), (0, 0x1000), (0x1000, 0x2000), (0x8000, 0x9000)]
        assert coalesce_touching_ranges(ranges) == [
            (0x9000, 0xA000),
            (0, 0x2000),
            (0x8000, 0x9000),
        ]

    def test_an_overlapping_list_is_returned_untouched(self) -> None:
        """Merging there would widen a bound past the translating segment."""
        ranges = [(0x100, 0x200), (0x200, 0x300), (0x0, 0x300)]
        result = coalesce_touching_ranges(ranges)
        assert result == ranges
        assert result is not ranges

    def test_empty(self) -> None:
        assert coalesce_touching_ranges([]) == []


# ── the advertised view ──────────────────────────────────────────────


class TestLiMERangesAreCoalesced:
    def test_touching_segments_report_as_one_range(self, seamed: MemoryDump) -> None:
        assert seamed.format.physical_ranges() == [(0, 0x2100), (0x9000, 0x9100)]
        assert seamed.format.readable_ranges() == seamed.format.physical_ranges()

    def test_translation_still_goes_through_the_segments(
        self, seamed: MemoryDump
    ) -> None:
        """Past the first seam the file offset skips one more header."""
        fmt = seamed.format
        assert fmt.physical_to_file_offset(0xFFF) == LIME_HEADER_SIZE + 0xFFF
        assert fmt.physical_to_file_offset(0x1000) == 2 * LIME_HEADER_SIZE + 0x1000

    def test_a_caller_mutating_the_list_does_not_corrupt_the_format(
        self, seamed: MemoryDump
    ) -> None:
        seamed.format.physical_ranges().clear()
        assert seamed.format.physical_ranges() == [(0, 0x2100), (0x9000, 0x9100)]


class TestRangesAreDisjoint:
    def test_touching_ranges_are_disjoint(self) -> None:
        assert _ranges_are_disjoint([(0x10, 0x20), (0, 0x10)])

    def test_an_overlap_out_of_file_order_is_caught(self) -> None:
        assert not _ranges_are_disjoint([(0x100, 0x200), (0x300, 0x400), (0, 0x101)])

    def test_a_range_nested_after_a_wide_one_is_caught(self) -> None:
        """The running maximum end, not just the previous end, decides."""
        assert not _ranges_are_disjoint([(0, 0x1000), (0x10, 0x20), (0x30, 0x40)])


# ── _SegmentTable ────────────────────────────────────────────────────


class TestSegmentTable:
    def test_disjoint_segments_out_of_file_order_resolve_by_bisection(self) -> None:
        table = _SegmentTable([(0x2000, 0x3000, 0x10), (0, 0x1000, 0x5000)])
        assert table.extent(0x2010) == (0x20, 0xFF0)
        assert table.extent(0xFFF) == (0x5FFF, 1)
        assert table.extent(0x1000) is None
        assert table.extent(-1) is None

    def test_overlapping_segments_resolve_first_match_in_file_order(self) -> None:
        table = _SegmentTable([(0x100, 0x200, 0x0), (0x0, 0x300, 0x1000)])
        assert table.extent(0x180) == (0x80, 0x80)
        assert table.extent(0x280) == (0x1280, 0x80)

    def test_empty(self) -> None:
        assert _SegmentTable([]).extent(0) is None


# ── segment_extent per format ────────────────────────────────────────


class TestSegmentExtent:
    def test_raw_is_one_segment(self) -> None:
        fmt = RawFormat(0x100)
        assert fmt.segment_extent(0x10) == (0x10, 0xF0)
        assert fmt.segment_extent(0x100) is None
        assert fmt.segment_extent(-1) is None

    def test_lime_stops_at_the_segment_end_not_the_range_end(
        self, seamed: MemoryDump
    ) -> None:
        fmt = seamed.format
        assert fmt.segment_extent(0xFF0) == (LIME_HEADER_SIZE + 0xFF0, 0x10)
        assert fmt.segment_extent(0x1000) == (2 * LIME_HEADER_SIZE + 0x1000, 0x1000)
        assert fmt.segment_extent(0x5000) is None

    def test_lime_from_bytes(self) -> None:
        data = lime_header(0x1000, 0x10FF) + b"\x00" * 0x100
        fmt = LiMEFormat(data, len(data))
        assert fmt.segment_extent(0x1080) == (LIME_HEADER_SIZE + 0x80, 0x80)
        assert fmt.segment_extent(0x1100) is None

    def test_elf_is_one_pt_load(self) -> None:
        from tests.unit.core.test_memory_dump import _make_elf32_core

        image = _make_elf32_core([(1, 4096, 0x1000, 0x100)])
        fmt = ELFCoreFormat(image, len(image))
        assert fmt.segment_extent(0x1010) == (4096 + 0x10, 0xF0)
        assert fmt.segment_extent(0x1100) is None


# ── read / read_chunk / read_cstring across a seam ───────────────────


class TestReadCrossesATouchingSeam:
    def test_the_canonical_two_segment_shape(self, lime_dump: LimeFactory) -> None:
        a, b = bytes(range(256)) * 16, bytes(reversed(range(256))) * 16
        dump = _touching(lime_dump, a, b)
        k = 0x40
        data = dump.read(len(a) - k, 2 * k)
        assert data == a[-k:] + b[:k]
        assert _MAGIC not in data

    def test_a_read_across_two_seams_is_whole(self, seamed: MemoryDump) -> None:
        data = seamed.read(0xFF0, 0x1020)
        assert data == _SEG_A * 0x10 + _SEG_B * 0x1000 + _SEG_C * 0x10

    def test_a_typed_read_straddling_a_seam(self, lime_dump: LimeFactory) -> None:
        value = 0x1122334455667788
        packed = struct.pack("<Q", value)
        dump = _touching(lime_dump, b"\x00" * 0xFFC + packed[:4], packed[4:] + b"\x00" * 4)
        assert dump.read_u64(0xFFC, Endianness.LITTLE) == value

    def test_a_read_ending_at_the_coalesced_end_is_served(
        self, seamed: MemoryDump
    ) -> None:
        assert seamed.read(0x1FF0, 0x110) == _SEG_B * 0x10 + _SEG_C * 0x100

    def test_a_read_past_the_coalesced_end_is_still_refused(
        self, seamed: MemoryDump
    ) -> None:
        """The gap after C is real: the refusal names the coalesced range."""
        with pytest.raises(OutOfBoundsError, match="leaves the physical range") as raised:
            seamed.read(0x20F0, 0x11)
        assert "[0x0, 0x2100)" in str(raised.value)

    def test_read_chunk_crosses_a_seam(self, seamed: MemoryDump) -> None:
        assert seamed.read_chunk(0xFF0, 0x20) == _SEG_A * 0x10 + _SEG_B * 0x10

    def test_read_chunk_still_clamps_at_a_gap(self, seamed: MemoryDump) -> None:
        chunk = seamed.read_chunk(0x1FF0, 0x1000)
        assert chunk == _SEG_B * 0x10 + _SEG_C * 0x100
        assert _SEG_D not in chunk
        assert _MAGIC not in chunk

    def test_read_cstring_spanning_a_seam(self, lime_dump: LimeFactory) -> None:
        dump = _touching(lime_dump, b"\x00" * 0xFFC + b"swap", b"per/0\x00" + b"\x00" * 10)
        assert dump.read_cstring(0xFFC, max_len=16) == b"swapper/0"

    def test_read_cstring_still_refuses_a_short_window_at_the_coalesced_end(
        self, lime_dump: LimeFactory
    ) -> None:
        dump = lime_dump((0, b"\x00" * 0x10), (0x10, b"abcd"), (0x9000, b"\x00" * 4))
        with pytest.raises(OutOfBoundsError, match="no terminator") as raised:
            dump.read_cstring(0x10, max_len=16)
        assert "4 byte(s)" in str(raised.value)

    def test_a_cached_segment_window_does_not_leak_into_the_next_segment(
        self, seamed: MemoryDump
    ) -> None:
        """Prime the last-segment cache in A, then read B, then A again."""
        assert seamed.read(0x10, 4) == _SEG_A * 4
        assert seamed.read(0x1010, 4) == _SEG_B * 4
        assert seamed.read(0xFFE, 4) == _SEG_A * 2 + _SEG_B * 2
        assert seamed.read(0x2000, 4) == _SEG_C * 4


class TestElfCoreTouchingLoadsAreStitched:
    """Coalescing happens in `MemoryDump`, so every format's seams are crossed."""

    def test_a_read_across_two_touching_pt_loads(self, tmp_path: Path) -> None:
        from tests.unit.core.test_memory_dump import _make_elf64_core

        # PT_LOAD A: phys [0x1000, 0x1100) at file 0x200; B: phys [0x1100, 0x1200)
        # at file 0x400. The file bytes between them are a marker, not memory.
        loads = [(1, 0x200, 0x1000, 0x100), (1, 0x400, 0x1100, 0x100)]
        image = bytearray(_make_elf64_core(loads))
        image[0x200:0x300] = _SEG_A * 0x100
        image[0x300:0x400] = b"X" * 0x100
        image[0x400:0x500] = _SEG_B * 0x100
        path = tmp_path / "touching.elf"
        path.write_bytes(bytes(image))
        with MemoryDump(path) as dump:
            assert dump.format.physical_ranges() == [(0x1000, 0x1100), (0x1100, 0x1200)]
            assert dump.read(0x10F0, 0x20) == _SEG_A * 0x10 + _SEG_B * 0x10
            assert dump.scan_pattern(_SEG_A + _SEG_B, [_EVERYWHERE]) == [0x10FF]


# ── scans across a seam ──────────────────────────────────────────────


def _seamed_with_markers(lime_dump: LimeFactory) -> MemoryDump:
    """``SEAM`` at 0xF80 (inside the window), straddling 0x1000, and at 0x1100."""
    a = bytearray(0x1000)
    b = bytearray(0x1000)
    a[0xF80:0xF84] = b"SEAM"
    a[0xFFE:0x1000] = b"SE"
    b[0x0:0x2] = b"AM"
    b[0x100:0x104] = b"SEAM"
    return _touching(lime_dump, bytes(a), bytes(b))


class TestScansCrossATouchingSeam:
    def test_scan_pattern_finds_a_straddling_hit_in_order_once(
        self, lime_dump: LimeFactory
    ) -> None:
        dump = _seamed_with_markers(lime_dump)
        assert dump.scan_pattern(b"SEAM", [_EVERYWHERE]) == [0xF80, 0xFFE, 0x1100]

    def test_max_results_is_global_across_the_seam(self, lime_dump: LimeFactory) -> None:
        dump = _seamed_with_markers(lime_dump)
        assert dump.scan_pattern(b"SEAM", [_EVERYWHERE], max_results=2) == [0xF80, 0xFFE]
        assert dump.scan_regex(re.compile(b"SEAM"), [_EVERYWHERE], max_results=1) == [
            0xF80
        ]

    def test_alignment_applies_to_seam_hits(self, lime_dump: LimeFactory) -> None:
        dump = _seamed_with_markers(lime_dump)
        region = ScanRegion(start=0, end=0x10000, alignment=4)
        assert dump.scan_pattern(b"SEAM", [region]) == [0xF80, 0x1100]
        assert dump.scan_patterns([b"SEAM"], [region]) == [0xF80, 0x1100]

    def test_scan_patterns_and_scan_regex_agree(self, lime_dump: LimeFactory) -> None:
        dump = _seamed_with_markers(lime_dump)
        expected = [0xF80, 0xFFE, 0x1100]
        assert dump.scan_patterns([b"SEAM", b"NOPE"], [_EVERYWHERE]) == expected
        assert dump.scan_regex(re.compile(b"SEAM"), [_EVERYWHERE]) == expected

    def test_a_lookahead_crossing_the_seam_is_found(self, lime_dump: LimeFactory) -> None:
        """The match itself ends before the seam; only its lookahead crosses."""
        dump = _touching(lime_dump, b"\x00" * 0xFFD + b"XYY", b"YY" + b"\x00" * 0xFFE)
        assert dump.scan_regex(re.compile(rb"X(?=YYYY)"), [_EVERYWHERE]) == [0xFFD]

    def test_container_headers_are_never_matched(self, seamed: MemoryDump) -> None:
        assert seamed.scan_pattern(_MAGIC, [_EVERYWHERE]) == []
        assert seamed.scan_regex(re.compile(re.escape(_MAGIC)), [_EVERYWHERE]) == []

    def test_a_region_clipped_inside_the_window_does_not_see_outside_it(
        self, lime_dump: LimeFactory
    ) -> None:
        """A region ending at the seam must not report the straddling hit."""
        dump = _seamed_with_markers(lime_dump)
        region = ScanRegion(start=0, end=0x1000, alignment=1)
        assert dump.scan_pattern(b"SEAM", [region]) == [0xF80]

    def test_a_hit_straddling_a_gap_is_not_invented(self, lime_dump: LimeFactory) -> None:
        dump = lime_dump((0, b"\x00" * 0xFFE + b"SE"), (0x9000, b"AM" + b"\x00" * 0xFE))
        assert dump.scan_pattern(b"SEAM", [_EVERYWHERE]) == []
