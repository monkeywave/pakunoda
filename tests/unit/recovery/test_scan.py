"""The shared physical-sweep primitives in `recovery._scan`.

`iter_scan_chunks` was extracted from `module_list` once `kernel_tables` needed
the same tiling. These tests pin the two properties every caller relies on: the
chunks tile a segment with no frame missed at a boundary, and a stand-in dump
that returns a short buffer ends the segment rather than walking the stride
backward forever.

`physical_regions` and `UNCAPPED` are the signature-sweep half of the module,
and they carry two decisions worth pinning rather than re-deriving at each call
site: the regions follow `physical_ranges` rather than `readable_ranges`, so an
anchored `/proc/kcore`'s vmalloc window is not swept twice for records it cannot
hold; and a carve that wants every hit has to say so, because both scan entry
points default `max_results` to 1024 and a truncated sweep is otherwise
indistinguishable from a dump holding fewer records.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import physical_regions
from pakunoda.core.memory_dump import ELFCoreFormat, MemoryDump
from pakunoda.recovery import ksymtab, utsname
from pakunoda.recovery._scan import UNCAPPED, find_all, iter_scan_chunks, iter_window_chunks
from pakunoda.recovery.utsname import carve_utsname, find_image_anchors

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ScanRegion

#: An ELF32 `/proc/kcore` with external ground truth, whose two PT_LOAD segments
#: both carry `p_paddr == 0`. Absent on a machine without the corpus, so the one
#: test using it skips rather than fails.
KCORE = Path.home() / "Downloads/temp_extract_dir 2/Ulysses/victoria-v8.kcore.img"


class _FakeFormat:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _BytesDump:
    """A contiguous image starting at physical 0; ``read`` raises past the end."""

    def __init__(self, image: bytes) -> None:
        self._image = image
        self.format = _FakeFormat([(0, len(image))])

    def read(self, phys: int, size: int) -> bytes:
        from pakunoda.errors import OutOfBoundsError

        if phys < 0 or phys + size > len(self._image):
            raise OutOfBoundsError(f"read [{phys:#x}, +{size}) outside the dump")
        return self._image[phys:phys + size]


class _ShortReadDump:
    """A dump whose ``read`` returns fewer bytes than asked, without raising.

    The real ``MemoryDump`` raises past the end rather than truncating, so this
    edge is only reachable through a stand-in -- which is exactly what makes it
    worth pinning: the guard exists so a short buffer ends the segment instead
    of driving the chunk stride negative and walking ``base`` backward forever.
    """

    def __init__(self, span_end: int, returned: int) -> None:
        self._returned = returned
        self.format = _FakeFormat([(0, span_end)])

    def read(self, phys: int, size: int) -> bytes:
        return b"\x00" * min(size, self._returned)


class TestFindAll:
    """`find_all`: every offset, overlapping matches included, in ascending order."""

    def test_overlapping_matches_are_all_reported(self) -> None:
        assert list(find_all(b"aaaa", b"aa")) == [0, 1, 2]

    def test_no_match_and_empty_buffer_yield_nothing(self) -> None:
        assert list(find_all(b"abc", b"zz")) == []
        assert list(find_all(b"", b"a")) == []

    def test_a_nul_terminated_needle_does_not_match_its_longer_sibling(self) -> None:
        window = b"swapper/0\x00" + b"\x00" * 6 + b"swapper\x00"
        assert list(find_all(window, b"swapper\x00")) == [16]
        assert list(find_all(window, b"swapper/0\x00")) == [0]


class TestTiling:
    def test_every_aligned_frame_start_is_covered_by_some_chunk(self) -> None:
        # A small image so the whole thing fits in one chunk; the invariant to
        # pin is that every aligned frame start [0, len - frame] is inside a
        # yielded chunk's [base, base + len(chunk) - frame] span.
        frame_size, alignment = 8, 4
        image = bytes(range(256)) * 4  # 1 KiB, deterministic
        dump = _BytesDump(image)
        chunks = list(iter_scan_chunks(dump, frame_size, alignment))  # type: ignore[arg-type]
        assert chunks, "a segment larger than one frame must yield at least one chunk"
        covered: set[int] = set()
        for base, chunk in chunks:
            for off in range(0, len(chunk) - frame_size + 1, alignment):
                covered.add(base + off)
        expected = set(range(0, len(image) - frame_size + 1, alignment))
        assert covered == expected


class TestScanChunkShortRead:
    def test_a_short_read_ends_the_segment_without_walking_backward(self) -> None:
        frame_size = 16
        # The segment claims room for many frames, but every read comes back one
        # byte short of a single frame: without the guard the stride goes
        # negative and the loop never terminates.
        dump = _ShortReadDump(span_end=1 << 20, returned=frame_size - 1)
        chunks = list(iter_scan_chunks(dump, frame_size, alignment=8))  # type: ignore[arg-type]
        assert chunks == []


class TestScanChunkOutOfBounds:
    def test_a_refused_read_ends_only_that_segment(self) -> None:
        # The first segment claims more than the image holds, so its read raises
        # OutOfBoundsError; the sweep must give up on it and still reach the next.
        image = bytes(range(256))
        dump = _BytesDump(image)
        dump.format = _FakeFormat([(0, 0x1000), (0x80, 0x100)])
        chunks = list(iter_scan_chunks(dump, frame_size=8, alignment=8))  # type: ignore[arg-type]
        assert chunks == [(0x80, image[0x80:0x100])]


class _SplitViewFormat:
    """A format whose readable span is strictly larger than its RAM span.

    The shape an anchored ``/proc/kcore`` has: every segment can be read, but
    only the ones inside the direct map are memory. Kept as a stand-in as well
    as exercised through a real ``ELFCoreFormat`` below, so the distinction is
    pinned on every machine and not only where the corpus lives.
    """

    def __init__(
        self, physical: list[tuple[int, int]], readable: list[tuple[int, int]]
    ) -> None:
        self._physical = physical
        self._readable = readable

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._physical

    def readable_ranges(self) -> list[tuple[int, int]]:
        return self._readable


class _FormatOnlyDump:
    """Just enough of a dump for ``physical_regions``: something with a format."""

    def __init__(self, fmt: object) -> None:
        self.format = fmt


class _RecordingDump:
    """A dump that answers every sweep with nothing and remembers what was asked.

    The point is the ``max_results`` argument, which no assertion over a sweep's
    *results* can observe: a carve that quietly accepted the 1024 default would
    return the same records on every dump small enough to test with.
    """

    def __init__(self) -> None:
        self.format = _SplitViewFormat([(0, 0x10000)], [(0, 0x10000)])
        self.pattern_caps: list[int] = []
        self.patterns_caps: list[int] = []

    def scan_pattern(
        self, pattern: bytes, regions: Sequence[ScanRegion], max_results: int = 1024
    ) -> list[int]:
        self.pattern_caps.append(max_results)
        return []

    def scan_patterns(
        self,
        patterns: Sequence[bytes],
        regions: Sequence[ScanRegion],
        max_results: int = 1024,
    ) -> list[int]:
        self.patterns_caps.append(max_results)
        return []


def _elf32_kcore(segments: Sequence[tuple[int, int, int]]) -> bytes:
    """A minimal ELF32 ET_CORE image whose PT_LOADs all carry ``p_paddr == 0``.

    Each *segments* entry is ``(p_offset, p_vaddr, p_filesz)``. Leaving every
    ``p_paddr`` at zero is what ``/proc/kcore`` does, and it is the condition
    under which ``ELFCoreFormat`` anchors on the lowest ``p_vaddr`` and reports
    only the run contiguous with that anchor as memory.
    """
    phentsize, phoff = 32, 52
    header = bytearray(phoff)
    header[0:4] = b"\x7fELF"
    header[4] = 1  # ELFCLASS32
    header[5] = 1  # little-endian
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<H", header, 16, 4)  # e_type = ET_CORE
    struct.pack_into("<H", header, 18, 3)  # e_machine = EM_386
    struct.pack_into("<I", header, 28, phoff)
    struct.pack_into("<H", header, 42, phentsize)
    struct.pack_into("<H", header, 44, len(segments))

    phdrs = bytearray(phentsize * len(segments))
    for index, (offset, vaddr, filesz) in enumerate(segments):
        base = index * phentsize
        struct.pack_into("<I", phdrs, base, 1)  # p_type = PT_LOAD
        struct.pack_into("<I", phdrs, base + 4, offset)
        struct.pack_into("<I", phdrs, base + 8, vaddr)
        struct.pack_into("<I", phdrs, base + 12, 0)  # p_paddr, as /proc/kcore leaves it
        struct.pack_into("<I", phdrs, base + 16, filesz)
        struct.pack_into("<I", phdrs, base + 20, filesz)

    # 64 bytes is the floor `_parse_elf` reads before it will look at anything.
    end = max([64, phoff + len(phdrs)] + [o + s for o, _, s in segments])
    image = bytearray(end)
    image[0:phoff] = header
    image[phoff : phoff + len(phdrs)] = phdrs
    return bytes(image)


class TestWholeDumpRegions:
    """One byte-aligned region per segment, taken from the RAM view of the dump.

    The four lines this replaced stood verbatim in three carves, so the
    properties they each relied on are pinned once here: the regions cover every
    segment in order, they carry the caller's label, and they are aligned to 1
    because an ASCII literal is what every caller searches for and no linker
    promises to align one.
    """

    def test_one_byte_aligned_region_per_segment_in_order(self) -> None:
        ranges = [(0x1000, 0x2000), (0x8000, 0x9000), (0x20000, 0x21000)]
        dump = _FormatOnlyDump(_SplitViewFormat(ranges, ranges))
        regions = physical_regions(dump, "new_utsname")  # type: ignore[arg-type]
        assert [(r.start, r.end) for r in regions] == ranges
        assert [r.alignment for r in regions] == [1, 1, 1]
        assert [r.description for r in regions] == ["new_utsname"] * 3

    def test_the_description_is_the_callers_own_label(self) -> None:
        # Three carves share this sweep and differ only in the label, so the
        # label has to survive the call rather than be invented inside it.
        ranges = [(0, 0x1000)]
        dump = _FormatOnlyDump(_SplitViewFormat(ranges, ranges))
        regions = physical_regions(dump, "ksymtab strings")  # type: ignore[arg-type]
        assert regions[0].description == "ksymtab strings"

    def test_the_regions_follow_physical_ranges_not_readable_ranges(self) -> None:
        # An anchored /proc/kcore reports a vmalloc window as readable but not
        # as memory. Sweeping it is a second pass over bytes whose hits
        # `containing_segment` refuses anyway, so the regions must stop at the
        # RAM view -- which only a format where the two views differ can show.
        physical = [(0, 0x1000)]
        readable = [(0, 0x1000), (0x10000000, 0x10001000)]
        dump = _FormatOnlyDump(_SplitViewFormat(physical, readable))
        regions = physical_regions(dump, "anchors")  # type: ignore[arg-type]
        assert [(r.start, r.end) for r in regions] == physical

    def test_a_paddr_less_elf_core_contributes_only_its_direct_map(self) -> None:
        # The same property through the real format rather than a stand-in: two
        # PT_LOADs, no p_paddr, so ELFCoreFormat anchors on the lowest p_vaddr
        # and calls only the run contiguous with it memory.
        image = _elf32_kcore(
            [(0x1000, 0xC0000000, 0x1000), (0x2000, 0xD0000000, 0x1000)]
        )
        fmt = ELFCoreFormat(image, len(image))
        assert len(fmt.readable_ranges()) == 2
        assert fmt.physical_ranges() == [(0, 0x1000)]
        regions = physical_regions(_FormatOnlyDump(fmt), "anchors")  # type: ignore[arg-type]
        assert [(r.start, r.end) for r in regions] == [(0, 0x1000)]

    @pytest.mark.skipif(not KCORE.exists(), reason="ground-truth image not present")
    def test_the_real_kcore_image_yields_only_its_direct_map(self) -> None:
        with MemoryDump(KCORE) as dump:
            physical = dump.format.physical_ranges()
            readable = dump.format.readable_ranges()
            regions = physical_regions(dump, "new_utsname")
        assert len(readable) == 2 and len(physical) == 1
        assert [(r.start, r.end) for r in regions] == physical


class TestUncapped:
    """The sentinel that stops a default `max_results` from truncating a carve.

    Both scan entry points stop at 1024 hits by default and say nothing about
    it, and `memory.vmem` alone holds 349 ``Linux\\0`` matches with the published
    record the 330th of them -- so a carve that wants more than 1024 has to say
    so. `ksymtab` is the caller that genuinely wants no bound at all: its blob
    selection is an argmax, and an argmax over a truncated list is not one.
    """

    def test_the_sentinel_exceeds_any_hit_count_a_dump_can_hold(self) -> None:
        assert sys.maxsize == UNCAPPED

    def test_the_ksymtab_anchor_sweep_is_the_uncapped_caller(self) -> None:
        # Named here rather than left implicit: `UNCAPPED` has one production
        # user, and the constant exists so the next carve tempted to re-derive
        # `sys.maxsize` finds the reasoning instead of repeating it.
        assert ksymtab._ANCHOR_HIT_CAP is UNCAPPED


class TestSweepBounds:
    """What the two utsname sweeps ask for, watched at the argument.

    Neither sweep is uncapped, and neither takes the 1024 default. They pass a
    bound three orders of magnitude above any real hit count, because the
    in-place search returns a list where the chunked sweep it replaced streamed
    -- so an unbounded sweep over a hostile image is an OOM rather than a slow
    answer. What they pass is invisible in their results, which is why these
    assertions watch the call.
    """

    def test_the_record_sweep_asks_for_one_hit_beyond_its_cap(self) -> None:
        # One beyond, so "the dump held exactly the cap" and "the dump held
        # more" stay distinguishable -- `scan_patterns` returns on
        # `len(results) >= max_results` and does not say which occurred.
        dump = _RecordingDump()
        carve_utsname(dump)  # type: ignore[arg-type]
        assert dump.patterns_caps == [utsname._MAX_SWEEP_HITS + 1]

    def test_the_anchor_sweep_asks_for_one_hit_beyond_its_cap_too(self) -> None:
        # The same discipline as the record sweep, and for the same reason: the
        # overflow check in `_static_instance` can only refuse an over-full
        # anchor set if the sweep is allowed to return one more than the bound.
        dump = _RecordingDump()
        find_image_anchors(dump)  # type: ignore[arg-type]
        assert dump.pattern_caps == [utsname._MAX_SWEEP_HITS + 1]

    def test_neither_sweep_takes_the_silently_truncating_default(self) -> None:
        dump = _RecordingDump()
        carve_utsname(dump)  # type: ignore[arg-type]
        find_image_anchors(dump)  # type: ignore[arg-type]
        assert all(cap > 1024 for cap in dump.patterns_caps + dump.pattern_caps)

    def test_the_bound_clears_the_largest_measured_hit_count(self) -> None:
        # `memory.vmem`, 4.0 GB, holds 349 matches. The bound is not a tuning
        # knob fitted to that; it is a memory ceiling far above it.
        assert utsname._MAX_SWEEP_HITS > 1000 * 349


class TestIterWindowChunks:
    """The VA-window sweep shared by `sysctl_root` and `idt_descr`."""

    def test_chunks_overlap_and_clip_to_the_window(self) -> None:
        reads: list[tuple[int, int]] = []

        def read(va: int, n: int) -> bytes:
            reads.append((va, n))
            return bytes(n)

        chunks = list(iter_window_chunks((0x1003, 0x1030), 3, read, 4, chunk=0x10))
        assert [base for base, _ in chunks] == [0x1004, 0x1014, 0x1024]
        assert reads == [(0x1004, 0x13), (0x1014, 0x13), (0x1024, 0xC)]

    def test_unreadable_and_empty_chunks_are_skipped(self) -> None:
        def read(va: int, n: int) -> bytes | None:
            return {0x0: None, 0x10: b""}.get(va, b"x" * n)

        chunks = list(iter_window_chunks((0, 0x30), 0, read, 1, chunk=0x10))
        assert [base for base, _ in chunks] == [0x20]
