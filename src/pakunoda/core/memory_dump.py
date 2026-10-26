"""Memory dump access with physical address translation.

Provides mmap-based zero-copy access to multi-GB memory dumps with
support for different dump formats (RAW, LiME, ELF core).
Physical address translation is handled by DumpFormat adapters.
"""

from __future__ import annotations

import bisect
import contextlib
import logging
import mmap
import re
import struct
from collections.abc import Callable, Generator, Iterator, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from io import BufferedReader  # noqa: TC003 -- re-exported module attribute, kept at runtime
from pathlib import Path  # noqa: TC003 -- re-exported module attribute, kept at runtime
from typing import TYPE_CHECKING, ClassVar, Protocol

if TYPE_CHECKING:
    from typing_extensions import Self

    # Annotation-only: `read_pointer_bits` takes one, and importing it at
    # runtime would make this module's import of `arch.base` wider than the
    # two names it actually calls into.
    from pakunoda.arch.base import ArchDefinition

from pakunoda.arch.base import (  # noqa: TC001 -- runtime names kept importable
    Endianness,
    ScanRegion,
)
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.core.vmware_format import VMwareRegion, checkpoint_sibling, load_regions
from pakunoda.errors import MemoryMapError, OutOfBoundsError

logger = logging.getLogger(__name__)

#: How far either side of an internal seam a scan re-reads as one stitched
#: buffer. Segments are scanned one file slice at a time, so a match (or a
#: regex lookahead) straddling two physically touching segments is invisible
#: to both slices; the window catches it. It bounds the longest pattern plus
#: lookahead a scan can find across a seam: every in-tree pattern is far
#: shorter (kallsyms token_index 12 bytes, banner 14, IKCFG 8, packed
#: pointers a few words), and a page either side leaves ample headroom.
_SEAM_WINDOW = 4 * 1024

#: Default bound on how many bytes one scan search covers at a time (see
#: `MemoryDump`'s *scan_window*). 16 MiB keeps the per-window cost -- one
#: `mmap` and one `munmap` -- negligible while bounding what a scan over a
#: multi-GB image holds resident.
DEFAULT_SCAN_WINDOW = 16 << 20

#: A searchable byte buffer: the dump's mapping, a window mapping, or bytes.
_Buffer = mmap.mmap | bytes

#: ``(buffer, lo, hi) -> context of (view, base)``: a buffer holding at least
#: the bytes ``buffer[lo:hi]``, where ``view[i]`` is ``buffer[i + base]``.
_ViewOpener = Callable[[_Buffer, int, int], AbstractContextManager[tuple[_Buffer, int]]]


@contextlib.contextmanager
def _same_buffer(buffer: _Buffer, lo: int, hi: int) -> Iterator[tuple[_Buffer, int]]:
    """The `_ViewOpener` that searches *buffer* itself: nothing to map or release."""
    yield buffer, 0


@dataclass(frozen=True)
class _ScanWindowing:
    """How a search walks a buffer: *size*-byte windows, each searched in an *open* view."""

    size: int
    open: _ViewOpener


#: One window spanning any buffer, searched in place: what the few-KiB
#: stitched seam buffers use.
_UNWINDOWED = _ScanWindowing(size=1 << 62, open=_same_buffer)

#: ``(buffer, start, end, phys_bias, alignment, windowing) -> physical match
#: starts``: one search over ``buffer[start:end]``, where ``offset + phys_bias``
#: is the physical address of buffer offset ``offset``, keeping aligned starts
#: only. However *windowing* cuts the search, the hits are exactly those of one
#: unwindowed search, in the same order.
_HitFinder = Callable[[_Buffer, int, int, int, int, _ScanWindowing], Iterator[int]]


def _windows(start: int, end: int, size: int) -> Iterator[tuple[int, int]]:
    """Consecutive ``[lo, hi)`` windows of at most *size* bytes covering ``[start, end)``."""
    for lo in range(start, end, size):
        yield lo, min(end, lo + size)


def _is_aligned(phys_addr: int, alignment: int) -> bool:
    return alignment <= 1 or phys_addr % alignment == 0


def _literal_finder(pattern: bytes) -> _HitFinder:
    """`scan_pattern`'s search: non-overlapping, but a misaligned hit steps one byte.

    Windowed without changing a single hit: a window's `find` reads
    ``len(pattern) - 1`` bytes past the window, so it sees every match
    *starting* in it, and the resume position carries over exactly as one long
    search would have advanced it.
    """

    def hits(
        buffer: _Buffer,
        start: int,
        end: int,
        bias: int,
        alignment: int,
        windowing: _ScanWindowing,
    ) -> Iterator[int]:
        resume = start
        for _, win_end in _windows(start, end, windowing.size):
            if resume < win_end:
                search_end = min(end, win_end + len(pattern) - 1)
                with windowing.open(buffer, resume, search_end) as (view, base):
                    for idx in _aligned_literal_hits(
                        view,
                        pattern,
                        resume - base,
                        win_end - base,
                        search_end - base,
                        bias + base,
                        alignment,
                    ):
                        resume = base + idx + len(pattern)
                        yield base + idx + bias
            resume = max(resume, win_end)

    return hits


def _aligned_literal_hits(
    buffer: _Buffer,
    pattern: bytes,
    pos: int,
    stop: int,
    search_end: int,
    bias: int,
    alignment: int,
) -> Iterator[int]:
    """Aligned *pattern* starts in ``[pos, stop)``, as buffer offsets.

    A match may end anywhere up to *search_end*. Non-overlapping, except that a
    misaligned hit resumes one byte on rather than past itself.
    """
    while pos < stop:
        idx = buffer.find(pattern, pos, search_end)
        if idx == -1:
            return
        if not _is_aligned(idx + bias, alignment):
            pos = idx + 1
            continue
        yield idx
        pos = idx + len(pattern)


def _regex_finder(compiled: re.Pattern[bytes]) -> _HitFinder:
    """`_scan_compiled`'s search: one `finditer`, misaligned starts dropped.

    Windowed by `_regex_window_spans`, the resume position carried between
    windows exactly as a single `finditer` would advance it.
    """

    def hits(
        buffer: _Buffer,
        start: int,
        end: int,
        bias: int,
        alignment: int,
        windowing: _ScanWindowing,
    ) -> Iterator[int]:
        resume = start
        for _, win_end in _windows(start, end, windowing.size):
            if resume < win_end:
                for match_start, match_end in _regex_window_spans(
                    compiled, buffer, windowing, resume, win_end, end
                ):
                    resume = match_end
                    if _is_aligned(match_start + bias, alignment):
                        yield match_start + bias
            resume = max(resume, win_end)

    return hits


#: An empty span `_view_spans` already yielded at the position a re-search
#: resumes from: ``finditer`` would not offer it twice, so neither may we.
_EmptySpan = tuple[int, int] | None


def _regex_window_spans(
    compiled: re.Pattern[bytes],
    buffer: _Buffer,
    windowing: _ScanWindowing,
    pos: int,
    win_end: int,
    end: int,
) -> Iterator[tuple[int, int]]:
    """The spans ``finditer(buffer, pos, end)`` gives that start before *win_end*.

    Searches a view reaching `_SEAM_WINDOW` either side of the window -- the
    bound on match, lookbehind and lookahead length the seam stitching already
    relies on. A match reaching the view's artificial end may have been cut
    short (a greedy tail, a ``$``), so the window is searched again from the
    last whole match through a view reaching twice as far, until no match is
    cut or the view reaches the true *end*. Every search goes through
    *windowing*: a long match costs mappings as long as itself, never a pass
    over *buffer*'s whole-file mapping.
    """
    reach, skip = _SEAM_WINDOW, None
    while True:
        bound = min(end, win_end + reach)
        resume = yield from _view_spans(
            compiled, buffer, windowing, (pos, win_end, bound, end), skip
        )
        if resume is None:
            return
        (pos, skip), reach = resume, reach * 2


def _view_spans(
    compiled: re.Pattern[bytes],
    buffer: _Buffer,
    windowing: _ScanWindowing,
    limits: tuple[int, int, int, int],
    skip: _EmptySpan,
) -> Generator[tuple[int, int], None, tuple[int, _EmptySpan] | None]:
    """`_regex_window_spans`' search of one view; returns where to resume if a match was cut.

    *limits* is ``(pos, win_end, bound, end)``: search from *pos* in a view
    ending at *bound*, keep spans starting before *win_end*, and treat a span
    reaching *bound* short of *end* as cut. None means the window is done.
    """
    pos, win_end, bound, end = limits
    with windowing.open(buffer, max(0, pos - _SEAM_WINDOW), bound) as (view, base):
        for start, stop in _match_spans(compiled, view, pos - base, bound - base):
            span = (start + base, stop + base)
            if span[0] >= win_end:
                return None
            if span[1] >= bound and bound < end:
                return pos, skip
            if span != skip:
                pos, skip = span[1], span if span[0] == span[1] else None
                yield span
    return None


def _match_spans(
    compiled: re.Pattern[bytes], buffer: _Buffer, pos: int, endpos: int
) -> Iterator[tuple[int, int]]:
    """``finditer``'s spans over ``buffer[pos:endpos]``.

    The ``finditer`` iterator -- not a `re.Match`, which holds no export --
    pins *buffer* until it is released, and a window mapping with a live
    export cannot be closed. So every caller loops over this *inside* the
    ``with`` that owns the view: leaving the loop releases the iterator before
    the view is unmapped.
    """
    return (match.span() for match in compiled.finditer(buffer, pos, endpos))


class DumpFormat(Protocol):
    """Protocol for dump format adapters.

    Translates between file offsets and physical addresses.
    """

    #: How to name this container to an operator. Part of the protocol rather
    #: than a mapping in the CLI so that adding a fourth format stays one new
    #: class, which is the same rule `arch.ArchDefinition` follows: the format
    #: knows what it is, and no caller has to keep a table in step with it.
    name: ClassVar[str]

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        """Convert physical address to file offset. Returns None if unmapped."""
        ...

    def file_offset_to_physical(self, file_offset: int) -> int:
        """Convert file offset to physical address."""
        ...

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """Where *phys_addr* sits in the file, and how far that stays linear.

        Returns ``(file_offset, bytes_remaining)``: the file offset
        `physical_to_file_offset` would answer, and how many bytes from there
        to the end of the one file-contiguous segment holding the address.
        None when the address is unmapped.

        The second number is what the ranges cannot say. A range reported by
        `physical_ranges` may be several segments that touch in physical space
        while the file holds container metadata between them -- an AVML LiME
        writes RAM as back-to-back 16 MiB segments, each behind its own
        ``EMiL`` header -- so a reader has to know where a single slice stops
        being the continuation of its address.
        """
        ...

    def physical_ranges(self) -> list[tuple[int, int]]:
        """Ranges believed to be real physical memory.

        A caller asking "how much RAM did this machine have?" -- an
        end-of-RAM clamp, a plausibility bound on a candidate address --
        wants this one. Every range here is backed by a claim that the
        bytes are DRAM at that address, not merely that the file can
        serve them.

        Ranges that touch in physical space may be reported coalesced into
        one (`LiMEFormat` does) or kept separate (`ELFCoreFormat` keeps one per
        PT_LOAD). A caller must not read a boundary between two entries as a
        container seam: `segment_extent` is the only source for where a single
        file slice stops.
        """
        ...

    def readable_ranges(self) -> list[tuple[int, int]]:
        """Every range this file can serve a read from.

        A caller searching for a byte pattern wants this one: it must not
        skip bytes that are present merely because they are not RAM. For
        most formats it is the same list as `physical_ranges`, which is
        why this default exists -- only a format that maps something other
        than memory (a `/proc/kcore` vmalloc segment) needs to differ.
        """
        return self.physical_ranges()


class RawFormat:
    """Raw memory dump: file offset == physical address."""

    #: Also the label for a file `detect_format` did not recognise, since this
    #: class is its fall-through. "raw" is the honest word for both.
    name: ClassVar[str] = "raw"

    def __init__(self, size: int) -> None:
        self._size = size

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        if 0 <= phys_addr < self._size:
            return phys_addr
        return None

    def file_offset_to_physical(self, file_offset: int) -> int:
        return file_offset

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """The whole file is one segment."""
        if 0 <= phys_addr < self._size:
            return phys_addr, self._size - phys_addr
        return None

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self._size)]

    def readable_ranges(self) -> list[tuple[int, int]]:
        """A raw image is nothing but RAM, so the two views coincide."""
        return self.physical_ranges()


class LiMEFormat:
    """LiME dump format with segment headers.

    LiME header (32 bytes, all little-endian):
      u32 magic      = 0x4C694D45 ("LiME")
      u32 version    = 1
      u64 start      = physical start address
      u64 end        = physical end address (inclusive)
      u8[8] reserved
    """

    name: ClassVar[str] = "LiME"

    def __init__(self, data: mmap.mmap | bytes, size: int) -> None:
        self._segments: list[tuple[int, int, int]] = []  # (phys_start, phys_end, file_offset)
        self._parse_headers(data, size)
        # The segment list is fixed once parsed, so the coalesced view and the
        # lookup table are too.
        self._ranges = coalesce_touching_ranges([(s, e + 1) for s, e, _ in self._segments])
        self._table = _SegmentTable([(s, e + 1, f) for s, e, f in self._segments])

    def _parse_headers(self, data: mmap.mmap | bytes, size: int) -> None:
        pos = 0
        while pos + LIME_HEADER_SIZE <= size:
            magic = struct.unpack_from("<I", data, pos)[0]
            if magic != LIME_MAGIC:
                break
            _, _, phys_start, phys_end = struct.unpack_from("<IIQQ", data, pos)
            if phys_end < phys_start:
                break
            data_offset = pos + LIME_HEADER_SIZE
            segment_size = phys_end - phys_start + 1
            if size - data_offset < segment_size:
                self._record_truncated_segment(phys_start, phys_end, data_offset, size)
                break
            self._segments.append((phys_start, phys_end, data_offset))
            pos = data_offset + segment_size
            logger.debug(
                "LiME segment: phys %#x-%#x at file offset %#x",
                phys_start,
                phys_end,
                data_offset,
            )

    def _record_truncated_segment(
        self, phys_start: int, phys_end: int, data_offset: int, size: int
    ) -> None:
        """Record the backed part of a segment the file does not fully hold.

        A truncated capture declares more than the file holds. Reporting
        the declared extent makes every scanner believe it has covered
        memory that is simply not present -- the search then "completes"
        over a range it never read, and a missing kernel image looks like
        a reconstruction failure. Clamp to what is actually backed, and
        say so loudly: this is a property of the acquisition, and callers
        need to know their coverage is partial.
        """
        segment_size = phys_end - phys_start + 1
        available = size - data_offset
        logger.warning(
            "LiME segment declares phys %#x-%#x (%d bytes) but only %d "
            "bytes are present: capture truncated by %d bytes (%.2f GB). "
            "Clamping coverage to phys %#x-%#x.",
            phys_start,
            phys_end,
            segment_size,
            max(available, 0),
            segment_size - available,
            (segment_size - available) / 1024**3,
            phys_start,
            phys_start + max(available, 0) - 1,
        )
        if available <= 0:
            return
        phys_end = phys_start + available - 1
        self._segments.append((phys_start, phys_end, data_offset))

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        return extent[0] if (extent := self.segment_extent(phys_addr)) else None

    def file_offset_to_physical(self, file_offset: int) -> int:
        for phys_start, phys_end, data_offset in self._segments:
            segment_size = phys_end - phys_start + 1
            if data_offset <= file_offset < data_offset + segment_size:
                return phys_start + (file_offset - data_offset)
        return file_offset  # fallback

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """First matching segment, which `physical_to_file_offset` also answers from."""
        return self._table.extent(phys_addr)

    def physical_ranges(self) -> list[tuple[int, int]]:
        """The segments, with physically touching neighbours merged.

        AVML writes RAM as back-to-back 16 MiB segments whose extents touch
        exactly, so the machine had one contiguous range where the file has
        many. Reporting the segments would make every consumer that bounds a
        read or a scan by "the range it starts in" stop at a seam that is
        purely an artefact of the container -- the kallsyms names array on the
        Arch 7.2.2 AVML capture crosses one. Translation still goes through
        `_segments`; only the advertised view merges. A copy is returned so a
        caller mutating it cannot corrupt the cached list.
        """
        return list(self._ranges)

    def readable_ranges(self) -> list[tuple[int, int]]:
        """LiME records physical segments only, so the two views coincide."""
        return self.physical_ranges()


@dataclass(frozen=True)
class _LoadSegment:
    """One PT_LOAD program header, exactly as it appears in the file.

    Kept separate from the mapped segment tuple because the ELF fields are
    evidence, and deciding which of them carries the physical address is a
    judgement made once, over the whole set, in `_direct_map_base`.
    """

    file_offset: int
    virtual_addr: int
    physical_addr: int
    file_size: int


@dataclass(frozen=True)
class _ElfClassLayout:
    """Where one ELF class (ELFCLASS32 / ELFCLASS64) keeps its header fields.

    `word` is the class's address-sized `struct` code, which is also the
    width of `e_phoff`; the other offsets locate `e_phentsize`, `e_phnum`
    and the first field after `p_type` in a program header.
    """

    word: str
    phoff_at: int
    phentsize_at: int
    phnum_at: int
    min_phdr_size: int
    first_field: int

    def header_table(self, data: mmap.mmap | bytes, endian: str) -> tuple[int, int, int]:
        """`(e_phoff, e_phentsize, e_phnum)` from the ELF header."""
        e_phoff = struct.unpack_from(f"{endian}{self.word}", data, self.phoff_at)[0]
        e_phentsize = struct.unpack_from(f"{endian}H", data, self.phentsize_at)[0]
        e_phnum = struct.unpack_from(f"{endian}H", data, self.phnum_at)[0]
        return e_phoff, e_phentsize, e_phnum

    def load_segment(self, data: mmap.mmap | bytes, endian: str, off: int) -> _LoadSegment:
        """The program header at *off*, read as a `_LoadSegment`.

        p_offset, p_vaddr, p_paddr and p_filesz are four consecutive
        words in both ABIs, in that order -- which is the order
        _LoadSegment declares its fields in, so one unpack fills it.
        """
        return _LoadSegment(
            *struct.unpack_from(f"{endian}4{self.word}", data, off + self.first_field)
        )


_ELF64_LAYOUT = _ElfClassLayout(
    word="Q", phoff_at=32, phentsize_at=54, phnum_at=56, min_phdr_size=56, first_field=8
)
_ELF32_LAYOUT = _ElfClassLayout(
    word="I", phoff_at=28, phentsize_at=42, phnum_at=44, min_phdr_size=32, first_field=4
)


class ELFCoreFormat:
    """ELF core dump format with PT_LOAD segments.

    Parses ELF program headers to map physical addresses.
    """

    name: ClassVar[str] = "ELF core"

    def __init__(self, data: mmap.mmap | bytes, size: int) -> None:
        # (phys_start, phys_end, file_offset, file_size)
        self._segments: list[tuple[int, int, int, int]] = []
        # How many leading segments are believed to be RAM. Every segment is
        # readable; only the ones inside the direct map are memory. Set by
        # `_map_load_segments`; a core with no PT_LOAD never reaches it.
        self._ram_segment_count = 0
        self._parse_elf(data, size)
        self._table = _SegmentTable([(s, e, f) for s, e, f, _ in self._segments])

    def _parse_elf(self, data: mmap.mmap | bytes, size: int) -> None:
        if size < 64 or data[0:4] != b"\x7fELF":
            return

        # EI_DATA: 1=little-endian, 2=big-endian
        ei_data = data[5]
        endian = "<" if ei_data != 2 else ">"
        ei_class = data[4]

        if ei_class == 2:  # 64-bit
            self._parse_elf_segments(data, size, endian, is_64bit=True)
        elif ei_class == 1:  # 32-bit
            self._parse_elf_segments(data, size, endian, is_64bit=False)

    def _parse_elf_segments(
        self, data: mmap.mmap | bytes, size: int, endian: str, *, is_64bit: bool
    ) -> None:
        """Parse PT_LOAD segments from ELF program headers."""
        loads = self._read_load_headers(data, size, endian, is_64bit=is_64bit)
        self._map_load_segments(loads)

    @staticmethod
    def _direct_map_base(loads: Sequence[_LoadSegment]) -> int | None:
        """Return the virtual anchor to subtract, or None to trust `p_paddr`.

        A core written by kexec/makedumpfile fills in `p_paddr`, so that field
        is authoritative. `/proc/kcore` does not: it leaves every `p_paddr` at
        zero and describes the kernel's *virtual* space in `p_vaddr` alone.
        Trusting `p_paddr` there collapses every segment onto physical 0, where
        they shadow one another and the first one silently wins every read.

        When no segment offers a physical address but all of them offer a
        virtual one, the lowest `p_vaddr` is taken as the anchor. That address
        is the base of the kernel's direct map on every Linux port, so
        subtracting it turns virtual addresses back into offsets from the start
        of RAM. The anchor is read out of the file, never out of an
        architecture table, so this stays ABI-independent.
        """
        if any(seg.physical_addr != 0 or seg.virtual_addr == 0 for seg in loads):
            return None
        return min((seg.virtual_addr for seg in loads), default=None)

    @staticmethod
    def _warn_if_addresses_are_unreliable(
        loads: Sequence[_LoadSegment], base: int | None, ram_count: int
    ) -> None:
        """Say out loud when the physical addresses are derived or unusable."""
        if base is not None:
            ELFCoreFormat._warn_anchored_on_vaddr(loads, base, ram_count)
        elif len(loads) > 1 and all(seg.physical_addr == 0 for seg in loads):
            ELFCoreFormat._warn_all_segments_at_zero(loads)

    @staticmethod
    def _warn_anchored_on_vaddr(loads: Sequence[_LoadSegment], base: int, ram_count: int) -> None:
        """The physical addresses were derived from the lowest `p_vaddr`."""
        logger.warning(
            "ELF core carries no p_paddr; anchoring %d PT_LOAD segments on "
            "the lowest p_vaddr %#x. physical_ranges() reports only the %d "
            "segment(s) contiguous with that anchor -- the kernel's direct "
            "map, which is real RAM. The other %d segment(s) (vmalloc, "
            "module space) are excluded: they remain readable, but their "
            "physical addresses are an artefact of the anchoring rather "
            "than facts about the machine. Use readable_ranges() to reach "
            "them.",
            len(loads),
            base,
            ram_count,
            len(loads) - ram_count,
        )

    @staticmethod
    def _warn_all_segments_at_zero(loads: Sequence[_LoadSegment]) -> None:
        """The physical addresses are unusable: every segment sits at 0.

        No p_paddr to trust and no complete set of p_vaddr to anchor on:
        every segment lands on physical 0 and the first one wins every
        read. Returning that map is better than refusing to open the
        dump, but returning it in silence is not.
        """
        logger.warning(
            "ELF core declares neither p_paddr nor a p_vaddr for all %d of "
            "its PT_LOAD segments; they all map to physical 0 and shadow one "
            "another. Only the first segment will be readable.",
            len(loads),
        )

    def _map_load_segments(self, loads: Sequence[_LoadSegment]) -> None:
        """Assign a physical range to each PT_LOAD segment and record it."""
        base = self._direct_map_base(loads)
        if base is not None:
            loads = sorted(loads, key=lambda seg: seg.virtual_addr)

        for seg in loads:
            start = seg.virtual_addr - base if base is not None else seg.physical_addr
            self._segments.append((start, start + seg.file_size, seg.file_offset, seg.file_size))
            logger.debug(
                "ELF PT_LOAD: phys %#x-%#x at file offset %#x",
                start,
                start + seg.file_size,
                seg.file_offset,
            )

        self._ram_segment_count = (
            self._contiguous_run_length(self._segments) if base is not None else len(self._segments)
        )
        self._warn_if_addresses_are_unreliable(loads, base, self._ram_segment_count)

    @staticmethod
    def _contiguous_run_length(segments: Sequence[tuple[int, int, int, int]]) -> int:
        """Length of the unbroken run of segments starting at the lowest one.

        Only meaningful for the anchored case, where the anchor is the base
        of the kernel's direct map. That map is linear and contiguous from
        its base by construction on every Linux port -- the same property
        the anchoring itself rests on -- so the run that stays contiguous
        with the anchor is exactly the part of the file that is RAM, and the
        first break in it is where the direct map ends.

        The test is strict equality, with no tolerance window: on a real
        i386 `/proc/kcore` the direct map ends at `0xcfff0000` and vmalloc
        begins at `0xd0800000`, a gap of only 8.4 MB, so any threshold large
        enough to look plausible would swallow the boundary it exists to find.
        """
        if not segments:
            return 0
        run_end = segments[0][0]
        count = 0
        for start, end, _, _ in segments:
            if start != run_end:
                break
            run_end = end
            count += 1
        return count

    @staticmethod
    def _read_load_headers(
        data: mmap.mmap | bytes, size: int, endian: str, *, is_64bit: bool
    ) -> list[_LoadSegment]:
        """Read every non-empty PT_LOAD program header verbatim."""
        pt_load = 1
        loads: list[_LoadSegment] = []
        layout = _ELF64_LAYOUT if is_64bit else _ELF32_LAYOUT
        e_phoff, e_phentsize, e_phnum = layout.header_table(data, endian)

        max_phnum = 4096
        e_phnum = min(e_phnum, max_phnum)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + layout.min_phdr_size > size:
                break
            p_type = struct.unpack_from(f"{endian}I", data, off)[0]
            if p_type != pt_load:
                continue
            segment = layout.load_segment(data, endian, off)
            if segment.file_size > 0:
                loads.append(segment)

        return loads

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        return extent[0] if (extent := self.segment_extent(phys_addr)) else None

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """One PT_LOAD, first match, as `physical_to_file_offset` resolves it.

        The remaining length is the declared one; a truncated core declares
        more than the file holds, which `MemoryDump` bounds separately.
        """
        return self._table.extent(phys_addr)

    def file_offset_to_physical(self, file_offset: int) -> int:
        for phys_start, _, f_offset, f_size in self._segments:
            if f_offset <= file_offset < f_offset + f_size:
                return phys_start + (file_offset - f_offset)
        return file_offset

    def physical_ranges(self) -> list[tuple[int, int]]:
        """Ranges believed to be real physical memory.

        On a core that fills in `p_paddr` that is every segment, unchanged.
        On an anchored `/proc/kcore` it is the direct map alone: the
        segments above it describe virtual space with no linear relation to
        DRAM, and reporting their derived addresses as memory inflates every
        end-of-RAM bound taken from this list (4x on a real i386 kcore, and
        to roughly 64 TB on an x86_64 one, which disables the bound entirely).
        """
        return [(s, e) for s, e, _, _ in self._segments[: self._ram_segment_count]]

    def readable_ranges(self) -> list[tuple[int, int]]:
        """Every range this file can serve a read from, RAM or not.

        Superset of `physical_ranges`, and identical to it whenever
        `p_paddr` is trusted. Address translation is unaffected by the
        distinction: `physical_to_file_offset` and `file_offset_to_physical`
        resolve every mapped segment either way, so only what the format
        *advertises* as memory narrows, never what it can read.
        """
        return [(s, e) for s, e, _, _ in self._segments]


class VMwareFormat:
    """VMware ``.vmem`` laid out by its sibling checkpoint's region table.

    The ``.vmem`` has no header, so nothing in its bytes says it is not raw;
    `MemoryDump` builds this from the ``.vmsn`` / ``.vmss`` beside it (see
    `vmware_format`). Each region is one file-contiguous segment, so the
    PCI-hole split is a seam `segment_extent` reports and a read never
    crosses. Regions are reported in file order and never coalesced: two
    regions that touch physically would still be two file slices.
    """

    name: ClassVar[str] = "VMware vmem"

    def __init__(self, regions: Sequence[VMwareRegion], size: int) -> None:
        # (phys_start, phys_end, file_offset), clipped to what the file holds.
        self._segments = [
            seg for region in regions if (seg := _clip_region(region, size)) is not None
        ]
        self._table = _SegmentTable(self._segments)

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        return extent[0] if (extent := self.segment_extent(phys_addr)) else None

    def file_offset_to_physical(self, file_offset: int) -> int:
        physical = self._table.to_physical(file_offset)
        return file_offset if physical is None else physical  # as the other formats fall back

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """One region, first match."""
        return self._table.extent(phys_addr)

    def physical_ranges(self) -> list[tuple[int, int]]:
        """Every region is guest RAM, so all of them, in file order."""
        return [(s, e) for s, e, _ in self._segments]

    def readable_ranges(self) -> list[tuple[int, int]]:
        """A ``.vmem`` holds RAM only, so the two views coincide."""
        return self.physical_ranges()


def _clip_region(region: VMwareRegion, size: int) -> tuple[int, int, int] | None:
    """*region* as a segment, cut at the end of a ``.vmem`` shorter than declared.

    Same reasoning as `LiMEFormat`'s clamp: advertising bytes the file does not
    hold lets a scan "complete" over memory it never read.
    """
    available = min(region.length, size - region.file_offset)
    if available < region.length:
        logger.warning(
            "VMware region phys %#x (+%#x) at file %#x runs past the %#x-byte "
            ".vmem; clamping it to %#x bytes",
            region.physical_start,
            region.length,
            region.file_offset,
            size,
            max(available, 0),
        )
    if available <= 0:
        return None
    return region.physical_start, region.physical_start + available, region.file_offset


def format_from_path(path: Path, size: int) -> DumpFormat | None:
    """The format a file's *name* and siblings decide, or None to sniff its bytes.

    Only a VMware ``.vmem`` qualifies today. With no checkpoint beside it the
    answer is None and the ``.vmem`` stays raw, as it always was. With one
    that cannot be parsed, the `ParseError` propagates: falling back to raw
    there is the silent mistranslation this exists to prevent. A checkpoint
    that records no split also yields None, because a flat ``.vmem`` is raw.
    """
    checkpoint = checkpoint_sibling(path)
    if checkpoint is None:
        return None
    regions = load_regions(checkpoint)
    if not regions:
        logger.info("VMware checkpoint %s records no memory split; using raw", checkpoint)
        return None
    logger.info("Detected VMware vmem with %d regions from %s", len(regions), checkpoint)
    return VMwareFormat(regions, size)


def detect_format(data: mmap.mmap | bytes, size: int) -> DumpFormat:
    """Auto-detect dump format from magic bytes."""
    if size >= 4:
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic == LIME_MAGIC:
            logger.info("Detected LiME dump format")
            return LiMEFormat(data, size)
    if size >= 4 and data[0:4] == b"\x7fELF":
        logger.info("Detected ELF core dump format")
        return ELFCoreFormat(data, size)
    logger.info("Using raw dump format")
    return RawFormat(size)


def _ranges_are_disjoint(ranges: Sequence[tuple[int, int]]) -> bool:
    """Whether no two of *ranges* overlap, so a first match is the only match.

    Only then may a lookup be cached. With overlapping ranges an address can
    sit inside a later range and inside an earlier one, and handing back the
    cached later range would widen the bound past the segment the address was
    actually translated against. Touching ranges do not overlap. Sorts a copy,
    so it stays cheap on an AVML capture's thousands of segments.
    """
    furthest_end: int | None = None
    for start, end in sorted(ranges):
        if furthest_end is not None and start < furthest_end:
            return False
        furthest_end = end if furthest_end is None else max(furthest_end, end)
    return True


class _SegmentTable:
    """Half-open ``(phys_start, phys_end, file_offset)`` segments, first match wins.

    Shared by the segmented formats so the extent arithmetic is spelled once.
    A disjoint table has at most one segment per address, so first match is
    the only match and a bisection over sorted starts finds it; an overlapping
    table keeps the linear walk in file order, which is what first match means.
    """

    def __init__(self, segments: Sequence[tuple[int, int, int]]) -> None:
        self._in_file_order = list(segments)
        disjoint = _ranges_are_disjoint([(s, e) for s, e, _ in segments])
        self._sorted = sorted(segments) if disjoint else None
        self._starts = [s for s, _, _ in self._sorted or ()]

    def extent(self, phys_addr: int) -> tuple[int, int] | None:
        """``(file_offset, bytes to segment end)``, or None when unmapped."""
        candidates: Sequence[tuple[int, int, int]] = self._in_file_order
        if self._sorted is not None:
            index = bisect.bisect_right(self._starts, phys_addr) - 1
            candidates = self._sorted[index : index + 1] if index >= 0 else ()
        for phys_start, phys_end, file_offset in candidates:
            if phys_start <= phys_addr < phys_end:
                return file_offset + (phys_addr - phys_start), phys_end - phys_addr
        return None

    def to_physical(self, file_offset: int) -> int | None:
        """The physical address of *file_offset*, first match in file order, or None.

        The reverse of `extent`: a segment holds ``phys_end - phys_start``
        file bytes from its own file offset, half-open like its physical span.
        """
        for phys_start, phys_end, seg_offset in self._in_file_order:
            if seg_offset <= file_offset < seg_offset + (phys_end - phys_start):
                return phys_start + (file_offset - seg_offset)
        return None


def coalesce_touching_ranges(
    ranges: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Merge consecutive half-open ranges where one ends exactly where the next starts.

    Only *consecutive* entries merge, and the list is never sorted: order is
    file order, which `test_file_order_is_preserved_not_sorted` pins, and a
    translation resolves first match in that order. An overlapping list is
    returned unchanged (as a new list), because merging there would widen a
    bound past the segment an address was translated through -- the hazard
    `_ranges_are_disjoint` exists to detect.
    """
    if not _ranges_are_disjoint(ranges):
        return list(ranges)
    merged: list[tuple[int, int]] = []
    for start, end in ranges:
        if merged and merged[-1][1] == start:
            merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


class MemoryDump:
    """Memory-mapped access to a physical memory dump.

    Provides typed reads, pattern scanning, and physical address
    translation via DumpFormat adapters.

    Usage:
        with MemoryDump(Path("dump.raw")) as dump:
            data = dump.read(0x1000000, 24)
            offsets = dump.scan_pattern(b"\\x9f\\xeb", regions)

    Scans (`scan_pattern`, `scan_patterns`, `scan_regex`) search at most
    *scan_window* bytes at a time and, with *drop_after_scan*, read each window
    through its own mapping that is unmapped once the window is searched (see
    `_window_mapping`). Without that, sweeping an 8.6 GB image through the
    whole-file mapping leaves every page of it resident -- measured peak RSS
    8.9 GB. The hits are exactly those of one unwindowed search; only resident
    memory changes. Random-access reads still use the whole-file mapping.
    """

    def __init__(
        self,
        path: Path,
        fmt: DumpFormat | None = None,
        *,
        scan_window: int = DEFAULT_SCAN_WINDOW,
        drop_after_scan: bool = True,
    ) -> None:
        if scan_window < 1:
            raise ValueError(f"scan_window must be positive, got {scan_window}")
        self._path = path
        opener = self._window_mapping if drop_after_scan else _same_buffer
        self._windowing = _ScanWindowing(size=scan_window, open=opener)
        self._mm: mmap.mmap | None = None
        self._file: BufferedReader | None = None
        self._size = 0
        self._format: DumpFormat | None = fmt
        self._reset_range_cache()

    def __enter__(self) -> Self:
        mm = self._map_file()
        if self._format is None:
            self._format = self._detect_format(mm)

        self._reset_range_cache()

        return self

    def _map_file(self) -> mmap.mmap:
        """Open and map the dump read-only, closing the file if mapping fails."""
        try:
            self._file = open(self._path, "rb")  # noqa: SIM115 -- __exit__ closes it
            self._size = self._path.stat().st_size
            if self._size == 0:
                raise MemoryMapError(f"Dump file is empty: {self._path}")
            self._mm = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            # best-effort hint; not available on all platforms
            with contextlib.suppress(OSError, AttributeError):
                self._mm.madvise(mmap.MADV_SEQUENTIAL)
        except OSError as e:
            if self._file:
                self._file.close()
            raise MemoryMapError(f"Failed to mmap {self._path}: {e}") from e
        return self._mm

    @contextlib.contextmanager
    def _window_mapping(self, buffer: _Buffer, lo: int, hi: int) -> Iterator[tuple[_Buffer, int]]:
        """A short-lived mapping of file bytes ``[lo, hi)``, unmapped when the window is done.

        The `_ViewOpener` behind *drop_after_scan*. Unmapping is what returns
        the scanned pages: ``madvise(MADV_DONTNEED)`` on the whole-file mapping
        was measured to leave resident set size unchanged on macOS (2 GiB
        scanned, 2 GiB still resident), while scanning through 16 MiB window
        mappings peaked at 32 MiB. *buffer* is the dump's own mapping; the
        window maps the same file instead, from an allocation-granular offset.
        """
        assert self._file is not None
        offset = lo - lo % mmap.ALLOCATIONGRANULARITY
        view = mmap.mmap(self._file.fileno(), hi - offset, access=mmap.ACCESS_READ, offset=offset)
        try:
            yield view, offset
        finally:
            view.close()

    def _detect_format(self, mm: mmap.mmap) -> DumpFormat:
        """The path-decided format if there is one, else the content-sniffed one.

        A sibling checkpoint that cannot be parsed closes the mapping before the
        error propagates, so a refused dump leaks no file handle.
        """
        try:
            by_path = format_from_path(self._path, self._size)
        except BaseException:
            self.__exit__()
            raise
        return by_path if by_path is not None else detect_format(mm, self._size)

    def __exit__(self, *args: object) -> None:
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._file is not None:
            self._file.close()
            self._file = None
        self._reset_range_cache()

    def __len__(self) -> int:
        return self._size

    @property
    def path(self) -> Path:
        return self._path

    @property
    def format(self) -> DumpFormat:
        assert self._format is not None
        return self._format

    def _ensure_open(self) -> mmap.mmap:
        if self._mm is None:
            raise MemoryMapError("MemoryDump is not open (use 'with' statement)")
        return self._mm

    def _phys_to_file(self, phys_offset: int) -> int:
        """Translate physical address to file offset."""
        assert self._format is not None
        file_off = self._format.physical_to_file_offset(phys_offset)
        if file_off is None:
            raise self._unmapped(phys_offset)
        return file_off

    @staticmethod
    def _unmapped(phys_offset: int) -> OutOfBoundsError:
        return OutOfBoundsError(f"Physical address {phys_offset:#x} is not mapped in this dump")

    def _reset_range_cache(self) -> None:
        """Forget the resolved range list and the last-hit lookup.

        Called at both ends of the mapping's lifetime, because both are points
        at which `self._format` may change.

        ``_ranges_disjoint`` resets to False rather than True. Nothing reads
        it before `_readable_ranges` computes it, so the value is arbitrary
        today -- but False is the answer that disables the last-hit cache, and
        "not yet known to be disjoint" must not be spelled the same way as
        "known to be disjoint".
        """
        self._ranges: list[tuple[int, int]] | None = None
        self._ranges_disjoint: bool = False
        self._last_range: tuple[int, int] | None = None
        # (phys_start, phys_end, file_start) of the last servable window
        # `_window_at` resolved; cached under the same disjointness rule.
        self._last_window: tuple[int, int, int] | None = None

    def _window_at(self, phys_offset: int) -> tuple[int, int] | None:
        """``(file_offset, bytes servable as one slice)``, or None if unmapped.

        The slice ends at whichever comes first: the segment's end (past it the
        file holds container metadata or another address), the containing
        readable range's end, or the file's end -- so a read that fits needs one
        comparison. The last window is reused while addresses stay inside it,
        but only when the ranges are disjoint and one of them contains the
        address, for the reasons `_containing_readable_range` and
        `_servable_bytes` give.
        """
        window = self._last_window
        if window is not None and window[0] <= phys_offset < window[1]:
            return window[2] + (phys_offset - window[0]), window[1] - phys_offset
        extent = self.format.segment_extent(phys_offset)
        if extent is None:
            return None
        file_off, segment_left = extent
        servable = min(segment_left, self._servable_bytes(phys_offset, file_off))
        cacheable = self._ranges_disjoint and servable > 0
        if cacheable and self._containing_readable_range(phys_offset) is not None:
            self._last_window = (phys_offset, phys_offset + servable, file_off)
        return file_off, servable

    def _readable_ranges(self) -> list[tuple[int, int]]:
        """The ranges this dump can serve reads from, resolved once per open.

        `readable_ranges` and not `physical_ranges`: on a `/proc/kcore` the
        vmalloc segment is readable without being RAM, and bounding reads by
        the physical list alone would refuse every read into it. The physical
        list is a prefix of this one, so nothing that clips itself to
        `physical_ranges` is narrowed by using this.

        Coalesced here, whatever the format reports: physically touching
        entries -- back-to-back AVML LiME segments, adjacent ELF PT_LOADs --
        become one range, so a read or scan bounded by "the range it starts in"
        is not stopped by a seam that is purely an artefact of the container.
        `_window_at` is what keeps the bytes between those segments out.

        Resolved once because every read consults it and every format's
        `readable_ranges` builds a new list on each call: the no-BTF anchor
        sweep issues one read per aligned frame -- roughly 2.1 million on an
        8 GB x86_64 dump, 4.2 million on aarch64 -- and would otherwise pay a
        list allocation for each. Every format here fixes its segment list at
        construction, so holding the result for the lifetime of the mapping is
        safe, and `__enter__` and `__exit__` drop it regardless.
        """
        if self._ranges is None:
            self._ranges = coalesce_touching_ranges(self.format.readable_ranges())
            self._ranges_disjoint = _ranges_are_disjoint(self._ranges)
        return self._ranges

    def _containing_readable_range(self, phys_offset: int) -> tuple[int, int] | None:
        """The readable range *phys_offset* falls in, or None if none does.

        First match rather than best match, which is what
        `physical_to_file_offset` does: both walk the format's segments in file
        order, so the first range containing the address is the one the
        translation resolved against, and any other answer would bound the read
        with a segment it was not translated through.

        A linear scan and not a bisection. The list is not sorted --
        `test_file_order_is_preserved_not_sorted` pins ELF program-header order,
        and LiME never sorts -- and its entries may overlap, which is also why
        the last hit is cached only when they do not.
        """
        hit = self._last_range
        if hit is not None and hit[0] <= phys_offset < hit[1]:
            return hit
        for candidate in self._readable_ranges():
            if candidate[0] <= phys_offset < candidate[1]:
                if self._ranges_disjoint:
                    self._last_range = candidate
                return candidate
        return None

    def _servable_bytes(self, phys_offset: int, file_off: int) -> int:
        """How many bytes may be served from *phys_offset* without splicing.

        Two bounds answering two different questions, and the smaller wins.

        The range bound stops a read at the end of the physical range it starts
        in. Physical ranges are not contiguous, and what follows one of them in
        the file belongs to a different physical address or to the container's
        own metadata: on the CentOS 7 LiME capture a read four bytes short of
        the first segment's end returns LiME's own ``EMiL`` header, served as
        though it were RAM.

        The file bound stops it at the end of the file, which the range bound
        does not imply. `ELFCoreFormat._read_load_headers` checks only that a
        program header fits, never that ``p_offset + p_filesz`` does, so a
        truncated core describes ranges the file cannot serve, and mmap slicing
        would shorten the answer without saying so.

        The range is the *coalesced* one: physically touching segments count as
        one range, so the bound runs to the end of real contiguous memory, and
        `_read_span` is what keeps the container bytes between those segments
        out of the answer.

        An address the format translates but no readable range covers keeps the
        file bound alone. A format whose `readable_ranges` is narrower than its
        translation domain must degrade to the old behaviour, not have every
        read refused.
        """
        file_bound = self._size - file_off
        containing = self._containing_readable_range(phys_offset)
        if containing is None:
            return file_bound
        return min(containing[1] - phys_offset, file_bound)

    def _span_refusal(self, phys_offset: int, size: int) -> OutOfBoundsError:
        """The error for a span that leaves its range or the file, saying which.

        Reached only on the failure path, so it is free to re-derive the range
        rather than thread it through every read.
        """
        containing = self._containing_readable_range(phys_offset)
        if containing is not None and phys_offset + size > containing[1]:
            return OutOfBoundsError(
                f"Read [{phys_offset:#x}, +{size}) leaves the physical range "
                f"[{containing[0]:#x}, {containing[1]:#x}); the bytes past its "
                f"end are not the continuation of that address"
            )
        return OutOfBoundsError(
            f"Read [{phys_offset:#x}, +{size}) exceeds dump size {self._size:#x}"
        )

    def read(self, phys_offset: int, size: int) -> bytes:
        """Read bytes at a physical address, or refuse.

        Raises `OutOfBoundsError` when the span runs past the end of the
        physical range it starts in, as well as when it runs past the end of
        the file. Refusing is the point: the bytes on the far side of a range
        boundary are real bytes, and they decode, and they are not the memory
        that was asked for -- a caller cannot tell a spliced answer from a
        whole one. A caller that wants whatever is there up to the boundary
        asks for that explicitly with `read_chunk`.

        A range made of physically touching segments is one range: a span
        crossing such a seam is served whole, stitched from both segments, with
        the container header between them left out.
        """
        try:
            data = self._read_span(phys_offset, size)
        except OSError as e:
            raise OutOfBoundsError(f"Failed to read at physical {phys_offset:#x}: {e}") from e
        if len(data) < size:
            raise self._span_refusal(phys_offset, size)
        return data

    def _read_span(self, phys_offset: int, size: int) -> bytes:
        """Up to *size* bytes at *phys_offset*, the one reader behind every read.

        Clamped as `_servable_bytes` bounds it -- the end of the containing
        readable range and the end of the file -- and the caller judges a short
        answer. Refuses only an unmapped start.

        Hot path first: the span fits the window it starts in, which is every
        read on a raw image and nearly every read elsewhere, and costs one
        check and one slice. A longer span is stitched from consecutive
        windows, each cut at its segment's end, so no container byte is ever
        served; the next piece is looked up at exactly the address the previous
        one ended at. A window that yields nothing -- the file ends, or the
        address is unmapped -- ends the stitch short.
        """
        mm = self._ensure_open()
        window = self._window_at(phys_offset)
        if window is None:
            raise self._unmapped(phys_offset)
        file_off, window_left = window
        if size <= window_left:
            return mm[file_off : file_off + size]
        remaining = max(min(size, self._servable_bytes(phys_offset, file_off)), 0)
        pieces: list[bytes] = []
        while remaining > 0 and window is not None and window[1] > 0:
            file_off, window_left = window
            take = min(remaining, window_left)
            pieces.append(mm[file_off : file_off + take])
            remaining -= take
            phys_offset += take
            window = self._window_at(phys_offset) if remaining else None
        return b"".join(pieces)

    def read_u16(self, offset: int, endian: Endianness) -> int:
        """Read an unsigned 16-bit integer at a physical address."""
        data = self.read(offset, 2)
        return int(struct.unpack(f"{endian.value}H", data)[0])

    def read_u32(self, offset: int, endian: Endianness) -> int:
        """Read an unsigned 32-bit integer at a physical address."""
        data = self.read(offset, 4)
        return int(struct.unpack(f"{endian.value}I", data)[0])

    def read_i32(self, offset: int, endian: Endianness) -> int:
        """Read a signed 32-bit integer at a physical address."""
        data = self.read(offset, 4)
        return int(struct.unpack(f"{endian.value}i", data)[0])

    def read_u64(self, offset: int, endian: Endianness) -> int:
        """Read an unsigned 64-bit integer at a physical address."""
        data = self.read(offset, 8)
        return int(struct.unpack(f"{endian.value}Q", data)[0])

    def read_cstring(self, offset: int, max_len: int = 256) -> bytes:
        """Read a null-terminated string at a physical address.

        With no terminator in the window, the whole window comes back, and
        callers lean on that: `recovery/utsname.py` refuses a record precisely
        because a field never terminated inside its own bytes. That answer is
        only honest when the window was as wide as it was asked to be. Cut short
        by a range end or by the end of the file, a terminator-less prefix
        cannot be told from a complete short string, and several callers test it
        with a predicate that a prefix passes -- `str.isidentifier()` on a
        tracepoint name, a character-set test on a ksymtab token -- which would
        put a truncated name at a real address into the ISF. So a short window
        with no terminator raises instead of answering.
        """
        # `_read_span` clamps a negative window -- a range outrunning the file,
        # which only a truncated ELF core produces -- to empty, so the slice
        # and the message read the same number.
        data = self._read_span(offset, max_len)
        available = len(data)
        null_pos = data.find(b"\x00")
        if null_pos >= 0:
            return data[:null_pos]
        if available < max_len:
            raise OutOfBoundsError(
                f"C string at {offset:#x} has no terminator within the "
                f"{available} byte(s) available before the end of its "
                f"physical range or of the dump, out of {max_len} asked for; "
                f"a prefix would be indistinguishable from a whole string"
            )
        return data

    def scan_pattern(
        self,
        pattern: bytes,
        regions: Sequence[ScanRegion],
        max_results: int = 1024,
    ) -> list[int]:
        """Scan for a byte pattern in the given physical address regions.

        Returns physical addresses where the pattern was found,
        respecting alignment constraints from each ScanRegion.

        A match straddling the seam between two physically touching segments
        is found too (see `_scan_span`), provided it starts within
        `_SEAM_WINDOW` bytes of the seam.
        """
        # Clip each region to what the file can actually serve. A pattern
        # search wants every readable byte, not the subset believed to be
        # RAM: on a /proc/kcore the segments physical_ranges() excludes are
        # still full of bytes worth matching.
        return self._scan_regions(_literal_finder(pattern), regions, max_results)

    def _scan_regions(
        self, hits: _HitFinder, regions: Sequence[ScanRegion], max_results: int
    ) -> list[int]:
        """One search per (region, readable range) pair, *max_results* global.

        The range list is resolved once for the whole scan rather than per
        region -- `_readable_ranges` is the same memo `read` uses, and every
        format's `readable_ranges` builds a new list on each call. A clipped
        span whose start is unmapped yields nothing, because `_scan_span`
        resolves that start before searching.
        """
        mm = self._ensure_open()
        results: list[int] = []
        for region in regions:
            for range_start, range_end in self._readable_ranges():
                scan_start = max(region.start, range_start)
                scan_end = min(region.end, range_end)
                if scan_start >= scan_end:
                    continue
                budget = max_results - len(results)
                results.extend(
                    self._scan_span(mm, hits, scan_start, scan_end, region.alignment, budget)
                )
                if len(results) >= max_results:
                    return results
        return results

    def _scan_span(
        self,
        mm: mmap.mmap,
        hits: _HitFinder,
        scan_start: int,
        scan_end: int,
        alignment: int,
        budget: int,
    ) -> list[int]:
        """Up to *budget* ascending hits in one physical span, seams included.

        Each servable window (see `_window_at`) is searched as one slice,
        exactly as a seam-free range always was, and the hits stay ascending.
        After each internal seam come `_seam_hits`, which all start before the
        seam, so they are merged only into the tail of *found* that lies within
        `_SEAM_WINDOW` of it and still precede everything the next window can
        yield. Stopping a window's own search at *budget* is safe for the same
        reason: any hit it drops lies above the ones kept, so it could never
        survive the single final cut.
        """
        found: list[int] = []
        phys = scan_start
        while phys < scan_end and len(found) < budget:
            window = self._window_at(phys)
            if window is None or window[1] <= 0:
                break
            file_off, window_left = window
            piece_end = min(scan_end, phys + window_left)
            piece = hits(
                mm,
                file_off,
                file_off + piece_end - phys,
                phys - file_off,
                alignment,
                self._windowing,
            )
            for hit in piece:
                found.append(hit)
                if len(found) >= budget:
                    break
            if piece_end < scan_end:
                self._merge_seam_hits(found, hits, piece_end, scan_start, scan_end, alignment)
            phys = piece_end
        del found[budget:]
        return found

    def _merge_seam_hits(
        self,
        found: list[int],
        hits: _HitFinder,
        seam: int,
        scan_start: int,
        scan_end: int,
        alignment: int,
    ) -> None:
        """Insort into *found* each `_seam_hits` match it does not already hold.

        Only the tail of *found* within `_SEAM_WINDOW` below *seam* can hold
        one, so membership is tested against that tail, sliced before any
        insertion.
        """
        tail = found[bisect.bisect_left(found, seam - _SEAM_WINDOW) :]
        for hit in self._seam_hits(hits, seam, scan_start, scan_end, alignment):
            if hit not in tail:
                bisect.insort(found, hit)

    def _seam_hits(
        self,
        hits: _HitFinder,
        seam: int,
        scan_start: int,
        scan_end: int,
        alignment: int,
    ) -> Iterator[int]:
        """Matches the per-window slices cannot see because they cross *seam*.

        Searches a buffer stitched from `_SEAM_WINDOW` bytes either side of the
        seam, clipped to the span. Only starts below the seam are kept -- one at
        or above it belongs to the next window's own slice. Some of them the
        slice before the seam already reported; the caller drops those.
        """
        low = max(scan_start, seam - _SEAM_WINDOW)
        high = min(scan_end, seam + _SEAM_WINDOW)
        window = self._read_span(low, high - low)
        return (
            phys_addr
            for phys_addr in hits(window, 0, len(window), low, alignment, _UNWINDOWED)
            if phys_addr < seam
        )

    def scan_patterns(
        self,
        patterns: Sequence[bytes],
        regions: Sequence[ScanRegion],
        max_results: int = 1024,
    ) -> list[int]:
        """Scan for any of several byte patterns in one linear pass per region.

        `scan_pattern` costs one full pass over a region per call, so a
        caller checking N candidate patterns -- e.g. `system_map`'s anchor
        strings, none of which is known in advance to be the one that hits --
        pays N full passes over the same bytes to ask what is really one
        question: "does any of these appear here?". A single
        `re` alternation answers it in one pass instead of N.

        Measured replacing six sequential `scan_pattern` calls with one
        combined pass over the same regions: 10.69s to 3.92s on a 6.0 GB
        dump (2.7x), and 7.01s to 2.88s on a 4.3 GB dump (2.4x).

        Returns PHYSICAL addresses where any pattern in *patterns* matched,
        clipping each region to the dump's `readable_ranges()`, honouring
        `region.alignment`, and treating `max_results` as a GLOBAL cap spent
        across every region combined -- the same semantics `scan_pattern`
        documents, just for many patterns instead of one.
        """
        return self._scan_compiled(
            re.compile(b"|".join(re.escape(p) for p in patterns)),
            regions,
            max_results,
        )

    def scan_regex(
        self,
        pattern: re.Pattern[bytes],
        regions: Sequence[ScanRegion],
        max_results: int = 1024,
    ) -> list[int]:
        """`scan_patterns` for a caller whose question is a shape, not a literal.

        `scan_patterns` escapes its inputs, which is right when the patterns
        are byte strings the caller already knows. A caller whose candidates
        form a *range* per position -- `kallsyms_token_index`, whose first
        entries are bounded rather than fixed -- would have to enumerate the
        cross product to express that as literals, so it expresses it as one
        character-class pattern instead and scans once.

        Same semantics as `scan_patterns` in every other respect: physical
        addresses, clipped to `readable_ranges()`, honouring `region.alignment`,
        with *max_results* a global cap across all regions.

        `finditer` does not return overlapping matches, so a pattern whose
        leading bytes can also appear inside it can in principle step over a
        real hit; a caller that cares must either make its pattern
        self-anchoring or wrap the tail in a lookahead.
        """
        return self._scan_compiled(pattern, regions, max_results)

    def _scan_compiled(
        self,
        compiled: re.Pattern[bytes],
        regions: Sequence[ScanRegion],
        max_results: int,
    ) -> list[int]:
        """One `finditer` descent per file-backed segment of each clipped range.

        Plus a stitched window around every internal seam, so a match -- or a
        lookahead -- crossing two physically touching segments is not lost;
        `_scan_span` has the ordering and budget argument.
        """
        return self._scan_regions(_regex_finder(compiled), regions, max_results)

    def read_chunk(self, phys_offset: int, size: int) -> bytes:
        """Read a large chunk, clamping to whichever boundary comes first.

        A short answer is the contract here, unlike `read`. The clamp is to the
        end of the physical range the chunk starts in as well as to the end of
        the file, so a chunk beginning near a segment tail comes back short
        rather than with the next segment's bytes spliced onto it. A caller that
        ranks on what follows its match -- the banner scanner's ``\\n\\x00``
        termination test -- loses that evidence at a segment tail, which is the
        honest outcome: those bytes are not there to be read.

        A seam between physically touching segments is not a boundary: the
        chunk continues across it, header bytes excluded, as `read` does.
        """
        data = self._read_span(phys_offset, size)
        if not data:
            return b""
        if len(data) < size:
            logger.debug(
                "read_chunk at physical %#x clamped from %d to %d bytes by a "
                "range or file boundary",
                phys_offset,
                size,
                len(data),
            )
        return data


def read_pointer_bits(dump: MemoryDump, arch: ArchDefinition, phys: int) -> int:
    """One pointer's stored bits at *phys*, sized and byte-ordered by *arch*.

    **Unmasked**, and that is the whole reason this is a named helper rather
    than four lines written wherever it is wanted.
    `ArchDefinition.mask_pointer` re-applies the kernel sign extension, so a
    stored zero comes back as a plausible-looking kernel VA -- on AArch64,
    ``0xff00000000000000``. Every caller here compares what it read against an
    address it computed itself, or against NULL, so the raw bits are what must
    match. A caller that wants a dereference target masks the result.

    Raises whatever `MemoryDump.read_u32`/`read_u64` raise; deciding that an
    unreadable pointer is a refusal rather than an error is the caller's, and
    the two callers make that call differently.
    """
    if arch.pointer_size == 4:
        return dump.read_u32(phys, arch.endianness)
    return dump.read_u64(phys, arch.endianness)
