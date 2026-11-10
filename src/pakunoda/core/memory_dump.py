"""Memory dump access with physical address translation.

`MemoryDump` gives mmap-based access to multi-GB images. Every address it
takes is a guest physical address; a `DumpFormat` adapter (raw, LiME, ELF
core, VMware ``.vmem``) translates it to a file offset. Only for a raw image
are the two frames guaranteed to coincide, so a caller must never use one as
the other.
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

    Searches a view reaching `_SEAM_WINDOW` either side of the window. A match
    reaching the view's artificial end may be cut short (a greedy tail, a
    ``$``), so the window is re-searched from the last whole match through a
    view twice as far, until no match is cut or the view reaches *end*.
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

    The ``finditer`` iterator pins *buffer*, and a mapping with a live export
    cannot be closed, so callers must exhaust or drop this inside the ``with``
    that owns the view.
    """
    return (match.span() for match in compiled.finditer(buffer, pos, endpos))


class DumpFormat(Protocol):
    """Protocol for dump format adapters.

    Translates between file offsets and guest physical addresses. Physical
    ranges are half-open ``(start, end)`` pairs.
    """

    #: How to name this container to an operator. Part of the protocol, so
    #: adding a format stays one new class with no table to keep in step.
    name: ClassVar[str]

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        """Convert physical address to file offset. Returns None if unmapped."""
        ...

    def file_offset_to_physical(self, file_offset: int) -> int:
        """Convert file offset to physical address."""
        ...

    def segment_extent(self, phys_addr: int) -> tuple[int, int] | None:
        """Where *phys_addr* sits in the file, and how far that stays linear.

        ``(file_offset, bytes left in its file-contiguous segment)``, or None
        when unmapped. Physically touching segments may have container headers
        between them in the file, which the ranges cannot show.
        """
        ...

    def physical_ranges(self) -> list[tuple[int, int]]:
        """Ranges believed to be real physical memory (DRAM), not merely readable.

        For end-of-RAM clamps and plausibility bounds. Touching ranges may be
        coalesced (`LiMEFormat`) or kept apart (`ELFCoreFormat`), so a boundary
        between entries is not a container seam; only `segment_extent` says
        where a file slice stops.
        """
        ...

    def readable_ranges(self) -> list[tuple[int, int]]:
        """Every range this file can serve a read from, RAM or not.

        What pattern scans use. Defaults to `physical_ranges`; only a format
        that maps something other than RAM (a `/proc/kcore` vmalloc segment)
        differs.
        """
        return self.physical_ranges()


class RawFormat:
    """Raw memory dump: file offset == physical address."""

    #: Also the label for a file `detect_format` did not recognise, since this
    #: class is its fall-through.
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
        # The segment list is fixed once parsed, so both views are built once.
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

        Reporting the declared extent of a truncated capture would let a scan
        "complete" over memory it never read. Clamp to what the file backs and
        warn, because the partial coverage is a property of the acquisition.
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

        AVML writes RAM as back-to-back segments whose extents touch exactly, so
        a bound on "the range it starts in" must not stop at those container
        seams. Translation still uses the unmerged segments. Returns a copy of
        the cached list.
        """
        return list(self._ranges)

    def readable_ranges(self) -> list[tuple[int, int]]:
        """LiME records physical segments only, so the two views coincide."""
        return self.physical_ranges()


@dataclass(frozen=True)
class _LoadSegment:
    """One PT_LOAD program header, exactly as it appears in the file.

    Which field carries the physical address (`p_paddr` or `p_vaddr`) is
    decided once over the whole set, in `ELFCoreFormat._direct_map_base`.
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

        p_offset, p_vaddr, p_paddr and p_filesz are four consecutive words in
        both classes, in `_LoadSegment`'s field order, so one unpack fills it.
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

    A segment's physical address is its `p_paddr`, unless every `p_paddr` is
    zero and every `p_vaddr` non-zero (as in `/proc/kcore`): then it is `p_vaddr`
    minus the lowest `p_vaddr`, the direct-map base. File offsets are `p_offset`.
    """

    name: ClassVar[str] = "ELF core"

    def __init__(self, data: mmap.mmap | bytes, size: int) -> None:
        # (phys_start, phys_end, file_offset, file_size)
        self._segments: list[tuple[int, int, int, int]] = []
        # How many leading segments are believed to be RAM (the direct map).
        # Every segment is readable. Set by `_map_load_segments`.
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

        `/proc/kcore` leaves every `p_paddr` zero; then (if every `p_vaddr` is
        non-zero) the lowest `p_vaddr`, the direct-map base on every Linux port,
        is the anchor that turns virtual addresses into offsets into RAM.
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

        With no `p_paddr` and no complete set of `p_vaddr`, the first segment
        wins every read. The dump still opens, but not silently.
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

        For the anchored case: the direct map is contiguous from its base, so
        the first break ends RAM. Strict equality with no tolerance, because the
        gap before vmalloc can be only a few MiB (i386).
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

        Every segment when `p_paddr` is trusted. On an anchored `/proc/kcore`,
        only the direct map: the segments above it are virtual space whose
        derived addresses would inflate any end-of-RAM bound.
        """
        return [(s, e) for s, e, _, _ in self._segments[: self._ram_segment_count]]

    def readable_ranges(self) -> list[tuple[int, int]]:
        """Every range this file can serve a read from, RAM or not.

        A superset of `physical_ranges`, equal to it when `p_paddr` is trusted.
        Translation resolves every segment either way.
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

    Same reasoning as `LiMEFormat`'s truncation clamp.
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

    Only a VMware ``.vmem`` with a sibling checkpoint qualifies. A checkpoint
    that records no split yields None, because a flat ``.vmem`` is raw. One that
    cannot be parsed raises `ParseError`: falling back to raw would silently
    mistranslate every address past the first region.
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

    Only then may a lookup be cached; with overlaps, a cached later range could
    bound a read by a segment the address was not translated through. Touching
    ranges do not overlap.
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

    Only consecutive entries merge and the list is never sorted, because
    translation resolves first match in file order. An overlapping list is
    returned unchanged (as a new list): merging would widen a bound past the
    segment an address was translated through.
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
    translation via DumpFormat adapters. Every address argument and every
    returned hit is a guest physical address.

    Usage:
        with MemoryDump(Path("dump.raw")) as dump:
            data = dump.read(0x1000000, 24)
            offsets = dump.scan_pattern(b"\\x9f\\xeb", regions)

    Scans search at most *scan_window* bytes at a time and, with
    *drop_after_scan*, read each window through its own short-lived mapping, so
    a sweep over a multi-GB image does not leave it all resident. The hits are
    exactly those of one unwindowed search. Random-access reads use the
    whole-file mapping.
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

        The `_ViewOpener` behind *drop_after_scan*. Unmapping is what releases
        the scanned pages; ``madvise(MADV_DONTNEED)`` on the whole-file mapping
        does not on macOS. *buffer* is ignored: the window maps the same file
        from an allocation-granular offset.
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
        """Forget the resolved range list and the last-hit lookups.

        Called at both ends of the mapping's lifetime, where `self._format` may
        change. ``_ranges_disjoint`` resets to False, the value that disables
        the last-hit caches.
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

        `readable_ranges` (so `/proc/kcore` vmalloc reads work), with touching
        entries coalesced so container seams do not bound reads; `_window_at`
        keeps the bytes between segments out. Cached: every read consults it.
        """
        if self._ranges is None:
            self._ranges = coalesce_touching_ranges(self.format.readable_ranges())
            self._ranges_disjoint = _ranges_are_disjoint(self._ranges)
        return self._ranges

    def _containing_readable_range(self, phys_offset: int) -> tuple[int, int] | None:
        """The readable range *phys_offset* falls in, or None if none does.

        First match in file order, as translation resolves it. A linear scan,
        because the list is unsorted and may overlap; the last hit is cached
        only when the ranges are disjoint.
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

        The smaller of two bounds. The range bound stops at the end of the
        (coalesced) readable range: past it the file holds another address or
        container metadata such as a LiME header. The file bound stops at the end
        of the file, which a truncated ELF core's ranges can outrun. An address
        the format translates but no readable range covers gets the file bound
        alone rather than a refusal.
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
        """Read exactly *size* bytes at a physical address, or raise `OutOfBoundsError`.

        Refuses a span that is unmapped or runs past its readable range or the
        file, since spliced bytes would decode as the wrong memory; `read_chunk`
        returns a short answer instead. A seam between physically touching
        segments is crossed, with the container header left out.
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

        Clamped as `_servable_bytes` bounds it; the caller judges a short answer.
        Raises `OutOfBoundsError` only for an unmapped start. A span that fits its
        first window is one slice; a longer one is stitched from consecutive
        windows, each cut at its segment's end so no container byte is served,
        and ends short where the file ends or the next address is unmapped.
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

        With no terminator in a full *max_len* window, the whole window comes
        back (callers such as `recovery/utsname.py` rely on that to refuse an
        unterminated field). A window cut short by a range or file end with no
        terminator raises `OutOfBoundsError`, because a prefix would be
        indistinguishable from a complete short string.
        """
        # `_read_span` clamps a negative window (a range outrunning the file in a
        # truncated ELF core) to empty, so the slice and the message agree.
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

        Returns physical match addresses honouring each region's alignment, with
        *max_results* a global cap. Regions are clipped to `readable_ranges`,
        not `physical_ranges`. A match straddling a seam between physically
        touching segments is found if it starts within `_SEAM_WINDOW` of it.
        """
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

        One `re` alternation instead of one `scan_pattern` pass per pattern.
        Same contract as `scan_pattern`: physical addresses, regions clipped to
        `readable_ranges`, alignment honoured, *max_results* a global cap.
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
        """`scan_patterns` for a compiled *pattern*, a shape rather than literals.

        Same contract as `scan_pattern`. Matches do not overlap (``finditer``),
        so a pattern whose prefix can recur inside it may step over a real hit;
        make it self-anchoring or put the tail in a lookahead.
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
        """Read up to *size* bytes, clamped to the end of the range or the file.

        Unlike `read`, a short answer is the contract: a chunk near a range end
        comes back short rather than with unrelated bytes spliced on. A seam
        between physically touching segments is crossed, as in `read`. Raises
        `OutOfBoundsError` for an unmapped start.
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
    """One pointer's stored bits at physical *phys*, sized and ordered by *arch*.

    Unmasked: `ArchDefinition.mask_pointer` would turn a stored zero into a
    plausible kernel VA, and callers compare against NULL or an address they
    computed. Mask the result to get a dereference target. Raises whatever
    `MemoryDump.read_u32`/`read_u64` raise.
    """
    if arch.pointer_size == 4:
        return dump.read_u32(phys, arch.endianness)
    return dump.read_u64(phys, arch.endianness)
