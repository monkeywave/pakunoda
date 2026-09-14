"""Memory dump access with physical address translation.

Provides mmap-based zero-copy access to multi-GB memory dumps with
support for different dump formats (RAW, LiME, ELF core).
Physical address translation is handled by DumpFormat adapters.
"""

from __future__ import annotations

import logging
import mmap
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from io import BufferedReader
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Protocol

if TYPE_CHECKING:
    from typing_extensions import Self

    # Annotation-only: `read_pointer_bits` takes one, and importing it at
    # runtime would make this module's import of `arch.base` wider than the
    # two names it actually calls into.
    from pakunoda.arch.base import ArchDefinition

from pakunoda.arch.base import Endianness, ScanRegion
from pakunoda.core.constants import LIME_HEADER_SIZE, LIME_MAGIC
from pakunoda.errors import MemoryMapError, OutOfBoundsError

logger = logging.getLogger(__name__)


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

    def physical_ranges(self) -> list[tuple[int, int]]:
        """Ranges believed to be real physical memory.

        A caller asking "how much RAM did this machine have?" -- an
        end-of-RAM clamp, a plausibility bound on a candidate address --
        wants this one. Every range here is backed by a claim that the
        bytes are DRAM at that address, not merely that the file can
        serve them.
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

            # A truncated capture declares more than the file holds. Reporting
            # the declared extent makes every scanner believe it has covered
            # memory that is simply not present -- the search then "completes"
            # over a range it never read, and a missing kernel image looks like
            # a reconstruction failure. Clamp to what is actually backed, and
            # say so loudly: this is a property of the acquisition, and callers
            # need to know their coverage is partial.
            available = size - data_offset
            if available < segment_size:
                logger.warning(
                    "LiME segment declares phys %#x-%#x (%d bytes) but only %d "
                    "bytes are present: capture truncated by %d bytes (%.2f GB). "
                    "Clamping coverage to phys %#x-%#x.",
                    phys_start, phys_end, segment_size, max(available, 0),
                    segment_size - available,
                    (segment_size - available) / 1024**3,
                    phys_start, phys_start + max(available, 0) - 1,
                )
                if available <= 0:
                    break
                phys_end = phys_start + available - 1
                self._segments.append((phys_start, phys_end, data_offset))
                break

            self._segments.append((phys_start, phys_end, data_offset))
            pos = data_offset + segment_size
            logger.debug(
                "LiME segment: phys %#x-%#x at file offset %#x",
                phys_start, phys_end, data_offset,
            )

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        for phys_start, phys_end, file_offset in self._segments:
            if phys_start <= phys_addr <= phys_end:
                return file_offset + (phys_addr - phys_start)
        return None

    def file_offset_to_physical(self, file_offset: int) -> int:
        for phys_start, phys_end, data_offset in self._segments:
            segment_size = phys_end - phys_start + 1
            if data_offset <= file_offset < data_offset + segment_size:
                return phys_start + (file_offset - data_offset)
        return file_offset  # fallback

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(s, e + 1) for s, e, _ in self._segments]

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


class ELFCoreFormat:
    """ELF core dump format with PT_LOAD segments.

    Parses ELF program headers to map physical addresses.
    """

    name: ClassVar[str] = "ELF core"

    def __init__(self, data: mmap.mmap | bytes, size: int) -> None:
        self._segments: list[tuple[int, int, int, int]] = []  # (phys_start, phys_end, file_offset, file_size)
        # How many leading segments are believed to be RAM. Every segment is
        # readable; only the ones inside the direct map are memory. Set by
        # `_map_load_segments`; a core with no PT_LOAD never reaches it.
        self._ram_segment_count = 0
        self._parse_elf(data, size)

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
            logger.warning(
                "ELF core carries no p_paddr; anchoring %d PT_LOAD segments on "
                "the lowest p_vaddr %#x. physical_ranges() reports only the %d "
                "segment(s) contiguous with that anchor -- the kernel's direct "
                "map, which is real RAM. The other %d segment(s) (vmalloc, "
                "module space) are excluded: they remain readable, but their "
                "physical addresses are an artefact of the anchoring rather "
                "than facts about the machine. Use readable_ranges() to reach "
                "them.",
                len(loads), base, ram_count, len(loads) - ram_count,
            )
        elif len(loads) > 1 and all(seg.physical_addr == 0 for seg in loads):
            # No p_paddr to trust and no complete set of p_vaddr to anchor on:
            # every segment lands on physical 0 and the first one wins every
            # read. Returning that map is better than refusing to open the
            # dump, but returning it in silence is not.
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
                start, start + seg.file_size, seg.file_offset,
            )

        self._ram_segment_count = (
            self._contiguous_run_length(self._segments)
            if base is not None
            else len(self._segments)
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
        _PT_LOAD = 1
        loads: list[_LoadSegment] = []
        if is_64bit:
            e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
            e_phentsize = struct.unpack_from(f"{endian}H", data, 54)[0]
            e_phnum = struct.unpack_from(f"{endian}H", data, 56)[0]
            min_phdr_size = 56
            word, first_field = "Q", 8
        else:
            e_phoff = struct.unpack_from(f"{endian}I", data, 28)[0]
            e_phentsize = struct.unpack_from(f"{endian}H", data, 42)[0]
            e_phnum = struct.unpack_from(f"{endian}H", data, 44)[0]
            min_phdr_size = 32
            word, first_field = "I", 4

        _MAX_PHNUM = 4096
        e_phnum = min(e_phnum, _MAX_PHNUM)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + min_phdr_size > size:
                break
            p_type = struct.unpack_from(f"{endian}I", data, off)[0]
            if p_type != _PT_LOAD:
                continue

            # p_offset, p_vaddr, p_paddr and p_filesz are four consecutive
            # words in both ABIs, in that order -- which is the order
            # _LoadSegment declares its fields in, so one unpack fills it.
            segment = _LoadSegment(
                *struct.unpack_from(f"{endian}4{word}", data, off + first_field)
            )
            if segment.file_size > 0:
                loads.append(segment)

        return loads

    def physical_to_file_offset(self, phys_addr: int) -> int | None:
        for phys_start, phys_end, file_offset, _ in self._segments:
            if phys_start <= phys_addr < phys_end:
                return file_offset + (phys_addr - phys_start)
        return None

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
    actually translated against. Quadratic, over the two to five ranges a dump
    has, and paid once per mapping.
    """
    for index, (start, end) in enumerate(ranges):
        for other_start, other_end in ranges[index + 1 :]:
            if start < other_end and other_start < end:
                return False
    return True


class MemoryDump:
    """Memory-mapped access to a physical memory dump.

    Provides typed reads, pattern scanning, and physical address
    translation via DumpFormat adapters.

    Usage:
        with MemoryDump(Path("dump.raw")) as dump:
            data = dump.read(0x1000000, 24)
            offsets = dump.scan_pattern(b"\\x9f\\xeb", regions)
    """

    def __init__(
        self,
        path: Path,
        fmt: DumpFormat | None = None,
    ) -> None:
        self._path = path
        self._mm: mmap.mmap | None = None
        self._file: BufferedReader | None = None
        self._size = 0
        self._format: DumpFormat | None = fmt
        self._reset_range_cache()

    def __enter__(self) -> Self:
        try:
            self._file = open(self._path, "rb")
            self._size = self._path.stat().st_size
            if self._size == 0:
                raise MemoryMapError(f"Dump file is empty: {self._path}")
            self._mm = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                self._mm.madvise(mmap.MADV_SEQUENTIAL)
            except (OSError, AttributeError):
                pass  # best-effort hint; not available on all platforms
        except OSError as e:
            if self._file:
                self._file.close()
            raise MemoryMapError(f"Failed to mmap {self._path}: {e}") from e

        if self._format is None:
            self._format = detect_format(self._mm, self._size)

        self._reset_range_cache()

        return self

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
            raise OutOfBoundsError(
                f"Physical address {phys_offset:#x} is not mapped in this dump"
            )
        return file_off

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

    def _readable_ranges(self) -> list[tuple[int, int]]:
        """The ranges this dump can serve reads from, resolved once per open.

        `readable_ranges` and not `physical_ranges`: on a `/proc/kcore` the
        vmalloc segment is readable without being RAM, and bounding reads by
        the physical list alone would refuse every read into it. The physical
        list is a prefix of this one, so nothing that clips itself to
        `physical_ranges` is narrowed by using this.

        Resolved once because every read consults it and
        `LiMEFormat.physical_ranges` rebuilds its list on each call: the no-BTF
        anchor sweep issues one read per aligned frame -- roughly 2.1 million on
        an 8 GB x86_64 dump, 4.2 million on aarch64 -- and would otherwise pay a
        list allocation for each. Every format here fixes its segment list at
        construction, so holding the result for the lifetime of the mapping is
        safe, and `__enter__` and `__exit__` drop it regardless.
        """
        if self._ranges is None:
            self._ranges = self.format.readable_ranges()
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
        """
        mm = self._ensure_open()
        file_off = self._phys_to_file(phys_offset)
        if size > self._servable_bytes(phys_offset, file_off):
            raise self._span_refusal(phys_offset, size)
        try:
            return bytes(mm[file_off : file_off + size])
        except OSError as e:
            raise OutOfBoundsError(
                f"Failed to read at physical {phys_offset:#x}: {e}"
            ) from e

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
        mm = self._ensure_open()
        file_off = self._phys_to_file(offset)
        window = min(max_len, self._servable_bytes(offset, file_off))
        # Negative when a range outruns the file, which only a truncated ELF
        # core produces -- `_servable_bytes` documents that case. Clamped once
        # here so the slice and the message read the same number.
        available = max(window, 0)
        data = bytes(mm[file_off : file_off + available])
        null_pos = data.find(b"\x00")
        if null_pos >= 0:
            return data[:null_pos]
        if window < max_len:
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
        """
        mm = self._ensure_open()
        results: list[int] = []

        # Clip each region to what the file can actually serve. A pattern
        # search wants every readable byte, not the subset believed to be
        # RAM: on a /proc/kcore the segments physical_ranges() excludes are
        # still full of bytes worth matching. Resolved once for the whole
        # scan rather than per region -- `_readable_ranges` is the same
        # memo `read` uses, and `LiMEFormat.readable_ranges` rebuilds its
        # list on each call.
        fmt = self.format
        phys_ranges = self._readable_ranges()

        for region in regions:
            for range_start, range_end in phys_ranges:
                scan_start = max(region.start, range_start)
                scan_end = min(region.end, range_end)
                if scan_start >= scan_end:
                    continue

                # Translate to file offsets for scanning
                file_start_off = fmt.physical_to_file_offset(scan_start)
                file_end_off = fmt.physical_to_file_offset(scan_end - 1)
                if file_start_off is None or file_end_off is None:
                    continue

                pos = file_start_off
                while pos <= file_end_off:
                    idx = mm.find(pattern, pos, file_end_off + 1)
                    if idx == -1:
                        break
                    phys_addr = fmt.file_offset_to_physical(idx)
                    if region.alignment > 1 and phys_addr % region.alignment != 0:
                        pos = idx + 1
                        continue
                    results.append(phys_addr)
                    if len(results) >= max_results:
                        return results
                    pos = idx + len(pattern)

        return results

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
            regions, max_results,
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
        """One `finditer` descent per (region, readable range) pair."""
        mm = self._ensure_open()
        results: list[int] = []

        # Resolved once for the whole scan, for `scan_pattern`'s reason.
        fmt = self.format
        phys_ranges = self._readable_ranges()

        for region in regions:
            for range_start, range_end in phys_ranges:
                scan_start = max(region.start, range_start)
                scan_end = min(region.end, range_end)
                if scan_start >= scan_end:
                    continue

                file_start_off = fmt.physical_to_file_offset(scan_start)
                file_end_off = fmt.physical_to_file_offset(scan_end - 1)
                if file_start_off is None or file_end_off is None:
                    continue

                for match in compiled.finditer(mm, file_start_off, file_end_off + 1):
                    phys_addr = fmt.file_offset_to_physical(match.start())
                    if region.alignment > 1 and phys_addr % region.alignment != 0:
                        continue
                    results.append(phys_addr)
                    if len(results) >= max_results:
                        return results

        return results

    def read_chunk(self, phys_offset: int, size: int) -> bytes:
        """Read a large chunk, clamping to whichever boundary comes first.

        A short answer is the contract here, unlike `read`. The clamp is to the
        end of the physical range the chunk starts in as well as to the end of
        the file, so a chunk beginning near a segment tail comes back short
        rather than with the next segment's bytes spliced onto it. A caller that
        ranks on what follows its match -- the banner scanner's ``\\n\\x00``
        termination test -- loses that evidence at a segment tail, which is the
        honest outcome: those bytes are not there to be read.
        """
        mm = self._ensure_open()
        file_off = self._phys_to_file(phys_offset)
        actual_size = min(size, self._servable_bytes(phys_offset, file_off))
        if actual_size <= 0:
            return b""
        if actual_size < size:
            logger.debug(
                "read_chunk at physical %#x clamped from %d to %d bytes by a "
                "range or file boundary", phys_offset, size, actual_size,
            )
        return bytes(mm[file_off : file_off + actual_size])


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
