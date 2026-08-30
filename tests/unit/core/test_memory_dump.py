"""Tests for MemoryDump and DumpFormat adapters."""

from __future__ import annotations

import logging
import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.base import Endianness, ScanRegion
from pakunoda.core.memory_dump import (
    ELFCoreFormat,
    LiMEFormat,
    MemoryDump,
    RawFormat,
    detect_format,
)
from pakunoda.errors import MemoryMapError, OutOfBoundsError


# ── helpers ──────────────────────────────────────────────────────────


def _make_lime_header(
    phys_start: int, phys_end: int, version: int = 1
) -> bytes:
    """Build a single LiME segment header (32 bytes)."""
    return struct.pack(
        "<IIQQ",
        0x4C694D45,  # magic
        version,
        phys_start,
        phys_end,
    ) + b"\x00" * 8  # reserved


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


def _make_elf64_core(
    segments: list[tuple[int, int, int, int]],
    endian: str = "<",
    vaddrs: list[int] | None = None,
) -> bytes:
    """Build a minimal 64-bit ELF core with PT_LOAD segments.

    Each segment tuple is (p_type, p_offset, p_paddr, p_filesz).
    `vaddrs`, when given, supplies one p_vaddr per segment; it defaults to
    zero everywhere. Passing p_paddr=0 together with non-zero `vaddrs`
    reproduces the shape of a `/proc/kcore` image.
    Returns the full ELF binary including segment data (zero-filled).
    """
    ei_data = 1 if endian == "<" else 2
    e_phentsize = 56  # standard 64-bit phdr size
    e_phoff = 64  # program headers start right after ELF header
    e_phnum = len(segments)

    # ELF header (64 bytes)
    elf_header = bytearray(64)
    elf_header[0:4] = b"\x7fELF"
    elf_header[4] = 2  # ELFCLASS64
    elf_header[5] = ei_data
    elf_header[6] = 1  # EV_CURRENT
    # e_type = ET_CORE (4)
    struct.pack_into(f"{endian}H", elf_header, 16, 4)
    # e_machine = EM_X86_64 (62)
    struct.pack_into(f"{endian}H", elf_header, 18, 62)
    # e_phoff
    struct.pack_into(f"{endian}Q", elf_header, 32, e_phoff)
    # e_phentsize
    struct.pack_into(f"{endian}H", elf_header, 54, e_phentsize)
    # e_phnum
    struct.pack_into(f"{endian}H", elf_header, 56, e_phnum)

    # Program headers
    p_vaddr = vaddrs if vaddrs is not None else [0] * e_phnum
    phdrs = bytearray(e_phentsize * e_phnum)
    for i, (p_type, p_offset, p_paddr, p_filesz) in enumerate(segments):
        off = i * e_phentsize
        struct.pack_into(f"{endian}I", phdrs, off, p_type)  # p_type
        struct.pack_into(f"{endian}Q", phdrs, off + 8, p_offset)  # p_offset
        struct.pack_into(f"{endian}Q", phdrs, off + 16, p_vaddr[i])  # p_vaddr
        struct.pack_into(f"{endian}Q", phdrs, off + 24, p_paddr)  # p_paddr
        struct.pack_into(f"{endian}Q", phdrs, off + 32, p_filesz)  # p_filesz
        struct.pack_into(f"{endian}Q", phdrs, off + 40, p_filesz)  # p_memsz

    # Compute total file size = max(end of headers, max segment end)
    header_end = e_phoff + len(phdrs)
    max_seg_end = header_end
    for p_type, p_offset, p_paddr, p_filesz in segments:
        seg_end = p_offset + p_filesz
        if seg_end > max_seg_end:
            max_seg_end = seg_end

    result = bytearray(max_seg_end)
    result[0 : len(elf_header)] = elf_header
    result[e_phoff : e_phoff + len(phdrs)] = phdrs
    return bytes(result)


def _make_elf32_core(
    segments: list[tuple[int, int, int, int]],
    endian: str = "<",
    vaddrs: list[int] | None = None,
) -> bytes:
    """Build a minimal 32-bit ELF core with PT_LOAD segments.

    Each segment tuple is (p_type, p_offset, p_paddr, p_filesz).
    `vaddrs`, when given, supplies one p_vaddr per segment; it defaults to
    zero everywhere. Passing p_paddr=0 together with non-zero `vaddrs`
    reproduces the shape of a `/proc/kcore` image.
    """
    ei_data = 1 if endian == "<" else 2
    e_phentsize = 32  # standard 32-bit phdr size
    e_phoff = 52  # 32-bit ELF header is 52 bytes
    e_phnum = len(segments)

    # ELF header (52 bytes)
    elf_header = bytearray(64)  # pad to 64 for safety
    elf_header[0:4] = b"\x7fELF"
    elf_header[4] = 1  # ELFCLASS32
    elf_header[5] = ei_data
    elf_header[6] = 1  # EV_CURRENT
    # e_type = ET_CORE (4)
    struct.pack_into(f"{endian}H", elf_header, 16, 4)
    # e_machine = EM_386 (3)
    struct.pack_into(f"{endian}H", elf_header, 18, 3)
    # e_phoff
    struct.pack_into(f"{endian}I", elf_header, 28, e_phoff)
    # e_phentsize
    struct.pack_into(f"{endian}H", elf_header, 42, e_phentsize)
    # e_phnum
    struct.pack_into(f"{endian}H", elf_header, 44, e_phnum)

    # Program headers
    p_vaddr = vaddrs if vaddrs is not None else [0] * e_phnum
    phdrs = bytearray(e_phentsize * e_phnum)
    for i, (p_type, p_offset, p_paddr, p_filesz) in enumerate(segments):
        off = i * e_phentsize
        struct.pack_into(f"{endian}I", phdrs, off, p_type)  # p_type
        struct.pack_into(f"{endian}I", phdrs, off + 4, p_offset)  # p_offset
        struct.pack_into(f"{endian}I", phdrs, off + 8, p_vaddr[i])  # p_vaddr
        struct.pack_into(f"{endian}I", phdrs, off + 12, p_paddr)  # p_paddr
        struct.pack_into(f"{endian}I", phdrs, off + 16, p_filesz)  # p_filesz
        struct.pack_into(f"{endian}I", phdrs, off + 20, p_filesz)  # p_memsz

    header_end = e_phoff + len(phdrs)
    max_seg_end = header_end
    for p_type, p_offset, p_paddr, p_filesz in segments:
        seg_end = p_offset + p_filesz
        if seg_end > max_seg_end:
            max_seg_end = seg_end

    result = bytearray(max_seg_end)
    result[0 : len(elf_header[:e_phoff])] = elf_header[:e_phoff]
    result[e_phoff : e_phoff + len(phdrs)] = phdrs
    return bytes(result)


# ── RawFormat ────────────────────────────────────────────────────────


class TestRawFormat:
    def test_identity_mapping(self) -> None:
        fmt = RawFormat(1024)
        assert fmt.physical_to_file_offset(0) == 0
        assert fmt.physical_to_file_offset(512) == 512
        assert fmt.file_offset_to_physical(100) == 100

    def test_out_of_range(self) -> None:
        fmt = RawFormat(1024)
        assert fmt.physical_to_file_offset(1024) is None
        assert fmt.physical_to_file_offset(2000) is None

    def test_physical_ranges(self) -> None:
        fmt = RawFormat(4096)
        ranges = fmt.physical_ranges()
        assert ranges == [(0, 4096)]


# ── LiMEFormat ───────────────────────────────────────────────────────


class TestLiMEFormat:
    def test_single_segment(self) -> None:
        # 32-byte header + 256 bytes of data
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        fmt = LiMEFormat(data, len(data))

        assert fmt.physical_to_file_offset(0x1000) == 32
        assert fmt.physical_to_file_offset(0x1080) == 32 + 0x80
        assert fmt.physical_to_file_offset(0x0FFF) is None

    def test_multiple_segments(self) -> None:
        seg1_data = b"\x11" * 256
        seg2_data = b"\x22" * 128
        header1 = _make_lime_header(0x0000, 0x00FF)
        header2 = _make_lime_header(0x1000, 0x107F)
        data = header1 + seg1_data + header2 + seg2_data
        fmt = LiMEFormat(data, len(data))

        ranges = fmt.physical_ranges()
        assert len(ranges) == 2
        assert ranges[0] == (0x0000, 0x0100)
        assert ranges[1] == (0x1000, 0x1080)

    def test_gap_between_segments(self) -> None:
        header = _make_lime_header(0x8000_0000, 0x8000_00FF)
        data = header + b"\x00" * 256
        fmt = LiMEFormat(data, len(data))

        # Address in gap should return None
        assert fmt.physical_to_file_offset(0x0100) is None
        # Address in segment should work
        assert fmt.physical_to_file_offset(0x8000_0000) == 32

    def test_truncated_capture_is_clamped_to_what_the_file_holds(self) -> None:
        """A short capture must not advertise memory it does not contain.

        Three dumps in the corpus are truncated by ~4.1 GB each. Reporting the
        header-declared extent made every scanner believe it had covered memory
        that was never written, so a search "completed" over a range it never
        read -- and on fedora-40 aarch64 the live kernel image is in the lost
        part, which looked like a reconstruction failure rather than a broken
        acquisition.
        """
        header = _make_lime_header(0x4000_0000, 0x4000_0FFF)  # declares 4096 B
        data = header + b"\xAA" * 256                         # only 256 present
        fmt = LiMEFormat(data, len(data))

        assert fmt.physical_ranges() == [(0x4000_0000, 0x4000_0100)]
        assert fmt.physical_to_file_offset(0x4000_00FF) == 32 + 255
        # Beyond what the file holds must be unmapped, not silently in range.
        assert fmt.physical_to_file_offset(0x4000_0100) is None
        assert fmt.physical_to_file_offset(0x4000_0FFF) is None

    def test_untruncated_capture_is_unaffected(self) -> None:
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        assert LiMEFormat(data, len(data)).physical_ranges() == [(0x1000, 0x1100)]

    def test_truncation_stops_parsing_further_segments(self) -> None:
        """A clamped segment is the last one: there is no data after it."""
        header1 = _make_lime_header(0x0000, 0x0FFF)   # declares 4096 B
        header2 = _make_lime_header(0x8000, 0x80FF)
        data = header1 + b"\x11" * 128 + header2 + b"\x22" * 256
        fmt = LiMEFormat(data, len(data))

        ranges = fmt.physical_ranges()
        assert len(ranges) == 1
        assert ranges[0][0] == 0x0000

    def test_header_with_no_payload_yields_no_segment(self) -> None:
        header = _make_lime_header(0x1000, 0x1FFF)
        fmt = LiMEFormat(header, len(header))
        assert fmt.physical_ranges() == []

    def test_phys_end_less_than_phys_start_stops_parsing(self) -> None:
        """The phys_end < phys_start guard must abort header parsing."""
        bad_header = struct.pack(
            "<IIQQ",
            0x4C694D45,  # magic
            1,           # version
            0x2000,      # phys_start
            0x1000,      # phys_end < phys_start
        ) + b"\x00" * 8
        data = bad_header + b"\x00" * 256
        fmt = LiMEFormat(data, len(data))
        # No segments should have been parsed
        assert fmt.physical_ranges() == []

    def test_file_offset_to_physical_fallback(self) -> None:
        """file_offset_to_physical returns file_offset when not in any segment."""
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        fmt = LiMEFormat(data, len(data))
        # Offset 0 is in the header, not in a data segment
        assert fmt.file_offset_to_physical(0) == 0

    def test_file_offset_to_physical_within_segment(self) -> None:
        """file_offset_to_physical correctly translates within a segment."""
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        fmt = LiMEFormat(data, len(data))
        # file_offset 32 -> phys 0x1000, file_offset 32+0x80 -> phys 0x1080
        assert fmt.file_offset_to_physical(32) == 0x1000
        assert fmt.file_offset_to_physical(32 + 0x80) == 0x1080

    def test_physical_to_file_offset_at_end_of_segment(self) -> None:
        """phys_end is inclusive in LiME, so address at phys_end maps."""
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        fmt = LiMEFormat(data, len(data))
        # 0x10FF is the last valid physical address (inclusive end)
        assert fmt.physical_to_file_offset(0x10FF) == 32 + 0xFF
        # 0x1100 is one past the end
        assert fmt.physical_to_file_offset(0x1100) is None


# ── ELFCoreFormat ────────────────────────────────────────────────────


class TestELFCoreFormat:
    def test_64bit_single_segment(self) -> None:
        """Parse a 64-bit ELF core with one PT_LOAD segment."""
        # PT_LOAD=1, offset=4096, paddr=0x1000, filesz=256
        data = _make_elf64_core([(1, 4096, 0x1000, 256)])
        fmt = ELFCoreFormat(data, len(data))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 1
        assert ranges[0] == (0x1000, 0x1000 + 256)

    def test_64bit_multiple_segments(self) -> None:
        """Parse 64-bit ELF core with multiple PT_LOAD segments."""
        data = _make_elf64_core([
            (1, 4096, 0x0000, 512),    # PT_LOAD
            (4, 0, 0, 0),               # PT_NOTE (not PT_LOAD, skipped)
            (1, 8192, 0x8000, 1024),    # PT_LOAD
        ])
        fmt = ELFCoreFormat(data, len(data))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 2
        assert ranges[0] == (0x0000, 512)
        assert ranges[1] == (0x8000, 0x8000 + 1024)

    def test_32bit_single_segment(self) -> None:
        """Parse a 32-bit ELF core with one PT_LOAD segment."""
        data = _make_elf32_core([(1, 1024, 0x2000, 128)])
        fmt = ELFCoreFormat(data, len(data))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 1
        assert ranges[0] == (0x2000, 0x2000 + 128)

    def test_32bit_multiple_segments(self) -> None:
        """Parse 32-bit ELF core with mixed segment types."""
        data = _make_elf32_core([
            (1, 1024, 0x0000, 256),   # PT_LOAD
            (2, 0, 0, 0),              # PT_DYNAMIC (skipped)
            (1, 2048, 0x4000, 512),   # PT_LOAD
        ])
        fmt = ELFCoreFormat(data, len(data))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 2

    def test_zero_filesz_segment_skipped(self) -> None:
        """PT_LOAD with p_filesz=0 should not be added."""
        data = _make_elf64_core([(1, 4096, 0x1000, 0)])
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == []

    def test_physical_to_file_offset(self) -> None:
        """physical_to_file_offset works for ELF core."""
        data = _make_elf64_core([(1, 4096, 0x1000, 256)])
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_to_file_offset(0x1000) == 4096
        assert fmt.physical_to_file_offset(0x1080) == 4096 + 0x80
        # Outside segment
        assert fmt.physical_to_file_offset(0x0FFF) is None
        assert fmt.physical_to_file_offset(0x1100) is None

    def test_file_offset_to_physical(self) -> None:
        """file_offset_to_physical works for ELF core."""
        data = _make_elf64_core([(1, 4096, 0x1000, 256)])
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.file_offset_to_physical(4096) == 0x1000
        assert fmt.file_offset_to_physical(4096 + 0x80) == 0x1080
        # Outside segment falls back to identity
        assert fmt.file_offset_to_physical(0) == 0

    def test_phnum_cap_at_4096(self) -> None:
        """e_phnum is capped at 4096 to prevent DoS."""
        # Build ELF header claiming 10000 phdrs, but only provide 2
        ei_data = 1
        e_phentsize = 56
        e_phoff = 64
        e_phnum_claimed = 10000

        elf_header = bytearray(64)
        elf_header[0:4] = b"\x7fELF"
        elf_header[4] = 2  # ELFCLASS64
        elf_header[5] = ei_data
        struct.pack_into("<H", elf_header, 16, 4)   # ET_CORE
        struct.pack_into("<H", elf_header, 18, 62)   # EM_X86_64
        struct.pack_into("<Q", elf_header, 32, e_phoff)
        struct.pack_into("<H", elf_header, 54, e_phentsize)
        struct.pack_into("<H", elf_header, 56, e_phnum_claimed)

        # Provide just 2 program headers (one PT_LOAD, one PT_NULL)
        phdrs = bytearray(e_phentsize * 2)
        # First: PT_LOAD
        struct.pack_into("<I", phdrs, 0, 1)
        struct.pack_into("<Q", phdrs, 8, 512)   # p_offset
        struct.pack_into("<Q", phdrs, 24, 0x1000)  # p_paddr
        struct.pack_into("<Q", phdrs, 32, 64)   # p_filesz

        total = bytearray(1024)
        total[0:64] = elf_header
        total[e_phoff : e_phoff + len(phdrs)] = phdrs

        # Should not crash — capped at 4096, then break on bounds check
        fmt = ELFCoreFormat(bytes(total), len(total))
        ranges = fmt.physical_ranges()
        assert len(ranges) == 1

    def test_not_elf_returns_empty(self) -> None:
        """Non-ELF data produces no segments."""
        data = b"\x00" * 128
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == []

    def test_too_short_returns_empty(self) -> None:
        """Data shorter than 64 bytes produces no segments."""
        data = b"\x7fELF" + b"\x00" * 20
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == []


# ── detect_format ────────────────────────────────────────────────────


class TestDetectFormat:
    def test_detect_raw(self) -> None:
        data = b"\x00" * 1024
        fmt = detect_format(data, len(data))
        assert isinstance(fmt, RawFormat)

    def test_detect_lime(self) -> None:
        header = struct.pack("<IIQQ", 0x4C694D45, 1, 0, 0xFF) + b"\x00" * 8
        data = header + b"\x00" * 256
        fmt = detect_format(data, len(data))
        assert isinstance(fmt, LiMEFormat)

    def test_detect_elf(self) -> None:
        data = _make_elf64_core([(1, 4096, 0x1000, 256)])
        fmt = detect_format(data, len(data))
        assert isinstance(fmt, ELFCoreFormat)

    def test_detect_raw_for_short_data(self) -> None:
        """Data shorter than 4 bytes should still yield RawFormat."""
        data = b"\x00\x01\x02"
        fmt = detect_format(data, len(data))
        assert isinstance(fmt, RawFormat)


# ── MemoryDump ───────────────────────────────────────────────────────


class TestMemoryDump:
    def test_basic_read(self) -> None:
        path = _write_temp(b"Hello, World!" + b"\x00" * 100)
        try:
            with MemoryDump(path) as dump:
                assert dump.read(0, 5) == b"Hello"
                assert len(dump) == 113
        finally:
            path.unlink()

    def test_read_u32(self) -> None:
        data = struct.pack("<I", 0xDEADBEEF) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u32(0, Endianness.LITTLE) == 0xDEADBEEF
        finally:
            path.unlink()

    def test_read_u32_big_endian(self) -> None:
        data = struct.pack(">I", 0xCAFEBABE) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u32(0, Endianness.BIG) == 0xCAFEBABE
        finally:
            path.unlink()

    def test_read_u16(self) -> None:
        data = struct.pack("<H", 0xEB9F) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u16(0, Endianness.LITTLE) == 0xEB9F
        finally:
            path.unlink()

    def test_read_u64(self) -> None:
        data = struct.pack("<Q", 0xFFFF888000000000) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u64(0, Endianness.LITTLE) == 0xFFFF888000000000
        finally:
            path.unlink()

    def test_read_i32(self) -> None:
        data = struct.pack("<i", -42) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_i32(0, Endianness.LITTLE) == -42
        finally:
            path.unlink()

    def test_read_i32_big_endian(self) -> None:
        data = struct.pack(">i", -1) + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_i32(0, Endianness.BIG) == -1
        finally:
            path.unlink()

    def test_read_cstring(self) -> None:
        data = b"Linux version 6.1.0\x00" + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_cstring(0) == b"Linux version 6.1.0"
        finally:
            path.unlink()

    def test_read_cstring_no_null(self) -> None:
        """read_cstring returns up to max_len when no null found."""
        data = b"ABCDEFGHIJ" + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                result = dump.read_cstring(0, max_len=5)
                assert result == b"ABCDE"
        finally:
            path.unlink()

    def test_out_of_bounds(self) -> None:
        path = _write_temp(b"\x00" * 100)
        try:
            with MemoryDump(path) as dump:
                with pytest.raises(OutOfBoundsError):
                    dump.read(90, 20)
        finally:
            path.unlink()

    def test_out_of_bounds_unmapped_phys(self) -> None:
        """Reading an unmapped physical address raises OutOfBoundsError."""
        header = _make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                with pytest.raises(OutOfBoundsError, match="not mapped"):
                    dump.read(0x0500, 1)
        finally:
            path.unlink()

    def test_empty_file(self) -> None:
        path = _write_temp(b"")
        try:
            with pytest.raises(MemoryMapError, match="empty"):
                with MemoryDump(path) as dump:
                    pass
        finally:
            path.unlink()

    def test_scan_pattern(self) -> None:
        # Place pattern at offset 100 and 200
        data = bytearray(1024)
        data[100:102] = b"\x9f\xeb"
        data[200:202] = b"\x9f\xeb"
        path = _write_temp(bytes(data))
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=1)]
                results = dump.scan_pattern(b"\x9f\xeb", regions)
                assert 100 in results
                assert 200 in results
        finally:
            path.unlink()

    def test_scan_pattern_alignment(self) -> None:
        # Place pattern at offset 102 (not 4-byte aligned)
        data = bytearray(1024)
        data[100:102] = b"\x9f\xeb"  # 4-byte aligned
        data[102:104] = b"\x9f\xeb"  # NOT 4-byte aligned
        path = _write_temp(bytes(data))
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=4)]
                results = dump.scan_pattern(b"\x9f\xeb", regions)
                assert 100 in results
                assert 102 not in results
        finally:
            path.unlink()

    def test_scan_pattern_max_results(self) -> None:
        data = b"\x9f\xeb" * 100 + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=len(data), alignment=1)]
                results = dump.scan_pattern(b"\x9f\xeb", regions, max_results=5)
                assert len(results) == 5
        finally:
            path.unlink()

    def test_scan_patterns_finds_hits_of_every_pattern(self) -> None:
        """`scan_patterns` finds hits of any pattern, not just the first."""
        data = bytearray(1024)
        data[100:102] = b"\x9f\xeb"  # first pattern
        data[200:203] = b"\xaa\xbb\xcc"  # second pattern
        path = _write_temp(bytes(data))
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=1)]
                results = dump.scan_patterns([b"\x9f\xeb", b"\xaa\xbb\xcc"], regions)
                assert 100 in results
                assert 200 in results
        finally:
            path.unlink()

    def test_scan_patterns_matches_scan_pattern_for_a_single_pattern(self) -> None:
        """A one-element pattern list behaves like `scan_pattern` itself."""
        data = bytearray(1024)
        data[100:102] = b"\x9f\xeb"
        data[200:202] = b"\x9f\xeb"
        path = _write_temp(bytes(data))
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=1)]
                single = dump.scan_pattern(b"\x9f\xeb", regions)
                combined = dump.scan_patterns([b"\x9f\xeb"], regions)
                assert combined == single
        finally:
            path.unlink()

    def test_scan_patterns_alignment(self) -> None:
        data = bytearray(1024)
        data[100:102] = b"\x9f\xeb"  # 4-byte aligned
        data[102:104] = b"\x9f\xeb"  # NOT 4-byte aligned
        path = _write_temp(bytes(data))
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=4)]
                results = dump.scan_patterns([b"\x9f\xeb"], regions)
                assert 100 in results
                assert 102 not in results
        finally:
            path.unlink()

    def test_scan_patterns_max_results_is_a_global_cap(self) -> None:
        """The cap is spent across all patterns combined, not per pattern."""
        data = b"\x9f\xeb\xaa\xbb" * 100 + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=len(data), alignment=1)]
                results = dump.scan_patterns([b"\x9f\xeb", b"\xaa\xbb"], regions, max_results=5)
                assert len(results) == 5
        finally:
            path.unlink()

    def test_scan_patterns_no_match(self) -> None:
        data = b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=1)]
                results = dump.scan_patterns([b"\xFF\xFF", b"\xEE\xEE"], regions)
                assert results == []
        finally:
            path.unlink()

    def test_scan_patterns_region_outside_dump(self) -> None:
        data = b"\x9f\xeb" + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=10000, end=20000, alignment=1)]
                results = dump.scan_patterns([b"\x9f\xeb"], regions)
                assert results == []
        finally:
            path.unlink()

    def test_context_manager_required(self) -> None:
        path = _write_temp(b"\x00" * 100)
        try:
            dump = MemoryDump(path)
            with pytest.raises(MemoryMapError, match="not open"):
                dump.read(0, 10)
        finally:
            path.unlink()

    def test_context_manager_enter_exit(self) -> None:
        """__enter__ opens the mmap, __exit__ closes it cleanly."""
        data = b"test data here" + b"\x00" * 100
        path = _write_temp(data)
        try:
            dump = MemoryDump(path)
            # Before enter: not open
            assert dump._mm is None
            # After enter
            dump.__enter__()
            assert dump._mm is not None
            assert dump.read(0, 4) == b"test"
            assert dump.path == path
            assert dump.format is not None
            # After exit
            dump.__exit__(None, None, None)
            assert dump._mm is None
            # After exit: reading raises
            with pytest.raises(MemoryMapError, match="not open"):
                dump.read(0, 1)
        finally:
            path.unlink()

    def test_lime_format_dump(self) -> None:
        # Create a LiME dump with one segment
        header = struct.pack("<IIQQ", 0x4C694D45, 1, 0x1000, 0x10FF) + b"\x00" * 8
        seg_data = bytes(range(256))
        dump_data = header + seg_data
        path = _write_temp(dump_data)
        try:
            with MemoryDump(path) as dump:
                # Read using physical address
                assert dump.read(0x1000, 4) == bytes([0, 1, 2, 3])
                assert dump.read(0x1010, 2) == bytes([16, 17])
                # Out of range
                with pytest.raises(OutOfBoundsError):
                    dump.read(0x0FFF, 1)
        finally:
            path.unlink()

    def test_lime_physical_to_file_and_back(self) -> None:
        """Round-trip physical -> file -> physical for LiME format."""
        seg1 = _make_lime_header(0x0000, 0x00FF) + b"\x11" * 256
        seg2 = _make_lime_header(0x2000, 0x207F) + b"\x22" * 128
        dump_data = seg1 + seg2
        path = _write_temp(dump_data)
        try:
            with MemoryDump(path) as dump:
                fmt = dump.format
                # Segment 1
                foff = fmt.physical_to_file_offset(0x0050)
                assert foff is not None
                assert fmt.file_offset_to_physical(foff) == 0x0050
                # Segment 2
                foff2 = fmt.physical_to_file_offset(0x2040)
                assert foff2 is not None
                assert fmt.file_offset_to_physical(foff2) == 0x2040
        finally:
            path.unlink()

    def test_elf_format_dump(self) -> None:
        """MemoryDump auto-detects ELF core and reads via physical address."""
        elf_data = bytearray(_make_elf64_core([(1, 4096, 0x1000, 256)]))
        # Write recognizable data at file offset 4096
        if len(elf_data) <= 4096 + 256:
            elf_data.extend(b"\x00" * (4096 + 256 - len(elf_data) + 1))
        elf_data[4096:4100] = b"\xDE\xAD\xBE\xEF"
        path = _write_temp(bytes(elf_data))
        try:
            with MemoryDump(path) as dump:
                assert isinstance(dump.format, ELFCoreFormat)
                assert dump.read(0x1000, 4) == b"\xDE\xAD\xBE\xEF"
        finally:
            path.unlink()

    def test_raw_format_auto_detection(self) -> None:
        """Non-LiME, non-ELF data is detected as raw format."""
        data = b"\x00\x01\x02\x03" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert isinstance(dump.format, RawFormat)
                # In raw format, phys == file offset
                assert dump.read(0, 4) == b"\x00\x01\x02\x03"
        finally:
            path.unlink()

    def test_read_chunk_clamped(self) -> None:
        """read_chunk clamps to dump boundaries."""
        data = b"ABCDEFGH" + b"\x00" * 92
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                # Request more than available
                chunk = dump.read_chunk(90, 100)
                assert len(chunk) == 10  # only 10 bytes left
        finally:
            path.unlink()

    def test_read_chunk_at_end_returns_empty(self) -> None:
        """read_chunk at exact end returns empty bytes."""
        data = b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                chunk = dump.read_chunk(99, 1)
                assert chunk == b"\x00"
        finally:
            path.unlink()

    def test_scan_pattern_no_match(self) -> None:
        """scan_pattern returns empty list when pattern not found."""
        data = b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=1024, alignment=1)]
                results = dump.scan_pattern(b"\xFF\xFF", regions)
                assert results == []
        finally:
            path.unlink()

    def test_scan_pattern_region_outside_dump(self) -> None:
        """scan_pattern skips regions that don't overlap the dump."""
        data = b"\x9f\xeb" + b"\x00" * 100
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                # Region starts beyond dump size
                regions = [ScanRegion(start=10000, end=20000, alignment=1)]
                results = dump.scan_pattern(b"\x9f\xeb", regions)
                assert results == []
        finally:
            path.unlink()

    def test_nonexistent_file(self) -> None:
        """Opening a non-existent file raises MemoryMapError."""
        path = Path("/tmp/nonexistent_pakunoda_test_dump_xyz.raw")
        with pytest.raises(MemoryMapError):
            with MemoryDump(path) as dump:
                pass

    def test_format_property(self) -> None:
        """The format property returns the detected DumpFormat."""
        data = b"\x00" * 256
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                fmt = dump.format
                assert fmt is not None
                assert isinstance(fmt, RawFormat)
        finally:
            path.unlink()

    def test_len(self) -> None:
        """__len__ returns the file size."""
        data = b"\x00" * 512
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert len(dump) == 512
        finally:
            path.unlink()

    def test_custom_format(self) -> None:
        """MemoryDump accepts a pre-built DumpFormat."""
        data = b"\x00" * 256
        path = _write_temp(data)
        try:
            custom_fmt = RawFormat(256)
            with MemoryDump(path, fmt=custom_fmt) as dump:
                assert dump.format is custom_fmt
                assert dump.read(0, 4) == b"\x00" * 4
        finally:
            path.unlink()


# ── ELF cores that omit p_paddr (/proc/kcore) ────────────────────────


def _make_elf32_kcore() -> bytes:
    """Build a 32-bit ET_CORE shaped like a real i386 `/proc/kcore`.

    Two PT_LOAD segments, both with p_paddr == 0: a direct-map segment at
    PAGE_OFFSET and a vmalloc segment above it. Segment payloads are tagged
    so a read can prove which one it landed in. Written in vmalloc-first
    order, as the real image is, to pin the ascending-order guarantee.
    """
    lowmem_off, lowmem_len = 4096, 4096
    vmalloc_off, vmalloc_len = 8192, 256
    data = bytearray(_make_elf32_core(
        [(1, vmalloc_off, 0, vmalloc_len), (1, lowmem_off, 0, lowmem_len)],
        vaddrs=[0xC0004000, 0xC0000000],
    ))
    data[lowmem_off : lowmem_off + 6] = b"LOWMEM"
    data[vmalloc_off : vmalloc_off + 7] = b"VMALLOC"
    return bytes(data)


class TestELFCoreWithoutPhysicalAddresses:
    """`/proc/kcore` leaves p_paddr zero and describes only p_vaddr."""

    def test_derived_addresses_are_announced_not_assumed(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The vmalloc range is not RAM, so callers must be told.

        The warning has to name the split it made -- one segment kept as
        RAM, one excluded -- because a caller reading a narrower range set
        than the file contains needs to know why it narrowed.
        """
        data = _make_elf32_kcore()
        with caplog.at_level(logging.WARNING, logger="pakunoda.core.memory_dump"):
            ELFCoreFormat(data, len(data))
        assert "anchoring 2 PT_LOAD segments" in caplog.text
        assert "only the 1 segment(s) contiguous with that anchor" in caplog.text
        assert "other 1 segment(s)" in caplog.text
        assert "excluded" in caplog.text
        assert "readable_ranges()" in caplog.text

    def test_segments_are_anchored_on_the_lowest_vaddr(self) -> None:
        """Pins both hazards at once.

        Trusting p_paddr would start both segments at 0, where the vmalloc
        one shadows all of RAM; and the file lists vmalloc first, so this
        exact list also pins the ascending-physical-order guarantee.
        """
        data = _make_elf32_kcore()
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.readable_ranges() == [(0, 4096), (0x4000, 0x4000 + 256)]

    def test_reads_land_in_the_segment_the_address_belongs_to(self) -> None:
        data = _make_elf32_kcore()
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert isinstance(dump.format, ELFCoreFormat)
                assert dump.read(0, 6) == b"LOWMEM"
                assert dump.read(0x4000, 7) == b"VMALLOC"
        finally:
            path.unlink()

    def test_file_offsets_round_trip_back_to_physical(self) -> None:
        data = _make_elf32_kcore()
        fmt = ELFCoreFormat(data, len(data))
        for phys in (0, 0x800, 0x4000, 0x4080):
            file_off = fmt.physical_to_file_offset(phys)
            assert file_off is not None
            assert fmt.file_offset_to_physical(file_off) == phys

    def test_the_rule_is_not_specific_to_32_bit(self) -> None:
        """The same p_paddr-less core on a 64-bit ABI anchors identically."""
        data = _make_elf64_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)],
            vaddrs=[0xFFFF888000000000, 0xFFFF888000010000],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.readable_ranges() == [(0, 512), (0x10000, 0x10000 + 256)]

    def test_big_endian_core_anchors_the_same_way(self) -> None:
        """The anchor comes from the file, so byte order changes nothing."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512)], endian=">", vaddrs=[0xC0000000]
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512)]


class TestELFCorePhysicalAddressesStillWin:
    """A core that does fill in p_paddr keeps the original semantics."""

    def test_a_single_populated_paddr_disables_anchoring(self) -> None:
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0x8000, 256)],
            vaddrs=[0xC0000000, 0xC0008000],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512), (0x8000, 0x8000 + 256)]

    def test_a_zero_vaddr_disables_anchoring(self) -> None:
        """Without a virtual address there is nothing to anchor against."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)], vaddrs=[0xC0000000, 0]
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512), (0, 256)]

    def test_a_core_with_no_usable_addresses_says_so(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """That mapping is the defect this change exists to remove."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)], vaddrs=[0xC0000000, 0]
        )
        with caplog.at_level(logging.WARNING, logger="pakunoda.core.memory_dump"):
            ELFCoreFormat(data, len(data))
        assert "shadow one another" in caplog.text

    def test_a_populated_paddr_warns_about_nothing(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A kexec-style core is the normal case, not a degraded one."""
        data = _make_elf32_core([(1, 4096, 0x2000, 512)])
        with caplog.at_level(logging.WARNING, logger="pakunoda.core.memory_dump"):
            ELFCoreFormat(data, len(data))
        assert caplog.text == ""

    def test_a_core_with_no_load_segments_maps_nothing(self) -> None:
        """A PT_NOTE-only core has nothing to anchor and nothing to map."""
        data = _make_elf32_core([(4, 4096, 0, 512)])
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == []


# ── RAM versus merely readable (V-4) ─────────────────────────────────


class TestPhysicalRangesReportsOnlyBelievedRAM:
    """`physical_ranges` is a claim about memory, not about the file.

    Anchoring a `/proc/kcore` on the lowest `p_vaddr` gives every segment a
    derived physical address, including the ones describing vmalloc. Those
    addresses are an artefact of the anchoring, so reporting them as RAM
    inflates every end-of-RAM bound a caller takes from this list. The run
    that stays contiguous with the anchor is the direct map, and that is
    the part that is memory.
    """

    def test_the_vmalloc_segment_is_not_reported_as_memory(self) -> None:
        data = _make_elf32_kcore()
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 4096)]

    def test_the_excluded_segment_is_still_readable(self) -> None:
        """Narrowing changes what is advertised, never what can be read."""
        data = _make_elf32_kcore()
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read(0x4000, 7) == b"VMALLOC"
                assert dump.format.physical_to_file_offset(0x4000) == 8192
                assert dump.format.file_offset_to_physical(8192) == 0x4000
        finally:
            path.unlink()

    def test_a_contiguous_run_is_kept_whole(self) -> None:
        """Two segments that abut are one direct map, not one plus a decoy."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)],
            vaddrs=[0xC0000000, 0xC0000200],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512), (512, 512 + 256)]
        assert fmt.readable_ranges() == fmt.physical_ranges()

    def test_the_run_stops_at_the_first_break(self) -> None:
        """A third segment past a gap does not rejoin the direct map."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256), (1, 12288, 0, 128)],
            vaddrs=[0xC0000000, 0xC0000200, 0xD0000000],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512), (512, 512 + 256)]
        assert fmt.readable_ranges() == [
            (0, 512), (512, 512 + 256), (0x10000000, 0x10000000 + 128)
        ]

    def test_a_small_gap_still_breaks_the_run(self) -> None:
        """No tolerance window.

        On the real i386 kcore the direct map ends at 0xcfff0000 and vmalloc
        begins at 0xd0800000 -- 8.4 MB apart. Any threshold big enough to
        look plausible would re-merge them, so a one-byte gap must break the
        run just as a gigabyte-sized one does.
        """
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)],
            vaddrs=[0xC0000000, 0xC0000201],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512)]
        assert len(fmt.readable_ranges()) == 2

    def test_a_single_segment_core_narrows_to_itself(self) -> None:
        data = _make_elf32_core([(1, 4096, 0, 512)], vaddrs=[0xC0000000])
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512)]
        assert fmt.readable_ranges() == [(0, 512)]


class TestTrustedPhysicalAddressesAreNeverNarrowed:
    """When `p_paddr` is filled in, nothing about this format changed.

    The anchoring is the only reason a segment can be non-RAM, so a core
    that carries real physical addresses keeps every segment in both views,
    gaps and file order included.
    """

    def test_gapped_paddr_segments_all_count_as_memory(self) -> None:
        data = _make_elf32_core(
            [(1, 4096, 0x1000, 512), (1, 8192, 0x90000, 256)],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0x1000, 0x1200), (0x90000, 0x90100)]
        assert fmt.readable_ranges() == fmt.physical_ranges()

    def test_file_order_is_preserved_not_sorted(self) -> None:
        """The p_paddr path does not sort, and narrowing must not make it."""
        data = _make_elf32_core(
            [(1, 8192, 0x90000, 256), (1, 4096, 0x1000, 512)],
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0x90000, 0x90100), (0x1000, 0x1200)]
        assert fmt.readable_ranges() == fmt.physical_ranges()

    def test_shadowed_segments_are_all_still_reported(self) -> None:
        """No p_paddr and an incomplete p_vaddr set: unchanged, degraded."""
        data = _make_elf32_core(
            [(1, 4096, 0, 512), (1, 8192, 0, 256)], vaddrs=[0xC0000000, 0]
        )
        fmt = ELFCoreFormat(data, len(data))
        assert fmt.physical_ranges() == [(0, 512), (0, 256)]
        assert fmt.readable_ranges() == fmt.physical_ranges()


class TestReadableRangesOnFormatsThatAreAllMemory:
    """Raw and LiME map nothing but RAM, so the two views must coincide."""

    def test_raw_format_views_agree(self) -> None:
        fmt = RawFormat(4096)
        assert fmt.readable_ranges() == fmt.physical_ranges() == [(0, 4096)]

    def test_lime_format_views_agree(self) -> None:
        data = (
            _make_lime_header(0x1000, 0x1FFF) + b"\xAA" * 4096
            + _make_lime_header(0x10000, 0x10FFF) + b"\xBB" * 4096
        )
        fmt = LiMEFormat(data, len(data))
        assert fmt.readable_ranges() == fmt.physical_ranges()
        assert fmt.physical_ranges() == [(0x1000, 0x2000), (0x10000, 0x11000)]


class TestScansCoverEveryReadableByte:
    """A pattern search must not lose the bytes the RAM view excludes."""

    def test_scan_pattern_finds_a_match_outside_the_direct_map(self) -> None:
        data = _make_elf32_kcore()
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                region = ScanRegion(start=0, end=0x100000, alignment=1)
                assert dump.scan_pattern(b"VMALLOC", [region]) == [0x4000]
                assert dump.scan_pattern(b"LOWMEM", [region]) == [0]
        finally:
            path.unlink()

    def test_scan_patterns_finds_matches_outside_the_direct_map(self) -> None:
        data = _make_elf32_kcore()
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                region = ScanRegion(start=0, end=0x100000, alignment=1)
                found = dump.scan_patterns([b"VMALLOC", b"LOWMEM"], [region])
                assert sorted(found) == [0, 0x4000]
        finally:
            path.unlink()
