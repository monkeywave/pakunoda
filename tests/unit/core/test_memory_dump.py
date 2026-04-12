"""Tests for MemoryDump and DumpFormat adapters."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.base import Endianness, ScanRegion
from pakunoda.core.memory_dump import (
    LiMEFormat,
    MemoryDump,
    RawFormat,
    detect_format,
)
from pakunoda.errors import MemoryMapError, OutOfBoundsError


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


class TestLiMEFormat:
    def _make_lime_header(
        self, phys_start: int, phys_end: int, version: int = 1
    ) -> bytes:
        """Build a single LiME segment header (32 bytes)."""
        return struct.pack(
            "<IIQQ",
            0x4C694D45,  # magic
            version,
            phys_start,
            phys_end,
        ) + b"\x00" * 8  # reserved

    def test_single_segment(self) -> None:
        # 32-byte header + 256 bytes of data
        header = self._make_lime_header(0x1000, 0x10FF)
        data = header + b"\xAA" * 256
        fmt = LiMEFormat(data, len(data))

        assert fmt.physical_to_file_offset(0x1000) == 32
        assert fmt.physical_to_file_offset(0x1080) == 32 + 0x80
        assert fmt.physical_to_file_offset(0x0FFF) is None

    def test_multiple_segments(self) -> None:
        seg1_data = b"\x11" * 256
        seg2_data = b"\x22" * 128
        header1 = self._make_lime_header(0x0000, 0x00FF)
        header2 = self._make_lime_header(0x1000, 0x107F)
        data = header1 + seg1_data + header2 + seg2_data
        fmt = LiMEFormat(data, len(data))

        ranges = fmt.physical_ranges()
        assert len(ranges) == 2
        assert ranges[0] == (0x0000, 0x0100)
        assert ranges[1] == (0x1000, 0x1080)

    def test_gap_between_segments(self) -> None:
        header = self._make_lime_header(0x8000_0000, 0x8000_00FF)
        data = header + b"\x00" * 256
        fmt = LiMEFormat(data, len(data))

        # Address in gap should return None
        assert fmt.physical_to_file_offset(0x0100) is None
        # Address in segment should work
        assert fmt.physical_to_file_offset(0x8000_0000) == 32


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


class TestMemoryDump:
    def _write_temp(self, data: bytes) -> Path:
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
        f.write(data)
        f.close()
        return Path(f.name)

    def test_basic_read(self) -> None:
        path = self._write_temp(b"Hello, World!" + b"\x00" * 100)
        try:
            with MemoryDump(path) as dump:
                assert dump.read(0, 5) == b"Hello"
                assert len(dump) == 113
        finally:
            path.unlink()

    def test_read_u32(self) -> None:
        data = struct.pack("<I", 0xDEADBEEF) + b"\x00" * 100
        path = self._write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u32(0, Endianness.LITTLE) == 0xDEADBEEF
        finally:
            path.unlink()

    def test_read_u16(self) -> None:
        data = struct.pack("<H", 0xEB9F) + b"\x00" * 100
        path = self._write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u16(0, Endianness.LITTLE) == 0xEB9F
        finally:
            path.unlink()

    def test_read_u64(self) -> None:
        data = struct.pack("<Q", 0xFFFF888000000000) + b"\x00" * 100
        path = self._write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_u64(0, Endianness.LITTLE) == 0xFFFF888000000000
        finally:
            path.unlink()

    def test_read_cstring(self) -> None:
        data = b"Linux version 6.1.0\x00" + b"\x00" * 100
        path = self._write_temp(data)
        try:
            with MemoryDump(path) as dump:
                assert dump.read_cstring(0) == b"Linux version 6.1.0"
        finally:
            path.unlink()

    def test_out_of_bounds(self) -> None:
        path = self._write_temp(b"\x00" * 100)
        try:
            with MemoryDump(path) as dump:
                with pytest.raises(OutOfBoundsError):
                    dump.read(90, 20)
        finally:
            path.unlink()

    def test_empty_file(self) -> None:
        path = self._write_temp(b"")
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
        path = self._write_temp(bytes(data))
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
        path = self._write_temp(bytes(data))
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
        path = self._write_temp(data)
        try:
            with MemoryDump(path) as dump:
                regions = [ScanRegion(start=0, end=len(data), alignment=1)]
                results = dump.scan_pattern(b"\x9f\xeb", regions, max_results=5)
                assert len(results) == 5
        finally:
            path.unlink()

    def test_context_manager_required(self) -> None:
        path = self._write_temp(b"\x00" * 100)
        try:
            dump = MemoryDump(path)
            with pytest.raises(MemoryMapError, match="not open"):
                dump.read(0, 10)
        finally:
            path.unlink()

    def test_lime_format_dump(self) -> None:
        # Create a LiME dump with one segment
        header = struct.pack("<IIQQ", 0x4C694D45, 1, 0x1000, 0x10FF) + b"\x00" * 8
        seg_data = bytes(range(256))
        dump_data = header + seg_data
        path = self._write_temp(dump_data)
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
