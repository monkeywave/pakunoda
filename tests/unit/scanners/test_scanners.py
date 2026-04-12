"""Tests for Banner and DTB scanners."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


class TestLinuxBannerScanner:
    def test_find_banner(self) -> None:
        banner = b"Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)\x00"
        data = b"\x00" * 1000 + banner + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].artifact_type == "banner"
                assert "6.1.0" in str(results[0].metadata.get("kernel_version", ""))
        finally:
            path.unlink()

    def test_find_android_banner(self) -> None:
        banner = b"Linux version 6.6.30-android15-8-g1234abcdef (build-user@host) (Android (12345678, +pgo, +bolt, +lto, +cfi) clang version 18.0.1) #1 SMP PREEMPT\x00"
        data = b"\x00" * 500 + banner + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].metadata.get("android_version") == "15"
                assert results[0].metadata.get("is_gki") == "true"
                assert "android_gki" in results[0].evidence
        finally:
            path.unlink()

    def test_no_banner(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = LinuxBannerScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_scanner_properties(self) -> None:
        scanner = LinuxBannerScanner()
        assert scanner.name == "linux_banner"
        assert scanner.wave == 0  # DISCOVERY


class TestDTBScanner:
    def _make_minimal_dtb(self, compatible: bytes = b"qcom,sm8550\x00") -> bytes:
        """Create a minimal valid DTB with a compatible property."""
        # Strings block: "compatible\x00"
        strings_block = b"compatible\x00"
        strings_block += b"\x00" * ((4 - len(strings_block) % 4) % 4)

        # Structure block
        struct_block = b""
        # FDT_BEGIN_NODE for root
        struct_block += struct.pack(">I", 0x01)
        struct_block += b"\x00\x00\x00\x00"  # empty name + padding
        # FDT_PROP for compatible
        struct_block += struct.pack(">I", 0x03)
        struct_block += struct.pack(">II", len(compatible), 0)  # len, name_off
        struct_block += compatible
        struct_block += b"\x00" * ((4 - len(struct_block) % 4) % 4)
        # FDT_END_NODE
        struct_block += struct.pack(">I", 0x02)
        # FDT_END
        struct_block += struct.pack(">I", 0x09)

        # Header (40 bytes)
        off_mem_rsvmap = 40
        off_dt_struct = off_mem_rsvmap + 16  # empty reservation map
        off_dt_strings = off_dt_struct + len(struct_block)
        totalsize = off_dt_strings + len(strings_block)

        header = struct.pack(
            ">IIIIIIIIII",
            0xD00DFEED,      # magic
            totalsize,       # totalsize
            off_dt_struct,   # off_dt_struct
            off_dt_strings,  # off_dt_strings
            off_mem_rsvmap,  # off_mem_rsvmap
            17,              # version
            16,              # last_comp_version
            0,               # boot_cpuid_phys
            len(strings_block),  # size_dt_strings
            len(struct_block),   # size_dt_struct
        )

        # Memory reservation map (empty: 16 zero bytes)
        mem_rsvmap = b"\x00" * 16

        return header + mem_rsvmap + struct_block + strings_block

    def test_find_dtb(self) -> None:
        dtb = self._make_minimal_dtb(b"qcom,sm8550\x00")
        data = b"\x00" * 4096 + dtb + b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].artifact_type == "dtb"
                assert results[0].metadata.get("soc_vendor") == "qcom"
                assert results[0].metadata.get("dram_base") == 0x8000_0000
        finally:
            path.unlink()

    def test_find_mediatek_dtb(self) -> None:
        dtb = self._make_minimal_dtb(b"mediatek,mt6983\x00")
        data = b"\x00" * 1024 + dtb + b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) >= 1
                assert results[0].metadata.get("soc_vendor") == "mediatek"
                assert results[0].metadata.get("dram_base") == 0x4000_0000
        finally:
            path.unlink()

    def test_no_dtb(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_invalid_dtb_wrong_version(self) -> None:
        # Create DTB with wrong version
        header = struct.pack(
            ">IIIIIIIIII",
            0xD00DFEED, 100, 56, 80, 40, 99, 99, 0, 0, 0,
        )
        data = b"\x00" * 1024 + header + b"\x00" * 1024
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = DTBScanner()
                config = PakunodaConfig()
                results = scanner.scan(dump, None, config)
                assert len(results) == 0
        finally:
            path.unlink()

    def test_scanner_properties(self) -> None:
        scanner = DTBScanner()
        assert scanner.name == "dtb"
        assert scanner.wave == 0  # DISCOVERY
