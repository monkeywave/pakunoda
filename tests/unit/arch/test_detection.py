"""Tests for architecture auto-detection from banner strings and dump headers."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.detection import (
    detect_android_gki,
    detect_arch_from_banner,
    detect_arch_from_dump_header,
)
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
    X86_32,
    X86_64,
)


# ── helpers ──────────────────────────────────────────────────────────


def _write_temp_header(data: bytes) -> Path:
    """Write binary data to a temp file and return its path."""
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".dump")
    f.write(data)
    f.close()
    return Path(f.name)


def _make_elf_header(
    ei_class: int,
    ei_data: int,
    e_machine: int,
) -> bytes:
    """Build a minimal 64-byte ELF header for arch detection."""
    endian = "<" if ei_data == 1 else ">"
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = ei_class
    header[5] = ei_data
    header[6] = 1  # EV_CURRENT
    struct.pack_into(f"{endian}H", header, 18, e_machine)
    return bytes(header)


# ── detect_arch_from_banner ──────────────────────────────────────────


class TestDetectArchFromBanner:
    """Test banner-based architecture detection."""

    def test_x86_64_compiler_triple(self) -> None:
        banner = (
            "Linux version 6.14.0-37-generic "
            "(buildd@lcy02-amd64-116) "
            "(x86_64-linux-gnu-gcc-14 (Ubuntu 14.2.0-16ubuntu1) 14.2.0) "
            "#37-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_x86_64_dash_notation(self) -> None:
        banner = "Linux version 6.1.0 (gcc) x86-64"
        assert detect_arch_from_banner(banner) is X86_64

    def test_amd64_keyword(self) -> None:
        banner = (
            "Linux version 5.10.0-39-cloud-amd64 "
            "(debian-kernel@lists.debian.org)"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_aarch64_triple(self) -> None:
        banner = (
            "Linux version 6.8.0-106-generic "
            "(aarch64-linux-gnu-gcc-13) "
            "#106-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        assert detect_arch_from_banner(banner) is AARCH64

    def test_arm64_keyword(self) -> None:
        banner = "Linux version 5.15.0-arm64 (gcc)"
        assert detect_arch_from_banner(banner) is AARCH64

    def test_aarch64_wins_over_amd64(self) -> None:
        """When both aarch64 and amd64 appear, aarch64 wins (checked first)."""
        banner = (
            "Linux version 6.8.0-106-generic (buildd@bos03-amd64-013) "
            "(aarch64-linux-gnu-gcc-13) #106-Ubuntu"
        )
        assert detect_arch_from_banner(banner) is AARCH64

    def test_mips64(self) -> None:
        banner = "Linux version 5.4.0 (mips64-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is MIPS64

    def test_i386(self) -> None:
        banner = "Linux version 4.19.0 (i386-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is X86_32

    def test_i686(self) -> None:
        banner = "Linux version 4.15.0 (gcc) i686"
        assert detect_arch_from_banner(banner) is X86_32

    def test_arm32_keyword(self) -> None:
        banner = "Linux version 5.10.0 (arm-linux-gnueabihf-gcc)"
        assert detect_arch_from_banner(banner) is ARM32

    def test_arm32_not_arm64(self) -> None:
        """'arm' without '64' should match ARM32, not AARCH64."""
        banner = "Linux version 5.4.0 (armv7l-linux-gnueabi-gcc)"
        assert detect_arch_from_banner(banner) is ARM32

    def test_mips32(self) -> None:
        banner = "Linux version 4.14.0 (mips-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is MIPS32

    def test_intel_64_fallback(self) -> None:
        """'intel' + '64' fallback pattern."""
        banner = "Linux version 6.0.0 compiled for Intel 64-bit"
        assert detect_arch_from_banner(banner) is X86_64

    def test_unknown_returns_none(self) -> None:
        banner = "Linux version 6.1.0 (gcc) riscv64-linux-gnu"
        # 'riscv64' is not matched by any pattern
        assert detect_arch_from_banner(banner) is None

    def test_empty_banner_returns_none(self) -> None:
        assert detect_arch_from_banner("") is None

    def test_case_insensitive(self) -> None:
        banner = "Linux version 6.1.0 X86_64-LINUX-GNU-GCC"
        assert detect_arch_from_banner(banner) is X86_64


# ── detect_arch_from_dump_header ─────────────────────────────────────


class TestDetectArchFromDumpHeader:
    """Test architecture detection from ELF and binary headers."""

    def test_elf_x86_64(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=62)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_64
        finally:
            path.unlink()

    def test_elf_aarch64(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=183)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is AARCH64
        finally:
            path.unlink()

    def test_elf_i386(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=3)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_32
        finally:
            path.unlink()

    def test_elf_arm_le(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=40)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is ARM32
        finally:
            path.unlink()

    def test_elf_arm_be(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=2, e_machine=40)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is ARM32BE
        finally:
            path.unlink()

    def test_elf_mips32_le(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS32
        finally:
            path.unlink()

    def test_elf_mips32_be(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=2, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS32BE
        finally:
            path.unlink()

    def test_elf_mips64_le(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS64
        finally:
            path.unlink()

    def test_elf_mips64_be(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=2, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS64BE
        finally:
            path.unlink()

    def test_elf_unknown_machine(self) -> None:
        """Unrecognized e_machine returns None."""
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=999)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_arm64_kernel_image_magic(self) -> None:
        """ARM64 kernel image has 'ARM\\x64' at offset 56."""
        data = bytearray(64)
        data[56:60] = b"ARM\x64"
        path = _write_temp_header(bytes(data))
        try:
            assert detect_arch_from_dump_header(path) is AARCH64
        finally:
            path.unlink()

    def test_too_short_returns_none(self) -> None:
        """File shorter than 64 bytes returns None."""
        data = b"\x00" * 32
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_nonexistent_file_returns_none(self) -> None:
        """Non-existent file returns None (OSError caught)."""
        path = Path("/tmp/nonexistent_pakunoda_header_test_xyz.dump")
        assert detect_arch_from_dump_header(path) is None

    def test_not_elf_not_arm64_returns_none(self) -> None:
        """Generic binary that is not ELF and has no ARM64 magic returns None."""
        data = b"\x00" * 64
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_elf_big_endian_x86_64(self) -> None:
        """Big-endian ELF with EM_X86_64 (unusual but valid)."""
        data = _make_elf_header(ei_class=2, ei_data=2, e_machine=62)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_64
        finally:
            path.unlink()


# ── detect_android_gki ───────────────────────────────────────────────


class TestDetectAndroidGKI:
    """Test Android GKI detection (supplementary, extends test_arch.py)."""

    def test_android16_gki(self) -> None:
        banner = "Linux version 6.12.0-android16-1 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "16"
        assert result["gki_kernel_version"] == "6.12"

    def test_android17_gki(self) -> None:
        banner = "Linux version 6.18.0-android17-0 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "17"
        assert result["gki_kernel_version"] == "6.18"

    def test_unknown_android_version_no_gki_kernel(self) -> None:
        banner = "Linux version 5.0.0-android99-1 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "99"
        assert "gki_kernel_version" not in result

    def test_aosp_clang_compiler_detected(self) -> None:
        banner = (
            "Linux version 6.6.30-android15-8 "
            "(Android clang version 18.0.1) aarch64-linux-gnu"
        )
        result = detect_android_gki(banner)
        assert result is not None
        assert result["compiler"] == "aosp_clang"
