"""Tests for architecture definitions and detection."""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion, ScannerWave
from pakunoda.arch.detection import detect_android_gki, detect_arch_from_banner
from pakunoda.arch.registry import get_arch, list_archs
from pakunoda.arch.x86_64 import X86_64Arch


class TestScanRegion:
    def test_valid(self) -> None:
        region = ScanRegion(start=0x1000, end=0x2000, alignment=4)
        assert region.start == 0x1000
        assert region.end == 0x2000

    def test_invalid_range(self) -> None:
        with pytest.raises(ValueError, match="start.*must be < end"):
            ScanRegion(start=0x2000, end=0x1000)

    def test_invalid_alignment(self) -> None:
        with pytest.raises(ValueError):
            ScanRegion(start=0, end=0x1000, alignment=0)


class TestScannerWave:
    def test_ordering(self) -> None:
        assert ScannerWave.DISCOVERY < ScannerWave.PRIMARY
        assert ScannerWave.PRIMARY < ScannerWave.SUPPLEMENTAL
        assert ScannerWave.SUPPLEMENTAL < ScannerWave.VALIDATION


class TestEndianness:
    def test_little(self) -> None:
        assert Endianness.LITTLE.value == "<"

    def test_big(self) -> None:
        assert Endianness.BIG.value == ">"


class TestX86_64Arch:
    def test_properties(self) -> None:
        arch = X86_64Arch()
        assert arch.name == "x86_64"
        assert arch.pointer_size == 8
        assert arch.endianness == Endianness.LITTLE
        assert arch.page_size == 4096

    def test_btf_magic_bytes(self) -> None:
        arch = X86_64Arch()
        assert arch.btf_magic_bytes() == b"\x9f\xeb"

    def test_scan_regions_not_empty(self) -> None:
        arch = X86_64Arch()
        assert len(arch.btf_scan_regions) > 0
        assert len(arch.kallsyms_scan_regions) > 0

    def test_struct_format(self) -> None:
        arch = X86_64Arch()
        assert arch.struct_format("HBBI") == "<HBBI"

    def test_kernel_text_range(self) -> None:
        arch = X86_64Arch()
        start, end = arch.kernel_text_vaddr_range
        assert start < end
        assert start > 0xFFFF_0000_0000_0000


class TestAArch64Arch:
    def test_properties(self) -> None:
        arch = AArch64Arch()
        assert arch.name == "aarch64"
        assert arch.pointer_size == 8
        assert arch.endianness == Endianness.LITTLE

    def test_btf_magic_bytes(self) -> None:
        arch = AArch64Arch()
        assert arch.btf_magic_bytes() == b"\x9f\xeb"

    def test_multiple_scan_regions(self) -> None:
        arch = AArch64Arch()
        assert len(arch.btf_scan_regions) >= 3

    def test_with_dram_ranges(self) -> None:
        arch = AArch64Arch()
        custom = arch.with_dram_ranges([(0x8000_0000, 0xC000_0000)])
        assert len(custom.btf_scan_regions) == 1
        assert custom.btf_scan_regions[0].start == 0x8000_0000
        assert custom.name == "aarch64"
        assert custom.pointer_size == 8


class TestArchRegistry:
    def test_get_x86_64(self) -> None:
        arch = get_arch("x86_64")
        assert arch is not None
        assert arch.name == "x86_64"

    def test_get_amd64_alias(self) -> None:
        arch = get_arch("amd64")
        assert arch is not None
        assert arch.name == "x86_64"

    def test_get_aarch64(self) -> None:
        arch = get_arch("aarch64")
        assert arch is not None
        assert arch.name == "aarch64"

    def test_get_arm64_alias(self) -> None:
        arch = get_arch("arm64")
        assert arch is not None
        assert arch.name == "aarch64"

    def test_get_mips(self) -> None:
        arch = get_arch("mips")
        assert arch is not None
        assert arch.name == "mips32"

    def test_get_unknown(self) -> None:
        assert get_arch("riscv") is None

    def test_case_insensitive(self) -> None:
        assert get_arch("X86_64") is not None
        assert get_arch("AARCH64") is not None

    def test_list_archs(self) -> None:
        archs = list_archs()
        assert "x86_64" in archs
        assert "aarch64" in archs


class TestArchDetection:
    def test_detect_x86_64_from_banner(self) -> None:
        banner = "Linux version 6.1.0 (gcc (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld) x86_64-linux-gnu"
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_detect_aarch64_from_banner(self) -> None:
        banner = "Linux version 6.6.30-android15-8 (Android clang version 18.0.1) aarch64-linux-gnu"
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "aarch64"

    def test_detect_unknown_banner(self) -> None:
        banner = "Linux version 6.1.0 (gcc) unknown-linux"
        assert detect_arch_from_banner(banner) is None

    def test_detect_x86_64_from_debian_amd64_banner(self) -> None:
        """Debian uses 'cloud-amd64' / 'amd64' in banners, never 'x86_64'."""
        banner = (
            "Linux version 5.10.0-39-cloud-amd64 "
            "(debian-kernel@lists.debian.org) (gcc-10 (Debian 10.2.1-6) "
            "10.2.1 20210110) #1 SMP Debian 5.10.251-1 (2026-03-09)"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_detect_x86_64_from_ubuntu_amd64_banner(self) -> None:
        """Ubuntu buildd hostnames carry the 'amd64' tag."""
        banner = (
            "Linux version 5.4.0-216-generic (buildd@lcy02-amd64-014) "
            "(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2)) "
            "#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_aarch64_wins_over_amd64_in_buildd_host(self) -> None:
        """A banner built on an amd64 host for aarch64 must still detect aarch64."""
        banner = (
            "Linux version 6.8.0-106-generic (buildd@bos03-amd64-013) "
            "(aarch64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0) "
            "#106-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "aarch64"


class TestAndroidGKI:
    def test_detect_gki(self) -> None:
        banner = "Linux version 6.6.30-android15-8-g1234abcdef (Android clang version 18.0.1)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "15"
        assert result["kmi_generation"] == "8"
        assert result["gki_kernel_version"] == "6.6"
        assert result["compiler"] == "aosp_clang"

    def test_not_android(self) -> None:
        banner = "Linux version 6.1.0-21-amd64 (gcc-12)"
        assert detect_android_gki(banner) is None

    def test_gki_without_clang(self) -> None:
        banner = "Linux version 5.10.107-android12-4 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "12"
        assert "compiler" not in result
