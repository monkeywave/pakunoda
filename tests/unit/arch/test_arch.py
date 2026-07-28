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

    def test_kallsyms_regions_span_all_mapped_memory(self) -> None:
        """The scan loop intersects with the dump's own physical ranges.

        Reusing the three 256 MB btf_scan_regions covered 512 MB of
        ubuntu-24.04-arm64's 1989 MB of DRAM and missed the live table at
        physical ~0xb10ede38.
        """
        regions = AArch64Arch().kallsyms_scan_regions
        assert any(r.start <= 0xB10E_DE38 < r.end for r in regions)

    def test_dtb_derived_kallsyms_regions_are_not_truncated(self) -> None:
        """The DTB path must not reintroduce the 256 MB truncation.

        `with_dram_ranges` is swapped in whenever the DTB scanner produces
        results, so a truncated kallsyms range there defeats the base override.
        """
        arch = AArch64Arch().with_dram_ranges([(0x4000_0000, 0xBC56_0000)])
        assert any(
            r.start <= 0xB10E_DE38 < r.end for r in arch.kallsyms_scan_regions
        )
        # BTF keeps the narrow anchors, which are correct for it.
        assert arch.btf_scan_regions[0].end == 0x5000_0000


class TestAArch64KaslrShift:
    """Pins the ARM64 KASLR-shift defect that mis-based four profiles.

    Every value here is measured from the corpus: all twelve x86_64 dumps agreed
    with dwarf2json exactly, while all four ARM64 dumps did not, in three
    distinct ways.
    """

    #: KIMAGE_VADDR moved between releases; the two candidates are this far apart,
    #: which is what made the old first-match-wins candidate order decisive.
    CANDIDATE_GAP = 0x7800_0000

    def test_candidate_gap_is_the_observed_error(self) -> None:
        lo, hi = AArch64Arch._KIMAGE_VADDR_CANDIDATES
        assert hi - lo == self.CANDIDATE_GAP

    def test_zero_kaslr_post_6_6_kernel_is_not_read_as_a_shifted_pre_6_6_one(
        self,
    ) -> None:
        """fedora-40 6.8.5 and ubuntu-24.04 6.8.0, both aarch64.

        `_text` is exactly the post-6.6 KIMAGE_VADDR, so the true shift is zero.
        Against the pre-6.6 candidate the same address yields 0x78000000, which
        is positive and 2 MiB-aligned; accepting that first shifted every symbol
        in both profiles down by 0x78000000, putting swapper_pg_dir outside the
        kernel image window entirely.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_8000_0000}) == 0

    def test_64k_aligned_shift_is_accepted(self) -> None:
        """ubuntu-22.04 5.15 arm64, real KASLR offset 0x180000.

        Rejected by the base class's 2 MiB alignment test, which fell through to
        a shift of zero and left the whole profile at its runtime addresses.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0818_0000}) == 0x18_0000

    def test_segment_align_granularity_only_narrows_arm64(self) -> None:
        """64 KiB on arm64; x86_64 keeps the 2 MiB default."""
        assert AArch64Arch().kaslr_alignment == 0x1_0000
        assert X86_64Arch().kaslr_alignment == 2 * 1024 * 1024

    def test_smallest_shift_wins_when_both_candidates_are_plausible(self) -> None:
        """A KASLRed post-6.6 kernel is plausible under both link bases.

        The pre-6.6 reading implies a ~1.9 GB displacement, the post-6.6 reading
        0x180000. Measured ARM64 offsets are three orders of magnitude below the
        candidate gap, so the smaller reading is the right one.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_8018_0000}) == 0x18_0000

    def test_pre_6_6_kernel_with_real_kaslr(self) -> None:
        """debian-12 6.1 arm64's true offset, 0x40000 — also not 2 MiB-aligned."""
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0804_0000}) == 0x4_0000

    def test_stext_fallback_when_text_is_absent(self) -> None:
        """CONFIG_KALLSYMS_ALL=n omits `_text`; `_stext` is still present."""
        arch = AArch64Arch()
        shift = arch.compute_kaslr_shift({"_stext": 0xFFFF_8000_0801_0000})
        assert shift == 0

    def test_text_is_preferred_over_stext(self) -> None:
        arch = AArch64Arch()
        shift = arch.compute_kaslr_shift(
            {"_text": 0xFFFF_8000_0804_0000, "_stext": 0xFFFF_8000_9999_0000}
        )
        assert shift == 0x4_0000

    def test_unaligned_address_yields_no_shift(self) -> None:
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0800_1234}) == 0

    def test_address_below_every_candidate_yields_no_shift(self) -> None:
        """A negative shift is not a KASLR offset; never return one."""
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0000_0000}) == 0

    def test_no_text_symbols_yields_no_shift(self) -> None:
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"init_task": 0xFFFF_8000_8100_0000}) == 0

    def test_shift_is_never_negative(self) -> None:
        arch = AArch64Arch()
        for text in (0x0, 0xFFFF_0000_0000_0000, 0xFFFF_8000_07FF_0000):
            assert arch.compute_kaslr_shift({"_text": text}) >= 0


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
