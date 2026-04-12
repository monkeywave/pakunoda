"""ARM64 (AArch64) architecture definition."""

from __future__ import annotations

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class AArch64Arch(ArchDefinition):
    """ARM64 (AArch64) architecture.

    Physical memory layout varies by SoC:
    - Qualcomm Snapdragon: DRAM at 0x80000000
    - Samsung Exynos: DRAM at 0x80000000
    - MediaTek: DRAM at 0x40000000
    - Broadcom (RPi): DRAM at 0x00000000
    - Apple Silicon: DRAM at 0x800000000

    KASLR randomizes kernel within 2 GB from base at 2 MB alignment.
    DTB scanner can provide exact DRAM ranges at runtime.
    """

    @property
    def name(self) -> str:
        return "aarch64"

    @property
    def pointer_size(self) -> int:
        return 8

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return (
            # Qualcomm / Samsung: DRAM base 0x80000000
            ScanRegion(
                start=0x8000_0000,
                end=0x9000_0000,
                alignment=4,
                description="Qualcomm/Exynos DRAM region",
            ),
            # MediaTek / QEMU: DRAM base 0x40000000
            ScanRegion(
                start=0x4000_0000,
                end=0x5000_0000,
                alignment=4,
                description="MediaTek/QEMU DRAM region",
            ),
            # RPi / generic low memory
            ScanRegion(
                start=0x0000_0000,
                end=0x0200_0000,
                alignment=4,
                description="RPi/low-load DRAM region",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # VA_BITS=48 layout
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    def with_dram_ranges(
        self, dram_ranges: list[tuple[int, int]]
    ) -> AArch64Arch:
        """Create a new AArch64Arch with DTB-derived DRAM scan regions.

        Called by the DTB scanner when it discovers exact physical memory
        layout from the device tree.
        """
        return _AArch64WithDRAM(dram_ranges)


class _AArch64WithDRAM(AArch64Arch):
    """AArch64 with DTB-derived DRAM regions overriding defaults."""

    def __init__(self, dram_ranges: list[tuple[int, int]]) -> None:
        self._dram_regions = tuple(
            ScanRegion(
                start=start,
                end=min(start + 0x1000_0000, end),  # scan first 256MB of each range
                alignment=4,
                description=f"DTB-derived DRAM {start:#x}-{end:#x}",
            )
            for start, end in dram_ranges
        )

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self._dram_regions

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self._dram_regions
