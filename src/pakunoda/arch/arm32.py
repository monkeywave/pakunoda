"""ARM32 (ARMv7/v6) architecture definitions."""

from __future__ import annotations

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class ARM32Arch(ArchDefinition):
    """ARM32 (ARMv7/v6) little-endian architecture.

    Physical memory layout varies by SoC:
    - TI OMAP: DRAM at 0x80000000
    - Broadcom (RPi 1-3): DRAM at 0x00000000
    - Samsung Exynos: DRAM at 0x20000000 or 0x40000000
    - NXP i.MX: DRAM at 0x10000000 or 0x80000000

    Virtual memory layout (default 3G/1G split):
    - Kernel: 0xC0000000 - 0xFFFFFFFF (PAGE_OFFSET = 0xC0000000)
    - Modules: PAGE_OFFSET - 16MB to PAGE_OFFSET

    CONFIG_VMSPLIT variants:
    - 3G (default): PAGE_OFFSET = 0xC0000000
    - 3G_OPT: PAGE_OFFSET = 0xB0000000
    - 2G: PAGE_OFFSET = 0x80000000
    - 1G: PAGE_OFFSET = 0x40000000
    """

    @property
    def name(self) -> str:
        return "arm32"

    @property
    def pointer_size(self) -> int:
        return 4

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return (
            ScanRegion(
                start=0x8000_0000,
                end=0x9000_0000,
                alignment=4,
                description="TI/NXP/Exynos DRAM (0x80000000)",
            ),
            ScanRegion(
                start=0x0000_0000,
                end=0x0200_0000,
                alignment=4,
                description="RPi/Broadcom low DRAM",
            ),
            ScanRegion(
                start=0x4000_0000,
                end=0x5000_0000,
                alignment=4,
                description="MediaTek/Exynos alt DRAM (0x40000000)",
            ),
            ScanRegion(
                start=0x2000_0000,
                end=0x3000_0000,
                alignment=4,
                description="Exynos alt DRAM (0x20000000)",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # Default 3G/1G split
        return (0xC000_0000, 0xFFFF_FFFF)


class ARM32BEArch(ARM32Arch):
    """ARM32 big-endian variant (armbe/armeb)."""

    @property
    def name(self) -> str:
        return "arm32be"

    @property
    def endianness(self) -> Endianness:
        return Endianness.BIG
