"""MIPS architecture definitions (MIPS32/64, LE/BE)."""

from __future__ import annotations

from typing import ClassVar

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class MIPS32Arch(ArchDefinition):
    """MIPS32 little-endian architecture.

    Physical memory layout:
    - DRAM typically at 0x00000000
    - Kernel loaded into KSEG0 (virtual 0x80000000, physical 0x00000000)

    Virtual memory layout:
    - KSEG0: 0x80000000 - 0x9FFFFFFF (cached, unmapped, 512MB)
    - KSEG1: 0xA0000000 - 0xBFFFFFFF (uncached, unmapped)
    - KSEG2: 0xC0000000 - 0xDFFFFFFF (mapped, cached)
    - KSEG3: 0xE0000000 - 0xFFFFFFFF (mapped, cached)
    """

    elf_machines = (8,)  # EM_MIPS, for either width and byte order
    #: ``UTS_MACHINE`` names width but never byte order, so the BE port shares it.
    uname_machines = frozenset({"mips"})
    uname_family = "MIPS"
    name_aliases: ClassVar[tuple[str, ...]] = ("mipsel", "mips")
    kconfig_family = "mips"

    @property
    def name(self) -> str:
        return "mips32"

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
                start=0x0000_0000,
                end=0x0200_0000,
                alignment=4,
                description="MIPS32 DRAM base (0x00000000)",
            ),
            ScanRegion(
                start=0x0200_0000,
                end=0x1000_0000,
                alignment=4,
                description="MIPS32 extended DRAM",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # KSEG0 starts at 0x80000000
        return (0x8000_0000, 0xFFFF_FFFF)


class MIPS32BEArch(MIPS32Arch):
    """MIPS32 big-endian variant."""

    name_aliases = ("mipsbe",)

    @property
    def name(self) -> str:
        return "mips32be"

    @property
    def endianness(self) -> Endianness:
        return Endianness.BIG


class MIPS64Arch(ArchDefinition):
    """MIPS64 little-endian architecture.

    Virtual memory:
    - CKSEG0: 0xFFFFFFFF80000000 (32-bit compatibility segment)
    - XKPHYS: 0x8000000000000000 (64-bit physical window)
    """

    elf_machines = (8,)  # EM_MIPS, for either width and byte order
    uname_machines = frozenset({"mips64"})
    uname_family = "MIPS"
    name_aliases: ClassVar[tuple[str, ...]] = ("mips64el",)
    kconfig_family = "mips"

    @property
    def name(self) -> str:
        return "mips64"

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
            ScanRegion(
                start=0x0000_0000,
                end=0x0200_0000,
                alignment=4,
                description="MIPS64 low DRAM",
            ),
            ScanRegion(
                start=0x0200_0000,
                end=0x1000_0000,
                alignment=4,
                description="MIPS64 extended DRAM",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # CKSEG0 compatibility segment
        return (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_FFFF_FFFF)


class MIPS64BEArch(MIPS64Arch):
    """MIPS64 big-endian variant."""

    name_aliases = ()

    @property
    def name(self) -> str:
        return "mips64be"

    @property
    def endianness(self) -> Endianness:
        return Endianness.BIG
