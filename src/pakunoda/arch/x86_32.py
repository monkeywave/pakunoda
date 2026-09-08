"""x86 (i386/i686) 32-bit architecture definition."""

from __future__ import annotations

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class X86_32Arch(ArchDefinition):
    """x86 (i386/i686) 32-bit architecture.

    Physical memory layout:
    - Kernel loaded at 0x01000000 (16 MB) by default
    - No KASLR on most 32-bit kernels (KASLR added in v3.14 but rare)
    - Max 4GB physical (PAE extends to 64GB but kernel text stays low)

    Virtual memory layout (3G/1G split, default CONFIG_VMSPLIT_3G):
    - User space: 0x00000000 - 0xBFFFFFFF (3 GB)
    - Kernel space: 0xC0000000 - 0xFFFFFFFF (1 GB)
    """

    @property
    def name(self) -> str:
        return "x86_32"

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
                start=0x0100_0000,
                end=0x1000_0000,
                alignment=4,
                description="kernel load region (16MB-256MB)",
            ),
            ScanRegion(
                start=0x1000_0000,
                end=0x4000_0000,
                alignment=4,
                description="extended region (256MB-1GB)",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # Default CONFIG_VMSPLIT_3G: kernel at 0xC0000000+
        return (0xC000_0000, 0xFFFF_FFFF)

    @property
    def boots_from_device_tree(self) -> bool:
        """ACPI, not FDT: x86 firmware leaves no device tree in memory."""
        return False
