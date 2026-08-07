"""x86-64 architecture definition."""

from __future__ import annotations

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion


class X86_64Arch(ArchDefinition):
    """x86-64 (AMD64/Intel 64) architecture.

    Physical memory layout:
    - Kernel loaded at 0x01000000 (16 MB) by default
    - KASLR randomizes within 0x01000000-0x40000000 at 2 MB alignment
    - BTF and kallsyms reside in kernel .rodata section

    Virtual memory layout:
    - Kernel text: 0xFFFFFFFF80000000 - 0xFFFFFFFF9FFFFFFF (512 MB)
    - Direct mapping: 0xFFFF888000000000 (page_offset_base)
    """

    @property
    def name(self) -> str:
        return "x86_64"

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
                start=0x0100_0000,
                end=0x1000_0000,
                alignment=4,
                description="kernel load region (16MB-256MB, covers most non-KASLR)",
            ),
            ScanRegion(
                start=0x1000_0000,
                end=0x4000_0000,
                alignment=4,
                description="extended KASLR region (256MB-1GB)",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return (
            ScanRegion(
                start=0x0100_0000,
                end=0x1000_0000,
                alignment=4,
                description="kernel rodata region (16MB-256MB)",
            ),
            ScanRegion(
                start=0x1000_0000,
                end=0x4000_0000,
                alignment=4,
                description="extended KASLR region (256MB-1GB)",
            ),
            ScanRegion(
                start=0x4000_0000,
                end=0x8000_0000,
                alignment=4,
                description="high-RAM KASLR region (1GB-2GB)",
            ),
        )

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        return (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_C000_0000)

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full x86_64 kernel VA range covering 4-level and LA57 5-level paging."""
        return (0xFF00_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    @property
    def linear_map_va_range(self) -> tuple[int, int] | None:
        """Direct map, wide enough for `CONFIG_RANDOMIZE_MEMORY` and pre-4.15.

        The low bound is the pre-4.15 fixed `PAGE_OFFSET`, not the post-4.15
        default, so CentOS 7 / RHEL 7 (kernel 3.10) is covered -- the pre-BTF
        case the profile gate most needs to protect.
        """
        from pakunoda.core.translate import (
            X86_64_DIRECT_MAP_HI,
            X86_64_DIRECT_MAP_LO,
        )

        return (X86_64_DIRECT_MAP_LO, X86_64_DIRECT_MAP_HI)

    @property
    def default_linear_map_base(self) -> int | None:
        """`page_offset_base` as linked. Randomised at 1 GiB granularity at boot."""
        return 0xFFFF_8880_0000_0000

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        __START_KERNEL_map + CONFIG_PHYSICAL_START (16 MB on all major distros).
        """
        return 0xFFFF_FFFF_8100_0000

    @property
    def has_absolute_percpu(self) -> bool:
        return True
