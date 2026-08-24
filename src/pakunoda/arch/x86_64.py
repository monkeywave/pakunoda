"""x86-64 architecture definition."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, Endianness, ScanRegion
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.translate import (
    X86_64_DIRECT_MAP_HI,
    X86_64_DIRECT_MAP_LO,
    X86_64_LA57_DIRECT_MAP_HI,
    X86_64_LA57_DIRECT_MAP_LO,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

#: x86_64 has one page size for the top of the hierarchy; 2 MiB and 1 GiB
#: mappings are large *pages*, resolved by stopping the walk early rather than
#: by a different granule.
_X86_64_PAGE_SIZE = 4096
#: LA57 restated as what it actually is -- a wider virtual address.
_X86_64_LEVELS_BY_VA_BITS = {48: 4, 57: 5}
_X86_64_DEFAULT_VA_BITS = 48
_X86_64_LA57_VA_BITS = 57
#: Direct-map window per width. Both widths are modelled, because a window is
#: a layout constant that KASLR moves the base *within* rather than away from.
_X86_64_DIRECT_MAP_BY_VA_BITS = {
    _X86_64_DEFAULT_VA_BITS: (X86_64_DIRECT_MAP_LO, X86_64_DIRECT_MAP_HI),
    _X86_64_LA57_VA_BITS: (X86_64_LA57_DIRECT_MAP_LO, X86_64_LA57_DIRECT_MAP_HI),
}
#: Link-time `page_offset_base` per width -- and deliberately **only 48**. The
#: missing 57 entry is not an omission to be filled in; see
#: `X86_64Arch.default_linear_map_base` for why LA57 must answer None. A width
#: with a window but no base is the intended asymmetry between these two tables.
_X86_64_LINEAR_BASE_BY_VA_BITS = {_X86_64_DEFAULT_VA_BITS: 0xFFFF_8880_0000_0000}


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

    def linear_map_va_range(
        self, *, va_bits: int | None = None
    ) -> tuple[int, int] | None:
        """Direct map for the stated address width, or None for a width unmodelled.

        Four-level is the default and the unstated case, and its low bound is
        the pre-4.15 fixed `PAGE_OFFSET` rather than the post-4.15 default, so
        CentOS 7 / RHEL 7 (kernel 3.10) is covered -- the pre-BTF case the
        profile gate most needs to protect.

        LA57 is a different window, not a wider one: it starts 119.5 PB *below*
        the 4-level floor, so the two do not overlap and must not be unioned.
        `0xffff888000000000` is the 4-level direct map and KASAN shadow on a
        5-level kernel; a union would translate the latter as though it were the
        former. Six of the sixteen x86_64 dumps in this corpus are LA57, and
        before this switch each of their direct-map addresses fell below the
        4-level window, missed the image, and reached `MapRegime.VMALLOC` by
        elimination.

        The bounds are imported at module scope rather than per call. This sits
        under `VirtualTranslator.regime`, which the `module_kset` window scan
        asks about a million times per dump, and a function-local import costs
        510 ns against 52 ns for a plain attribute read -- measured at 0.46 s
        over one scan, most of the time `regime` spent.

        `VirtualTranslator` also resolves this once at construction rather than
        calling it per address, but that is a smaller and separate saving, not
        the same order: `regime` costs 295 ns calling here against 248 ns
        reading its cached `linear_map_window`, so 16 % and about 0.12 s over
        the same scan. Worth keeping, not worth overstating.
        """
        width = _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        return _X86_64_DIRECT_MAP_BY_VA_BITS.get(width)

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """`page_offset_base` as linked, and only where linking still predicts it.

        Four-level: `0xffff888000000000`, randomised upward at 1 GiB granularity
        at boot by `CONFIG_RANDOMIZE_MEMORY`.

        **LA57: None, deliberately, and this must not be "improved" into
        returning `__PAGE_OFFSET_BASE_L5`.** Every LA57 kernel is 4.14 or newer,
        so `CONFIG_RANDOMIZE_MEMORY` is always available to move the base, and
        all sixteen x86_64 `page_offset_base` values measured in this corpus
        differ from their link-time default -- none of the six LA57 ones is the
        constant. Returning it would be a number that is wrong on every dump
        that can reach this branch, and `translate` cannot tell a wrong base
        from a right one. None means unknown, the LINEAR regime declines, and
        the caller learns nothing false. Measuring the running value is a
        separate job (see `VirtualTranslator.linear_map_measured`).

        The decline is the absence of a 57 key in
        `_X86_64_LINEAR_BASE_BY_VA_BITS`, which is where a future editor would
        "fix" this. It has a 48 entry only, against
        `_X86_64_DIRECT_MAP_BY_VA_BITS`, which has both: **that asymmetry is the
        point, and adding `_X86_64_LA57_VA_BITS: __PAGE_OFFSET_BASE_L5` there
        would undo everything the paragraph above argues for.**
        """
        width = _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        return _X86_64_LINEAR_BASE_BY_VA_BITS.get(width)

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        __START_KERNEL_map + CONFIG_PHYSICAL_START (16 MB on all major distros).
        """
        return 0xFFFF_FFFF_8100_0000

    @property
    def has_absolute_percpu(self) -> bool:
        return True

    def va_bits_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """x86_64 states LA57 rather than a width, and LA57 *is* 57 bits.

        A kernel that does not print ``pgtable_l5_enabled`` has said nothing, so
        this returns None rather than assuming 4-level: guessing here would put
        the walk one level off and read every index at the wrong stride.
        """
        la57 = numbers.get("pgtable_l5_enabled")
        if la57 is None:
            return None
        return _X86_64_LA57_VA_BITS if la57 else _X86_64_DEFAULT_VA_BITS

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Four-level paging, or five when LA57 is on.

        *va_bits* carries the LA57 answer without a second parameter: 5-level
        paging *is* a 57-bit virtual address, so a caller that reads
        ``NUMBER(pgtable_l5_enabled)`` from vmcoreinfo passes 57 or 48 and this
        needs to know nothing about the flag. 48 == 12 + 4*9 and 57 == 12 + 5*9,
        so every level's index is a full nine bits in both.

        The ``PS`` bit (7) marks a large page at the PDPT and PD levels, so
        unlike AArch64 a *set* flag means leaf. Only the 4 KiB page size exists
        here -- the large-page cases are 2 MiB and 1 GiB mappings, which the
        walker resolves by stopping early rather than by changing granule.
        """
        if page_size is not None and page_size != _X86_64_PAGE_SIZE:
            return None
        levels = _X86_64_LEVELS_BY_VA_BITS.get(
            _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        )
        if levels is None:
            return None
        return PagingFormat(
            levels=levels,
            page_shift=12,
            index_bits=9,
            descriptor_size=8,
            # Output address bits [51:12]. Bit 63 is NX and bits 52-62 are
            # software-available; neither belongs to the address.
            pa_mask=0x000F_FFFF_FFFF_F000,
            leaf_flag_mask=0x80,
            leaf_when_set=True,
        )
