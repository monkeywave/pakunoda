"""x86-64 architecture definition."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch import decode_x86_64
from pakunoda.arch.base import (
    GENERIC_INIT_MM_BOUNDARY_ALIASES,
    ArchDefinition,
    Endianness,
    ScanRegion,
)
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.translate import (
    X86_64_DIRECT_MAP_HI,
    X86_64_DIRECT_MAP_LO,
    X86_64_LA57_DIRECT_MAP_HI,
    X86_64_LA57_DIRECT_MAP_LO,
    X86_64_START_KERNEL_MAP,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.data_refs import DecodedFunction

#: x86_64 has one page size for the top of the hierarchy; 2 MiB and 1 GiB
#: mappings are large *pages*, resolved by stopping the walk early rather than
#: by a different granule.
_X86_64_PAGE_SIZE = 4096
#: NX, the execute-disable bit of every x86_64 paging-structure entry.
_X86_64_NX_BIT = 1 << 63
#: Upper bound on ``_etext - _stext`` the PTE text extent will accept: twice the
#: largest x86_64 ``.text`` seen (16-32 MiB), so a walk that ran on into executable
#: modules or a mis-walked region stays visibly out of range.
_X86_64_MAX_KERNEL_TEXT_SPAN = 64 << 20
#: Paging levels per virtual address width: LA57 is a 57-bit address.
_X86_64_LEVELS_BY_VA_BITS = {48: 4, 57: 5}
_X86_64_DEFAULT_VA_BITS = 48
_X86_64_LA57_VA_BITS = 57
#: Direct-map window per width. Both widths are modelled: a window is a layout
#: constant that KASLR moves the base *within*, not away from.
_X86_64_DIRECT_MAP_BY_VA_BITS = {
    _X86_64_DEFAULT_VA_BITS: (X86_64_DIRECT_MAP_LO, X86_64_DIRECT_MAP_HI),
    _X86_64_LA57_VA_BITS: (X86_64_LA57_DIRECT_MAP_LO, X86_64_LA57_DIRECT_MAP_HI),
}
#: Link-time `page_offset_base` per width, deliberately for 48 bits only. The
#: missing 57 entry is not an omission: `X86_64Arch.default_linear_map_base`
#: explains why LA57 must answer None.
_X86_64_LINEAR_BASE_BY_VA_BITS = {_X86_64_DEFAULT_VA_BITS: 0xFFFF_8880_0000_0000}

#: The x86_64 module region, inclusive, in the running kernel's frame.
#:
#: ``MODULES_VADDR = __START_KERNEL_map + KERNEL_IMAGE_SIZE`` and ``MODULES_END =
#: 0xffffffffff000000`` (`arch/x86/include/asm/pgtable_64_types.h`).
#: `KERNEL_IMAGE_SIZE` is 1 GiB under `CONFIG_RANDOMIZE_BASE` and 512 MiB without,
#: so the floor uses the lower and admits both. The region is the same on 4-level
#: and LA57 kernels, and `module_load_offset` randomises within it independently
#: of the image slide.
#:
#: **Overlap with the image window.** `X86_64Arch.kernel_text_vaddr_range`, and so
#: `kernel_image_va_range`, spans the 1 GiB a KASLR image can occupy, so
#: ``[0xffffffffa0000000, 0xffffffffc0000000)`` is in both ranges. Which one is true
#: is a build fact: ``arch/x86/include/asm/page_64_types.h`` sets `KERNEL_IMAGE_SIZE`
#: to 512 MiB unconditionally up to v3.13; from v3.14 to `CONFIG_RANDOMIZE_BASE_MAX_OFFSET`
#: when `CONFIG_RANDOMIZE_BASE` raises it above 512 MiB; and from v4.8 (still in
#: v6.12) to 1 GiB under `CONFIG_RANDOMIZE_BASE`, else 512 MiB.
#: ``Documentation/arch/x86/x86_64/mm.rst`` (v6.12) tabulates the 512 MiB layout,
#: with module space from ``ffffffffa0000000``. Precedence: every consumer that
#: classifies by address tests the image window first (`VirtualTranslator.regime`,
#: `in_image_window`, `recovery.module_list`), so the overlap reads as image, which
#: is right on a 1 GiB build and wrong on a 512 MiB one; only a verified walk
#: (`VirtualTranslator.in_image_by_walk`, and `translate`'s walk-first rule for a
#: derived window) overrides it. The release is not evidence of the size: CentOS 7
#: 3.10.0-1062.el7 runs a backported KASLR with ``NUMBER(KERNEL_IMAGE_SIZE)=1073741824``
#: and ``_stext`` at ``0xffffffffa7e00000``, inside the overlap. The exact evidence is
#: that vmcoreinfo number (``arch/x86/kernel/vmcore_info_64.c``), which nothing
#: threads to this class yet.
_X86_64_MODULES_VA_RANGE = (
    X86_64_START_KERNEL_MAP + 512 * 1024 * 1024,
    0xFFFF_FFFF_FF00_0000 - 1,
)

#: `swapper_pg_dir` on x86_64 is a second spelling of the top-level page table,
#: not a symbol of its own; see `X86_64Arch.required_symbol_aliases`. Immutable
#: because the whole pipeline reads it.
_X86_64_REQUIRED_SYMBOL_ALIASES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {"swapper_pg_dir": ("init_top_pgt", "init_level4_pgt")}
)

#: The generic ``init_mm`` boundary labels plus the two x86 spellings:
#: ``startup_64`` is a label at ``_text`` (the first instruction of the
#: image), and ``init_mm.brk`` is ``_brk_end``'s *value* (``setup_arch``),
#: which equals ``__brk_base`` when early boot reserved no brk pages. See
#: `X86_64Arch.init_mm_boundary_aliases`.
_X86_64_INIT_MM_BOUNDARY_ALIASES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "start_code": (*GENERIC_INIT_MM_BOUNDARY_ALIASES["start_code"], "startup_64"),
        "brk": (*GENERIC_INIT_MM_BOUNDARY_ALIASES["brk"], "__brk_base"),
    }
)


#: ``(start, end, description)`` of each 4-byte-aligned physical window the
#: kallsyms scan visits, in scan order: the rodata region, then the two KASLR
#: extensions out to 2 GB.
_X86_64_KALLSYMS_WINDOWS: tuple[tuple[int, int, str], ...] = (
    (0x0100_0000, 0x1000_0000, "kernel rodata region (16MB-256MB)"),
    (0x1000_0000, 0x4000_0000, "extended KASLR region (256MB-1GB)"),
    (0x4000_0000, 0x8000_0000, "high-RAM KASLR region (1GB-2GB)"),
)


def _x86_64_paging_format(levels: int) -> PagingFormat:
    """The x86_64 descriptor layout at *levels* levels of nine-bit indices.

    Output address bits [51:12]; bits 52-62 are software-available. NX (bit 63)
    means the same at every level and is hierarchical: set on any entry, it
    forbids execution of everything beneath it.
    """
    return PagingFormat(
        levels=levels,
        page_shift=12,
        index_bits=9,
        descriptor_size=8,
        pa_mask=0x000F_FFFF_FFFF_F000,
        leaf_flag_mask=0x80,
        leaf_when_set=True,
        nx_leaf_mask=_X86_64_NX_BIT,
        nx_table_mask=_X86_64_NX_BIT,
    )


class X86_64Arch(ArchDefinition):  # noqa: N801 -- public name, imported by src/ and tests/
    """x86-64 (AMD64/Intel 64) architecture.

    The kernel loads at physical 16 MiB by default and KASLR moves it at 2 MiB
    alignment; BTF and kallsyms live in its ``.rodata``, so the scans cover physical
    16 MiB-1 GiB (BTF) and 16 MiB-2 GiB (kallsyms). Kernel text is linked in
    ``0xffffffff80000000``-``0xffffffffbfffffff`` (1 GiB); the four-level direct map
    starts at ``page_offset_base`` (``0xffff888000000000`` as linked).
    """

    elf_machines = (62,)  # EM_X86_64
    uname_machines = frozenset({"x86_64"})
    name_aliases = ("amd64",)
    kconfig_family = "x86"
    release_flavours = ("amd64",)

    @property
    def name(self) -> str:
        return "x86_64"

    def decode_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """Data references of a function body, via the pure `decode_x86_64` decoder."""
        return decode_x86_64.decode_data_references(code, va)

    def sweep_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """The whole-body sweep, via the pure `decode_x86_64` decoder."""
        return decode_x86_64.sweep_data_references(code, va)

    def decode_field_accesses(
        self,
        code: bytes,
        va: int,
        *,
        current_task_vas: Collection[int] = (),
    ) -> DecodedFunction:
        """The sweep plus symbolic field accesses, via the pure `decode_x86_64` decoder."""
        return decode_x86_64.decode_field_accesses(
            code, va, arg_registers=self.arg_registers, current_task_vas=current_task_vas
        )

    @property
    def current_task_symbols(self) -> tuple[str, ...]:
        """``current_task`` and ``pcpu_hot``: where ``current`` is read from, by era.

        Up to 6.1 ``current_task`` is the per-CPU variable; 6.2-6.13 it is
        ``pcpu_hot+0``; from 6.14 ``current_task`` again. The load is compared
        against the runtime kallsyms value: an unshifted per-CPU offset in the
        ``gs:[disp32]`` era, a slid VA in the ``%gs:sym(%rip)`` era.
        """
        return ("current_task", "pcpu_hot")

    def entry_preamble_end(self, code: bytes) -> int:
        """The entry preamble's end, via the pure `decode_x86_64` decoder."""
        return decode_x86_64.entry_preamble_end(code)

    def constant_return(self, code: bytes) -> int | None:
        """The stub's returned constant, via the pure `decode_x86_64` decoder."""
        return decode_x86_64.constant_return(code)

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The System V AMD64 order the kernel follows, ``rdi`` first."""
        return ("rdi", "rsi", "rdx", "rcx", "r8", "r9")

    @property
    def syscall_bound_functions(self) -> tuple[str, ...]:
        """``do_syscall_64`` bounds the number with a pointer-wide ``cmp`` against NR."""
        return ("do_syscall_64",)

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
        return tuple(
            ScanRegion(start=start, end=end, alignment=4, description=description)
            for start, end, description in _X86_64_KALLSYMS_WINDOWS
        )

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        """``__START_KERNEL_map`` plus the 1 GiB `KERNEL_IMAGE_SIZE` a KASLR build uses.

        The upper half overlaps module space; see `_X86_64_MODULES_VA_RANGE`.
        """
        return (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_C000_0000)

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full x86_64 kernel VA range covering 4-level and LA57 5-level paging."""
        return (0xFF00_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
        """Direct map for the stated width (48 when unstated), or None if unmodelled.

        The four-level floor is the pre-4.15 fixed ``PAGE_OFFSET``, so 3.10 kernels
        are covered. LA57 is a disjoint window, never unioned with it:
        ``0xffff888000000000`` is KASAN shadow on a five-level kernel.
        """
        width = _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        return _X86_64_DIRECT_MAP_BY_VA_BITS.get(width)

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """`page_offset_base` as linked, and only where linking still predicts it.

        Four-level: ``0xffff888000000000`` (`CONFIG_RANDOMIZE_MEMORY` moves it up at
        1 GiB steps). LA57: None, deliberately, not ``__PAGE_OFFSET_BASE_L5``: every
        LA57 kernel is 4.14+ and can randomise the base, and `translate` cannot tell
        a wrong base from a right one. See `VirtualTranslator.linear_map_measured`.
        """
        width = _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        return _X86_64_LINEAR_BASE_BY_VA_BITS.get(width)

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """`_X86_64_MODULES_VA_RANGE`, at every modelled width and release.

        Neither key moves it: both widths and every handled release share the two
        constants.
        """
        return _X86_64_MODULES_VA_RANGE

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        __START_KERNEL_map + CONFIG_PHYSICAL_START (16 MB on all major distros).
        """
        return 0xFFFF_FFFF_8100_0000

    def link_text_bases(self, kernel_version: str | None = None) -> tuple[int, ...]:
        """`default_stext`: `_text` links at `__START_KERNEL_map + CONFIG_PHYSICAL_START`.

        Overridden because x86_64 declares no `kimage_vaddr_candidates`, so the base
        default would answer () and fail every caller closed. `_text` and `_stext`
        coincide here, so either anchor resolves.
        """
        return (self.default_stext,)

    def text_from_stext(
        self,
        stext: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> int | None:
        """`_text` is `_stext` on x86_64 (`arch/x86/kernel/vmlinux.lds.S`).

        Nothing needs reading, so *read_va* and *end* are unused.
        """
        del read_va, end
        return stext

    @property
    def has_absolute_percpu(self) -> bool:
        return True

    @property
    def percpu_symbols_zero_based(self) -> bool:
        """``.data..percpu`` is linked at zero, so a per-CPU symbol is an offset.

        True of x86_64 builds from 3.10 through 6.8. A build that links the section at
        a kernel VA shows it in a kernel-VA ``__per_cpu_start``, on which the
        pipeline's frame guard declines independently of this property.
        """
        return True

    @property
    def cacheline_alignment_floor(self) -> int:
        """``CONFIG_X86_L1_CACHE_SHIFT`` is 6 or 7 on x86_64; 128 is a multiple of 64."""
        return 64

    @property
    def max_kernel_text_span(self) -> int | None:
        """64 MiB: twice the largest x86_64 ``.text`` seen."""
        return _X86_64_MAX_KERNEL_TEXT_SPAN

    @property
    def boots_from_device_tree(self) -> bool:
        """ACPI, not FDT: x86_64 firmware leaves no device tree in memory."""
        return False

    @property
    def required_symbol_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """`swapper_pg_dir` is `init_top_pgt` here, by the kernel's own definition.

        ``#define swapper_pg_dir init_top_pgt`` (``asm/pgtable_64.h``;
        ``init_level4_pgt`` before 4.13) emits no kallsyms entry. The spellings never
        coexist. An alias rather than an excuse, because the page-table walker
        needs the *value*; vmcoreinfo's ``SYMBOL(swapper_pg_dir)`` does the same.
        """
        return _X86_64_REQUIRED_SYMBOL_ALIASES

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """The generic labels plus ``startup_64`` and ``__brk_base``.

        ``arch/x86/kernel/setup.c`` stores ``_text`` and ``_brk_end``; ``_brk_end``
        stays at ``__brk_base`` unless early boot reserved brk pages, and
        ``startup_64`` is a second kallsyms name at ``_text``.
        """
        return _X86_64_INIT_MM_BOUNDARY_ALIASES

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

    def image_delta_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """x86_64 prints the image's physical base, not its delta.

        The delta follows from ``NUMBER(phys_base)`` via
        `image_delta_from_phys_base`. A note without the key answers None; a zero
        ``phys_base`` is a stated delta, not a missing one.
        """
        phys_base = numbers.get("phys_base")
        if phys_base is None:
            return None
        return self.image_delta_from_phys_base(phys_base)

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """``__START_KERNEL_map`` is fixed, so the base states the whole delta.

        x86_64 links its text at a compile-time constant and KASLR moves only where
        that mapping lands physically, so the delta is the constant minus the load
        base, exactly, at every paging width.
        """
        return X86_64_START_KERNEL_MAP - phys_base

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Four-level paging, or five when LA57 is on.

        *va_bits* carries LA57 (57 bits, five levels of nine). The ``PS`` bit (7)
        marks a 2 MiB or 1 GiB leaf at the PD/PDPT levels -- a *set* flag means
        leaf, unlike AArch64. Any page size other than 4 KiB declines.
        """
        if page_size is not None and page_size != _X86_64_PAGE_SIZE:
            return None
        levels = _X86_64_LEVELS_BY_VA_BITS.get(
            _X86_64_DEFAULT_VA_BITS if va_bits is None else va_bits
        )
        if levels is None:
            return None
        return _x86_64_paging_format(levels)

    @property
    def self_tested_va_bits(self) -> tuple[int, ...]:
        """48 then 57: four-level and five-level (LA57) paging, the default first.

        Mutually exclusive under a self-test: a four-level walk of a five-level
        root reads the right PML5 slot, then indexes the P4D with the PUD index
        (510, not 511) and every later level at the wrong stride.
        """
        return (_X86_64_DEFAULT_VA_BITS, _X86_64_LA57_VA_BITS)
