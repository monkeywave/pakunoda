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
#: Upper bound on ``_etext - _stext`` the PTE text extent will accept. Measured
#: x86_64 text is 16-32 MiB (6.1 nokallsyms: ``0x1003142``); twice the largest
#: still leaves a wrong extent -- one that ran on into executable modules or a
#: mis-walked region -- visibly out of range.
_X86_64_MAX_KERNEL_TEXT_SPAN = 64 << 20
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

#: The x86_64 module region, inclusive, in the running kernel's frame.
#:
#: `arch/x86/include/asm/pgtable_64_types.h`: ``MODULES_VADDR =
#: __START_KERNEL_map + KERNEL_IMAGE_SIZE`` and ``MODULES_END =
#: 0xffffffffff000000``. `KERNEL_IMAGE_SIZE` (`asm/page_64_types.h`) is 1 GiB
#: under `CONFIG_RANDOMIZE_BASE` and 512 MiB without it, so the floor is taken
#: at the 512 MiB build -- the lower of the two -- and admits both. The region
#: sits in the top 2 GiB of the address space on 4-level and LA57 kernels
#: alike, which is why it is not keyed by width, and `module_load_offset`
#: randomises a module *within* it independently of the image slide.
_X86_64_MODULES_VA_RANGE = (
    X86_64_START_KERNEL_MAP + 512 * 1024 * 1024,
    0xFFFF_FFFF_FF00_0000 - 1,
)

#: `swapper_pg_dir` restated as what the kernel actually makes it on x86_64: a
#: second spelling of the top-level page table, not a symbol of its own. See
#: `X86_64Arch.required_symbol_aliases` for the evidence and for why this is an
#: alias rather than an excuse. Immutable because it is a declaration the whole
#: pipeline reads.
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

    Output address bits [51:12]. Bit 63 is NX and bits 52-62 are
    software-available; neither belongs to the address.

    NX (bit 63) means the same thing at every level, leaf or table, and is
    honoured hierarchically: set on any entry, it forbids execution of
    everything beneath it.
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
        ``pcpu_hot+0``; from 6.14 ``current_task`` again. In every era the
        runtime kallsyms value is what the load compares against: a small
        unshifted per-CPU offset in the absolute ``gs:[disp32]`` era, a slid
        VA in the ``%gs:sym(%rip)`` era.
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
        return (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_C000_0000)

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full x86_64 kernel VA range covering 4-level and LA57 5-level paging."""
        return (0xFF00_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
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

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """`[MODULES_VADDR, MODULES_END)` -- see `_X86_64_MODULES_VA_RANGE`.

        Neither key moves it: the region is the same at both modelled widths,
        and every release this codebase handles shares the two constants.
        """
        return _X86_64_MODULES_VA_RANGE

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        __START_KERNEL_map + CONFIG_PHYSICAL_START (16 MB on all major distros).
        """
        return 0xFFFF_FFFF_8100_0000

    def link_text_bases(self, kernel_version: str | None = None) -> tuple[int, ...]:
        """`_text` links at `__START_KERNEL_map + CONFIG_PHYSICAL_START`.

        x86_64 declares no `kimage_vaddr_candidates`, so the base class default
        would answer an empty tuple here and fail every caller closed. The one
        base is not ambiguous, it is simply not modelled as a candidate list --
        and `_text` and `_stext` are the same address on this architecture, so
        either anchor symbol resolves here.
        """
        return (self.default_stext,)

    def text_from_stext(
        self,
        stext: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> int | None:
        """`_text` is `_stext` on x86_64: the linker script places them together.

        Measured, as `link_text_bases` records; nothing needs reading, so
        *read_va* and *end* are unused.
        """
        del read_va, end
        return stext

    @property
    def has_absolute_percpu(self) -> bool:
        return True

    @property
    def percpu_symbols_zero_based(self) -> bool:
        """``.data..percpu`` is linked at zero, so a per-CPU symbol is an offset.

        True of every x86_64 build from 3.10 through 6.8 in the corpus. Newer
        builds that link the section at a kernel VA say so with a kernel-VA
        ``__per_cpu_start``, which the pipeline's existing frame guard reads and
        declines on; that path is unchanged by this property.
        """
        return True

    @property
    def cacheline_alignment_floor(self) -> int:
        """``CONFIG_X86_L1_CACHE_SHIFT`` is 6 or 7 on x86_64; 128 is a multiple of 64."""
        return 64

    @property
    def max_kernel_text_span(self) -> int | None:
        """64 MiB: twice the largest measured x86_64 ``.text``."""
        return _X86_64_MAX_KERNEL_TEXT_SPAN

    @property
    def boots_from_device_tree(self) -> bool:
        """ACPI, not FDT: x86_64 firmware leaves no device tree in memory."""
        return False

    @property
    def required_symbol_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """`swapper_pg_dir` is `init_top_pgt` here, by the kernel's own definition.

        ``arch/x86/include/asm/pgtable_64.h`` carries ``#define swapper_pg_dir
        init_top_pgt`` -- the name was ``init_level4_pgt`` before 4.13 and was
        renamed by commit 65ade2f872b4. A preprocessor alias emits no kallsyms
        entry, so `swapper_pg_dir` can never appear in an x86_64 kallsyms
        table however well the scan works. Measured, not assumed: it is absent
        from the 6.12.48 x86_64 dump's raw kallsyms decode (159,050 names),
        absent from the dwarf2json ground-truth ISF for 6.14, and its count is
        zero in every x86_64 ISF in the corpus -- present only in
        `debian-12_6.1.0-28-arm64.isf.json`, where it is a real symbol. On that
        same 6.12.48 dump `init_top_pgt` *is* present, at 0xffffffff92c22000,
        kallsyms type ``D``.

        The ordering is the 4.13 rename boundary, and the two spellings never
        coexist -- a kernel has one or the other, never both -- so "first
        source present wins" selects a version, it does not break a tie
        between rival answers.

        Deliberately NOT an `inapplicable_required_symbols` entry, and this is
        the whole point of the distinction. Volatility's own x86_64 automagic
        never needs the *name*: it picks the DTB symbol in the order
        ``init_top_pgt`` -> ``init_level4_pgt`` -> ``swapper_pg_dir``
        (`volatility3/framework/automagic/linux.py:73-86`, where the last two
        are the x86-32/PAE path), so excusing the name would satisfy
        Volatility. This project's own consumers need the *value*: the
        verified page-table walker and everything gated on it read
        `swapper_pg_dir` specifically. Excusing it would leave them with
        nothing while the profile looked complete. Supplying it costs nothing
        and is exactly what the kernel does -- Vol3's comment at
        `automagic/linux.py:399-404` notes that on x86_64 vmcoreinfo's
        ``SYMBOL(swapper_pg_dir)`` always carries the ``init_top_pgt``
        address, because the kernel itself performs this substitution.
        """
        return _X86_64_REQUIRED_SYMBOL_ALIASES

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """The generic labels plus ``startup_64`` and ``__brk_base``.

        ``arch/x86/kernel/setup.c`` sets ``init_mm.start_code = (unsigned
        long) _text`` and ``init_mm.brk = _brk_end``. ``_brk_end`` starts at
        ``__brk_base`` and only moves when early boot reserves brk pages, so
        on the measured x86_64 corpus the stored word is ``__brk_base``'s
        address; ``startup_64`` is a second kallsyms name at ``_text``.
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

        ``__START_KERNEL_map`` is the link-time start of the text mapping and is
        fixed, so ``NUMBER(phys_base)`` states the whole of what the note knows:
        the delta is the constant minus that base. A note without the key has
        said nothing, and None is the answer -- ``phys_base`` is zero on a
        kernel loaded at the link address, which is a *stated* delta, not a
        missing one.
        """
        phys_base = numbers.get("phys_base")
        if phys_base is None:
            return None
        return self.image_delta_from_phys_base(phys_base)

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """``__START_KERNEL_map`` is fixed, so the base states the whole delta.

        x86_64 links its text at a compile-time constant and KASLR moves only
        where that mapping lands physically, so the delta is the constant minus
        the load base -- exactly, at every paging width, LA57 included. The
        reader above delegates here so the subtraction is written once.
        """
        return X86_64_START_KERNEL_MAP - phys_base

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
        return _x86_64_paging_format(levels)

    @property
    def self_tested_va_bits(self) -> tuple[int, ...]:
        """48 then 57: four-level and five-level (LA57) paging, the default first.

        A kernel that does not publish ``pgtable_l5_enabled`` has not said
        which, and `paging_format` then assumes four levels. The two are
        mutually exclusive under a self-test: a kernel-image VA has all-ones
        in bits 39-56, so a 4-level walk of a 5-level root reads the right
        PML5 slot but then indexes the P4D table with the PUD index (510,
        not 511), and every later level is read at the wrong stride too.

        MEASURED (2026-10-25, `pakunoda.paging_root` on the 20 x86_64 images
        in experiments/dumps/acquired, 10 of them LA57): on all 17 whose note
        states ``pgtable_l5_enabled`` and that place ``init_task``, exactly one
        width walked ``init_task``'s mapping and it was the stated one; on the
        two whose note is silent (centos-7 3.10, ubuntu-18.04 4.15) only 48
        walked.
        """
        return (_X86_64_DEFAULT_VA_BITS, _X86_64_LA57_VA_BITS)
