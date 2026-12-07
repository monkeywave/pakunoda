"""ARM64 (AArch64) architecture definition."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch import decode_aarch64
from pakunoda.arch.base import (
    ArchDefinition,
    Endianness,
    KimageReading,
    ScanRegion,
)
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.data_refs import DecodedFunction

#: The one granule this codebase models; any other declines the walk (see
#: `AArch64Arch.paging_format`).
_AARCH64_4K_GRANULE = 4096
#: PXN, privileged execute-never, in a page or block descriptor.
_AARCH64_PXN_BIT = 1 << 53
#: PXNTable, in a table descriptor; it overrides every entry beneath it.
_AARCH64_PXN_TABLE_BIT = 1 << 59
#: The arm64 Image header sits at `_text` (Documentation/arch/arm64/booting.rst,
#: "Call the kernel image"): ``u64 text_offset`` at +0x08, ``u64 image_size``
#: at +0x10 and the magic ``"ARM\x64"`` at +0x38. ``image_size`` equals
#: ``_end - _text``.
_IMAGE_HEADER_SIZE_OFFSET = 0x10
_IMAGE_HEADER_MAGIC_OFFSET = 0x38
_IMAGE_HEADER_MAGIC = b"ARM\x64"
#: Upper bound on ``_etext - _stext`` the PTE text extent will accept: twice the
#: largest kernel ``.text`` seen, as on x86_64.
_AARCH64_MAX_KERNEL_TEXT_SPAN = 64 << 20
#: The width assumed when nothing states one: the common distribution build,
#: whose vmcoreinfo publishes `NUMBER(VA_BITS)=48`.
_AARCH64_DEFAULT_VA_BITS = 48

_UINT64_MASK = (1 << 64) - 1

#: The two `VA_BITS_MIN` values arm64 builds with a 4 KiB granule: 48 (distribution
#: kernels) and 39 (Android GKI). Both must be declared: with only 48-bit bases, a
#: 39-bit `_text` still yields an aligned non-negative displacement from one of
#: them and a symbol-rich profile in a frame that does not exist.
_VA_BITS_MIN_39 = 39
_VA_BITS_MIN_48 = 48

#: `MODULES_VSIZE` either side of the arm64 module-space growth, SZ_128M to
#: SZ_2G. This is the constant that moves the link base, because
#: `KIMAGE_VADDR == MODULES_END == _PAGE_END(VA_BITS_MIN) + MODULES_VSIZE`.
_MODULES_VSIZE_128M = 128 * 1024 * 1024
_MODULES_VSIZE_2G = 2 * 1024 * 1024 * 1024

#: How far above `KIMAGE_VADDR` the kernel image itself reaches. Counted from the
#: link base, not `MODULES_VADDR`, so the window follows the base when
#: `MODULES_VSIZE` grows while the image's own extent does not.
#:
#: Bracketed from both sides: the largest image seen ends 59.4 MiB above its base
#: (6.8.5-301.fc40.aarch64; measurement ``image_span``), and the lowest real
#: `struct module` allocation seen sits about 385 MiB
#: above. Too low and image addresses stop translating; too high and a vmalloc
#: address takes the image delta. `_end` would settle it exactly but is a data
#: symbol, absent under `CONFIG_KALLSYMS_ALL=n`. `translate` still needs this to
#: tell image from vmalloc in `regime()`, even though a vmalloc address is walked.
_AARCH64_IMAGE_REACH = 128 * 1024 * 1024


#: The DRAM bases various arm64 SoCs put the start of RAM at, as windows.
#:
#: An *order* for the BTF sweep, never a bound: a fixed table cannot
#: know a dump's own RAM ranges. A hit here is far likelier than outside, and
#: `MemoryDump.scan_pattern` visits regions in order, so listing these ahead of
#: `_ALL_MAPPED_PHYSICAL_MEMORY` reaches the likely bytes first.
_SOC_DRAM_WINDOWS: tuple[ScanRegion, ...] = (
    ScanRegion(
        start=0x8000_0000,
        end=0x9000_0000,
        alignment=4,
        description="Qualcomm/Exynos DRAM region",
    ),
    ScanRegion(
        start=0x4000_0000,
        end=0x5000_0000,
        alignment=4,
        description="MediaTek/QEMU DRAM region",
    ),
    ScanRegion(
        start=0x0000_0000,
        end=0x0200_0000,
        alignment=4,
        description="RPi/low-load DRAM region",
    ),
)

#: One region wide enough to hold any arm64 physical address this codebase can
#: meet, 1 TiB (the highest known DRAM base, Apple Silicon's, is 32 GiB). This is
#: how an `ArchDefinition`, which has no dump to consult, says "search everything
#: mapped": `MemoryDump.scan_pattern` intersects every region with the dump's
#: readable ranges, so it cannot over-read.
_ALL_MAPPED_PHYSICAL_MEMORY = ScanRegion(
    start=0x0,
    end=1 << 40,
    alignment=4,
    description="all mapped physical memory",
)


def _page_end(va_bits_min: int) -> int:
    """`_PAGE_END(v) = -(1 << (v - 1))`, as an unsigned 64-bit address."""
    return -(1 << (va_bits_min - 1)) & _UINT64_MASK


def _page_offset(va_bits: int) -> int:
    """`PAGE_OFFSET(v) = -(1 << v)`, as an unsigned 64-bit address.

    `arch/arm64/include/asm/memory.h` derives `PAGE_OFFSET` from `VA_BITS` but
    `PAGE_END` from `VA_BITS_MIN`, so the tables below are keyed only by widths
    where the two are equal, which excludes 52.
    """
    return -(1 << va_bits) & _UINT64_MASK


def sign_extension_width(address: int) -> int:
    """The `VA_BITS` an arm64 **kernel-image** address implies.

    A kernel VA is sign-extended from bit `VA_BITS - 1`: `0xffff800008000000`
    answers 48, `0xffffffc008000000` 39. Sound only on an unshifted image base: a
    linear-map address answers one too many, and KASLR can move `_text` across a
    sign-extension bit, so `KimageCandidate` applies it to its own base only.
    """
    return (address ^ _UINT64_MASK).bit_length() + 1


@dataclass(frozen=True)
class KimageCandidate:
    """One link base arm64 can put the kernel image at, and what it implies.

    Declared as the two kernel constants the base is made of -- the width and the
    release's module-space size -- rather than an address, so a candidate knows
    how far KASLR may move the kernel and can refuse a `_text` beyond that.
    """

    va_bits_min: int
    modules_vsize: int

    def __post_init__(self) -> None:
        """Reject a base whose derivation crossed into another width.

        `_PAGE_END(v) + MODULES_VSIZE` is the link base only while the sum stays
        inside the region `_PAGE_END(v)` opens; a large enough `MODULES_VSIZE`
        would carry it over a sign-extension bit into another width. Raises
        ValueError then.
        """
        width = sign_extension_width(self.kimage_vaddr)
        if width != self.va_bits_min:
            raise ValueError(
                f"KIMAGE_VADDR {self.kimage_vaddr:#x} derived for VA_BITS_MIN "
                f"{self.va_bits_min} sign-extends as width {width}"
            )

    @property
    def kimage_vaddr(self) -> int:
        """`KIMAGE_VADDR == MODULES_END == _PAGE_END(VA_BITS_MIN) + MODULES_VSIZE`."""
        return _page_end(self.va_bits_min) + self.modules_vsize

    @property
    def kaslr_ceiling(self) -> int:
        """One past the largest offset arm64 KASLR can produce at this width.

        `arch/arm64/kernel/pi/kaslr_early.c` masks the seed to `BIT(VA_BITS_MIN - 2)`
        and adds `BIT(VA_BITS_MIN - 3)`: 96 TiB at `VA_BITS_MIN=48`, 192 GiB at 39.
        """
        return (1 << (self.va_bits_min - 3)) + (1 << (self.va_bits_min - 2))

    def read(self, text: int, alignment: int) -> KimageReading | None:
        """Read *text* as this base plus a KASLR offset, or refuse.

        The shift must be non-negative, *alignment*-aligned and below
        `kaslr_ceiling`. The ceiling makes the widths' admissible `_text` windows
        disjoint: a 48-bit reading cannot reach past ``0xffffe00080000000``, and the
        lowest 39-bit base is ``0xffffffc008000000``. There is deliberately no floor
        at `BIT(VA_BITS_MIN - 3)`: a kernel booted without entropy sits at its link
        base, and real kernels show offsets far below that bit.
        """
        shift = text - self.kimage_vaddr
        if shift < 0 or shift % alignment != 0:
            return None
        if shift >= self.kaslr_ceiling:
            return None
        return KimageReading(
            kaslr_shift=shift,
            kimage_vaddr=self.kimage_vaddr,
            va_bits=self.va_bits_min,
        )


#: Every link base arm64 is known to use, in the order a tie is broken. The
#: addresses are consequences, not inputs: 0xFFFF_8000_0800_0000,
#: 0xFFFF_8000_8000_0000, 0xFFFF_FFC0_0800_0000, 0xFFFF_FFC0_8000_0000.
_KIMAGE_CANDIDATES = (
    KimageCandidate(_VA_BITS_MIN_48, _MODULES_VSIZE_128M),
    KimageCandidate(_VA_BITS_MIN_48, _MODULES_VSIZE_2G),
    KimageCandidate(_VA_BITS_MIN_39, _MODULES_VSIZE_128M),
    KimageCandidate(_VA_BITS_MIN_39, _MODULES_VSIZE_2G),
)

#: The candidates the kallsyms scanner may be offered: the 48-bit ones only. The
#: scanner accepts the first base whose resolved addresses are "mostly in kernel
#: space", which a 39-bit base passes on a 48-bit dump, so it has no evidence to
#: choose a width. `resolve_kimage` sees the full table because its per-candidate
#: KASLR ceiling does separate the widths. Named once so both scanner-facing
#: entry points narrow alike.
_SCANNER_KIMAGE_CANDIDATES = tuple(
    candidate for candidate in _KIMAGE_CANDIDATES if candidate.va_bits_min == _VA_BITS_MIN_48
)


#: The widths whose layout this file models: 48 (distribution kernels) and 39
#: (Android GKI). Both are `VA_BITS == VA_BITS_MIN` builds,
#: which is what makes `PAGE_OFFSET` and `PAGE_END` derivable from one number.
_AARCH64_MODELLED_VA_BITS = (_VA_BITS_MIN_48, _VA_BITS_MIN_39)

#: Translation levels per width, on a 4 KiB granule: 48 == 12 + 4*9 and
#: 39 == 12 + 3*9, so every level's index is a full nine bits in both. The
#: granule is a precondition rather than a second key -- see
#: `AArch64Arch.paging_format`. A 39-bit 4 KiB build configures
#: `CONFIG_PGTABLE_LEVELS=3`.
_AARCH64_LEVELS_BY_VA_BITS = {_VA_BITS_MIN_48: 4, _VA_BITS_MIN_39: 3}

#: Linear-map window per width, `[PAGE_OFFSET, PAGE_END)` stated inclusively and
#: derived from one formula: 48 gives (0xffff000000000000, 0xffff7fffffffffff),
#: 39 gives (0xffffff8000000000, 0xffffffbfffffffff).
_AARCH64_LINEAR_MAP_BY_VA_BITS = {
    width: (_page_offset(width), _page_end(width) - 1) for width in _AARCH64_MODELLED_VA_BITS
}

#: `PAGE_OFFSET` per width: 0xffff000000000000 at 48, 0xffffff8000000000 at 39.
#: Unlike x86_64, every modelled width has a base: arm64 randomises
#: `memstart_addr` (the physical start, `VirtualTranslator.phys_offset`), never
#: the compile-time `PAGE_OFFSET`. Do not add 52: `ARM64_VA_BITS_52` falls back to
#: 48 at runtime without LVA, so a published 52 can run a 48-bit layout. A missing
#: key makes the LINEAR regime decline visibly instead of trusting a guess.
_AARCH64_LINEAR_BASE_BY_VA_BITS = {
    width: _page_offset(width) for width in _AARCH64_MODELLED_VA_BITS
}


def _modelled_width(va_bits: int | None) -> int:
    """*va_bits*, or `_AARCH64_DEFAULT_VA_BITS` when nothing stated one.

    Every width-keyed layout table goes through this, so all read None alike.
    """
    return _AARCH64_DEFAULT_VA_BITS if va_bits is None else va_bits


def _aarch64_4k_paging_format(levels: int) -> PagingFormat:
    """The AArch64 4 KiB-granule descriptor layout at *levels* levels.

    Output address bits [47:12]; attributes sit above and below. Privileged
    execute-never is PXN (bit 53) in a page or block descriptor and PXNTable
    (bit 59) in a table descriptor, where it overrides every entry beneath.
    """
    return PagingFormat(
        levels=levels,
        page_shift=12,
        index_bits=9,
        descriptor_size=8,
        pa_mask=0x0000_FFFF_FFFF_F000,
        leaf_flag_mask=0b10,
        leaf_when_set=False,
        leaf_required_bits=0b10,
        nx_leaf_mask=_AARCH64_PXN_BIT,
        nx_table_mask=_AARCH64_PXN_TABLE_BIT,
    )


class AArch64Arch(ArchDefinition):
    """ARM64 (AArch64) architecture, 4 KiB granule, VA_BITS 48 or 39.

    The DRAM base varies by SoC (0x80000000 Qualcomm/Exynos, 0x40000000
    MediaTek/QEMU, 0 Raspberry Pi, 0x800000000 Apple Silicon); the DTB scanner can
    supply the exact ranges. The link base is one of `_KIMAGE_CANDIDATES`, and
    KASLR moves the image up to `KimageCandidate.kaslr_ceiling` above it at 64 KiB
    alignment.
    """

    elf_machines = (183,)  # EM_AARCH64
    #: ``Image`` header magic ``ARM\x64`` (``Documentation/arch/arm64/booting.rst``).
    image_header_magics = ((56, b"ARM\x64"),)
    uname_machines = frozenset({"aarch64"})
    name_aliases = ("arm64",)
    kconfig_family = "arm64"
    release_flavours = ("arm64",)

    @property
    def name(self) -> str:
        return "aarch64"

    def decode_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """Data references of a function body, via the pure `decode_aarch64` decoder."""
        return decode_aarch64.decode_data_references(code, va)

    def sweep_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """The whole-body sweep, via the pure `decode_aarch64` decoder."""
        return decode_aarch64.sweep_data_references(code, va)

    def decode_field_accesses(
        self,
        code: bytes,
        va: int,
        *,
        current_task_vas: Collection[int] = (),
    ) -> DecodedFunction:
        """The field-access sweep, via the pure `decode_aarch64` decoder, from `arg_registers`.

        ``current`` comes from ``mrs xT, sp_el0`` rather than a symbol, so
        `current_task_symbols` stays empty and ``current_task_vas`` is passed
        through only to be ignored.
        """
        return decode_aarch64.decode_field_accesses(
            code,
            va,
            arg_registers=self.arg_registers,
            current_task_vas=current_task_vas,
        )

    def entry_preamble_end(self, code: bytes) -> int:
        """The entry preamble's end, via the pure `decode_aarch64` decoder."""
        return decode_aarch64.entry_preamble_end(code)

    def constant_return(self, code: bytes) -> int | None:
        """The stub's returned constant, via the pure `decode_aarch64` decoder."""
        return decode_aarch64.constant_return(code)

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """AAPCS64: ``x0``-``x7``, as `decode_aarch64` names 64-bit destinations."""
        return tuple(f"x{n}" for n in range(8))

    @property
    def syscall_bound_functions(self) -> tuple[str, ...]:
        """``el0_svc_common`` receives NR as a ``mov`` (constant-propagated on 6.1)."""
        return ("el0_svc_common.constprop.0", "el0_svc_common")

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
        """The SoC DRAM windows first, then all mapped physical memory.

        The catch-all makes the answer complete even for a consumer that reads it
        raw; `scanners.base.ordered_scan_regions` trims the overlap, so nothing is
        rescanned. Completeness is this class's guarantee, not the ABC's: the
        scanners route every port's regions through `ordered_scan_regions`.
        """
        return (*_SOC_DRAM_WINDOWS, _ALL_MAPPED_PHYSICAL_MEMORY)

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """All mapped physical memory, bounded by the dump's own ranges.

        Without the SoC DRAM ordering `btf_scan_regions` keeps: this tier runs only
        after the hint-guided phase failed, and the kernel image can sit anywhere
        in DRAM, well outside the conventional windows.
        """
        return (_ALL_MAPPED_PHYSICAL_MEMORY,)

    @property
    def cacheline_alignment_floor(self) -> int:
        """``L1_CACHE_SHIFT`` is 6 since v4.15 and was 7 before; 128 is a multiple of 64."""
        return 64

    @property
    def max_kernel_text_span(self) -> int | None:
        """64 MiB, the same bound as x86_64 and for the same reason."""
        return _AARCH64_MAX_KERNEL_TEXT_SPAN

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # VA_BITS=48 layout
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    @property
    def image_delta_witness_symbol(self) -> str | None:
        """``kimage_voffset``: the kernel stores ``KIMAGE_VADDR - PHYS_OFFSET`` there."""
        return "kimage_voffset"

    def va_bits_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """AArch64 states the width outright as ``NUMBER(VA_BITS)``."""
        return numbers.get("VA_BITS")

    def image_delta_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """AArch64 states the delta outright as ``NUMBER(kimage_voffset)``."""
        return numbers.get("kimage_voffset")

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """None: a load base does not determine ``kimage_voffset`` on AArch64.

        The image's virtual base is ``KIMAGE_VADDR`` plus a KASLR offset drawn at
        boot, which a physical base says nothing about, so the delta must be
        stated (vmcoreinfo, or `resolve_kimage`).
        """
        return None

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Four levels at VA_BITS=48, three at 39, on a 4 KiB granule only.

        The granule is a precondition, not a table key: 16 KiB and 64 KiB granules
        index 11 and 13 bits per level and are unmodelled, so they decline. A
        descriptor is a table pointer when bit 1 is *set*, so a clear bit at an
        intermediate level is a block -- the opposite of x86_64's ``PS`` bit. Bit 1
        is also required at level 3, where ``0b01`` is reserved.
        """
        if page_size is not None and page_size != _AARCH64_4K_GRANULE:
            return None
        levels = _AARCH64_LEVELS_BY_VA_BITS.get(_modelled_width(va_bits))
        if levels is None:
            return None
        return _aarch64_4k_paging_format(levels)

    def kernel_image_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
        image_base: int | None = None,
    ) -> tuple[int, int] | None:
        """`KIMAGE_VADDR` and `_AARCH64_IMAGE_REACH` above it, at a modelled width.

        Overridden because `kernel_text_vaddr_range` includes the linear map and
        vmalloc, and `KIMAGE_VADDR == MODULES_END == VMALLOC_START` means no
        published constant separates image from vmalloc. The floor is
        `KIMAGE_VADDR`, not `MODULES_VADDR`: a module address read as image would
        take the image delta, and `recovery.module_list` relies on module space
        being excluded. *kernel_version* picks the module-space generation via
        `_candidates_for_release`; an unmodelled width answers None. An absent or
        ambiguous release takes the lowest base, never the union of the disjoint
        windows (on a post-6.6 image that window lies in module space). *image_base*
        (vmcoreinfo's ``modules_range`` end, which is `KIMAGE_VADDR`) overrides all.
        """
        if image_base is not None:
            return (image_base, image_base + _AARCH64_IMAGE_REACH - 1)
        width = _modelled_width(va_bits)
        bases = [
            candidate.kimage_vaddr
            for candidate in self._candidates_for_release(kernel_version)
            if candidate.va_bits_min == width
        ]
        if not bases:
            return None
        base = min(bases)
        return (base, base + _AARCH64_IMAGE_REACH - 1)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
        """`PAGE_OFFSET` to `PAGE_END` inclusive at 48 or 39 bits, else None.

        The two windows are disjoint and never unioned. 52 declines although the
        formula would compute it: `ARM64_VA_BITS_52` falls back to 48 at runtime
        without LVA, so the published width and the live layout can disagree.
        """
        return _AARCH64_LINEAR_MAP_BY_VA_BITS.get(_modelled_width(va_bits))

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """`PAGE_OFFSET = -(1 << VA_BITS)` at 48 or 39 bits, else None.

        Not randomised (see `_AARCH64_LINEAR_BASE_BY_VA_BITS`), but it moves with
        the width, so an unmodelled width declines rather than borrow a base.
        """
        return _AARCH64_LINEAR_BASE_BY_VA_BITS.get(_modelled_width(va_bits))

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """From `MODULES_VADDR` (`_PAGE_END(VA_BITS_MIN)`) to the top of the space.

        The floor is the same for every release at one width (the module-space
        growth moved `KIMAGE_VADDR`, not `MODULES_VADDR`) and is not slid by KASLR.
        The ceiling stands in for `VMALLOC_END`, which this file does not model:
        modules may sit up to 2 GiB from the slid image, above `KIMAGE_VADDR`.
        None at an unmodelled width.
        """
        width = _modelled_width(va_bits)
        floors = {
            candidate.kimage_vaddr - candidate.modules_vsize
            for candidate in _KIMAGE_CANDIDATES
            if candidate.va_bits_min == width
        }
        if not floors:
            return None
        return (min(floors), _UINT64_MASK)

    #: Link bases the kallsyms scanner may infer a `relative_base` at:
    #: 0xFFFF_8000_0800_0000 (VA_BITS=48, pre-6.6) and 0xFFFF_8000_8000_0000
    #: (VA_BITS=48, post-6.6), from `_SCANNER_KIMAGE_CANDIDATES`.
    _KIMAGE_VADDR_CANDIDATES = tuple(
        candidate.kimage_vaddr for candidate in _SCANNER_KIMAGE_CANDIDATES
    )
    _TEXT_OFFSET = 0x10000  # Offset from _text to _stext

    #: Releases bracketing the `MODULES_VSIZE` growth from SZ_128M to SZ_2G, which
    #: moves the link base by 0x78000000 (`KIMAGE_VADDR == MODULES_END`). Wider
    #: than the true boundary (6.1 links at the low base, 6.8 at the high); inside
    #: it the release carries no information and the caller must fail closed.
    _MODULES_VSIZE_GROWTH_WINDOW = ((6, 2), (6, 7))

    @property
    def kimage_vaddr_candidates(self) -> tuple[int, ...]:
        return self._KIMAGE_VADDR_CANDIDATES

    def select_kimage_vaddr_candidates(self, kernel_version: str) -> tuple[int, ...]:
        """Pick the link base the kernel release implies, or nothing.

        The two bases are 0x78000000 apart, inside any KASLR range, so only the
        release separates them; inside `_MODULES_VSIZE_GROWTH_WINDOW` this answers
        (). 48-bit bases only (see `_SCANNER_KIMAGE_CANDIDATES`).
        """
        modules_vsize = self._release_modules_vsize(kernel_version)
        if modules_vsize is None:
            return ()
        return tuple(
            candidate.kimage_vaddr
            for candidate in _SCANNER_KIMAGE_CANDIDATES
            if candidate.modules_vsize == modules_vsize
        )

    def _release_modules_vsize(self, kernel_version: str) -> int | None:
        """The `MODULES_VSIZE` this release shipped, or None if undecidable.

        None covers both "the release could not be parsed" and "the release is
        inside the growth window", because neither carries information and both
        must leave the caller to fail closed or fall back on its own terms.
        """
        version = parse_kernel_version(kernel_version)
        if version == VERSION_UNAVAILABLE:
            return None
        oldest_ambiguous, newest_ambiguous = self._MODULES_VSIZE_GROWTH_WINDOW
        if version < oldest_ambiguous:
            return _MODULES_VSIZE_128M
        if version > newest_ambiguous:
            return _MODULES_VSIZE_2G
        return None

    def _candidates_for_release(self, kernel_version: str | None) -> tuple[KimageCandidate, ...]:
        """Candidates the release admits, across both widths.

        A release pins `MODULES_VSIZE` at every width, so this never narrows by
        width (a GKI kernel needs its 39-bit bases). An absent or ambiguous
        release yields the whole table, unlike the scanner's gate: here the KASLR
        ceiling and the smallest-shift rule still separate candidates.
        """
        if kernel_version is None:
            return _KIMAGE_CANDIDATES
        modules_vsize = self._release_modules_vsize(kernel_version)
        if modules_vsize is None:
            return _KIMAGE_CANDIDATES
        return tuple(
            candidate
            for candidate in _KIMAGE_CANDIDATES
            if candidate.modules_vsize == modules_vsize
        )

    @property
    def default_stext(self) -> int:
        """Default _stext for VA_BITS=48, post-6.6 kernel (most common)."""
        return 0xFFFF_8000_8001_0000

    def max_kaslr_offset(self, *, va_bits: int | None = None) -> int | None:
        """`KimageCandidate.kaslr_ceiling` at the modelled width: 96 TiB at 48, 192 GiB at 39.

        The ceiling, ``3 << (VA_BITS_MIN - 3)``, depends on the width alone; an
        unmodelled width answers None.
        """
        width = _modelled_width(va_bits)
        ceilings = {c.kaslr_ceiling for c in _KIMAGE_CANDIDATES if c.va_bits_min == width}
        return ceilings.pop() if len(ceilings) == 1 else None

    @property
    def kaslr_alignment(self) -> int:
        """64 KiB: arm64 randomises the kernel VA at ``SEGMENT_ALIGN`` granularity.

        ``SEGMENT_ALIGN`` is ``SZ_64K`` for 4 KiB and 16 KiB page kernels
        (`arch/arm64/include/asm/memory.h`). Real offsets are not 2 MiB-aligned, and
        a rejected shift would silently fall through to zero.
        """
        return 0x1_0000

    def resolve_kaslr(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> tuple[int, int] | None:
        """Compute the KASLR shift and link base for ARM64.

        `resolve_kimage` flattened to ``(kaslr_shift, kimage_vaddr)``; None when
        neither `_text` nor `_stext` is known or no candidate admits the shift.
        """
        reading = self.resolve_kimage(symbols, kernel_version=kernel_version)
        if reading is None:
            return None
        return (reading.kaslr_shift, reading.kimage_vaddr)

    def resolve_kimage(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> KimageReading | None:
        """Read `_text` as one of the known link bases plus a KASLR offset.

        Reports the `VA_BITS_MIN` the winning base implies: choosing between one
        release's bases at two widths is choosing the width. *kernel_version*
        separates the two bases within a width; without it the smallest-shift
        rule decides. Without `_text` (``KALLSYMS_ALL=n``), `_stext - _TEXT_OFFSET`.
        """
        text = symbols.get("_text")
        if text is None:
            # Under CONFIG_KALLSYMS_ALL=n, `_text` is a data symbol and absent
            # from the table, but `_stext` is the first text symbol and present.
            stext = symbols.get("_stext")
            if stext is None:
                return None
            text = stext - self._TEXT_OFFSET
        return self._smallest_plausible_reading(text, kernel_version)

    def text_from_stext(
        self,
        stext: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> int | None:
        """`_stext - _TEXT_OFFSET`, from the Image header or the linker layout.

        A header with the ``ARM\\x64`` magic decides: accepted if *end* is unknown
        or ``image_size == end - text``, declined otherwise. Without a readable
        header (the live first page may have lost it), accepted iff *stext* is
        ``_TEXT_OFFSET``-aligned, since ``.text`` starts at the ``SEGMENT_ALIGN``
        boundary after ``.head.text``.
        """
        text = stext - self._TEXT_OFFSET
        verdict = self._image_header_verdict(text, read_va=read_va, end=end)
        if verdict is None:
            return text if stext % self._TEXT_OFFSET == 0 else None
        return text if verdict else None

    def _image_header_verdict(
        self,
        text: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> bool | None:
        """Whether an Image header at *text* confirms it (True), contradicts it
        (False), or cannot say (None: no magic, or an unreadable size)."""
        magic = read_va(text + _IMAGE_HEADER_MAGIC_OFFSET, len(_IMAGE_HEADER_MAGIC))
        if magic != _IMAGE_HEADER_MAGIC:
            return None
        if end is None:
            return True
        raw = read_va(text + _IMAGE_HEADER_SIZE_OFFSET, 8)
        if raw is None or len(raw) != 8:
            return None
        (image_size,) = struct.unpack(self.struct_format("Q"), raw)
        return bool(image_size == end - text)

    def _smallest_plausible_reading(
        self, text: int, kernel_version: str | None = None
    ) -> KimageReading | None:
        """The least-displaced admissible reading of *text*, or None.

        Smallest shift wins, because the true offset is the least displacement
        consistent with a known link base and every candidate is a real base
        the kernel could have been linked at. The None distinguishes "below
        every candidate", "not 64 KiB-aligned" and "further than KASLR can
        move" from a genuine zero shift.
        """
        alignment = self.kaslr_alignment
        readings = [
            reading
            for candidate in self._candidates_for_release(kernel_version)
            if (reading := candidate.read(text, alignment)) is not None
        ]
        if not readings:
            return None
        return min(readings, key=lambda r: (r.kaslr_shift, r.kimage_vaddr))

    def _smallest_plausible_shift(self, text: int) -> tuple[int, int] | None:
        """``(kaslr_shift, kimage_vaddr)`` of the least-displaced reading, or None."""
        reading = self._smallest_plausible_reading(text)
        if reading is None:
            return None
        return (reading.kaslr_shift, reading.kimage_vaddr)

    @property
    def inapplicable_required_symbols(self) -> frozenset[str]:
        """x86_64-only required globals: `idt_table`, the three memory-layout
        randomisation bases and both spellings of the x86 top-level page table --
        exactly what a full arm64 kallsyms lacks of `VOL3_REQUIRED_SYMBOLS`.
        `swapper_pg_dir` is neither excused nor aliased: on arm64 it is a real,
        separately linked symbol, so it must be recovered as itself.
        """
        return frozenset(
            {
                "idt_table",
                "page_offset_base",
                "vmalloc_base",
                "vmemmap_base",
                "init_top_pgt",
                "init_level4_pgt",
            }
        )

    def mask_pointer(self, value: int) -> int:
        """Force the top byte (bits 56..63) to all ones, dropping any pointer tag.

        `CONFIG_KASAN_SW_TAGS` (since 5.0) and MTE (since 5.10) store a tag there,
        which Top Byte Ignore skips, so ``0x3FFF_8000_0123_4568`` names the same
        memory as ``0xFFFF_8000_0123_4568`` (`Documentation/arch/arm64/tagged-pointers.rst`).
        """
        return (value & 0x00FF_FFFF_FFFF_FFFF) | 0xFF00_0000_0000_0000
