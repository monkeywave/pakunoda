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

#: The one granule this codebase models. Stated rather than assumed wherever
#: vmcoreinfo publishes it, and any other value declines the walk instead of
#: approximating it -- see `AArch64Arch.paging_format` for why the granule is a
#: precondition here rather than a second table key.
_AARCH64_4K_GRANULE = 4096
#: PXN, privileged execute-never, in a page or block descriptor.
_AARCH64_PXN_BIT = 1 << 53
#: PXNTable, in a table descriptor; it overrides every entry beneath it.
_AARCH64_PXN_TABLE_BIT = 1 << 59
#: The arm64 Image header sits at `_text` (Documentation/arch/arm64/booting.rst,
#: "Call the kernel image"): ``u64 text_offset`` at +0x08, ``u64 image_size``
#: at +0x10 and the magic ``"ARM\x64"`` at +0x38. Measured on Debian 6.1:
#: ``image_size == _end - _text`` exactly (0x1aa0000).
_IMAGE_HEADER_SIZE_OFFSET = 0x10
_IMAGE_HEADER_MAGIC_OFFSET = 0x38
_IMAGE_HEADER_MAGIC = b"ARM\x64"
#: Upper bound on ``_etext - _stext`` the PTE text extent will accept; see
#: `_X86_64_MAX_KERNEL_TEXT_SPAN`, whose reasoning applies unchanged.
_AARCH64_MAX_KERNEL_TEXT_SPAN = 64 << 20
#: The width assumed when nothing states one. Silence is not another width: it
#: is the whole measured corpus, every ARM64 dump of which publishes
#: `NUMBER(VA_BITS)=48`.
_AARCH64_DEFAULT_VA_BITS = 48

_UINT64_MASK = (1 << 64) - 1

#: The two `VA_BITS_MIN` values arm64 builds with a 4 KiB granule. 48 is the
#: whole measured corpus; 39 is the Android GKI configuration, and it is here
#: because its absence was not a gap but a *fabrication*: with only 48-bit
#: bases declared, a 39-bit `_text` still produced an aligned non-negative
#: displacement from one of them, and the profile came out symbol-rich in a
#: frame that does not exist.
_VA_BITS_MIN_39 = 39
_VA_BITS_MIN_48 = 48

#: `MODULES_VSIZE` either side of the arm64 module-space growth, SZ_128M to
#: SZ_2G. This is the constant that moves the link base, because
#: `KIMAGE_VADDR == MODULES_END == _PAGE_END(VA_BITS_MIN) + MODULES_VSIZE`.
_MODULES_VSIZE_128M = 128 * 1024 * 1024
_MODULES_VSIZE_2G = 2 * 1024 * 1024 * 1024

#: How far above `KIMAGE_VADDR` the kernel image itself reaches.
#:
#: The window this replaces was 256 MiB wide and measured from `MODULES_VADDR`,
#: which fused two quantities into one number that could not tell them apart:
#: 128 MiB of `MODULES_VSIZE` and 128 MiB of image reach. Separating them is
#: what lets the window follow the link base when `MODULES_VSIZE` grows from
#: SZ_128M to SZ_2G, because `KIMAGE_VADDR == MODULES_END` moves with it while
#: the image's own extent does not.
#:
#: Measured rather than chosen for roundness, and bracketed from both sides.
#: The lower bound is the largest image actually observed: `_end` sits
#: **26.6 MiB** above `KIMAGE_VADDR` on `debian-12_6.1.0-28-arm64`, **57.5 MiB**
#: on `ubuntu-24.04-arm64_6.8.0-106-generic` and **59.4 MiB** on
#: `fedora-40_6.8.5-301.fc40.aarch64`, so a reach below 59.4 MiB would already
#: cut a measured kernel in half. The upper bound is the lowest real
#: `struct module` allocation, 0xffff8000201800c8 on debian-12, **385.5 MiB**
#: above that kernel's own base. 128 MiB clears every measured image with a
#: 68.6 MiB margin and still leaves that allocation unmistakably outside.
#:
#: Note which base each figure is measured from: the three `_end` readings are
#: each above *their own* `KIMAGE_VADDR`, which differs by 1.875 GiB between the
#: two generations. That is the whole point of measuring the reach from the link
#: base rather than from `MODULES_VADDR` -- against `MODULES_VADDR` the same
#: three images would read 154.6, 2105.5 and 2107.4 MiB and would look like
#: evidence for three different constants.
#:
#: It is a stopgap, and being wrong in either direction is a real risk: too low
#: and image addresses stop translating, too high and a vmalloc address takes
#: the image delta and gets a confidently wrong answer. `_end` would settle it
#: exactly but is a data symbol, absent under `CONFIG_KALLSYMS_ALL=n` -- on the
#: one dump that needs this, the highest recovered text symbol sits *below*
#: both `modules` and `module_kset`, so it cannot serve as a ceiling either.
#:
#: **Still a stopgap after the page-table walker landed.** `core.pagetable`
#: made the vmalloc regime *answerable*, which lowers the cost of drawing this
#: line in the wrong place -- a misclassified vmalloc address is now walked
#: rather than mistranslated -- but `translate` still consults `regime()`
#: first, and `regime()` still needs this reach to tell image from vmalloc.
#: Retiring it means walking every kernel VA and treating the arithmetic as a
#: fast path only, which is a design change nothing has needed yet.
_AARCH64_IMAGE_REACH = 128 * 1024 * 1024


#: The DRAM bases various arm64 SoCs put the start of RAM at, as 256 MB windows.
#:
#: These were the *bound* on the BTF sweep and are now only its *order*. As a
#: bound they were wrong twice over. They are a fixed table where the dump
#: reports its own ranges, and on `ubuntu-24.04-arm64_6.8.0-106-generic_lime`,
#: whose DRAM runs [0x40000000, 0xc0000000), they reached 25.07 % of the
#: readable bytes -- half of what the naive `ScanRegion(0, len(dump))` fallback
#: managed, and that fallback was suppressed precisely because the highest
#: window here ends at 0x90000000, above the 2 GB file length it was compared
#: against.
#:
#: They are kept because the knowledge is real: a hit in one of these windows is
#: far likelier than a hit outside, and `MemoryDump.scan_pattern` visits regions
#: in order, so listing them ahead of the catch-all still reaches the likely
#: bytes first. What they may never again do is decide which bytes go unread.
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
#: meet, 1 TiB -- Apple Silicon's 0x800000000 DRAM base is the highest known and
#: sits at 32 GiB. Declaring one very wide region *is* how an `ArchDefinition`
#: says "search everything that is actually mapped": `MemoryDump.scan_pattern`
#: intersects every region with the dump's own readable ranges, so this costs
#: nothing on a small dump and cannot over-read a large one. An `ArchDefinition`
#: is a property with no dump to consult, which is why the bound is expressed
#: this way here rather than derived from the image.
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

    The kernel's own `_PAGE_OFFSET(va)`. Note which width each of the two
    formulas takes: `arch/arm64/include/asm/memory.h` defines `PAGE_OFFSET` from
    `VA_BITS` and `PAGE_END` from `VA_BITS_MIN`, and the pair only coincides
    when the two widths are equal. That is why the tables below are keyed by a
    width for which they *are* equal, and why 52 is absent from them.
    """
    return -(1 << va_bits) & _UINT64_MASK


def sign_extension_width(address: int) -> int:
    """The `VA_BITS` an arm64 **kernel-image** address implies.

    A kernel VA is sign-extended from bit `VA_BITS - 1`, so complementing it
    and asking how many bits remain recovers the width: `0xffff800008000000`
    and `0xffff800080000000` answer 48, `0xffffffc008000000` and
    `0xffffffc080000000` answer 39.

    **Only ever apply this to an image or module address.** On a linear-map
    address it is wrong, and quietly so: `0xffffff8000001000`, the 39-bit
    `PAGE_OFFSET` region, answers 40, and `0xffff000000001000`, the 48-bit one,
    answers 49.

    It is also **not** a test on a *shifted* `_text`. KASLR displaces the image
    by up to `BIT(VA_BITS_MIN - 3) + BIT(VA_BITS_MIN - 2)`, which is far enough
    to clear a sign-extension bit: a 39-bit kernel with the measured Pixel 7
    offset `0x201fa00000` puts `_text` at `0xffffffe027a00000`, which answers
    38, not 39. Comparing this width against a candidate's `va_bits_min` would
    therefore reject exactly the randomised kernels the candidate exists for.
    Its sound use is on a *base*: `KimageCandidate` checks its own derived
    `kimage_vaddr` with it, which is what makes the derivation auditable.
    """
    return (address ^ _UINT64_MASK).bit_length() + 1


@dataclass(frozen=True)
class KimageCandidate:
    """One link base arm64 can put the kernel image at, and what it implies.

    Declared as the two kernel constants the base is *made* of rather than as
    an address literal, so a candidate carries its own identity: the width the
    kernel was built for and the module-space size that release shipped. That
    identity is the point. A bare address can be subtracted from `_text` by any
    other candidate and yield a number that looks like a KASLR offset; a
    candidate that knows its own `VA_BITS_MIN` also knows how far the kernel is
    permitted to move, and can refuse.
    """

    va_bits_min: int
    modules_vsize: int

    def __post_init__(self) -> None:
        """Reject a base whose derivation crossed into another width.

        `_PAGE_END(v) + MODULES_VSIZE` is only the link base while the sum
        stays inside the region `_PAGE_END(v)` opens; a large enough
        `MODULES_VSIZE` would carry it over a sign-extension bit and produce a
        plausible address belonging to a different width. Checking the derived
        base against `sign_extension_width` is the one place that formula can
        be applied soundly, and it is what makes the table auditable rather
        than merely asserted.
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

        `arch/arm64/kernel/pi/kaslr_early.c` masks the seed to
        `BIT(VA_BITS_MIN - 2)` and then adds `BIT(VA_BITS_MIN - 3)` to "place
        the kernel in the middle half", so the offset lands in
        `[BIT(vbm-3), BIT(vbm-3) + BIT(vbm-2))`. That upper end is 96 TiB at
        `VA_BITS_MIN=48` and 192 GiB at 39.
        """
        return (1 << (self.va_bits_min - 3)) + (1 << (self.va_bits_min - 2))

    def read(self, text: int, alignment: int) -> KimageReading | None:
        """Read *text* as this base plus a KASLR offset, or refuse.

        Three conditions, and the third is the one that was missing. Without a
        ceiling any 64 KiB-aligned displacement was accepted, so a 39-bit
        `_text` read against a 48-bit base fabricated an offset of roughly
        127.75 TiB and de-shifted to a flawless-looking 48-bit address. With
        it, the two widths' admissible `_text` windows are disjoint by
        construction: a 48-bit reading cannot reach past
        `0xffff800080000000 + 96 TiB = 0xffffe00080000000`, and the lowest
        39-bit base is `0xffffffc008000000`.

        The ceiling is an upper bound and deliberately has no lower companion,
        even though the kernel's own randomiser never emits an offset below
        `BIT(VA_BITS_MIN - 3)`. Two cases would fall through a floor. A kernel
        booted with no entropy at all -- no EFI RNG, no DT `kaslr-seed` -- sits
        at exactly its link base, and a lower bound would reject it outright.
        The ARM64 images in this corpus are *not* that case, contrary to an
        earlier note here: `acquire_dump.sh:491` boots every arm64 guest through
        EDK2 UEFI pflash, which does supply an RNG, and the offsets measured on
        them are small but real -- 0x40000 on Debian 12 and 0x180000 on Ubuntu
        22.04 arm64, far below `BIT(VA_BITS_MIN - 3)`. A lower bound would
        reject those too. See `kaslr_alignment` below, whose 64 KiB granularity
        rests on the same two measurements.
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

#: The candidates the *kallsyms scanner* may be offered, whole and narrowed by
#: release alike -- the 48-bit ones, deliberately, and the omission is the
#: interesting part. The scanner tries the bases it is given in order and
#: accepts the first whose resolved addresses are "mostly in kernel space" -- a
#: test that passes for a 39-bit base on a 48-bit dump, because both lie above
#: the kernel VA floor. Offering a width the release cannot rule out would hand
#: that loop a decision it has no evidence to make. `resolve_kimage` sees the
#: full table because it has a test that *does* separate the widths: the
#: per-candidate KASLR ceiling. Recovering a 39-bit `relative_base` needs a
#: discriminator the scanner does not yet have.
#:
#: Named once here rather than re-filtered at each of the two scanner-facing
#: entry points, so the narrowing cannot come to mean two different things.
_SCANNER_KIMAGE_CANDIDATES = tuple(
    candidate for candidate in _KIMAGE_CANDIDATES if candidate.va_bits_min == _VA_BITS_MIN_48
)


#: The widths whose layout this file models: 48, the whole measured corpus, and
#: 39, the Android GKI configuration. Both are `VA_BITS == VA_BITS_MIN` builds,
#: which is what makes `PAGE_OFFSET` and `PAGE_END` derivable from one number.
_AARCH64_MODELLED_VA_BITS = (_VA_BITS_MIN_48, _VA_BITS_MIN_39)

#: Translation levels per width, on a 4 KiB granule: 48 == 12 + 4*9 and
#: 39 == 12 + 3*9, so every level's index is a full nine bits in both. The
#: granule is a precondition rather than a second key -- see
#: `AArch64Arch.paging_format`. Three levels at 39 is measured, not inferred:
#: the Pixel 7 kernel config carries `CONFIG_ARM64_VA_BITS=39` beside
#: `CONFIG_PGTABLE_LEVELS=3`, `CONFIG_ARM64_PAGE_SHIFT=12` and
#: `CONFIG_ARM64_4K_PAGES=y`.
_AARCH64_LEVELS_BY_VA_BITS = {_VA_BITS_MIN_48: 4, _VA_BITS_MIN_39: 3}

#: Linear-map window per width, `[PAGE_OFFSET, PAGE_END)` stated inclusively.
#: Derived rather than written out, so the two entries cannot disagree about
#: the formula: 48 gives (0xffff000000000000, 0xffff7fffffffffff) and 39 gives
#: (0xffffff8000000000, 0xffffffbfffffffff).
_AARCH64_LINEAR_MAP_BY_VA_BITS = {
    width: (_page_offset(width), _page_end(width) - 1) for width in _AARCH64_MODELLED_VA_BITS
}

#: `PAGE_OFFSET` per width: 0xffff000000000000 at 48, 0xffffff8000000000 at 39.
#:
#: Unlike x86_64 this table is *not* narrower than the window table beside it,
#: and the reason is a property of the architecture rather than an oversight.
#: x86_64 withholds its LA57 base because `CONFIG_RANDOMIZE_MEMORY` moves
#: `page_offset_base` away from its link-time value on every dump that can
#: reach that branch. arm64 randomises `memstart_addr` -- the *physical* start,
#: which `VirtualTranslator.phys_offset` carries separately -- and never
#: `PAGE_OFFSET`, which stays the compile-time `-(1 << VA_BITS)`. The same
#: argument that licenses the 48 entry therefore licenses the 39 one, and both
#: are the kernel's own formula rather than a fitted constant.
#:
#: **What must not be added here is 52.** `ARM64_VA_BITS_52` falls back to 48 at
#: runtime when the hardware lacks LVA, so a kernel can publish 52 and run a
#: 48-bit layout; `-(1 << 52)` would then be a base that is wrong on exactly the
#: dumps that reach it, and `translate` cannot tell a wrong base from a right
#: one. The same disqualification applies to every width in neither table --
#: 36, 42 and 47 are all 16 KiB- or 64 KiB-granule configurations whose index
#: width this file does not model. A missing key answers None, the LINEAR regime
#: declines, and `capability_gaps` says so out loud; a guessed base says nothing
#: and is believed.
_AARCH64_LINEAR_BASE_BY_VA_BITS = {
    width: _page_offset(width) for width in _AARCH64_MODELLED_VA_BITS
}


def _modelled_width(va_bits: int | None) -> int:
    """The width to answer for, treating silence as the measured default.

    None is not another width -- it is silence, and silence takes the default.
    Three layout tables are keyed on the result, and routing them all through
    one function is what stops a new architecture copied from this file
    inheriting three chances to read the same `None` differently.
    """
    return _AARCH64_DEFAULT_VA_BITS if va_bits is None else va_bits


def _aarch64_4k_paging_format(levels: int) -> PagingFormat:
    """The AArch64 4 KiB-granule descriptor layout at *levels* levels.

    Output address bits [47:12]. AArch64 descriptors carry attributes above
    bit 47 and below bit 12; neither is part of the address.

    Privileged execute-never is spelled differently by level: PXN (bit 53) in
    a page or block descriptor, PXNTable (bit 59) in a table descriptor, where
    it overrides every entry beneath it.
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

        The same shape `kallsyms_scan_regions` below already had, arrived at for
        the same measured reason and now sharing its constant. `_SOC_DRAM_WINDOWS`
        carries why those three windows may order this sweep but no longer bound
        it. The catch-all last means *this* architecture states a complete answer
        on its own, so even a consumer that read the property raw could not be
        short-changed here; `scanners.base.ordered_scan_regions` trims the
        overlap away, so the completeness costs no rescanned bytes.

        The guarantee is this class's, not the ABC's. `arm32`, `mips` and
        `x86_32` all define `kallsyms_scan_regions` as `return
        self.btf_scan_regions` -- narrow windows with no catch-all. That used to
        leave the same coverage defect open on their kallsyms leg; it no longer
        does, because `kallsyms_scanner` now routes those windows through
        `ordered_scan_regions` too, which supplies the catch-all no
        `ArchDefinition` can state without consulting a dump. A port therefore
        owes this property an *ordering*, and never completeness.
        """
        return (*_SOC_DRAM_WINDOWS, _ALL_MAPPED_PHYSICAL_MEMORY)

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """All mapped physical memory, bounded by the dump's own ranges.

        This used to reuse `btf_scan_regions`, three 256 MB windows anchored at
        the DRAM bases various SoCs use. That is adequate for BTF, which is
        found via those anchors, but it is wrong as a last-resort fallback for
        kallsyms: measured on `ubuntu-24.04-arm64`, whose DRAM is
        [0x40000000, 0xbc560000), the live kernel image sits at physical
        ~0xb10ede38, so the three windows covered 512 MB of a 1989 MB range and
        missed the top 1.5 GB where the table actually was. The search then fell
        through to inventing a base.

        `ordered_scan_regions` intersects each region with the dump's own
        readable ranges, so declaring one very wide region means "search
        everything that is actually mapped" and costs nothing on a small dump.
        This is only reached when the hint-guided Phase 1 has already failed.

        Deliberately *without* the DRAM ordering hint `btf_scan_regions` keeps.
        This tier runs only after a hint-guided phase has already failed, so the
        conventional bases have had their turn; re-privileging them here would
        cost a second pass over 512 MB to look where looking has just not
        worked.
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
        """A load base does not determine ``kimage_voffset`` on AArch64.

        There is no fixed link address to subtract from. The image's virtual
        base is ``KIMAGE_VADDR`` plus a KASLR offset drawn at boot, so the
        delta depends on a randomised quantity a physical base says nothing
        about -- unlike x86_64, where ``__START_KERNEL_map`` is a compile-time
        constant and KASLR moves only the physical side. The delta therefore
        has to be *stated*, by the vmcoreinfo reader above or by the kimage
        search in this module, and this declines rather than manufacture one.
        """
        return None

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Four levels at VA_BITS=48, three at 39, on a 4 KiB granule only.

        **The granule is a precondition, not a second table key, and that is
        deliberate.** `39 == 12 + 3*9` holds only at 4 KiB: a 16 KiB-granule
        kernel at VA_BITS=47 is also three levels but indexes eleven bits at a
        time, and a 64 KiB one at VA_BITS=42 is two levels of thirteen. Keying
        this table on `(va_bits, page_size)` would advertise a dimension no
        entry actually varies along, since neither of those configurations has
        ever been measured here. So the 4 KiB test above stands, every other
        granule declines, and **the granule dimension is stated here as
        unmodelled** -- the way `X86_64Arch.paging_format` states its own limit.

        Keeping it out of the key also keeps the three width-keyed tables in
        this file consistent with each other: `PAGE_OFFSET = -(1 << VA_BITS)`
        and `PAGE_END = -(1 << (VA_BITS_MIN - 1))` are granule-independent by
        construction, so the linear-map tables have no page size to be keyed on
        and only the level count ever did.

        A descriptor is a table pointer when bit 1 is *set*, so a clear bit at an
        intermediate level is a block mapping -- the opposite convention to
        x86_64's ``PS`` bit, which is why the walker takes the sense as data.
        Bit 1 is also required at level 3, where ``0b01`` is reserved rather than
        a page.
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
        """`KIMAGE_VADDR` and one reach above it, for a width this file models.

        The inherited default derives both bounds from
        `kernel_text_vaddr_range`, and that range is deliberately drawn wide
        enough to include the linear map (`PAGE_OFFSET =
        0xFFFF_0000_0000_0000`) so that pointer-following accepts heap
        pointers. Inheriting it would swallow the whole 128 TiB vmalloc region,
        and it once let a slab-allocated `mm_struct` be emitted as `init_mm`. A
        real bound is needed at the top for the mirror-image reason:
        `KIMAGE_VADDR == MODULES_END == VMALLOC_START`, so the kernel image sits
        *inside* what vmcoreinfo calls vmalloc and no published constant
        separates the two.

        **The floor is `KIMAGE_VADDR`, not `MODULES_VADDR`**, which is where the
        window used to start, and the difference between them is
        `MODULES_VSIZE`. Not one consumer of `is_kernel_image_va` wants a module
        address to count as image, and one of them --
        `recovery.module_list`'s image-window test -- uses the exclusion of
        module space as its only discriminator: every `module.list` entry lives
        in a module's own vmalloc allocation, and the single ring member inside
        the image window is the global list head in `.data`. Keeping the floor
        at `MODULES_VADDR` while raising the top far enough to clear a post-6.6
        image would make the window 2 GiB wide and 94 % module space, destroying
        that discriminator. `core.translate` documents the same failure from the
        other end: a window whose floor sits below `KIMAGE_VADDR` admits real
        module addresses, which then read as IMAGE and take the image delta to a
        confidently wrong physical address. Raising the floor closes that gap
        instead of widening it.

        The base is read out of `_KIMAGE_CANDIDATES` rather than written as a
        literal, so this file states the four `(VA_BITS_MIN, MODULES_VSIZE)`
        bases exactly once. *va_bits* picks the width; *kernel_version* picks
        the module-space generation, through the same `_candidates_for_release`
        gate `resolve_kimage` uses. A width this file does not model leaves no
        candidates and answers None -- the same decline `linear_map_va_range`
        gives at the same widths, and what makes `capability_gaps` report
        `Capability.KERNEL_IMAGE_WINDOW` there.

        **Silence and ambiguity take the lowest base, never the union.** A
        release that is absent, unparseable, or inside
        `_MODULES_VSIZE_GROWTH_WINDOW` admits both generations at the chosen
        width, and the two windows are disjoint -- 0x78000000 apart -- so no
        single pair of bounds can express both. Lowest, not narrowest: both
        candidates carry `_AARCH64_IMAGE_REACH` and are therefore exactly as
        wide as each other, and what the argument below rests on is that either
        one is narrower than the union that spans them. Three reasons to answer
        with the lowest rather than to decline. It is necessarily a subset of
        what the old 256 MiB window admitted, so it cannot newly accept an
        address today's code rejects. It matches the smallest-wins tie-break
        this file already applies in `_smallest_plausible_reading`. And
        declining would turn every caller that cannot supply a release into a
        refusal, which is a regression rather than a fail-closed improvement,
        because a single candidate window is already the fail-closed answer
        here. `ArchDefinition.capability_gaps` records what that costs: on a
        post-6.6 image the release-free window sits wholly inside module space,
        so it refuses a real image address and accepts a module one.

        *image_base* short-circuits all of that with a measurement. On arm64
        `KIMAGE_VADDR == MODULES_END`, so the upper bound of vmcoreinfo's
        published `modules_range` *is* this base, and a dump that states it
        needs no release to be guessed at.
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
        """`PAGE_OFFSET` to `PAGE_END` inclusive, for a width this file models.

        Two entries. VA_BITS=48 is the whole measured corpus -- all four ARM64
        dumps publish `NUMBER(VA_BITS)=48` -- and gives
        (0xffff000000000000, 0xffff7fffffffffff). VA_BITS=39 is the Android GKI
        configuration and gives (0xffffff8000000000, 0xffffffbfffffffff); the
        two windows are disjoint, 511.5 TiB apart, so nothing is gained by
        unioning them and a great deal is lost.

        Any other width declines. `-(1 << va_bits)` would *compute* a plausible
        window for 52, and computing it would be a mistake: `ARM64_VA_BITS_52`
        falls back to 48 at runtime when the hardware lacks LVA, so the
        published width and the live layout can disagree.
        """
        return _AARCH64_LINEAR_MAP_BY_VA_BITS.get(_modelled_width(va_bits))

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """`PAGE_OFFSET = -(1 << VA_BITS)`, for a width this file models.

        Unlike x86_64 this is not randomised -- arm64 randomises `memstart_addr`,
        the physical start, which `VirtualTranslator.phys_offset` carries
        separately -- but it does move with `VA_BITS`, so a dump that states a
        different width must be answered from that width. *va_bits* is how:
        0xffff000000000000 at 48, 0xffffff8000000000 at 39, and None for
        anything else, which makes the LINEAR regime decline rather than
        subtract a base drawn from the wrong layout.

        Both modelled widths answer here, so unlike x86_64 this architecture has
        no width with a window but no base. `_AARCH64_LINEAR_BASE_BY_VA_BITS`
        carries the argument for why that symmetry is correct here and for the
        one width -- 52 -- that must never be added to it.
        """
        return _AARCH64_LINEAR_BASE_BY_VA_BITS.get(_modelled_width(va_bits))

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """`[MODULES_VADDR, VMALLOC_END)` for a width this file models.

        **Module space lies below the kernel-image floor here**, which is why
        a module address must never be judged by `kernel_image_va_range`:
        `MODULES_VADDR == KIMAGE_VADDR - MODULES_VSIZE`, and every
        `_KIMAGE_CANDIDATES` entry at one width yields the same
        `_PAGE_END(VA_BITS_MIN)` for it -- the module-space growth moved
        `KIMAGE_VADDR`, not `MODULES_VADDR` -- so *kernel_version* changes
        nothing and is accepted only for the shared signature.

        The ceiling is `VMALLOC_END`, not `MODULES_END`. arm64 has never kept
        modules inside `[MODULES_VADDR, MODULES_END)`: with
        `CONFIG_RANDOMIZE_MODULE_REGION_FULL` (pre-6.5) or the PLT fallback of
        the 6.5 rework a module may sit up to 2 GiB from the *slid* image, so
        above `KIMAGE_VADDR` -- debian-12's lowest `struct module` is
        385.5 MiB above its own base. Everything from `MODULES_VADDR` up is
        vmalloc-backed, so `VMALLOC_END` is the honest ceiling. It is derived
        from `VMEMMAP_START`, whose formula moved across 5.4, 5.11 and 6.x and
        is modelled nowhere in this file, so the derived ceiling is the top of
        the address space: only the floor is asserted. A caller holding
        vmcoreinfo's `VMALLOC_END` should prefer it.

        The floor is in the running frame, and it is *not* displaced by the
        image slide -- every module allocator clamps to `MODULES_VADDR`
        (`max(..., MODULES_VADDR)` in the pre-6.5 `kaslr_init`), which is why
        a de-shifted module address must be re-shifted before this is asked.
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

    #: Link bases the *kallsyms scanner* may infer a `relative_base` at:
    #: 0xFFFF_8000_0800_0000 (VA_BITS=48, pre-6.6) and 0xFFFF_8000_8000_0000
    #: (VA_BITS=48, post-6.6), derived from `_SCANNER_KIMAGE_CANDIDATES` so
    #: there is one statement of what the bases are and one statement of why
    #: they stop at 48.
    _KIMAGE_VADDR_CANDIDATES = tuple(
        candidate.kimage_vaddr for candidate in _SCANNER_KIMAGE_CANDIDATES
    )
    _TEXT_OFFSET = 0x10000  # Offset from _text to _stext

    #: Releases bracketing the `MODULES_VSIZE` growth from SZ_128M to SZ_2G.
    #: `KIMAGE_VADDR == MODULES_END`, so that change is what moves the link
    #: base by the 0x78000000 separating the two candidates. The corpus dates
    #: it only to the 6.5-6.6 era -- kernel 6.1 links at the low base, 6.8 at
    #: the high one -- so the window is deliberately wider than the true
    #: boundary. Inside it the release carries no information and the caller
    #: must fail closed rather than pick.
    _MODULES_VSIZE_GROWTH_WINDOW = ((6, 2), (6, 7))

    @property
    def kimage_vaddr_candidates(self) -> tuple[int, ...]:
        return self._KIMAGE_VADDR_CANDIDATES

    def select_kimage_vaddr_candidates(self, kernel_version: str) -> tuple[int, ...]:
        """Pick the link base the kernel release implies, or nothing.

        The two candidates are 0x78000000 apart and both are valid kernel
        virtual addresses, so no test over the address bits alone can separate
        them; before this gate the declaration order decided, and every
        post-6.6 kernel read as a pre-6.6 one displaced by exactly that gap.
        The release is the only signal available from the dump that correlates
        with the layout, and outside the ambiguous window it is decisive.

        Answers 48-bit bases only, for the reason given on
        `_SCANNER_KIMAGE_CANDIDATES`.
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

        `MODULES_VSIZE` is a kernel-wide constant, so a release pins the
        module-space size at *every* `VA_BITS_MIN`, not just 48. Narrowing by
        width here would be the fabrication defect in a new costume: an Android
        GKI kernel would find only 48-bit bases, and the reading it needs would
        be gone.

        Falls back to the whole table when the release is absent or ambiguous,
        rather than returning nothing. This is the opposite of what the kallsyms
        scanner does with the same gate, and deliberately: the scanner has no
        test that separates two bases 0x78000000 apart, so an empty answer is
        the only safe one there. Here the per-candidate KASLR ceiling and the
        smallest-shift rule still apply, so falling back costs only the
        intra-width ambiguity the release exists to settle -- and that is
        exactly the behaviour every caller had before this parameter existed.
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

        The image window is 128 MiB of link frame, and arm64 KASLR moves the
        image up to ``3 << (VA_BITS_MIN - 3)`` above it -- measured on
        sonic-master 6.1 at a slide of 0x20aa5ae00000, 32.7 TiB. Every
        candidate at one width carries the same ceiling, because the ceiling is
        a function of the width alone; a width this file does not model has no
        candidate and answers None, like `kernel_image_va_range` does.
        """
        width = _modelled_width(va_bits)
        ceilings = {c.kaslr_ceiling for c in _KIMAGE_CANDIDATES if c.va_bits_min == width}
        return ceilings.pop() if len(ceilings) == 1 else None

    @property
    def kaslr_alignment(self) -> int:
        """ARM64 randomizes the kernel VA at SEGMENT_ALIGN granularity, 64 KiB.

        Not the base class's 2 MiB. ``SEGMENT_ALIGN`` is ``SZ_64K`` on arm64 for
        4 KiB and 16 KiB page kernels (arch/arm64/include/asm/memory.h), and the
        real offsets measured in the corpus -- 0x40000 on Debian 12 arm64 and
        0x180000 on Ubuntu 22.04 arm64, non-zero because the arm64 guests boot
        through EDK2 UEFI pflash and therefore do have an RNG -- are 64 KiB- but
        not 2 MiB-aligned. A 2 MiB test rejects the true shift, and because a
        rejected shift falls through to zero, the profile is then emitted at its
        runtime addresses with no indication anything went wrong.
        """
        return 0x1_0000

    def resolve_kaslr(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> tuple[int, int] | None:
        """Compute the KASLR shift and link base for ARM64.

        ``_text`` sits at exactly ``KIMAGE_VADDR + kaslr_offset``, but
        ``KIMAGE_VADDR`` moved between kernel releases, so the link base has to
        be inferred alongside the offset. Both candidates can yield an
        arithmetically valid shift for the same address -- they are 0x78000000
        apart -- which makes the candidate *order* decide the answer. Accepting
        the first plausible one read a post-6.6 kernel with no KASLR as a
        pre-6.6 kernel displaced by 0x78000000, and shifted every symbol in the
        profile down by that amount.

        Resolved by preferring the smallest non-negative shift: the true offset
        is the least displacement consistent with a known link base. Measured
        ARM64 offsets are three orders of magnitude below the candidate gap, so
        the smaller reading is also by far the likelier one.

        Returns None when neither `_text` nor `_stext` is available and when no
        candidate yields an aligned non-negative shift, so that "the shift is
        zero" and "there is no readable shift" stay distinguishable.

        A thin wrapper over `resolve_kimage`, which is where the work happens
        and which additionally reports the width the winning base implies. The
        tuple is kept because every existing caller consumes it.
        """
        reading = self.resolve_kimage(symbols, kernel_version=kernel_version)
        if reading is None:
            return None
        return (reading.kaslr_shift, reading.kimage_vaddr)

    def resolve_kimage(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> KimageReading | None:
        """Read `_text` as one of the known link bases plus a KASLR offset.

        Also reports the `VA_BITS_MIN` the winning base implies, which is a
        real inference and not a restatement: 0xffff800080000000 and
        0xffffffc080000000 are the *same* release's base at two different
        widths, so choosing between them is choosing the width.

        *kernel_version*, when supplied, restricts the candidates to the
        module-space generation that release shipped. That is the only signal
        that separates the two bases within one width, which are 0x78000000
        apart -- inside every KASLR range, so no test on the address bits can
        tell them apart. Omitting it leaves that ambiguity resolved by the
        smallest-shift rule, which is what every caller did before.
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

        The header is the first path: a candidate carrying the ``ARM\\x64``
        magic is accepted when runtime *end* is unknown or its ``image_size``
        equals ``end - candidate``, and declined when the size contradicts
        *end* -- present but disagreeing evidence is never overridden.

        Where the header cannot confirm (magic absent or unreadable, or the
        size unreadable) the layout fact answers instead. arm64's linker
        script places ``.head.text`` at ``_text`` and starts ``.text``
        (``_stext``) at the next ``SEGMENT_ALIGN`` (64 KiB) boundary, the
        offset `resolve_kimage` already applies; so the candidate is accepted
        iff *stext* is ``_TEXT_OFFSET``-aligned. Measured need: on Debian
        arm64 the live first image page no longer holds the header (only a
        stale copy elsewhere does). Roadmap R243.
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
        """(kaslr_shift, kimage_vaddr) for the least plausible reading, or None.

        Returning the base alongside the shift makes the link-base decision an
        inspectable output instead of an implicit consequence of candidate
        ordering.
        """
        reading = self._smallest_plausible_reading(text)
        if reading is None:
            return None
        return (reading.kaslr_shift, reading.kimage_vaddr)

    @property
    def inapplicable_required_symbols(self) -> frozenset[str]:
        """`VOL3_REQUIRED_SYMBOLS` names measured to be x86_64-only globals: the
        four memory-layout randomisation bases (`idt_table` is x86-specific
        too -- ARM64 has no IDT, it uses the exception vector table) and the
        two spellings of the x86 top-level page table. ARM64 answers the DTB
        question with `swapper_pg_dir` instead, which is a separate
        `VOL3_REQUIRED_SYMBOLS` entry deliberately kept outside every
        `SYMBOL_ALTERNATIVE_GROUPS` answer (see the comment on that tuple in
        `core/constants.py`) -- excusing the x86 DTB pair here must not, and
        does not, excuse `swapper_pg_dir`.

        Measured on the three ARM64 corpus dumps that have complete kallsyms
        (fedora-40-aarch64, ubuntu-22.04-arm64, ubuntu-24.04-arm64): the
        arch-blind predicate reports exactly these six names and nothing
        else, so this set is not a guess. The fourth ARM64 dump,
        debian-12-arm64, is the `CONFIG_KALLSYMS_ALL=n` case and reports 35
        -- these six plus 29 it genuinely lacks -- which is why it is not
        evidence about this set either way.

        ARM64 declares no `required_symbol_aliases` either -- it inherits the
        base default rather than restating it -- so `swapper_pg_dir` here is
        both required and unaliasable: neither excused by this set nor
        supplied by another symbol's value, it has to be recovered as itself.
        That is not an oversight to be "fixed" by copying x86_64's alias over,
        which is the natural-looking move and would be wrong in the one
        direction nothing downstream can detect. ARM64 has no ``#define
        swapper_pg_dir ...``: the symbol is genuinely, separately linked, all
        four ARM64 corpus profiles carry it, and the ARM64 Vol3 fork reads it
        directly for TTBR1 (`volatility3-arm64/.../automagic/linux.py:331`).
        Aliasing it would publish one address under a name that already has a
        different one -- a silent wrong answer rather than a visible gap.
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
        """Canonicalize an ARM64 kernel pointer by reapplying the kernel sign extension.

        ARM64 with VA_BITS=48 keeps bits 48..63 set to 1 for kernel
        addresses (the canonical form is 0xFFFF_xxxx_xxxx_xxxx).

        CONFIG_KASAN_SW_TAGS (since Linux 5.0) and MTE (since Linux 5.10)
        encode an 8-bit allocation tag in bits 56..63, OVERWRITING the
        upper canonical bits. The hardware ignores bits 56..63 when
        computing the dereference target (TBI — Top Byte Ignore), so a
        tagged pointer like 0x3FFF_8000_0123_4568 dereferences the same
        memory as 0xFFFF_8000_0123_4568.

        Pakunoda canonicalizes by stripping the tag (bits 56..63) and
        re-asserting the kernel canonical sign-extension. Without this,
        kernel VA range checks reject ~94% of valid pointers on
        KASAN_SW_TAGS / MTE kernels.

        See: Documentation/arch/arm64/tagged-pointers.rst
        See: Documentation/arch/arm64/memory-tagging-extension.rst
        See: kernel commit 2cb34276427a (KASAN_SW_TAGS for arm64)
        """
        return (value & 0x00FF_FFFF_FFFF_FFFF) | 0xFF00_0000_0000_0000
