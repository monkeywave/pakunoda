"""ARM64 (AArch64) architecture definition."""

from __future__ import annotations

from collections.abc import Mapping

from pakunoda.arch.base import (
    ArchDefinition,
    Endianness,
    ScanRegion,
)
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version

#: The one granule and address width this codebase has measured. Both are stated
#: rather than assumed wherever vmcoreinfo publishes them, and any other value
#: declines the walk instead of approximating it.
_AARCH64_4K_GRANULE = 4096
_AARCH64_VA_BITS = 48


def _states_another_width(va_bits: int | None) -> bool:
    """True when the caller published a width this file does not model.

    None is not another width -- it is silence, and silence takes the measured
    default. Three layout answers below turn on exactly this question, and each
    of them declines rather than approximating; keeping the rule in one place
    is what stops a new architecture copied from this file inheriting three
    chances to get it subtly different.
    """
    return va_bits is not None and va_bits != _AARCH64_VA_BITS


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
        """All mapped physical memory, bounded by the dump's own ranges.

        This used to reuse `btf_scan_regions`, three 256 MB windows anchored at
        the DRAM bases various SoCs use. That is adequate for BTF, which is
        found via those anchors, but it is wrong as a last-resort fallback for
        kallsyms: measured on `ubuntu-24.04-arm64`, whose DRAM is
        [0x40000000, 0xbc560000), the live kernel image sits at physical
        ~0xb10ede38, so the three windows covered 512 MB of a 1989 MB range and
        missed the top 1.5 GB where the table actually was. The search then fell
        through to inventing a base.

        The scan loop intersects each region with
        `dump.format.physical_ranges()`, so declaring one very wide region means
        "search everything that is actually mapped" and costs nothing on a small
        dump. This is only reached when the hint-guided Phase 1 has already
        failed.
        """
        return (
            ScanRegion(
                start=0x0,
                end=1 << 40,
                alignment=4,
                description="all mapped physical memory",
            ),
        )

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # VA_BITS=48 layout
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    def va_bits_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """AArch64 states the width outright as ``NUMBER(VA_BITS)``."""
        return numbers.get("VA_BITS")

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Four-level, 4 KiB granule, VA_BITS=48 -- and nothing else.

        `VA_BITS=48` with a 4 KiB granule is the whole corpus, and it is the one
        configuration where 48 == 12 + 4*9 makes every level's index a full nine
        bits. A 39-bit VA uses three levels and a 16 KiB or 64 KiB granule
        changes both the index width and the descriptor layout; none of those has
        ever been measured here, so they are declined rather than approximated.

        A descriptor is a table pointer when bit 1 is *set*, so a clear bit at an
        intermediate level is a block mapping -- the opposite convention to
        x86_64's ``PS`` bit, which is why the walker takes the sense as data.
        Bit 1 is also required at level 3, where ``0b01`` is reserved rather than
        a page.
        """
        if page_size is not None and page_size != _AARCH64_4K_GRANULE:
            return None
        if _states_another_width(va_bits):
            return None
        return PagingFormat(
            levels=4,
            page_shift=12,
            index_bits=9,
            descriptor_size=8,
            # Output address bits [47:12]. AArch64 descriptors carry attributes
            # above bit 47 and below bit 12; neither is part of the address.
            pa_mask=0x0000_FFFF_FFFF_F000,
            leaf_flag_mask=0b10,
            leaf_when_set=False,
            leaf_required_bits=0b10,
        )

    @property
    def kernel_image_va_floor(self) -> int:
        """Floor of module and kernel-image space for VA_BITS=48.

        The inherited default would be `kernel_text_vaddr_range[0]`, but that
        range is deliberately drawn wide enough to include the linear map
        (PAGE_OFFSET = 0xFFFF_0000_0000_0000) so that pointer-following accepts
        heap pointers. A *statically linked* symbol cannot be there: it lives at
        or above MODULES_VADDR = _PAGE_END(48) = 0xFFFF_8000_0000_0000. Using the
        wide floor let a slab-allocated `mm_struct` be emitted as `init_mm`.
        """
        return 0xFFFF_8000_0000_0000

    @property
    def kernel_image_va_span(self) -> int:
        """256 MB above the kernel-image floor.

        The inherited default is the width of `kernel_text_vaddr_range`, which
        on AArch64 is drawn to span every kernel mapping and would swallow the
        whole 128 TB vmalloc region. A real bound is needed because
        `KIMAGE_VADDR == MODULES_END == VMALLOC_START`: the image sits *inside*
        what vmcoreinfo calls vmalloc, so no published constant separates them.

        The value is bracketed by measurement rather than chosen for roundness.
        On `debian-12_6.1.0-28-arm64`, `_end` is `0xffff8000_09aa0000`, which is
        **155 MB** above this floor, while the lowest real `struct module`
        allocation on the same kernel sits at `0xffff8000_201800c8` -- **538 MB**
        above it. 256 MB clears the image with a 100 MB margin and still leaves
        the module region unmistakably outside.

        It is a stopgap, and being wrong in either direction is a real risk: too
        low and image addresses stop translating, too high and a vmalloc address
        gets the image delta and a confidently wrong answer. `_end` would settle
        it exactly but is a data symbol, absent under `CONFIG_KALLSYMS_ALL=n`.

        **Still a stopgap after the page-table walker landed.** An earlier draft
        of this docstring said the walker "removes the need for the guess
        entirely"; that is not what happened. `core.pagetable` made the vmalloc
        regime *answerable*, which lowers the cost of drawing this line in the
        wrong place -- a misclassified vmalloc address is now walked rather than
        mistranslated -- but `translate` still consults `regime()` first, and
        `regime()` still needs this span to tell image from vmalloc. Retiring it
        means walking every kernel VA and treating the arithmetic as a fast path
        only, which is a design change nothing has needed yet.
        """
        return 256 * 1024 * 1024

    def linear_map_va_range(
        self, *, va_bits: int | None = None
    ) -> tuple[int, int] | None:
        """VA_BITS=48 linear map: `PAGE_OFFSET` to `_PAGE_END(48)` inclusive.

        Any other published width declines, by the same rule `paging_format`
        already applies: `VA_BITS=48` is the whole corpus -- all four ARM64
        dumps publish `NUMBER(VA_BITS)=48` -- and no other layout has been
        measured here. Note that `-(1 << va_bits)` would *compute* a plausible
        window for 52, and computing it would be a mistake: `ARM64_VA_BITS_52`
        falls back to 48 at runtime when the hardware lacks LVA, so the
        published width and the live layout can disagree.
        """
        if _states_another_width(va_bits):
            return None
        return (0xFFFF_0000_0000_0000, 0xFFFF_7FFF_FFFF_FFFF)

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """`PAGE_OFFSET = -(1 << VA_BITS)` for VA_BITS=48.

        Unlike x86_64 this is not randomised, but it does move with `VA_BITS`,
        so a dump whose vmcoreinfo publishes a different width must override it.
        *va_bits* is that override: a width other than 48 answers None, which
        makes the LINEAR regime decline rather than subtract a base drawn from
        the wrong layout.
        """
        if _states_another_width(va_bits):
            return None
        return 0xFFFF_0000_0000_0000

    # Known KIMAGE_VADDR values (link-time _text address, no KASLR)
    _KIMAGE_VADDR_CANDIDATES = (
        0xFFFF_8000_0800_0000,  # VA_BITS=48, pre-6.6 kernels
        0xFFFF_8000_8000_0000,  # VA_BITS=48, post-6.6 kernels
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

    def select_kimage_vaddr_candidates(
        self, kernel_version: str
    ) -> tuple[int, ...]:
        """Pick the link base the kernel release implies, or nothing.

        The two candidates are 0x78000000 apart and both are valid kernel
        virtual addresses, so no test over the address bits alone can separate
        them; before this gate the declaration order decided, and every
        post-6.6 kernel read as a pre-6.6 one displaced by exactly that gap.
        The release is the only signal available from the dump that correlates
        with the layout, and outside the ambiguous window it is decisive.
        """
        pre_6_6, post_6_6 = self._KIMAGE_VADDR_CANDIDATES
        version = parse_kernel_version(kernel_version)
        if version == VERSION_UNAVAILABLE:
            return ()
        oldest_ambiguous, newest_ambiguous = self._MODULES_VSIZE_GROWTH_WINDOW
        if version < oldest_ambiguous:
            return (pre_6_6,)
        if version > newest_ambiguous:
            return (post_6_6,)
        return ()

    @property
    def default_stext(self) -> int:
        """Default _stext for VA_BITS=48, post-6.6 kernel (most common)."""
        return 0xFFFF_8000_8001_0000

    @property
    def kaslr_alignment(self) -> int:
        """ARM64 randomizes the kernel VA at SEGMENT_ALIGN granularity, 64 KiB.

        Not the base class's 2 MiB. ``SEGMENT_ALIGN`` is ``SZ_64K`` on arm64 for
        4 KiB and 16 KiB page kernels (arch/arm64/include/asm/memory.h), and the
        real offsets measured in the corpus -- 0x40000 on Debian 12 arm64 and
        0x180000 on Ubuntu 22.04 arm64 -- are 64 KiB- but not 2 MiB-aligned. A
        2 MiB test rejects the true shift, and because a rejected shift falls
        through to zero, the profile is then emitted at its runtime addresses
        with no indication anything went wrong.
        """
        return 0x1_0000

    def resolve_kaslr(self, symbols: Mapping[str, int]) -> tuple[int, int] | None:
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
        """
        text = symbols.get("_text")
        if text is None:
            # Under CONFIG_KALLSYMS_ALL=n, `_text` is a data symbol and absent
            # from the table, but `_stext` is the first text symbol and present.
            stext = symbols.get("_stext")
            if stext is None:
                return None
            text = stext - self._TEXT_OFFSET
        return self._smallest_plausible_shift(text)

    def _smallest_plausible_shift(self, text: int) -> tuple[int, int] | None:
        """(kaslr_shift, kimage_vaddr) for the least plausible reading, or None.

        Returning the base alongside the shift makes the link-base decision an
        inspectable output instead of an implicit consequence of candidate
        ordering, and the None distinguishes "below every candidate" and "not
        64 KiB-aligned" from a genuine zero shift.
        """
        alignment = self.kaslr_alignment
        readings = [
            (text - kimage_vaddr, kimage_vaddr)
            for kimage_vaddr in self._KIMAGE_VADDR_CANDIDATES
            if text >= kimage_vaddr and (text - kimage_vaddr) % alignment == 0
        ]
        return min(readings) if readings else None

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
