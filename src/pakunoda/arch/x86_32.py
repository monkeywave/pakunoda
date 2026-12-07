"""x86 (i386/i686) 32-bit architecture definition."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import (
    GENERIC_INIT_MM_BOUNDARY_ALIASES,
    ArchDefinition,
    Capability,
    Endianness,
    KimageReading,
    ScanRegion,
)
from pakunoda.core.pagetable import PagingFormat
from pakunoda.core.version_utils import parse_kernel_version

if TYPE_CHECKING:
    from collections.abc import Mapping

#: The only granule a non-PAE i386 kernel has for its final level. 4 MiB
#: mappings exist, but they are large *pages* -- the walk stops one level early
#: rather than changing granule -- exactly as 2 MiB and 1 GiB are on x86_64.
_X86_32_PAGE_SIZE = 4096

#: See `X86_32Arch.init_mm_boundary_aliases`.
_X86_32_INIT_MM_BOUNDARY_ALIASES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "start_code": GENERIC_INIT_MM_BOUNDARY_ALIASES["start_code"],
        "brk": (*GENERIC_INIT_MM_BOUNDARY_ALIASES["brk"], "__brk_base"),
    }
)

#: The whole virtual address, and there is only one width: ``12 + 10 + 10``.
#: Stated as a constant because it is the key `paging_format` and
#: `default_linear_map_base` accept, and a width this file does not model has
#: to decline rather than be approximated.
_X86_32_VA_BITS = 32

#: ``PAGE_OFFSET`` under the default ``CONFIG_VMSPLIT_3G``, and also the kernel
#: image's ``VA - PA`` delta: i386 has no separate text mapping, the image lives in
#: the linear map, so KASLR moves its virtual and physical base by the same amount.
_X86_32_PAGE_OFFSET = 0xC000_0000

#: ``CONFIG_PHYSICAL_START = 0x100000`` (the old 1 MiB default) plus ``PAGE_OFFSET``.
_X86_32_LEGACY_LINK_BASE = 0xC010_0000

#: ``CONFIG_PHYSICAL_START = 0x1000000`` (the current 16 MiB default) plus
#: ``PAGE_OFFSET``.
_X86_32_MODERN_LINK_BASE = 0xC100_0000

#: Both observed i386 ``_text`` link bases. ``CONFIG_PHYSICAL_START`` is a build
#: choice, not a version constant, so both stay declared: `X86_32Arch.resolve_kimage`
#: sweeps both, and only `X86_32Arch.select_kimage_vaddr_candidates` narrows.
_X86_32_KIMAGE_VADDR_CANDIDATES = (
    _X86_32_LEGACY_LINK_BASE,
    _X86_32_MODERN_LINK_BASE,
)

#: The release from which `X86_32Arch.select_kimage_vaddr_candidates` offers the
#: 16 MiB base alone. The default changed somewhere in (2.6.26, 4.19]: 2.6.26
#: links ``_text`` at 0xc0100000, 4.19 and 6.1 at 0xc1000000. Below 4.19 the
#: release says nothing, so both candidates stay offered.
_X86_32_MODERN_LINK_BASE_SINCE = (4, 19)

#: Exclusive end of the published linear-map window: the lowest ``high_memory``
#: seen across the validation corpus. ``high_memory = PAGE_OFFSET + min(RAM,
#: MAXMEM)`` is a machine constant, not an architectural one, so no exact window
#: exists; see `X86_32Arch.linear_map_va_range`.
_X86_32_LOWMEM_CEILING = 0xCFFF_0000

#: How far above a *published* image base the image is taken to reach, standing
#: in for the ``_end`` a ``CONFIG_KALLSYMS_ALL=n`` table lacks. 32 MiB is about 1.9x
#: the largest ``_end - _text`` seen (17.2 MiB, 6.1.0-50-686-pae; measurement
#: ``image_span``) and far below the distance to module space. Too small fails
#: closed (the address is walked instead); too large would
#: answer module addresses by subtraction.
_X86_32_KERNEL_IMAGE_REACH = 32 * 1024 * 1024

#: Extra reach for a window derived from the link base, covering i386 KASLR slides
#: above it: the largest slide seen is 128 MiB, so 160 MiB leaves two 16 MiB
#: ``CONFIG_PHYSICAL_ALIGN`` slots of headroom. Bounded above because the derived
#: window starts at 0xc0100000 and must end below the lowest vmalloc base seen
#: (0xd0800000, 263 MiB up); 160 + 32 = 192 MiB does. A larger slide fails closed.
_X86_32_KASLR_REACH = 160 * 1024 * 1024

#: `VOL3_REQUIRED_SYMBOLS` names no i386 kernel can link; see
#: `X86_32Arch.inapplicable_required_symbols`.
_X86_32_INAPPLICABLE_REQUIRED_SYMBOLS = frozenset(
    {
        "init_top_pgt",
        "init_level4_pgt",
        "page_offset_base",
        "vmalloc_base",
        "vmemmap_base",
    }
)


class X86_32Arch(ArchDefinition):  # noqa: N801 -- public name, imported by src/ and tests/
    """x86 (i386/i686) 32-bit architecture, default ``CONFIG_VMSPLIT_3G``.

    The kernel loads at ``CONFIG_PHYSICAL_START`` (1 MiB on old builds, 16 MiB on
    current ones), and KASLR moves its physical and virtual base together at
    ``CONFIG_PHYSICAL_ALIGN`` granularity. User space is 0x00000000-0xBFFFFFFF,
    kernel space 0xC0000000-0xFFFFFFFF. PAE is modelled only as a visible decline
    (see `paging_format`).
    """

    elf_machines = (3,)  # EM_386
    #: The IA-32 CPU families, as ``uname -m`` and RPM-style releases spell them.
    uname_machines = frozenset({"i386", "i486", "i586", "i686"})
    name_aliases = ("i386", "i686", "x86")
    kconfig_family = "x86"
    #: Debian's 32-bit flavours name the CPU family without the "i" (``2.6.26-2-686``);
    #: the families of `detection.DEBIAN_X86_32_FLAVOURS`, which a test keeps equal.
    release_flavours = ("386", "486", "586", "686")

    def __init__(self, *, pae: bool | None = None) -> None:
        """Fix this instance's ``CONFIG_X86_PAE`` reading; None means not stated.

        PAE changes the level count, stride and descriptor width while keeping the
        32-bit VA and 4 KiB granule, so neither `paging_format` parameter can carry it.
        Held as instance state so a call that omits *pae* still sees it; a *pae*
        argument, where passed, wins. None is answered as non-PAE, an assumption
        `PageTableWalker.self_test` guards.
        """
        self._pae = pae

    @property
    def pae(self) -> bool | None:
        """This instance's ``CONFIG_X86_PAE`` reading; see `__init__`."""
        return self._pae

    def __repr__(self) -> str:
        """The base repr plus ``pae`` when stated, since instances otherwise print alike."""
        base = super().__repr__()
        if self._pae is None:
            return base
        return f"{base[:-1]}, pae={self._pae})"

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
        return _X86_32_PAGE_SIZE

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """The generic labels plus ``__brk_base`` for ``brk``.

        ``arch/x86/kernel/setup.c`` stores ``init_mm.brk = _brk_end``, which equals
        ``__brk_base`` unless early boot reserved brk pages.
        """
        return _X86_32_INIT_MM_BOUNDARY_ALIASES

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Physical 1 MiB to 256 MiB, where i386 kernels load.

        The floor is 1 MiB because old builds load there, and a KASLR'd load sits
        tens of MiB higher. The ceiling need not grow: `ordered_scan_regions` reaches
        the rest of the image when the priority region fails.
        """
        return (
            ScanRegion(
                start=0x0010_0000,
                end=0x1000_0000,
                alignment=4,
                description="kernel load region (1MB-256MB)",
            ),
        )

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """The BTF region: BTF, kallsyms and the banner share one ``.rodata``."""
        return self.btf_scan_regions

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        # Default CONFIG_VMSPLIT_3G: kernel at 0xC0000000+
        return (0xC000_0000, 0xFFFF_FFFF)

    @property
    def boots_from_device_tree(self) -> bool:
        """ACPI, not FDT: x86 firmware leaves no device tree in memory."""
        return False

    @property
    def unsettled_build_flavour(self) -> str | None:
        """PAE: the i386 build split a version-proximity donor never settles.

        PAE (2/9/9) and non-PAE (10/10) ship as separate builds with different
        page-table geometry, so a wrong-flavour donor yields no Volatility paging
        layer or a silently wrong one. Only exact-release tiers establish the flavour
        (`profile_selector.FLAVOUR_CERTAIN_TIERS`); the scored tiers refuse.
        """
        return (
            "never establishes the i386 build flavour; PAE and non-PAE ship as "
            "separate builds with different page-table geometry"
        )

    def paging_format(
        self,
        *,
        va_bits: int | None = None,
        page_size: int | None = None,
        pae: bool | None = None,
    ) -> PagingFormat | None:
        """Two-level non-PAE paging, or None for PAE or an unmodelled width or granule.

        ``32 == 12 + 2 * 10``: a 1024-entry page directory (``va[31:22]``) and page
        table (``va[21:12]``) of 4-byte descriptors; a set ``PS`` bit (7) marks a 4 MiB
        directory leaf. Valid only while physical addresses fit 32 bits (no PSE-36).

        PAE must decline: its 2/9/9 split has no uniform stride (``12 + 3n = 32`` has no
        integer solution) and its descriptors are 8 bytes. *pae* overrides this
        instance's `pae`; unstated means non-PAE, which `PageTableWalker.self_test`
        guards. `capability_gaps` makes the decline visible.
        """
        stated = self._pae if pae is None else pae
        if stated:
            return None
        if page_size is not None and page_size != _X86_32_PAGE_SIZE:
            return None
        if va_bits is not None and va_bits != _X86_32_VA_BITS:
            return None
        return PagingFormat(
            levels=2,
            page_shift=12,
            index_bits=10,
            descriptor_size=4,
            # Output address bits [31:12]. A non-PAE descriptor has nothing
            # above 31, so unlike x86_64 there is no NX or software-available
            # field to mask off.
            pa_mask=0xFFFF_F000,
            leaf_flag_mask=0x80,
            leaf_when_set=True,
        )

    def capability_gaps(
        self, *, va_bits: int | None = None, pae: bool | None = None
    ) -> frozenset[Capability]:
        """The base gaps, with `Capability.PAGE_TABLE_WALK` re-derived for PAE.

        The base probe calls `paging_format` without *pae*, so it cannot see the
        argument. This reads the format once with `paging_format`'s precedence
        (argument over instance) and adds or discards the walk gap from that answer.
        """
        gaps = set(super().capability_gaps(va_bits=va_bits, pae=pae))
        if self.paging_format(va_bits=va_bits, pae=pae) is None:
            gaps.add(Capability.PAGE_TABLE_WALK)
        else:
            gaps.discard(Capability.PAGE_TABLE_WALK)
        return frozenset(gaps)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
        """``[PAGE_OFFSET, _X86_32_LOWMEM_CEILING - 1]``, the lowmem band, as runtime VAs.

        The real direct map ends at ``high_memory = PAGE_OFFSET + min(RAM, MAXMEM)``,
        which depends on installed RAM, so the window stops at the lowest ceiling known
        to be linear rather than at ``VMALLOC_START``: a wider window would translate
        vmalloc/module addresses by subtraction, a wrong physical address nothing
        downstream detects.

        Soundness: an address above the ceiling classifies as `MapRegime.VMALLOC` and
        is walked or declined (fail closed). The ceiling is not exact, so
        `linear_map_measured` stays False, which keeps the translator walking first
        whenever a walker exists.

        Returns None for *va_bits* other than 32. Kernel:
        arch/x86/include/asm/page_32_types.h; arch/x86/mm/init_32.c (high_memory).
        """
        base = self.default_linear_map_base(va_bits=va_bits)
        if base is None:
            return None
        return (base, _X86_32_LOWMEM_CEILING - 1)

    def kernel_image_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
        image_base: int | None = None,
    ) -> tuple[int, int] | None:
        """The image alone, not the whole kernel half `kernel_text_vaddr_range` spans.

        The inherited window would cover vmalloc and module space and hand a module
        address the image delta. A published *image_base* gets
        `_X86_32_KERNEL_IMAGE_REACH` alone. Otherwise the window starts at the lowest
        link base and adds `_X86_32_KASLR_REACH`, since i386 KASLR moves the image
        above its link base; that 192 MiB window overlaps lowmem (the image lives in
        the linear map) but ends below module space. *kernel_version* is unused,
        because the link base is a build choice; *va_bits* other than 32 declines.
        """
        if va_bits is not None and va_bits != _X86_32_VA_BITS:
            return None
        if image_base is not None:
            return (image_base, image_base + _X86_32_KERNEL_IMAGE_REACH - 1)
        base = min(_X86_32_KIMAGE_VADDR_CANDIDATES)
        reach = _X86_32_KERNEL_IMAGE_REACH + _X86_32_KASLR_REACH
        return (base, base + reach - 1)

    @property
    def default_kernel_base(self) -> int:
        """`default_stext`, because the text range's floor here is ``PAGE_OFFSET``.

        ``_text - PAGE_OFFSET`` is the physical load base, not the KASLR slide, so the
        inherited floor would de-shift every symbol by the wrong amount. Overridden
        here rather than in `ArchDefinition`, whose default x86_64's kallsyms base
        inference reads.
        """
        return self.default_stext

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """``PAGE_OFFSET`` (0xC0000000), which i386 does not randomise.

        ``CONFIG_RANDOMIZE_MEMORY`` is x86_64-only, so this is a compile-time constant
        a caller may trust. It is a config constant the image does not record, though:
        a ``CONFIG_VMSPLIT_2G`` or ``_1G`` kernel would be mistranslated by the
        difference. *va_bits* other than 32 declines.
        """
        if va_bits is not None and va_bits != _X86_32_VA_BITS:
            return None
        return _X86_32_PAGE_OFFSET

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """``PAGE_OFFSET`` for every load base: the image is addressed via the linear map.

        Unlike x86_64, i386 has no separate text mapping, so the delta does not vary
        with *phys_base*, which is unused. Carries `default_linear_map_base`'s
        ``CONFIG_VMSPLIT`` caveat.
        """
        return _X86_32_PAGE_OFFSET

    @property
    def fixed_image_delta(self) -> int | None:
        """``PAGE_OFFSET``: i386 fixes the image delta at build time.

        The constant `image_delta_from_phys_base` returns for every load base, with
        its ``CONFIG_VMSPLIT`` caveat; consumers verify a delta against the image
        before trusting it.
        """
        return _X86_32_PAGE_OFFSET

    @property
    def default_stext(self) -> int:
        """``_stext`` for a 16 MB ``CONFIG_PHYSICAL_START`` build, the current default.

        The legacy 1 MiB base stays reachable through `kimage_vaddr_candidates`, which
        `resolve_kimage` reads. On 2.6.26 ``_stext`` sits 0x10e8 above ``_text`` (a
        build artefact, not an architectural offset), so `resolve_kimage` prefers
        ``_text``.
        """
        return _X86_32_MODERN_LINK_BASE

    @property
    def kimage_vaddr_candidates(self) -> tuple[int, ...]:
        """Both observed i386 link bases; see `_X86_32_KIMAGE_VADDR_CANDIDATES`."""
        return _X86_32_KIMAGE_VADDR_CANDIDATES

    def select_kimage_vaddr_candidates(self, kernel_version: str) -> tuple[int, ...]:
        """Offer the 16 MiB base alone from 4.19 on; below that, offer both.

        For the kallsyms scanner, which has no observed ``_text`` to align-test and
        otherwise takes the first declared base, placing a 0xC1000000-linked kernel
        15 MiB low. An unparseable or empty release offers both. A modern kernel
        genuinely linked at 0xC0100000 is declined rather than mis-based.
        """
        if parse_kernel_version(kernel_version) < _X86_32_MODERN_LINK_BASE_SINCE:
            return self.kimage_vaddr_candidates
        return (_X86_32_MODERN_LINK_BASE,)

    @property
    def kaslr_alignment(self) -> int:
        """2 MiB, the x86 default of ``PHYSICAL_ALIGN`` (``arch/x86/Kconfig``), load-bearing.

        The two link bases are 0x00F00000 apart, not a multiple of 2 MiB, so the
        alignment test in `resolve_kimage` picks the right base; at 1 MiB both would
        pass and its smallest-shift rule would pick the wrong one. Residual risk:
        x86-32 allows ``CONFIG_PHYSICAL_ALIGN`` down to 0x2000, and a finer slide is
        rejected.
        """
        return 2 * 1024 * 1024

    def resolve_kimage(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> KimageReading | None:
        """Read ``_text`` as one of the two link bases plus a 2 MiB-aligned KASLR shift.

        Sweeps both `kimage_vaddr_candidates` and keeps the smallest non-negative
        aligned shift, so the two link-base generations each resolve exactly. Prefers
        ``_text`` to ``_stext``: on 2.6.26 ``_stext`` sits 0x10e8 above the base, so
        an ``_stext``-only table (``CONFIG_KALLSYMS_ALL=n``) resolves on 4.19 and
        declines on 2.6.26 rather than taking a fabricated offset.

        *kernel_version* is unused: the observed ``_text`` decides, and the release
        could only overrule it. ``va_bits`` is None, as x86-32 has one width.
        """
        text = symbols.get("_text")
        if text is None:
            text = symbols.get("_stext")
        if text is None:
            return None
        alignment = self.kaslr_alignment
        readings = [
            KimageReading(kaslr_shift=text - candidate, kimage_vaddr=candidate)
            for candidate in self.kimage_vaddr_candidates
            if text >= candidate and (text - candidate) % alignment == 0
        ]
        if not readings:
            return None
        return min(readings, key=lambda r: (r.kaslr_shift, r.kimage_vaddr))

    def resolve_kaslr(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> tuple[int, int] | None:
        """`resolve_kimage` flattened to the tuple every existing caller consumes.

        A wrapper in this direction and never the reverse: the base class's
        `resolve_kimage` calls `resolve_kaslr`, so a subclass that overrode only
        `resolve_kaslr` to delegate upward would recurse.
        """
        reading = self.resolve_kimage(symbols, kernel_version=kernel_version)
        if reading is None:
            return None
        return (reading.kaslr_shift, reading.kimage_vaddr)

    @property
    def inapplicable_required_symbols(self) -> frozenset[str]:
        """The five `VOL3_REQUIRED_SYMBOLS` names no i386 kernel links.

        ``init_top_pgt`` and ``init_level4_pgt`` name an x86_64 top level (i386 links
        ``swapper_pg_dir`` itself, so no alias is needed); ``page_offset_base``,
        ``vmalloc_base`` and ``vmemmap_base`` exist only under the x86_64-only
        ``CONFIG_RANDOMIZE_MEMORY``. ``idt_table`` is linked on i386 and must not be
        excused, nor may release-gated names (``prb``, ``vmap_nodes``): excusing a
        symbol that exists hides a real recovery failure.
        """
        return _X86_32_INAPPLICABLE_REQUIRED_SYMBOLS
