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

#: ``PAGE_OFFSET`` under the default ``CONFIG_VMSPLIT_3G``, which is also the
#: kernel image's ``VA - PA`` delta on this architecture -- see
#: `X86_32Arch.image_delta_from_phys_base` for why the two are the same number
#: here and are two different numbers on x86_64.
#:
#: Measured on both i386 images in the corpus, at two different load bases and
#: across one non-zero KASLR shift:
#:
#: * ``victoria-v8.memdump.img`` (Debian lenny 2.6.26-2-686): ``_text`` at
#:   ``0xc0100000``, physical load base ``0x00100000``, shift 0.
#: * ``debian32-memdump3.raw`` (Debian 4.19.0-12-686): ``_text`` linked at
#:   ``0xc1000000``, running at ``0xc5000000``, physical load base
#:   ``0x05000000``, shift ``0x04000000``.
#:
#: ``0xc0100000 - 0x00100000 == 0xc5000000 - 0x05000000 == 0xC0000000``. The
#: delta survives the shift because i386 has no separate text mapping: the
#: image lives in the linear map, so KASLR moves the virtual and the physical
#: base by the same amount.
_X86_32_PAGE_OFFSET = 0xC000_0000

#: ``CONFIG_PHYSICAL_START = 0x100000`` plus `_X86_32_PAGE_OFFSET`: the old
#: 1 MiB default, measured on Debian lenny 2.6.26-2-686.
_X86_32_LEGACY_LINK_BASE = 0xC010_0000

#: ``CONFIG_PHYSICAL_START = 0x1000000`` plus `_X86_32_PAGE_OFFSET`: the current
#: 16 MiB default, measured on Debian 4.19.0-12-686 and on Debian
#: 6.1.0-50-686-pae, whose kernel config carries the setting verbatim.
_X86_32_MODERN_LINK_BASE = 0xC100_0000

#: The two link bases i386 ``_text`` has actually been observed at. Unlike the
#: arm64 pair they are *not* separated by a kernel-release boundary this corpus
#: can date to a single release: ``CONFIG_PHYSICAL_START`` is a build choice,
#: not a version constant. Both therefore stay declared, and
#: `X86_32Arch.resolve_kimage` sweeps both; only
#: `X86_32Arch.select_kimage_vaddr_candidates` narrows, and only from
#: `_X86_32_MODERN_LINK_BASE_SINCE` upwards.
_X86_32_KIMAGE_VADDR_CANDIDATES = (
    _X86_32_LEGACY_LINK_BASE,
    _X86_32_MODERN_LINK_BASE,
)

#: The oldest release measured at the 16 MiB link base, and the floor at or
#: above which `X86_32Arch.select_kimage_vaddr_candidates` offers that base
#: alone.
#:
#: Every i386 ``System.map`` on this machine was read for ``_text``:
#:
#: * Debian lenny 2.6.26-2-686: ``_text = 0xc0100000``, with ``_stext`` a
#:   little above it at ``0xc01010e8``. Low base.
#: * Debian buster 4.19.0-12-686: ``_text == _stext == 0xc1000000``. High base.
#: * Debian bookworm 6.1.0-50-686-pae: ``_text == _stext == 0xc1000000``, and
#:   its kernel config states the cause outright --
#:   ``CONFIG_PHYSICAL_START=0x1000000``.
#:
#: So the evidence brackets the change to somewhere in ``(2.6, 4.19]`` -- a
#: decade wide, which is why nothing below 4.19 is narrowed. Inside that gap
#: the release carries no information this corpus can read, and both candidates
#: are offered, which is exactly the behaviour that existed before this gate.
#: The narrowing is one-sided on purpose: at and above 4.19 the modern base is
#: measured twice and the old one never, while below it the old base is the one
#: declaration order already picked, so gating there would trade a fix for a
#: regression rather than for a decline.
_X86_32_MODERN_LINK_BASE_SINCE = (4, 19)

#: The lowest ``high_memory`` measured on this corpus, and therefore the
#: inclusive ceiling this class publishes for the linear map.
#:
#: ``high_memory`` is the end of the direct map -- ``PAGE_OFFSET +
#: min(RAM, MAXMEM)`` -- and it is a **machine** constant, not an architectural
#: one. Read out of both i386 images at the address their ``System.map`` gives
#: the variable:
#:
#: * ``victoria-v8.memdump.img``: ``high_memory == 0xcfff0000``, and
#:   ``max_low_pfn == max_pfn == 0xfff0``, so all 256 MB of RAM is lowmem and
#:   there is no highmem at all.
#: * ``debian32-memdump3.raw``: ``high_memory == 0xf6bfe000``, with
#:   ``max_low_pfn == 0x36bfe`` against ``max_pfn == 0xdfff0`` -- 838 MB of
#:   lowmem out of 3.5 GB, so ``CONFIG_HIGHMEM`` is live.
#:
#: The two ceilings are 640 MiB apart on one architecture, which is why no
#: single exact window exists; see `X86_32Arch.linear_map_va_range` for what is
#: published instead and what it costs.
_X86_32_LOWMEM_CEILING = 0xCFFF_0000

#: How far above its base the kernel image is taken to reach, as a stand-in for
#: the ``_end`` that a ``CONFIG_KALLSYMS_ALL=n`` table does not carry.
#:
#: Measured ``_end - _text``: 0x31F580 (3.12 MiB) on 2.6.26-2-686 and 0xBA3000
#: (11.64 MiB) on 4.19.0-12-686. 32 MiB is 2.75x the larger of the two, which
#: leaves room for a bigger modern image while staying far below the distance
#: from either base to that image's module space -- 263 MiB on ``victoria``
#: (``0xc0100000`` to a ``modules`` entry at ``0xd0a474c4``) and 838 MiB on
#: ``debian32``. A reach that swallowed module space is the fail-open this
#: constant exists to prevent; a reach too small fails closed, because
#: `ArchDefinition.is_kernel_image_va` answers False outside the window and
#: `core.translate` then asks the page-table walk instead.
#:
#: This is the reach applied to a *measured* base, and only to that. See
#: `_X86_32_KASLR_REACH` for the widening an unmeasured base needs.
_X86_32_KERNEL_IMAGE_REACH = 32 * 1024 * 1024

#: How far above its *link* base a KASLR'd i386 image has been observed to run,
#: added to `_X86_32_KERNEL_IMAGE_REACH` only when no measured base is supplied.
#:
#: The two reaches are separate constants because they answer separate
#: questions and only one of them is ever avoidable: an image whose base the
#: dump published needs no allowance for a slide that has already been read,
#: which is why `X86_32Arch.kernel_image_va_range` applies this term solely to
#: the derived window. Naming it also keeps the derived window's width traceable
#: to its two causes instead of appearing as one unexplained number.
#:
#: Measured KASLR shifts on the three i386 images available, each against its
#: own link base:
#:
#: * ``victoria-v8.memdump.img`` (2.6.26-2-686): 0, pre-KASLR kernel.
#: * ``debian32-memdump3.raw`` (4.19.0-12-686): ``0x04000000``, 64 MiB.
#: * ``debian-12_6.1.0-50-686-pae`` (6.1.0-50): ``0x8000000``, 128 MiB, with
#:   ``CONFIG_PHYSICAL_ALIGN=0x1000000``. Recovered by ranking the three
#:   physical ``linux_banner`` copies on 16 MiB alignment; the other two are
#:   decoys at ``0x7f07fe0`` and ``0x84880f0``.
#:
#: 160 MiB is 32 MiB -- two more ``CONFIG_PHYSICAL_ALIGN`` slots -- above the
#: largest measured shift, and the admissible band is narrow at both ends, so
#: both bounds are stated rather than left implicit. The floor is forced by
#: measurement: 128 MiB of slide plus a 12 MiB image needs at least 140 MiB, so
#: a smaller value would refuse the Debian 12 image's own text. The ceiling is
#: forced by the same corpus from the other side: the derived window runs from
#: ``0xc0100000``, and ``victoria``'s vmalloc base is ``0xd0800000``, 263 MiB
#: up, so the two reaches must sum to less than that or the window swallows
#: module space -- which is the whole defect this override exists to fix. 160 +
#: 32 = 192 MiB sits inside a 108 MiB-wide admissible band, 68 MiB clear of
#: that vmalloc base. A future i386 image with a shift past 160 MiB fails
#: closed and belongs in this list rather than in a widened constant.
_X86_32_KASLR_REACH = 160 * 1024 * 1024

#: `VOL3_REQUIRED_SYMBOLS` names no i386 kernel can link. Five, not the six
#: `AArch64Arch` excuses -- see
#: `X86_32Arch.inapplicable_required_symbols` for the measurement and for why
#: ``idt_table`` is the one arm64 excuses and this architecture must not.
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
    """x86 (i386/i686) 32-bit architecture.

    Physical memory layout:
    - Kernel loaded at CONFIG_PHYSICAL_START, 1 MB on old builds and 16 MB on
      current ones; see `_X86_32_KIMAGE_VADDR_CANDIDATES`
    - KASLR is live on i386 and randomizes the physical *and* virtual base
      together by the same amount, at CONFIG_PHYSICAL_ALIGN granularity
    - Max 4GB physical (PAE extends to 64GB but kernel text stays low)

    Virtual memory layout (3G/1G split, default CONFIG_VMSPLIT_3G):
    - User space: 0x00000000 - 0xBFFFFFFF (3 GB)
    - Kernel space: 0xC0000000 - 0xFFFFFFFF (1 GB)

    Every constant this class publishes was measured on the two i386 images in
    the corpus, ``victoria-v8.memdump.img`` (2.6.26-2-686, non-KASLR) and
    ``debian32-memdump3.raw`` (4.19.0-12-686, shifted by 0x04000000), against
    their paired ``System.map`` files. Both are non-PAE.
    """

    def __init__(self, *, pae: bool | None = None) -> None:
        """Fix this instance's ``CONFIG_X86_PAE`` reading, or leave it unstated.

        The one config fact on this architecture that changes the *shape* of
        the answer rather than a constant inside it, and the one that neither
        `paging_format` parameter can carry: PAE keeps the 32-bit virtual
        address and the 4 KiB granule, so *va_bits* and *page_size* are
        identical in both configurations while the level count, the stride and
        the descriptor width all differ.

        It is instance state rather than a per-call argument alone because the
        decline has to be *visible*, and the mechanism that publishes it --
        `ArchDefinition.capability_gaps` reached through
        `arch.evidence.resolve_architecture` -- is called with no arguments.
        A registry singleton that cannot hold the fact would have every PAE
        dump report a clean walk it is not going to perform. The keyword
        argument on `paging_format` and `capability_gaps` remains the override
        for a caller that learns PAE after choosing an instance; where both
        speak, the argument wins, because it is the later and more specific
        reading.

        None means "not stated", which is answered as non-PAE -- the measured
        case for both corpus i386 images -- and is an assumption gated exactly
        where the base class says: `PageTableWalker.self_test` against a
        mapping known by other means, which a non-PAE walk of a PAE kernel
        cannot pass. `arch.detection.BannerReading.configured_arch` is how the
        fact normally arrives, read off the Debian flavour rather than passed
        by hand.

        Deliberately a default-valued keyword, so ``X86_32Arch()`` in
        `arch.registry` keeps its present meaning and identity.
        """
        self._pae = pae

    @property
    def pae(self) -> bool | None:
        """This instance's ``CONFIG_X86_PAE`` reading; see `__init__`."""
        return self._pae

    def __repr__(self) -> str:
        """The base repr plus ``pae``, because two instances differ only in it.

        `ArchDefinition.__repr__` renders name, pointer size and endianness,
        which are identical for both x86-32 instances -- so a PAE instance and
        the registry singleton printed the same string while answering
        `capability_gaps` differently. Arch reprs surface in test failures and
        in the verdict's own diagnostics, and a config-carrying instance that is
        indistinguishable there is the same invisibility the `pae` parameter
        exists to remove. Only the state this class adds is added, and only when
        it was stated, so the singleton's repr is unchanged.
        """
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
        """The generic labels plus ``__brk_base``.

        ``arch/x86/kernel/setup.c`` is shared with x86-64: ``init_mm.brk =
        _brk_end``, which still sits at ``__brk_base`` unless early boot
        reserved brk pages. ``start_code`` keeps the generic labels; i386 has
        no second kallsyms name at ``_text`` that the solver has measured.
        """
        return _X86_32_INIT_MM_BOUNDARY_ALIASES

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        """One region, 1 MB to 256 MB, because the split put a kernel outside it.

        The two regions this replaces started at 16 MB and broke at 256 MB,
        which is the x86_64 layout and the wrong one here. Both measured i386
        kernels fall in the *first* region only once the floor drops to 1 MB:
        ``victoria-v8.memdump.img`` carries its kallsyms table at roughly 3 MB
        physical, below the old 16 MB floor entirely, and ``debian32``'s
        KASLR'd load base is physical ``0x05000000`` (80 MB). A 64 MB split
        would have separated the two, and the 16 MB floor excluded the first
        outright.

        The ceiling stays at 256 MB rather than growing, because
        `ordered_scan_regions` reaches the rest of the image after the
        hint-guided searches fail; this region only has to reach the *likely*
        bytes first. `kallsyms_scanner` records the cost of the current
        aliasing -- 93.75 % of readable bytes on ``victoria-v8.memdump.img``
        and 23.80 % on its ELF32 ``/proc/kcore`` twin.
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
        """The same region: on i386 the two artifacts share one ``.rodata``.

        Kept as an alias rather than widened independently. BTF, kallsyms and
        the banner all live in the kernel's own ``.rodata`` within a few MB of
        each other, so a window that covers one covers the others, and two
        separately maintained copies of the same window would only drift.
        """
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
        """PAE: the one split where a donor a patch level away is structurally wrong.

        32-bit x86 ships PAE and non-PAE as separate builds with different
        page-table geometry -- 2/9/9 against 10/10 -- and Volatility's 32-bit
        stacker picks its paging layer from what the profile says. A donor
        chosen for version proximity may be either, so the resulting layer is
        absent or silently wrong rather than merely imprecise.

        `profile_selector.FLAVOUR_CERTAIN_TIERS` records which tiers settle the
        question: distributions put the flavour in the *release token*, so
        ``exact_release`` establishes it and ``exact_banner`` does so a
        fortiori. The two scored tiers do not, and this is the clause the
        refusal quotes.

        The structural probe does not stand in for this.
        `profile_selector._gate_selected_profile` accepts on
        ``verdict.accepted``, and a verdict reached with little or no evidence
        is still an accept, so a wrong-flavour donor walks through it.

        What made the declaration necessary is the shipped donor index.
        Upstream i386 is Ubuntu-only, 1,253 rows, on kernel lines 3.13, 3.16,
        3.19, 4.2, 4.4, 4.8, 4.10, 4.11, 4.13, 4.15, 4.18, 5.0, 5.3 and 5.4.
        There is no Debian i386 upstream at all, no 2.6.x and no 4.19.x --
        which between them cover every x86_32 image in the corpus: the two
        ``victoria-v8`` captures at 2.6.26-2-686 and ``buildroot-2020.02`` at
        4.19.91. So the index can only ever offer those three a donor from a
        foreign kernel line.

        It does not, in fact, offer them one today:
        `profile_selector._score_candidate` returns 0.0 when neither
        ``major.minor.patch`` nor ``major.minor`` matches and ``_select_by_score``
        drops a zero score as falsy, so ``nearest_build`` already declines for
        all three. Only ``closest_version``, which relaxes ``major.minor``
        entirely, could reach one. Refusing both scored tiers keeps all three
        declining rather than adopting a donor whose PAE setting nobody
        established.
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
        """Two-level non-PAE paging, or None when PAE is stated.

        ``32 == 12 + 2 * 10``: a 4 KiB granule, a 1024-entry page directory
        indexed by ``va[31:22]`` and a 1024-entry page table indexed by
        ``va[21:12]``, both of 4-byte descriptors. ``pa_mask`` is
        ``0xFFFFF000`` because a non-PAE descriptor has no bits above 31, and
        the ``PS`` bit (7) marks a 4 MiB leaf at the directory level, so -- as
        on x86_64 and unlike AArch64 -- a *set* flag means leaf.

        Verified against the repo's own unmodified `PageTableWalker` on both
        i386 images, 9 of 9 addresses exact on each and
        `PageTableWalker.self_test` True on each. The check is not confined to
        the linear map that a bare subtraction would already answer: on
        ``debian32`` the walk resolves ``0xf7400000`` to ``0xdfff0000``, and
        the ``modules`` ring on both kernels resolves to physical pages
        carrying readable module names (``ipv6``, ``loop``, ``parport_pc`` on
        2.6.26; ``xts``, ``dm_crypt``, ``dm_mod`` on 4.19) at addresses that
        are emphatically not ``va - PAGE_OFFSET``. Both 4 MiB ``PS`` leaves and
        4 KiB final-level entries were exercised, and a hand-written decoder
        agreed with the walker on every address.

        **PAE cannot be expressed, so it must decline rather than be
        approximated.** :class:`PagingFormat` carries one ``index_bits`` for
        every level, and PAE needs 2 at the PDPT and 9 at each of the two
        below; ``12 + 3n = 32`` has no integer solution, so there is no
        uniform-stride format that even approximates it. The descriptor width
        differs too -- 8 bytes, not 4. Guessing this format on a PAE kernel
        would index a 32-byte 4-entry PDPT as though it were a 4 KiB
        1024-entry directory and read arbitrary bytes as descriptors.
        :meth:`PagingFormat.leaf_pa_mask` documents the neighbouring blockage
        for the same reason: x86-32 **PSE-36** carries ``PA[39:32]`` in a 4 MiB
        leaf's bits ``[20:13]``, below that leaf's own shift, which a single
        contiguous ``pa_mask`` cannot express either. This format therefore
        holds only while physical addresses fit 32 bits -- true on both
        measured images, whose walks stay below 4 GB throughout.

        *pae* is how a caller that knows says so, and it is an addition to the
        base signature rather than a re-reading of an existing parameter,
        because neither existing parameter can carry the fact: PAE is still a
        32-bit virtual address at a 4 KiB granule, so *va_bits* and *page_size*
        are identical in both configurations. None means "not stated" and falls
        back to `pae`, this instance's own reading, which is itself None on the
        registry singleton and is then answered as non-PAE -- the measured case
        for both i386 images in the corpus. That default is an assumption, and
        the gate on it is the one the base class already mandates --
        `PageTableWalker.self_test` against a mapping known by other means,
        which a non-PAE walk of a PAE kernel cannot pass.

        The decline is published rather than merely taken: `capability_gaps` is
        overridden here to read the same two sources in the same order, so a
        PAE instance reports `Capability.PAGE_TABLE_WALK` and an operator sees
        the caveat. `arch.detection.BannerReading.configured_arch` supplies the
        instance, read off the Debian ``-pae`` flavour.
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
        """The base class's probes, with the PAE decline made visible.

        `paging_format` already declines PAE, and until this override existed
        that decline was unreachable from here: the base implementation probes
        with ``paging_format(va_bits=va_bits)`` alone, so a PAE dump reported an
        empty gap set -- a clean walk it was never going to perform -- and the
        operator read no caveat. A decline nobody can see is the fail-open this
        whole set of identifiers exists to remove, which is why it is closed
        here rather than left as a note.

        **The walk gap is re-derived rather than added to, and that is not
        redundant.** `super` probes with ``paging_format(va_bits=va_bits)``
        alone, which falls back to `pae`, so on a PAE instance it already
        reports the gap -- but it cannot see an argument that says otherwise.
        Merely adding to its answer left ``X86_32Arch(pae=True)``'s
        ``capability_gaps(pae=False)`` reporting a gap while
        ``paging_format(pae=False)`` returned a usable format, so the two
        disagreed in exactly the direction this override exists to prevent.
        Discarding as well as adding is what makes the argument win in *both*
        directions, matching `paging_format`'s own precedence, and it is why
        this reads the format once and assigns membership from that one answer
        instead of trusting the delegated probe.

        Everything else is delegated: `super` still derives the other three
        gaps by asking the architecture, so each closes the moment the
        corresponding method stops declining.

        Non-PAE is unchanged, which keeps the argument-free answer for
        `arch.registry.X86_32` empty and leaves the measured 9-of-9 walk on
        both corpus images untouched.
        """
        gaps = set(super().capability_gaps(va_bits=va_bits, pae=pae))
        if self.paging_format(va_bits=va_bits, pae=pae) is None:
            gaps.add(Capability.PAGE_TABLE_WALK)
        else:
            gaps.discard(Capability.PAGE_TABLE_WALK)
        return frozenset(gaps)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
        """``PAGE_OFFSET`` up to the *lowest* ``high_memory`` this corpus measured.

        ``[0xc0000000, 0xcffeffff]``, and the ceiling is a machine constant
        wearing an architecture's clothes. The direct map ends at
        ``high_memory``, which is ``PAGE_OFFSET + min(RAM, MAXMEM)``: measured
        at ``0xcfff0000`` on ``victoria`` and ``0xf6bfe000`` on ``debian32``,
        640 MiB apart on one architecture, because one machine has 256 MB of
        RAM and no highmem while the other has 3.5 GB with
        ``CONFIG_HIGHMEM`` live. Neither `va_bits` nor anything else in this
        signature can key that difference -- see `_X86_32_LOWMEM_CEILING`.

        **The obvious window is a lie, and it is the one that had to be
        avoided.** A naive ``[0xc0000000, 0xf7ffffff]`` -- ``PAGE_OFFSET`` to
        just under the vmalloc region -- is wrong everywhere above
        ``high_memory``: on ``debian32`` ``0xf7400000`` sits inside it and the
        page-table walk resolves it to ``0xdfff0000``, while the linear formula
        would claim ``0x37400000``. The hazard band such a window opens is
        0x1402000 (20 MiB) on ``debian32`` and 0x28010000 (640 MiB) on
        ``victoria``, all of it vmalloc and module space answered by
        subtraction.

        So this publishes the lowest of the candidate ceilings rather than
        their union, which is the rule
        `ArchDefinition.kernel_image_va_range` already states for an
        undecidable window and rests on the same property: any single candidate
        is narrower than the union, and a window drawn as wide as the union
        hands a vmalloc address a linear delta and a confidently wrong physical
        address that nothing downstream can tell from a right one. The cost is
        paid in the other direction and fails closed: ``debian32``'s 640 MiB of
        genuine lowmem above ``0xcfffffff`` classifies as
        `core.translate.MapRegime.VMALLOC` instead of LINEAR, so it is answered
        by the verified page-table walk or declined, never by arithmetic.

        Both measured images strictly gain by this. Before it, this method
        inherited the base class's None, `MapRegime.LINEAR` was unreachable on
        x86-32 altogether, and every kernel address fell to the inherited
        image window -- which spanned the whole kernel half. The published band
        is genuine lowmem on both images, and on this architecture a LINEAR and
        an IMAGE answer for an address inside it are arithmetically identical
        anyway: `image_delta_from_phys_base` and `default_linear_map_base` are
        both ``PAGE_OFFSET``, which is the harm
        `Capability.LINEAR_MAP_WINDOW` names and which x86-32 therefore does
        not suffer. What the window buys is the *ceiling*, and the ceiling is
        what stops vmalloc being answered by subtraction.

        **`linear_map_measured` must stay False for this window.** It is not
        exact for the whole range on either image -- too low on ``debian32``,
        and a machine with under 248 MB of RAM would put vmalloc inside it --
        so `core.translate.VirtualTranslator._walked_unless_proven` has to keep
        running the walk *first* on every LINEAR address and fall back to the
        arithmetic only where no walker is attached. That ordering is the whole
        safety argument: with a verified walker the residual is corrected by
        the MMU's own answer, and without one the reach is limited to the band
        measured lowmem on both images. Setting the flag would remove the walk
        and leave the arithmetic unchecked.

        The residual is stated rather than hidden, and it is the same shape the
        base class already accepts for AArch64's release-free image window: a
        small-RAM i386 machine has ``VMALLOC_START`` as low as
        ``high_memory + 8 MiB``, which on a 16 MB box is under ``0xc1800000`` --
        below the kernel image itself -- so on such a machine an address in
        this band can be vmalloc. No such image is in the corpus, and
        `_walked_unless_proven` catches it wherever a walker exists.

        *va_bits* selects the layout, and x86-32 has one width to select: a
        width other than 32 declines rather than being answered from a layout
        this file does not model. Carries `default_linear_map_base`'s
        ``CONFIG_VMSPLIT`` caveat too, from which the floor is shared so the
        two cannot drift.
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
        """The image alone, not the whole kernel half the text range describes.

        The inherited default synthesises this window from
        `kernel_text_vaddr_range`, which on x86-32 is ``(0xc0000000,
        0xffffffff)`` -- every kernel mapping there is, linear map and vmalloc
        and module space included. Measured consequence:
        ``is_kernel_image_va(0xd0800000)`` answered **True**, and
        ``0xd0800000`` is ``victoria``'s actual vmalloc base -- its ``modules``
        list head points at ``0xd0a474c4``, 2.3 MiB inside. That is exactly the
        failure the base class's own docstring names: a module or vmalloc
        address handed the image delta and a confidently wrong physical address
        that nothing downstream can tell from a right one. It now answers
        False.

        **A measured base gets a tight window; a derived one has to pay for
        KASLR.** *image_base* short-circuits everything else and takes
        `_X86_32_KERNEL_IMAGE_REACH` alone, 32 MiB, because a base the dump
        published needs no allowance for a slide that has already been read --
        the same shape `AArch64Arch.kernel_image_va_range` gives its own
        measured branch. Without one the floor is
        `kimage_vaddr_candidates`' lower entry and the reach gains
        `_X86_32_KASLR_REACH`, because i386 KASLR moves the image *above* its
        link base and both corpus kernels that have it are shifted: 64 MiB on
        ``debian32`` and 128 MiB on ``debian-12_6.1.0-50-686-pae``. A window
        that ignored the slide would refuse every genuine symbol of both --
        ``debian32`` runs its whole image at ``0xc5000000``--``0xc5ba3000``,
        entirely outside a 32 MiB window floored at ``0xc0100000`` -- and only
        one caller in the tree supplies *image_base*, so the derived answer is
        the one nearly every consumer of `is_kernel_image_va` receives.

        The floor is the lowest candidate rather than their union, as the base
        class requires of an architecture that cannot decide, and rather than
        `default_stext`: ``default_stext`` names the modern 16 MB
        ``CONFIG_PHYSICAL_START`` build, so a window floored there would refuse
        2.6.26's image addresses outright.

        The derived window is 192 MiB wide and that is a real weakening
        against a 32 MiB one, stated rather than glossed: on i386 the image
        lives *in* the linear map, so an image window and lowmem necessarily
        overlap and this one admits lowmem addresses that are not image. What it
        still separates is the distinction its consumers actually make --
        `recovery.module_list` needs image told from module and vmalloc, and
        every module address measured here (``0xd0a474c4`` on ``victoria``,
        ``0xf8c5d0c4`` on ``debian32``) sits above the ceiling on its own image.
        Against the inherited default it is a strict narrowing, from 1 GiB to
        192 MiB, and the address that motivated it is now outside.

        Both error directions are named because they are not symmetric. Too
        small refuses a genuine image address, which `core.translate` then
        routes to the verified page-table walk. Too large accepts a module
        address and answers it by subtraction, with nothing downstream able to
        tell the result from a right one.

        *kernel_version* is accepted and unused, for the reason
        `resolve_kimage` gives at length: ``CONFIG_PHYSICAL_START`` is a build
        choice and not a version constant, so this corpus cannot date the
        boundary between the two candidate bases. *va_bits* selects the layout
        and declines any width but 32.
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

        The base class derives this from ``kernel_text_vaddr_range[0]``, which
        on x86-32 is ``0xc0000000`` -- the start of the kernel *half*, not of
        the kernel image. Subtracting it from a recovered ``_text`` yields the
        physical load base by construction and never the virtual slide: the
        4.19 i386 dump reported a de-shifted offset of ``0x5000000`` where the
        true slide is ``0x4000000``, and the 16 MiB difference put
        ``linux_banner`` at physical ``0x0667f160`` -- 72 zero bytes -- instead
        of ``0x0567f160``, which reads ``Linux version 4.19.0-12-686``.

        This is the second copy of that conflation; `resolve_kimage` and
        `default_stext` closed the first. Delegating rather than restating a
        constant is what keeps the two from drifting, and it is a genuine
        narrowing here because `default_stext` names an image base
        (``0xc1000000``) while the text floor names an address space.

        Fixed in this class rather than in `ArchDefinition` on purpose: the two
        properties also differ on x86_64 and AArch64, and
        `scanners.kallsyms_scanner._inferred_base_candidates` reads
        `default_kernel_base` on exactly the architectures with no
        `kimage_vaddr_candidates` -- x86_64 among them -- so moving the base
        class's default would change an x86_64 kallsyms inference as a side
        effect of an i386 fix. x86-32 declares candidates, so that scanner path
        no longer reads this property here at all; the correction is for every
        other caller.
        """
        return self.default_stext

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """``PAGE_OFFSET``, which i386 does not randomise.

        0xC0000000 under the default ``CONFIG_VMSPLIT_3G``, measured at two
        load bases across one non-zero KASLR shift -- see
        `_X86_32_PAGE_OFFSET` for the two readings. i386 has no
        ``page_offset_base``: ``CONFIG_RANDOMIZE_MEMORY`` is x86_64-only, so
        unlike x86_64 this is a compile-time constant rather than a link-time
        default that boot then moves, and a caller may trust it without
        measuring the running value.

        It is nonetheless a *config* constant, and the config is not in the
        image: ``CONFIG_VMSPLIT_2G`` puts it at 0x80000000 and
        ``CONFIG_VMSPLIT_1G`` at 0x40000000. Both measured kernels are 3G/1G,
        which this class commits to throughout (see `kernel_text_vaddr_range`),
        and a 2G/2G kernel would be mistranslated by exactly the difference.

        *va_bits* selects the layout as it does on every architecture, and
        x86-32 has exactly one width to select: a width other than 32 declines,
        because this file models no such layout and a base drawn from the wrong
        one is a silent wrong answer.
        """
        if va_bits is not None and va_bits != _X86_32_VA_BITS:
            return None
        return _X86_32_PAGE_OFFSET

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """``PAGE_OFFSET``, whatever the load base -- i386 has no second mapping.

        The x86_64 counterpart subtracts, because there ``__START_KERNEL_map``
        is a fixed link-time constant and KASLR moves only where that mapping
        lands physically, so the delta shrinks as the load base grows. i386 has
        no separate text mapping at all: the kernel image is addressed through
        the linear map like any other lowmem page, so its ``VA - PA`` delta
        *is* ``PAGE_OFFSET`` and does not vary with *phys_base*.

        Measured, because "does not vary" is the whole claim and one reading
        cannot support it. ``victoria`` loads at physical ``0x00100000`` with
        ``_text`` at ``0xc0100000``; ``debian32`` loads at ``0x05000000`` with
        ``_text`` running at ``0xc5000000``. Both give ``0xC0000000``. The
        parameter is therefore accepted and deliberately unused -- it is the
        hook's contract, and an override that ignored the contract by not
        taking it could not be called.

        Carries the same ``CONFIG_VMSPLIT`` caveat as
        `default_linear_map_base`, from which the constant is shared so the two
        answers cannot drift apart.
        """
        return _X86_32_PAGE_OFFSET

    @property
    def fixed_image_delta(self) -> int | None:
        """``PAGE_OFFSET``: i386 fixes the image delta at build time.

        The same constant `image_delta_from_phys_base` returns for every load
        base, offered here without one because the base never entered the
        answer (``0xc0100000 - 0x00100000 == 0xc5000000 - 0x05000000``, see
        `_X86_32_PAGE_OFFSET`). Shared with `default_linear_map_base` so the
        three answers cannot drift apart, and it carries their
        ``CONFIG_VMSPLIT`` caveat: a 2G/2G kernel would be mistranslated by
        exactly 0x40000000, and the consumers verify every delta against the
        image before trusting it.
        """
        return _X86_32_PAGE_OFFSET

    @property
    def default_stext(self) -> int:
        """``_stext`` for a 16 MB ``CONFIG_PHYSICAL_START`` build, the current default.

        The base class asks for one number and i386 has two, because the link
        base follows ``CONFIG_PHYSICAL_START``: 0xC0100000 on Debian lenny
        2.6.26-2-686 and 0xC1000000 on Debian 4.19.0-12-686. Neither is
        architectural, so this answers with the modern convention -- the same
        shape `AArch64Arch.default_stext` uses, which names the generation it
        picked rather than pretending the other does not exist -- and both
        bases stay reachable through `kimage_vaddr_candidates`, which is what
        `resolve_kimage` actually reads.

        Note that on 2.6.26 ``_stext`` (0xc01010e8) is not the link base at
        all, while on 4.19 ``_stext == _text == 0xc1000000``. That is why
        `resolve_kimage` prefers ``_text`` here: only ``_text`` is a candidate
        base on both, and the 0x10e8 gap between them is a build artifact
        rather than a fixed architectural offset like arm64's
        ``_TEXT_OFFSET``.
        """
        return _X86_32_MODERN_LINK_BASE

    @property
    def kimage_vaddr_candidates(self) -> tuple[int, ...]:
        """Both observed i386 link bases; see `_X86_32_KIMAGE_VADDR_CANDIDATES`."""
        return _X86_32_KIMAGE_VADDR_CANDIDATES

    def select_kimage_vaddr_candidates(
        self, kernel_version: str
    ) -> tuple[int, ...]:
        """Offer the 16 MiB base alone from 4.19 on; below that, offer both.

        This exists for the kallsyms scanner, which is the one caller that
        cannot tell the two bases apart on its own. `resolve_kimage` separates
        them with the 2 MiB alignment test applied to an *observed* ``_text``,
        where the 0x00F00000 gap between the candidates is decisive. The
        scanner has no observed ``_text``: it is inventing a
        ``kallsyms_relative_base`` for a table whose stored base is the literal
        zero of an un-relocated image, so the only tests it can apply are the
        kernel-VA floor and ``base >= candidate``, and a candidate compared
        against itself passes both trivially. With both offered, its
        first-match loop took the first declared -- 0xC0100000 -- and a kernel
        linked at 0xC1000000 came out 15 MiB low on every symbol.

        Narrowing is deliberately one-sided; `_X86_32_MODERN_LINK_BASE_SINCE`
        carries the three measurements and the reasoning. A release below the
        floor, an unparseable one and an absent one all fall back to both
        candidates rather than to nothing, which is what the base class
        returned here before and is the honest reading of "this corpus cannot
        date the boundary". That differs from `AArch64Arch`, which returns an
        empty tuple inside its ambiguous window: there the fallback *is* the
        defect, because declaration order silently displaces the table by
        0x78000000. Here the pre-4.19 fallback is merely the status quo, and it
        is the modern half -- the half every kernel that reaches this path in
        practice belongs to -- that the gate repairs.

        Above the floor the answer is a single base, so a genuinely
        0xC0100000-linked modern kernel is declined rather than mis-based. That
        is the intended trade: `CONFIG_PHYSICAL_START` can be set to anything,
        and a decline the operator can see beats a symbol table that is wrong
        by a constant nobody would notice.
        """
        if parse_kernel_version(kernel_version) < _X86_32_MODERN_LINK_BASE_SINCE:
            return self.kimage_vaddr_candidates
        return (_X86_32_MODERN_LINK_BASE,)

    @property
    def kaslr_alignment(self) -> int:
        """2 MB -- the base class's default, restated because it is load-bearing.

        i386 KASLR is live, not theoretical: ``debian32-memdump3.raw`` runs
        with a shift of ``0x04000000``, so an architecture that assumed zero
        here would emit that whole profile at its runtime addresses. The value
        is ``CONFIG_PHYSICAL_ALIGN``, whose ``arch/x86/Kconfig`` default is
        ``0x200000`` on both x86 widths, and the measured shift is a whole
        multiple of it.

        Restated rather than inherited because it is what separates the two
        entries in `kimage_vaddr_candidates`, which are 0x00F00000 apart -- and
        0x00F00000 is *not* a multiple of 2 MB. ``debian32``'s running ``_text``
        at 0xc5000000 sits 0x04F00000 above the old base and 0x04000000 above
        the new one; only the second displacement is 2 MB-aligned, so the
        alignment test picks the right base outright. At a 1 MB granularity
        both readings would be admissible and `resolve_kimage`'s smallest-shift
        rule would prefer the wrong one. Loosening this constant therefore
        breaks candidate selection, which is not obvious from the constant
        alone.

        The residual risk is stated rather than hidden: ``CONFIG_PHYSICAL_ALIGN``
        may be set as low as ``0x2000`` on x86-32 (the Kconfig ``range`` allows
        it, unlike x86_64's ``0x200000`` floor), and a kernel built that way
        with a shift finer than 2 MB would be rejected here and fall through to
        a zero shift. No such build is in the corpus, and the alternative --
        loosening the granule -- costs candidate selection on a kernel that is.
        """
        return 2 * 1024 * 1024

    def resolve_kimage(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> KimageReading | None:
        """Read ``_text`` as one of the two link bases plus an aligned KASLR shift.

        The base class's single-`default_stext` arithmetic answers only one of
        the two i386 generations, whichever `default_stext` happens to name, and
        declines the other: against 0xC1000000 the 2.6.26 kernel's ``_text``
        (0xc0100000) is *below* the base, and against 0xC0100000 the 4.19
        kernel's running ``_text`` (0xc5000000) is 0x04F00000 above it, which
        is not 2 MB-aligned. Sweeping both candidates answers both exactly:
        ``(0, 0xC0100000)`` for 2.6.26 and ``(0x04000000, 0xC1000000)`` for
        4.19, each matching the shift independently derived from that image's
        ``linux_banner`` physical address.

        Prefers ``_text`` over ``_stext``, as `AArch64Arch.resolve_kimage`
        does and for the same reason: ``_text`` is the link base itself on both
        kernels, whereas ``_stext`` sits 0x10e8 above it on 2.6.26 and exactly
        on it on 4.19. Unlike arm64 that gap is not a constant this file can
        subtract, so a table carrying only ``_stext`` -- the
        ``CONFIG_KALLSYMS_ALL=n`` shape -- resolves on 4.19 and declines on
        2.6.26 rather than being corrected by a fabricated offset.

        Smallest non-negative shift wins, which is `AArch64Arch`'s rule and
        rests on the same fact: every candidate is a base the kernel could have
        been linked at, and the true shift is the least displacement consistent
        with one of them. Here the 2 MB alignment test usually decides before
        that rule is needed -- see `kaslr_alignment`.

        *kernel_version* is accepted and unused, and deliberately so even now
        that `select_kimage_vaddr_candidates` gates on it. That gate exists for
        a caller with no observed ``_text``; here there is one, and the
        alignment test reads it directly. Consulting the release as well could
        only overrule a measurement with a heuristic -- and would decline the
        one modern kernel that really was built at ``CONFIG_PHYSICAL_START =
        0x100000``, which the measurement answers correctly.

        Reports ``va_bits=None``: x86-32 has one virtual address width, so
        choosing between the bases infers nothing about it.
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

        Two are the x86_64 spellings of the top-level page table,
        ``init_top_pgt`` and ``init_level4_pgt``: an i386 kernel has no fourth
        level to name, and it answers the DTB question with ``swapper_pg_dir``
        instead -- a real linked symbol here, which is why this class declares
        no `required_symbol_aliases`.

        Three are the ``CONFIG_RANDOMIZE_MEMORY`` bases, ``page_offset_base``,
        ``vmalloc_base`` and ``vmemmap_base``. That feature is x86_64-only
        (``arch/x86/mm/kaslr.c`` is built under ``CONFIG_X86_64``), so on i386
        ``PAGE_OFFSET`` is a compile-time constant with no runtime variable
        behind it at all.

        **``idt_table`` is deliberately not here, and adding it would hide a
        real recovery failure.** `AArch64Arch` excuses it because arm64 has no
        IDT -- it uses an exception vector table -- but i386 has one and links
        the symbol: ``c036c000`` type ``D`` in
        ``System.map-2.6.26-2-686`` and ``c1a11000`` type ``B`` in
        ``System.map-4.19.0-12-686``. Excusing a symbol that exists converts
        "the scan missed it" into "the architecture never had it", and nothing
        downstream can tell the two apart. So this set is five names where
        arm64's is six.

        Measured, not reasoned: every `VOL3_REQUIRED_SYMBOLS` name was looked
        up in both i386 ``System.map`` files (28,531 and 76,631 symbols). Eight
        are absent from both. These five are absent because the architecture
        has no such symbol; the other three -- ``prb`` (the 5.10 printk
        ringbuffer) and ``vmap_nodes`` / ``nr_vmap_nodes`` (the 6.9 per-node
        vmalloc bookkeeping) -- are absent because both kernels predate them,
        which is a *release* fact and not an architectural one. Excusing those
        here would silently excuse them on a modern i386 kernel that does link
        them, so they stay out.
        """
        return _X86_32_INAPPLICABLE_REQUIRED_SYMBOLS
