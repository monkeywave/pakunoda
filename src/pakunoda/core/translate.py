"""One kernel virtual-to-physical translation, shared by everything that needs it.

:class:`VirtualTranslator` reads its address ranges off
:class:`~pakunoda.arch.base.ArchDefinition` rather than branching on the
architecture name, so adding an architecture means adding an ``ArchDefinition``,
not editing a translator.

Three regimes are modelled (:class:`MapRegime`). ``IMAGE`` and ``LINEAR`` have a
formula; ``VMALLOC`` has none and is answered only by a verified page-table walk.
Without one it is recognised and declined: ``struct module`` lives in its module's
own vmalloc allocation, and a plausible-looking wrong address for it would send a
consumer such as Volatility down an unrelated list. A caller that gets ``None``
knows it cannot reach the object; a caller that gets a number believes it.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING
from weakref import WeakKeyDictionary

from pakunoda.core.layout_claims import IDLE_TASK_COMMS, WINDOW_CAP

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PageTableWalker, PagingFormat

logger = logging.getLogger(__name__)

#: Rendered when the kernel's own note and the KASLR link base disagree about
#: the virtual address width. Both readings cannot be right, so neither is
#: quietly discarded: vmcoreinfo is used and the disagreement is reported.
VA_BITS_CONFLICT_WARNING = (
    "VA_BITS conflict: vmcoreinfo states {published} but the KASLR link base "
    "implies {inferred}; using {published}, but one of the two readings is "
    "wrong and every layout answer downstream depends on which"
)

# The architecture constants below are the shared vocabulary of kernel VA layout,
# imported by name from the arch definitions, `profile_probe` and the research
# modules. This module does not read them itself.

#: Pre-4.15 x86_64 used a fixed ``PAGE_OFFSET``; post-4.15 with
#: ``CONFIG_RANDOMIZE_MEMORY`` the base is randomised upward at 1 GiB
#: granularity. The low bound is the pre-4.15 constant, so pre-BTF 3.10 kernels
#: (RHEL 7 / CentOS 7) are covered.
X86_64_DIRECT_MAP_LO = 0xFFFF_8800_0000_0000
X86_64_DIRECT_MAP_HI = 0xFFFF_C87F_FFFF_FFFF
#: The same window on an LA57 kernel. ``__PAGE_OFFSET_BASE_L5`` is
#: ``0xff11000000000000`` and the region runs ``2**55 - 1`` bytes above it, to
#: ``0xff90ffffffffffff`` (Documentation/arch/x86/x86_64/mm.rst). Every LA57
#: ``page_offset_base`` checked, plus that machine's installed RAM, lies inside.
X86_64_LA57_DIRECT_MAP_LO = 0xFF11_0000_0000_0000
X86_64_LA57_DIRECT_MAP_HI = 0xFF90_FFFF_FFFF_FFFF
#: ``__START_KERNEL_map``: where the kernel text/data mapping begins.
X86_64_START_KERNEL_MAP = 0xFFFF_FFFF_8000_0000

#: AArch64 ``VA_BITS=48``: ``PAGE_OFFSET = -(1 << 48)``, and the linear map
#: runs to ``_PAGE_END(48)``, which is also ``KIMAGE_VADDR`` and ``MODULES_END``.
AARCH64_LINEAR_MAP_LO = 0xFFFF_0000_0000_0000
AARCH64_LINEAR_MAP_HI = 0xFFFF_7FFF_FFFF_FFFF


def _vmcoreinfo_numbers(vmcoreinfo: object) -> Mapping[str, int] | None:
    """The note's raw ``NUMBER()`` map, or None when there is not one to read.

    Read with `getattr` so this module need not import `VMCoreinfoFacts`; a
    ``numbers`` that is not a `Mapping` is refused here rather than failing inside an
    architecture.
    """
    numbers = getattr(vmcoreinfo, "numbers", None)
    if not isinstance(numbers, Mapping):
        return None
    return numbers


def _published_va_bits(arch: ArchDefinition, vmcoreinfo: object) -> int | None:
    """Ask *arch* to read the virtual address width out of the note, or None.

    Which ``NUMBER()`` key states the width is architectural (AArch64 prints
    ``VA_BITS``; x86_64 prints ``pgtable_l5_enabled``, 5-level paging being a 57-bit
    address), so the architecture owns the mapping and this module only fetches the
    numbers.
    """
    numbers = _vmcoreinfo_numbers(vmcoreinfo)
    if numbers is None:
        return None
    return arch.va_bits_from_vmcoreinfo(numbers)


def published_image_delta(arch: ArchDefinition, vmcoreinfo: object) -> int | None:
    """Ask *arch* for the kernel-image ``VA - PA`` delta the note states, or None.

    Public because the ``__ksymtab`` carve needs it before any translator exists. The
    key is architectural (AArch64 ``kimage_voffset``; x86_64 ``phys_base``, taken
    from ``__START_KERNEL_map``). The delta is in the *runtime* frame, so an address
    resolved through it needs the KASLR slide removed to join a link-frame table.
    """
    numbers = _vmcoreinfo_numbers(vmcoreinfo)
    if numbers is None:
        return None
    return arch.image_delta_from_vmcoreinfo(numbers)


def _reconcile_va_bits(
    published: int | None, inferred: int | None
) -> tuple[int | None, tuple[int, int] | None]:
    """Settle the width: ``(va_bits, conflict)``, *conflict* being ``(published, inferred)``.

    vmcoreinfo wins over the deduction from which link base explains `_text` (on
    arm64 that reads `VA_BITS_MIN`, which a 52-bit kernel also answers as 48). A
    disagreement means one reading is wrong and every walk depends on which, so it is
    returned for the caller to report; *conflict* is None when they agree.
    """
    if published is None:
        return inferred, None
    if inferred is not None and inferred != published:
        return published, (published, inferred)
    return published, None


class MapRegime(Enum):
    """Which kernel mapping a virtual address belongs to."""

    #: Statically linked kernel image. ``phys = va - image_delta``.
    IMAGE = "image"
    #: Linear/direct map of all physical memory.
    #: ``phys = (va - linear_map_base) + phys_offset``.
    LINEAR = "linear"
    #: Non-linear kernel mapping. No formula exists; only a page-table walk
    #: resolves it, so translation declines rather than guesses.
    VMALLOC = "vmalloc"


_Window = tuple[int, int]


def _published_layout(
    arch: ArchDefinition,
    vmcoreinfo: object,
    image_delta: int | None,
    phys_offset: int,
    *,
    va_bits: int | None,
    kernel_version: str | None,
    kaslr_shift: int | None,
) -> tuple[int | None, int, _Window | None, _Window | None]:
    """`VirtualTranslator.for_dump`'s reading of the note's layout facts.

    Returns ``(image_delta, phys_offset, vmalloc_range, image_va_range)``.
    A published delta or physical offset overrides the inferred argument,
    because a value the kernel printed beats one this codebase reconstructed;
    an unpublished one leaves the argument as it was.
    """
    published_delta = published_image_delta(arch, vmcoreinfo)
    if published_delta is not None:
        image_delta = published_delta

    published_offset = getattr(vmcoreinfo, "phys_offset", None)
    if published_offset is not None:
        phys_offset = published_offset

    vmalloc_range = getattr(vmcoreinfo, "vmalloc_range", None)
    image_va_range: _Window | None = None
    modules_range = getattr(vmcoreinfo, "modules_range", None)
    if modules_range is not None:
        image_va_range, vmalloc_range = _module_anchored_ranges(
            arch,
            modules_range,
            vmalloc_range,
            va_bits=va_bits,
            kernel_version=kernel_version,
            kaslr_shift=kaslr_shift,
        )
    return image_delta, phys_offset, vmalloc_range, image_va_range


def _module_anchored_ranges(
    arch: ArchDefinition,
    modules_range: _Window,
    vmalloc_range: _Window | None,
    *,
    va_bits: int | None,
    kernel_version: str | None,
    kaslr_shift: int | None,
) -> tuple[_Window | None, _Window | None]:
    """The ``(image_va_range, vmalloc_range)`` a published module region implies.

    The architecture anchors its image window on the region's end, ``MODULES_END``
    (``KIMAGE_VADDR`` on AArch64), applying its own reach and the KASLR slide. A None
    window is not a measurement, so the derived one stays in force. The module region
    is page-table mapped like vmalloc, so a known vmalloc span is widened to cover it.
    """
    anchored_window = arch.runtime_kernel_image_va_range(
        kaslr_shift,
        va_bits=va_bits,
        kernel_version=kernel_version,
        image_base=modules_range[1],
    )
    if vmalloc_range is not None:
        vmalloc_range = (modules_range[0], vmalloc_range[1])
    return anchored_window, vmalloc_range


@dataclass(frozen=True)
class VirtualTranslator:
    """Translate kernel VAs for one dump, one architecture, one boot.

    Every field is a fact about the captured kernel, so a translator built from
    vmcoreinfo and one built from inferred values differ only in provenance.

    *image_delta* satisfies ``phys = va - image_delta`` for the kernel image: AArch64
    ``kimage_voffset``, x86_64 ``__START_KERNEL_map - phys_base``, or, without
    vmcoreinfo, inferred from init_task's self-referential ``list_head``.
    *phys_offset* is the physical address the linear map starts at (AArch64
    ``PHYS_OFFSET``; zero on x86_64).

    A ``None`` field is *unknown*, and its regime declines unless a verified walk
    answers; it never borrows another regime's constant. A field holding the
    architecture's link-time default is known but *unproven*, which arithmetic cannot
    detect, so a walk is preferred over it. ``linear_map_measured`` and
    ``image_va_measured`` say which.
    """

    arch: ArchDefinition
    image_delta: int | None = None
    linear_map_base: int | None = None
    #: Whether ``linear_map_base`` was measured for this boot rather than being the
    #: architecture's link-time default; ``None`` already means "no separate linear
    #: map", so it cannot also mean "unproven". Nothing sets this True yet, though the
    #: base is measurable: read the ``page_offset_base`` global at its **kallsyms**
    #: address put back through ``ArchDefinition.reshift_va`` (x86_64 notes do not
    #: publish ``SYMBOL(page_offset_base)``). Set it only from the step that produced
    #: ``linear_map_base``, or ``translate`` will trust an unearned default.
    linear_map_measured: bool = False
    phys_offset: int = 0
    #: Explicit **inclusive** ``[start, end]`` for the kernel image when something
    #: measured it, matching ``ArchDefinition.kernel_image_va_range``: give the last
    #: address in the image, not one past it. When None the window is derived from
    #: the architecture, and ``translate`` prefers a walk because a derived window is
    #: a reconstruction, not a fact.
    image_va_range: tuple[int, int] | None = None
    #: Explicit ``[start, end)`` for vmalloc, e.g. from vmcoreinfo's
    #: ``VMALLOC_START``/``VMALLOC_END``. Used to *name* the regime; whether it
    #: can be answered depends on ``walker``.
    vmalloc_va_range: tuple[int, int] | None = None
    #: Virtual address width, where something measured it. Selects the number of
    #: page-table levels, and on x86_64 it is how LA57 arrives -- 5-level paging
    #: is a 57-bit virtual address.
    va_bits: int | None = None
    #: ``(published, inferred)`` when vmcoreinfo and the KASLR link base disagreed
    #: about the width, else None; ``va_bits`` carries the published reading (see
    #: `_reconcile_va_bits`). `va_bits_conflict_warning` renders it for operators.
    va_bits_conflict: tuple[int, int] | None = None
    #: The kernel release, where something read one: the generation half of the
    #: ``(width, generation)`` key the image window is drawn from. On arm64 the link
    #: base moved with ``MODULES_VSIZE`` between 6.5 and 6.6, so a width alone names
    #: two windows. ``None`` is answered by the lowest modelled window, not a decline
    #: (see ``ArchDefinition.kernel_image_va_range``). Settled at construction, with
    #: its window, because ``regime`` runs inside scans of millions of addresses.
    kernel_version: str | None = None
    #: A verified page-table walker, or None; the only thing that makes vmalloc
    #: answerable, since that regime has no formula. Confirm it with
    #: ``PageTableWalker.self_test`` before attaching: an unverified walk returning a
    #: plausible wrong address is the failure this module exists to prevent.
    walker: PageTableWalker | None = None
    #: The measured KASLR slide of the running image, or None for the link-frame
    #: window. Image windows are tested against *runtime* addresses, so both the
    #: derived and the vmcoreinfo-anchored window move by it, through
    #: `ArchDefinition.runtime_kernel_image_va_range` (which applies it only where
    #: the link-frame window is narrower than the KASLR range, and only below
    #: `max_kaslr_offset`).
    kaslr_shift: int | None = None
    #: One past the last byte of the running image (`_end`), runtime frame, or None.
    #: A measured `image_va_range` is anchored at its base, but its top is the
    #: architecture's reach, which on AArch64 runs past `_end` into vmalloc space,
    #: where image arithmetic yields a wrong address that still lands in RAM. So an
    #: IMAGE address at or above this prefers a verified walk, as an unmeasured
    #: window does. See `with_measured_image_end`.
    image_end: int | None = None
    #: The architecture's linear-map window for this translator's `va_bits`,
    #: resolved once at construction because `regime` reads it inside scans of
    #: millions of addresses. `init=False` keeps it consistent: `dataclasses.replace`
    #: does not forward `init=False` fields and re-runs `__post_init__`, so a copy
    #: with a new `va_bits` recomputes it, and no caller can pass a window that
    #: contradicts the width.
    linear_map_window: tuple[int, int] | None = field(
        init=False, compare=False, repr=False, default=None
    )
    #: The architecture's derived image window for this translator's `va_bits`,
    #: `kernel_version` and `kaslr_shift`, resolved once at construction like
    #: `linear_map_window` (deriving it parses a version string). Kept apart from
    #: `image_va_range` on purpose: `image_va_measured` is exactly
    #: ``image_va_range is not None``, and storing a derived window there would stop
    #: `translate` from preferring the walk.
    derived_image_window: tuple[int, int] | None = field(
        init=False, compare=False, repr=False, default=None
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "linear_map_window",
            self.arch.linear_map_va_range(va_bits=self.va_bits),
        )
        object.__setattr__(
            self,
            "derived_image_window",
            self.arch.runtime_kernel_image_va_range(
                self.kaslr_shift, va_bits=self.va_bits, kernel_version=self.kernel_version
            ),
        )

    @classmethod
    def for_dump(
        cls,
        arch: ArchDefinition,
        *,
        image_delta: int | None = None,
        phys_offset: int = 0,
        vmcoreinfo: object | None = None,
        inferred_va_bits: int | None = None,
        kernel_version: str | None = None,
        kaslr_shift: int | None = None,
    ) -> VirtualTranslator:
        """Build a translator, preferring what the kernel says about itself.

        *vmcoreinfo* is a `VMCoreinfoFacts` or None (typed loosely to avoid an import
        cycle); anything it publishes overrides the inferred arguments.
        *inferred_va_bits* is `DeshiftReport.va_bits`, used only where the note states
        no width (some builds, Android GKI among them, write no note at all); a
        disagreement is recorded on `va_bits_conflict`. *kernel_version* keys the image
        window's generation; without it the architecture answers with its lowest
        candidate window, which on post-6.6 arm64 misplaces image and module addresses
        unless the note's module region anchors the window. *kaslr_shift* moves both
        image windows onto the running image.

        The width is settled first because the linear-map default depends on it (an
        LA57 direct map is elsewhere). ``linear_map_measured`` is always False here: the
        base is `arch.default_linear_map_base`.
        """
        published = None if vmcoreinfo is None else _published_va_bits(arch, vmcoreinfo)
        va_bits, va_bits_conflict = _reconcile_va_bits(published, inferred_va_bits)
        linear_base = arch.default_linear_map_base(va_bits=va_bits)
        vmalloc_range: tuple[int, int] | None = None
        image_va_range: tuple[int, int] | None = None

        if vmcoreinfo is not None:
            image_delta, phys_offset, vmalloc_range, image_va_range = _published_layout(
                arch,
                vmcoreinfo,
                image_delta,
                phys_offset,
                va_bits=va_bits,
                kernel_version=kernel_version,
                kaslr_shift=kaslr_shift,
            )

        return cls(
            arch=arch,
            image_delta=image_delta,
            linear_map_base=linear_base,
            linear_map_measured=False,
            phys_offset=phys_offset,
            image_va_range=image_va_range,
            vmalloc_va_range=vmalloc_range,
            va_bits=va_bits,
            va_bits_conflict=va_bits_conflict,
            kernel_version=kernel_version,
            kaslr_shift=kaslr_shift,
        )

    @property
    def va_bits_conflict_warning(self) -> str | None:
        """`va_bits_conflict` as one operator-facing sentence, or None.

        A property, so the sentence cannot drift from the pair. This module does not
        log; `symbol_synthesis.translation._report_va_bits_conflict` surfaces it.
        """
        if self.va_bits_conflict is None:
            return None
        published, inferred = self.va_bits_conflict
        return VA_BITS_CONFLICT_WARNING.format(published=published, inferred=inferred)

    def with_image_delta(self, image_delta: int) -> VirtualTranslator:
        """Return a copy carrying *image_delta*, leaving everything else alone.

        `replace` keeps every other field, including an attached walker.
        """
        return replace(self, image_delta=image_delta)

    def with_walker(self, walker: PageTableWalker) -> VirtualTranslator:
        """Return a copy that can resolve vmalloc, leaving everything else alone.

        Separate from construction because the walker's anchor is
        ``swapper_pg_dir``, which the pipeline recovers *using* a translator --
        so the vmalloc-capable translator can only exist after the
        image-and-linear one has done its work.
        """
        return replace(self, walker=walker)

    def with_image_end(self, image_end: int) -> VirtualTranslator:
        """Return a copy carrying the measured runtime *image_end* (`_end`)."""
        return replace(self, image_end=image_end)

    def with_measured_image_end(self, anchor_va: int) -> VirtualTranslator:
        """A copy whose `image_end` the verified walk measured, or this one unchanged.

        *anchor_va* is a runtime image VA whose arithmetic is already proven (`init_task`,
        which the walker's `self_test` checked); the first page above it where walk and
        image delta disagree is the end of the image as mapped. An error either way is
        harmless: above the end the walk goes first and declines to the same arithmetic.
        """
        end = self._contiguous_image_end(anchor_va)
        return self if end is None else self.with_image_end(end)

    def _contiguous_image_end(self, anchor_va: int) -> int | None:
        """The first page above *anchor_va* the walk does not map by the image delta.

        None when the measurement does not apply, when the anchor itself is not
        mapped by the delta, or when the agreement runs to the window's top --
        then there is no end inside the window to report.
        """
        image, walker, delta = self._image_range, self.walker, self.image_delta
        if not self.image_va_measured or image is None or walker is None or delta is None:
            return None
        start = self.arch.mask_pointer(anchor_va) & ~((1 << walker.fmt.page_shift) - 1)
        return _measured_image_end(walker, delta, image, start)

    def _past_image_end(self, va: int) -> bool:
        """Whether *va* lies at or above the measured `image_end` (False if unknown)."""
        return self.image_end is not None and va >= self.image_end

    @property
    def _image_range(self) -> tuple[int, int] | None:
        """The image window to classify against, measured or derived, or None.

        Both bounds are inclusive. None means the architecture states no image window at
        this width (`Capability.KERNEL_IMAGE_WINDOW`), and `regime` then falls through.
        The derived window is resolved in `__post_init__`, so this is a field read.
        """
        if self.image_va_range is not None:
            return self.image_va_range
        return self.derived_image_window

    @property
    def image_va_measured(self) -> bool:
        """Whether ``image_va_range`` was measured rather than derived from *arch*.

        Provenance lives in the field's None-ness, because `_image_range` derives a
        window when it is absent. Read-only: set ``image_va_range`` to mark one measured.
        """
        return self.image_va_range is not None

    def in_image_window(self, va: int) -> bool:
        """Whether *va* lies inside the kernel image window, measured or derived.

        Not ``regime(va) is MapRegime.IMAGE``: on x86-32 the linear window contains the
        image window, so ``regime`` names every image address LINEAR. Unlike `translate`
        this accepts a derived window, since nothing arithmetic follows it; such a window
        can be too wide (x86_64's contains the non-KASLR ``MODULES_VADDR``), so a caller
        that must not act on a reconstruction should also check ``image_va_measured``.
        Inclusive; False for a non-kernel address or when the arch states no window.
        """
        masked = self.arch.mask_pointer(va)
        if not self.arch.is_kernel_va(masked):
            return False
        image = self._image_range
        return image is not None and image[0] <= masked <= image[1]

    def in_image_by_walk(self, va: int) -> bool:
        """`in_image_window`, unless a verified walker maps *va* elsewhere than the image does.

        Only the image delta maps image memory, so a walked physical address other than
        ``va - image_delta`` proves *va* is not image memory however wide the window --
        which a derived window gets wrong where modules load around the image. An
        unmapped *va*, or no walker or delta, keeps the window's answer.
        """
        if not self.in_image_window(va):
            return False
        if self.walker is None or self.image_delta is None:
            return True
        masked = self.arch.mask_pointer(va)
        walked = self.walker.walk(masked)
        return walked is None or walked == masked - self.image_delta

    def _walked_unless_proven(self, va: int, *, proven: bool) -> int | None:
        """The verified walker's answer where a regime's constants are unproven, else None.

        Both regimes fail the same way -- a confidently wrong number, undetectable from
        the address -- so a verified walk goes first. None means "no walked answer", and
        callers fall back to their arithmetic, so reach is only ever added.
        """
        if proven or self.walker is None:
            return None
        return self.walker.walk(va)

    def regime(self, va: int) -> MapRegime | None:
        """Classify *va*, or None when it is not a kernel address at all.

        The linear map is tested first: on AArch64 it sits below the image and on x86_64
        between the direct-map floor and the image, so ordering by range serves both.
        Both windows are resolved at construction for this translator's `va_bits`
        (`linear_map_window`, `_image_range`), so an LA57 dump is classified against the
        5-level direct map without a per-address derivation. The image window is
        inclusive; when absent the address falls through to the vmalloc test rather
        than being handed the image delta.

        Without published vmalloc bounds, any other kernel address is VMALLOC by
        elimination, which tells "needs a page-table walk" apart from "not a kernel
        address".
        """
        masked = self.arch.mask_pointer(va)
        if not self.arch.is_kernel_va(masked):
            return None

        linear = self.linear_map_window
        if linear is not None and linear[0] <= masked <= linear[1]:
            return MapRegime.LINEAR

        image = self._image_range
        if image is not None and image[0] <= masked <= image[1]:
            return MapRegime.IMAGE

        vmalloc = self.vmalloc_va_range
        if vmalloc is not None:
            return MapRegime.VMALLOC if vmalloc[0] <= masked < vmalloc[1] else None
        return MapRegime.VMALLOC

    def translate(self, va: int) -> int | None:
        """Return the physical address for *va*, or None when unreachable.

        None covers three situations -- not a kernel address, a regime whose constants
        are unknown, and a walk-only address with no walker -- so a caller that needs to
        tell them apart should ask :meth:`regime` first.

        Where a regime's constants are known but unproven -- IMAGE with a derived window
        or at/above the measured `image_end`, LINEAR with the link-time
        ``linear_map_base`` -- a verified walk goes first, because arithmetic there can
        return a confidently wrong number: a release-less derived arm64 window can lie
        inside module space, and x86_64 ``CONFIG_RANDOMIZE_MEMORY`` moves
        ``page_offset_base`` away from its default. A declined walk falls back to the
        arithmetic, so reach is never removed. ``regime`` still labels such addresses.

        VMALLOC, and a kernel address outside every published window (the CPU entry
        area or fixmap), have no formula: only a verified walk answers them.
        """
        masked = self.arch.mask_pointer(va)
        regime = self.regime(masked)
        if regime is MapRegime.LINEAR:
            walked = self._walked_unless_proven(masked, proven=self.linear_map_measured)
            if walked is not None or self.linear_map_base is None:
                return walked
            phys = (masked - self.linear_map_base) + self.phys_offset
        elif regime is MapRegime.IMAGE:
            proven = self.image_va_measured and not self._past_image_end(masked)
            walked = self._walked_unless_proven(masked, proven=proven)
            if walked is not None or self.image_delta is None:
                return walked
            phys = masked - self.image_delta
        elif self.walker is None or (regime is None and not self.arch.is_kernel_va(masked)):
            return None
        else:
            return self.walker.walk(masked)

        return phys if phys >= 0 else None

    def walk_anchor_format(self, page_size: int | None = None) -> PagingFormat | None:
        """The page-table layout for this translator, or None to decline.

        Threads `va_bits` to the architecture so callers building a walker do not
        each have to remember where the level count comes from.
        """
        return self.arch.paging_format(va_bits=self.va_bits, page_size=page_size)


#: `_measured_image_end`'s memo, keyed weakly on the walker so no entry, and
#: nothing of the walker's dump, outlives the walker.
_IMAGE_END_MEMO: WeakKeyDictionary[
    PageTableWalker, dict[tuple[int, tuple[int, int], int], int | None]
] = WeakKeyDictionary()


def _measured_image_end(
    walker: PageTableWalker,
    delta: int,
    image: tuple[int, int],
    start: int,
) -> int | None:
    """`_walk_image_end`, memoised for as long as an equal walker is alive.

    Every tier of a run attaches an equal walker (same dump, format and root) with
    the same delta, window and anchor, so a run measures once. Weak keys keep the
    memo from pinning walkers and their dumps' mmaps.
    """
    memo = _IMAGE_END_MEMO.setdefault(walker, {})
    key = (delta, image, start)
    if key not in memo:
        memo[key] = _walk_image_end(walker, delta, image, start)
    return memo[key]


def _walk_image_end(
    walker: PageTableWalker,
    delta: int,
    image: tuple[int, int],
    start: int,
) -> int | None:
    """`VirtualTranslator._contiguous_image_end`'s walk from page-aligned *start*.

    Stepped a whole leaf at a time where the format reports leaf sizes: a leaf
    maps contiguously, so when its first page agrees with the delta every page
    in it does, and the first disagreeing page is the one a page-by-page walk
    would stop at.
    """
    va = start
    while image[0] <= va <= image[1]:
        step = _agreeing_span(walker, va, delta)
        if step is None:
            break
        va += step
    return va if start < va <= image[1] else None


def _agreeing_span(walker: PageTableWalker, va: int, delta: int) -> int | None:
    """Bytes from *va* to the end of its mapping when the walk agrees with *delta*, else None.

    The leaf's remainder where `walk_with_permissions` reports leaf sizes,
    one page otherwise.
    """
    if not walker.fmt.states_execute_permission:
        return (1 << walker.fmt.page_shift) if walker.walk(va) == va - delta else None
    mapping = walker.walk_with_permissions(va)
    if mapping is None or mapping.phys != va - delta:
        return None
    return (va & ~(mapping.leaf_size - 1)) + mapping.leaf_size - va


def banner_image_delta(symbols: Mapping[str, int], banner_phys: int | None) -> int | None:
    """The kernel image's VA-to-PA delta (`VirtualTranslator.image_delta`) from ``linux_banner``.

    ``linux_banner`` sits in ``.rodata``, so its two addresses fix the delta for the
    whole image. None when either is missing (a zero VA counts as missing). No bound
    is applied: a page-cached banner from a never-booted image gives a wrong delta
    that stays in range, so callers vet the banner and test what the delta reads.
    """
    banner_va = symbols.get("linux_banner")
    if not banner_va or banner_phys is None:
        return None
    return banner_va - banner_phys


#: The running idle task's ``comm``, terminator included. ``init_task`` renames
#: itself from the compiled-in ``swapper`` to ``swapper/0`` once SMP boot runs,
#: so a copy of ``init_task`` whose comm is still bare ``swapper`` belongs to a
#: kernel image that never booted.
RUNNING_IDLE_COMM = IDLE_TASK_COMMS[0].encode() + b"\x00"
#: The window needle when no ``comm`` offset is known: ``swapper/`` and a CPU number.
_IDLE_COMM_PREFIX = RUNNING_IDLE_COMM.split(b"/")[0] + b"/"
#: `DeltaAgreement` labels for the two ``init_task`` checks.
AGREEMENT_INIT_TASK_COMM = "init_task.comm:swapper/0"
AGREEMENT_INIT_TASK_WINDOW = "init_task:swapper"
#: How far past ``init_uts_ns`` / ``linux_proc_banner`` the release must occur.
_RELEASE_SPAN = 512


@dataclass(frozen=True)
class DeltaAgreement:
    """What one image delta reads back at other symbols (`image_delta_agreements`).

    *places_running_init_task* is the deciding check; *labels* names every
    check that passed, the ``init_task`` one included, as evidence.
    """

    places_running_init_task: bool
    labels: tuple[str, ...] = ()


#: The agreement of a delta that reads nothing back.
NO_AGREEMENT = DeltaAgreement(places_running_init_task=False)


def image_delta_agreements(
    dump: MemoryDump,
    delta: int,
    symbols: Mapping[str, int],
    *,
    release: str,
    comm_offset: int | None = None,
) -> DeltaAgreement:
    """What reads back correctly at other symbols of *symbols* under image *delta*.

    *delta* must be in the same frame as *symbols* (``phys = va - delta``),
    which holds by construction when it was measured against the table's own
    ``linux_banner``: any KASLR slide then cancels. ``init_task`` is placed when,
    with *comm_offset* (``task_struct.comm`` from BTF), its comm reads exactly
    `RUNNING_IDLE_COMM`, or, without one, ``swapper/`` occurs within `WINDOW_CAP`
    of its base. Each of ``init_uts_ns`` / ``linux_proc_banner`` the table names
    showing *release* adds a ``"<name>:release"`` label. Unreadable addresses
    agree with nothing.
    """
    init_task = _init_task_agreement(dump, delta, symbols.get("init_task"), comm_offset)
    # Literal keys, not a loop over names: the symbol-completion audit
    # (`experiments/symbol_completion_matrix.py`) must see which names are read.
    release_symbols = (
        ("init_uts_ns", symbols.get("init_uts_ns")),
        ("linux_proc_banner", symbols.get("linux_proc_banner")),
    )
    releases = tuple(
        f"{name}:release"
        for name, va in release_symbols
        if release and va and release.encode() in read_or_empty(dump, va - delta, _RELEASE_SPAN)
    )
    labels = ((init_task,) if init_task else ()) + releases
    return DeltaAgreement(places_running_init_task=init_task is not None, labels=labels)


def _init_task_agreement(
    dump: MemoryDump, delta: int, init_task_va: int | None, comm_offset: int | None
) -> str | None:
    """The ``init_task`` label *delta* earns, or None (see `image_delta_agreements`)."""
    if not init_task_va:
        return None
    base = init_task_va - delta
    if comm_offset is not None:
        comm = read_or_empty(dump, base + comm_offset, len(RUNNING_IDLE_COMM))
        return AGREEMENT_INIT_TASK_COMM if comm == RUNNING_IDLE_COMM else None
    if _IDLE_COMM_PREFIX in read_or_empty(dump, base, WINDOW_CAP):
        return AGREEMENT_INIT_TASK_WINDOW
    return None


def read_or_empty(dump: MemoryDump, phys: int, size: int) -> bytes:
    """Up to *size* bytes at *phys* (`MemoryDump.read_chunk`); empty when negative or unreadable."""
    if phys < 0:
        return b""
    try:
        return dump.read_chunk(phys, size)
    except Exception as exc:  # noqa: BLE001 - any read failure is "nothing there"
        logger.debug("Agreement read at %#x failed: %s", phys, exc)
        return b""


def image_displaced_phys(
    anchor_phys: int,
    anchor_va: int,
    target_va: int,
    *,
    max_phys: int | None = None,
) -> int | None:
    """*target_va*'s physical address displaced from one known pairing, or None.

    The static image is contiguous in virtual and physical space, so
    ``phys(target) = anchor_phys + (target_va - anchor_va)`` and any KASLR slide
    cancels. *max_phys* is a half-open upper bound, like
    ``dump.format.physical_ranges()``: a page-cached ``linux_banner`` from a
    never-booted image displaces the anchor and can push every derived address past
    end-of-RAM. None below zero or at/above *max_phys*.
    """
    phys = anchor_phys + (target_va - anchor_va)
    if phys < 0:
        return None
    if max_phys is not None and phys >= max_phys:
        return None
    return phys


def read_image_displaced(
    dump: MemoryDump,
    anchor_phys: int,
    anchor_va: int,
    target_va: int,
    size: int,
    *,
    max_phys: int | None,
    offset: int = 0,
) -> bytes | None:
    """*size* bytes at *target_va* + *offset*, displaced from one known pairing.

    *max_phys* bounds *target_va*'s address (`image_displaced_phys`), not *offset*.
    *target_va* must come from the same symbol table as *anchor_va*, so the table's
    frame cancels. A refused translation or read returns None rather than raising.
    """
    phys = image_displaced_phys(anchor_phys, anchor_va, target_va, max_phys=max_phys)
    if phys is None:
        return None
    try:
        return dump.read(phys + offset, size)
    except Exception as exc:  # noqa: BLE001 - any read failure is a refusal
        logger.debug("Displaced read at %#x failed: %s", phys + offset, exc)
        return None


def _legacy_translator(
    arch: ArchDefinition, page_offset_base: int, phys_base: int
) -> VirtualTranslator:
    """The walker-less translator `translate_va_to_pa`'s signature describes.

    The architecture decides whether a load base gives an image delta (x86_64
    subtracts it from `__START_KERNEL_map`; AArch64 declines). The linear base comes
    from callers of mixed provenance, so it is marked unproven; with no walker
    attached, that changes nothing.
    """
    return VirtualTranslator(
        arch=arch,
        image_delta=arch.image_delta_from_phys_base(phys_base),
        linear_map_base=page_offset_base,
        linear_map_measured=False,
        phys_offset=0,
    )


def translate_va_to_pa(
    va: int,
    page_offset_base: int,
    arch_name: str = "x86_64",
    phys_base: int = 0,
) -> int | None:
    """Translate a kernel VA, keyed by architecture name, or None.

    For callers holding a ``page_offset_base`` and ``arch_name`` rather than an
    ``ArchDefinition`` (the research algorithms and ``experiments/`` scripts). New
    code should build a :class:`VirtualTranslator`, which models vmalloc and the
    address width. This signature cannot state the width, so it is four-level only
    on x86_64; on AArch64, with no ``kimage_voffset``, it declines image and vmalloc
    addresses. The image delta is ``arch.image_delta_from_phys_base``.
    """
    from pakunoda.arch.registry import get_arch

    arch = get_arch(arch_name)
    # An architecture with no modelled linear map cannot answer this signature
    # at all: `page_offset_base` would have nothing to be the base of.
    if arch is None or arch.linear_map_va_range() is None:
        return None
    return _legacy_translator(arch, page_offset_base, phys_base).translate(va)
