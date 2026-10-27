"""One kernel virtual-to-physical translation, shared by everything that needs it.

Four implementations of this existed. They disagreed, and two of them were
wrong in mirror-image ways:

* ``data_symbols._va_to_phys`` branched on ARM64 literals under a guard that
  only tested ``pointer_size == 8``. On x86_64 every genuine kernel VA sits at
  or above the ARM64 linear-map ceiling, so the linear branch never fired and a
  direct-map pointer such as ``0xffff8880_00000000`` silently took the
  kernel-image delta -- the wrong translation, reachable whenever
  ``CONFIG_KALLSYMS_ALL=n`` sends the pipeline down the synthesis route.
* ``research.structural.direct_mapping._translate_aarch64`` had the opposite
  hole: no upper bound and no kernel-image regime, so any address above the
  linear map was translated as though it were inside it.
* ``profile_probe`` carried its own copy of the x86_64 direct-map bounds.
* ``direct_mapping._translate_x86_64`` was the one that got its architecture
  right, and it is the implementation this module generalises.

The generalisation is the point. Those three keyed their behaviour on
``arch.name`` string comparisons; :class:`VirtualTranslator` reads ranges off
:class:`~pakunoda.arch.base.ArchDefinition` instead, so adding an architecture
means adding an ``ArchDefinition``, not editing a translator.

Three regimes are modelled, and the third matters as much as the first two.
``VMALLOC`` is recognised and then declined: ``struct module`` lives in the
module's own vmalloc allocation, and returning a plausible-looking wrong
address for it is what previously made Volatility walk the ``ftrace_events``
chain and report 1293 trace events as loaded modules. A caller that gets
``None`` knows it cannot reach the object; a caller that gets a number believes
it.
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

# The architecture constants below live in this generic module deliberately.
# They are the shared vocabulary of kernel VA layout, imported by name from the
# arch definitions, `profile_probe` and the research modules alike; relocating
# them would only move that import surface. This module itself no longer reads
# any of them -- the last self-use went when `translate_va_to_pa` started
# asking `ArchDefinition.image_delta_from_phys_base` for the image delta.

#: Pre-4.15 x86_64 used a fixed ``PAGE_OFFSET``; post-4.15 with
#: ``CONFIG_RANDOMIZE_MEMORY`` the base is randomised upward at 1 GiB
#: granularity. The low bound is the pre-4.15 constant so that CentOS 7 /
#: RHEL 7 (kernel 3.10) -- the pre-BTF case the profile gate most needs to
#: protect -- is covered.
X86_64_DIRECT_MAP_LO = 0xFFFF_8800_0000_0000
X86_64_DIRECT_MAP_HI = 0xFFFF_C87F_FFFF_FFFF
#: The same window on an LA57 kernel, where the wider virtual address moves the
#: direct map 119.5 PB down and grows it from 64 TB to 32 PiB.
#: ``__PAGE_OFFSET_BASE_L5`` is ``0xff11000000000000`` and the region runs
#: ``2**55 - 1`` bytes above it, which is exactly ``0xff90ffffffffffff``
#: (Documentation/arch/x86/x86_64/mm.rst). Every ``page_offset_base`` measured
#: on six LA57 dumps, and each of those plus that machine's installed RAM,
#: lands inside these bounds; the widest consumes 44.8 % of them. Six is the
#: number measured, not the corpus total: the 2026-09-25 census of
#: ``NUMBER(pgtable_l5_enabled)`` counts 11 x86_64 LA57 images, and the other
#: five were not re-measured against these bounds.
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

    Both published-fact fetchers below start here. The `getattr` keeps this
    module from importing `VMCoreinfoFacts` -- the tests hand it bare stand-in
    objects and the pipeline hands it the real thing -- and the `Mapping` test
    refuses a note whose ``numbers`` is some other shape, rather than letting a
    `.get` fail inside an architecture.
    """
    numbers = getattr(vmcoreinfo, "numbers", None)
    if not isinstance(numbers, Mapping):
        return None
    return numbers


def _published_va_bits(arch: ArchDefinition, vmcoreinfo: object) -> int | None:
    """Ask *arch* to read the virtual address width out of the note.

    Which ``NUMBER()`` key states the address width is an architectural fact --
    AArch64 prints ``VA_BITS`` outright, x86_64 prints ``pgtable_l5_enabled``
    and leaves the reader to know that 5-level paging *is* a 57-bit address --
    so the architecture owns the mapping and this module only fetches the raw
    numbers. Reading those key names here instead would mean a third
    architecture with its own convention had to edit generic code, which is the
    "architecture as data" rule this package exists to keep.
    """
    numbers = _vmcoreinfo_numbers(vmcoreinfo)
    if numbers is None:
        return None
    return arch.va_bits_from_vmcoreinfo(numbers)


def published_image_delta(arch: ArchDefinition, vmcoreinfo: object) -> int | None:
    """Ask *arch* to read the kernel-image ``VA - PA`` delta out of the note.

    The counterpart to `_published_va_bits`, and public because the pipeline
    needs the same answer before it has a translator: the ``__ksymtab`` carve
    is handed a delta long before a page-table walk exists to derive one.

    Which ``NUMBER()`` key states the delta is architectural -- AArch64 prints
    ``kimage_voffset``, x86_64 prints ``phys_base`` and expects the reader to
    subtract it from ``__START_KERNEL_map`` -- so the architecture owns the
    mapping and this module only fetches the raw numbers.

    The delta this returns is a *runtime* fact. Both keys describe where the
    kernel was actually loaded, so an address resolved through it is in the
    runtime frame and still needs the KASLR slide taken off before it can join
    a link-frame symbol table.
    """
    numbers = _vmcoreinfo_numbers(vmcoreinfo)
    if numbers is None:
        return None
    return arch.image_delta_from_vmcoreinfo(numbers)


def _reconcile_va_bits(
    published: int | None, inferred: int | None
) -> tuple[int | None, tuple[int, int] | None]:
    """Settle the width, and say when the two sources disagreed.

    Returns `(va_bits, conflict)`, where *conflict* is `(published, inferred)`
    or None.

    **vmcoreinfo wins.** It is the kernel's own statement about itself, while
    the inferred width is a deduction from which link base best explains
    `_text` -- and on arm64 that deduction reads `VA_BITS_MIN`, which equals
    `VA_BITS` at 39 but not necessarily at 48, where a 52-bit kernel also
    answers 48. Preferring the deduction would let a reconstruction overrule a
    measurement.

    A disagreement is not resolved by that preference, only decided. One of the
    two readings is wrong, and which one is wrong changes the linear map, the
    level count and therefore every walk; silently taking either would leave a
    profile that looks complete and is built on a contradiction. So the pair is
    returned for the caller to report.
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
    """The image window and vmalloc span a published module region implies.

    Returns ``(image_va_range, vmalloc_range)``.

    On AArch64 `KIMAGE_VADDR == MODULES_END`, so a published module
    region states exactly where the image starts. Handing that base to
    the architecture rather than doing the arithmetic here is what
    keeps the measured window and the derived one the same shape: the
    reach is applied once, by the code that owns it, instead of a
    re-anchored start being paired with a span drawn from the base it
    replaced. Narrowing the start also narrows the top, so this can
    only make classification stricter.

    The decline is guarded rather than assigned through. A None
    from `kernel_image_va_range` means "this architecture cannot
    state where the image is at this width", which is not a
    measurement; writing it into `image_va_range` would leave
    `image_va_measured` reading False on a translator that did
    have a published image base, and `translate` would then answer
    the image regime by arithmetic instead of preferring the walk.
    Leaving the field None instead falls through to the derived
    window, which is the same answer the decline describes.
    `MODULES_END` is a link-time constant, so the anchored
    window is moved by the slide exactly as the derived one is.

    The module region is mapped by page tables just as vmalloc is,
    so it belongs to the same non-linear span. Keeping them
    separate would make a module-region address classify as "not a
    kernel address", when what is true of it is "needs a walk".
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

    Every field is a fact about the captured kernel rather than a constant, so
    a translator built from vmcoreinfo and one built from inferred values are
    the same object with different provenance.

    *image_delta* satisfies ``phys = va - image_delta`` for the kernel image.
    On AArch64 the kernel publishes it directly as ``kimage_voffset``; on
    x86_64 it is ``__START_KERNEL_map - phys_base``; without vmcoreinfo it is
    inferred from init_task's self-referential ``list_head``.

    *phys_offset* is the physical address the linear map starts at -- AArch64
    ``PHYS_OFFSET`` (``memstart_addr``), and zero on x86_64, where the direct
    map begins at physical zero.

    A ``None`` field means *unknown*, and every regime that depends on an
    unknown declines. That is deliberate: a translator missing its linear-map
    base must not fall back to the image delta, which is precisely the defect
    this module replaces.

    *Unknown* and *unproven* are different. A ``None`` field is unknown, and
    its regime declines unless a verified walk can answer it anyway. A field
    carrying the architecture's link-time default is known but unproven, which
    declining cannot express and arithmetic cannot detect -- so a walk is
    preferred over it instead. ``linear_map_measured`` and
    ``image_va_measured`` are what say which.
    """

    arch: ArchDefinition
    image_delta: int | None = None
    linear_map_base: int | None = None
    #: Whether ``linear_map_base`` was measured for this boot, or is only the
    #: architecture's link-time default. ``None`` cannot carry this distinction:
    #: it already means "this architecture describes no separate linear map"
    #: (see ``ArchDefinition.linear_map_va_range``), so an architecture that
    #: *does* describe one has no spare value left with which to say
    #: "unproven". See ``translate`` for what the default costs when it is
    #: wrong. LA57 x86_64 is the case where the two readings of ``None`` come
    #: apart: the architecture publishes a 5-level window but no trustworthy
    #: default base for it, so the base is ``None`` -- unknown -- while
    #: ``linear_map_window`` is a real range.
    #:
    #: **Nothing sets this ``True`` today, and that is a to-do rather than a
    #: limit.** The base is measurable: ``page_offset_base`` is an ordinary
    #: global in ``.data``, so it sits at an IMAGE address reachable through the
    #: image delta, and one 8-byte read there yields the running value. Do not
    #: read this field's default as a claim that it cannot be measured.
    #:
    #: Two traps for whoever does it. The address must come from **kallsyms**,
    #: not from vmcoreinfo: measured across all 20 corpus dumps, **no x86_64
    #: note publishes ``SYMBOL(page_offset_base)`` at all**, so the
    #: ``page_offset_base_symbol_va`` branch in the vmcoreinfo scanner is dead
    #: code here. And a kallsyms address arrives **de-shifted**, so it must be
    #: put back through ``ArchDefinition.reshift_va`` before it names anything
    #: in the dump -- reading the de-shifted address returns ``0`` on six of the
    #: sixteen x86_64 dumps and plausible garbage on the rest.
    #:
    #: Whatever eventually sets this ``True`` must do so from the same step that
    #: produced ``linear_map_base``: nothing structurally ties the two, so a
    #: measured-looking flag over a defaulted base would make ``translate``
    #: trust arithmetic that has earned nothing.
    linear_map_measured: bool = False
    phys_offset: int = 0
    #: Explicit **inclusive** ``[start, end]`` for the kernel image, when
    #: something measured it. Otherwise derived from the architecture -- and a
    #: derived window is a reconstruction, not a fact, so ``translate`` defers to
    #: a walker when this is ``None``, precisely because it is unmeasured.
    #:
    #: The convention is inclusive because
    #: ``ArchDefinition.kernel_image_va_range`` is, and the two are the same
    #: window from two provenances; they were half-open when the architecture
    #: published a floor and a span instead. A caller writing this field by hand
    #: must give the last address in the image, not one past it.
    image_va_range: tuple[int, int] | None = None
    #: Explicit ``[start, end)`` for vmalloc, e.g. from vmcoreinfo's
    #: ``VMALLOC_START``/``VMALLOC_END``. Used to *name* the regime; whether it
    #: can be answered depends on ``walker``.
    vmalloc_va_range: tuple[int, int] | None = None
    #: Virtual address width, where something measured it. Selects the number of
    #: page-table levels, and on x86_64 it is how LA57 arrives -- 5-level paging
    #: is a 57-bit virtual address.
    va_bits: int | None = None
    #: `(published, inferred)` when vmcoreinfo and the KASLR link base disagreed
    #: about that width, else None. `va_bits` above then carries the published
    #: reading, because vmcoreinfo is the kernel's own statement -- but the
    #: disagreement itself is a fact about the dump, and a translator that
    #: silently dropped it would present a contradiction as a clean answer. See
    #: `va_bits_conflict_warning` for the operator-facing rendering, and
    #: `_reconcile_va_bits` for why the published reading wins.
    va_bits_conflict: tuple[int, int] | None = None
    #: The kernel release, where something read one. It is the second half of
    #: the ``(width, generation)`` key the kernel-image window is drawn from,
    #: whose first half ``va_bits`` already is: on arm64 the link base moved
    #: with ``MODULES_VSIZE`` between 6.5 and 6.6, so a width alone names two
    #: disjoint windows and only the release chooses between them. ``None``
    #: means no release was available, which is answered by the narrowest
    #: modelled window rather than by a decline -- see
    #: ``ArchDefinition.kernel_image_va_range``.
    #:
    #: Carried on the translator for the reason ``va_bits`` is carried here
    #: rather than passed per call: ``_image_range`` is consulted once for every
    #: address ``regime`` classifies, inside scans that run to millions of
    #: iterations, so the release has to be settled at construction -- and,
    #: because settling the string is not the same as settling the window it
    #: keys, the window itself is resolved at construction too. See
    #: ``derived_image_window`` for what re-deriving it per address cost.
    kernel_version: str | None = None
    #: A verified page-table walker, or None. This is the only thing that makes
    #: the vmalloc regime answerable: it has no formula, so without a walk
    #: ``translate`` declines there exactly as it always did. Callers must
    #: confirm a walker with ``PageTableWalker.self_test`` before attaching one,
    #: because an unverified walk returning a plausible wrong address is the
    #: failure mode this module exists to prevent.
    walker: PageTableWalker | None = None
    #: The measured KASLR slide of the running image, where one is known. The
    #: image window is tested against *runtime* addresses, so both the derived
    #: window and a vmcoreinfo-anchored one are moved by it -- through
    #: `ArchDefinition.runtime_kernel_image_va_range`, which applies it only on
    #: an architecture whose link-frame window is narrower than its KASLR range
    #: and only for a slide under `max_kaslr_offset`. None is the link-frame
    #: window every translator had before (R233: sonic-master 6.1 arm64 runs
    #: 0x20aa5ae00000 above it, and every image pointer read as off-image).
    kaslr_shift: int | None = None
    #: One past the last byte of the running kernel image (`_end`), runtime
    #: frame, where something measured it; None otherwise (R245). A measured
    #: `image_va_range` is anchored at its base but its top is still the
    #: architecture's reach, which on AArch64 runs 128 MiB past `_end` into
    #: vmalloc space -- deb-arm64's `bpf_prog`s sit there, and image
    #: arithmetic hands them a wrong address that still lands in RAM. So an
    #: IMAGE-regime address at or above this defers to a verified walk first,
    #: exactly as an unmeasured window does (R27); below it, and whenever it
    #: is None, nothing changes. See `with_measured_image_end`.
    image_end: int | None = None
    #: The architecture's linear-map window for *this* translator's `va_bits`,
    #: resolved once at construction. Derived, never passed: it is the single
    #: answer `arch.linear_map_va_range(va_bits=...)` gives, cached because
    #: `regime` reads it inside the `module_kset` window scan's documented 2.6
    #: million iterations. The saving is real and worth keeping, but it is
    #: modest and the size is worth stating rather than assuming: measured over
    #: 300k iterations, min of 7, `regime` costs **248 ns** reading the cached
    #: field against **295 ns** calling `arch.linear_map_va_range(va_bits=...)`
    #: -- 16 %, or about 0.12 s over the full scan. Stripped of everything else
    #: `regime` does, the call is 62.7 ns against 22.7 ns for a bare attribute
    #: read, so 2.8x on the call and 16 % on the method that contains it. An
    #: earlier draft of this comment said "an order of magnitude", which is the
    #: ratio of neither measurement.
    #:
    #: `init=False` is what keeps it honest rather than merely fast.
    #: `dataclasses.replace` -- which `with_walker` and `with_image_delta` both
    #: go through -- does not forward `init=False` fields and does re-run
    #: `__post_init__`, so a copy that changes `va_bits` recomputes the window
    #: and a stale one cannot exist. Making it an ordinary field would let a
    #: caller pass a window that contradicts the width.
    linear_map_window: tuple[int, int] | None = field(
        init=False, compare=False, repr=False, default=None
    )
    #: The architecture's kernel-image window for this translator's `va_bits`
    #: and `kernel_version`, resolved once at construction. The `init=False`
    #: sibling of `linear_map_window`, built for the same reason and kept honest
    #: the same way -- `dataclasses.replace` does not forward `init=False`
    #: fields and does re-run `__post_init__`, so a copy that changes either
    #: half of the key recomputes the window and a stale one cannot exist.
    #:
    #: The saving here is larger than its sibling's, because the call it
    #: replaces parses a version string. Measured on this tree over 200k
    #: iterations, min of 7: `regime` cost **1.92 us** re-deriving the window
    #: with a release in hand and **1.05 us** without one, against **0.44 us**
    #: when a measured `image_va_range` meant no architecture call happened at
    #: all. Resolving the derived window here returns the first two to roughly
    #: that 0.44 us, so a translator built without vmcoreinfo no longer pays
    #: 4.4x per classified address for carrying the release that makes its
    #: window correct.
    #:
    #: **Derived, and it must stay separable from measured.** This is not
    #: written into `image_va_range`, even though `_image_range` returns one or
    #: the other: `image_va_measured` is exactly `image_va_range is not None`,
    #: and `translate` uses that flag to decide whether to prefer a page-table
    #: walk over image arithmetic. A derived window stored as a measured one
    #: would silently stop the walk from going first, which is the correctness
    #: regression this separation exists to prevent.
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

        *vmcoreinfo* is a :class:`~pakunoda.core.vmcoreinfo.VMCoreinfoFacts` or
        None; it is typed loosely to keep this module free of an import cycle
        through the scanner package. Anything it supplies overrides the
        inferred arguments, because a value the kernel printed beats one this
        codebase reconstructed.

        *inferred_va_bits* is the width the KASLR de-shift deduced from which
        link base explained `_text` -- `DeshiftReport.va_bits`. It exists
        because vmcoreinfo is not merely missing on some dumps but
        *structurally* absent on a whole class of them: Android GKI builds ship
        with `CONFIG_KEXEC` and `CONFIG_CRASH_DUMP` unset, so no note is written
        and the width has no published source at all. It is used only where
        vmcoreinfo did not state one, and a disagreement between the two is
        recorded on `va_bits_conflict` rather than resolved in silence.

        *kernel_version* is the release the pipeline already read from the
        banner or the utsname carve. It settles the *generation* half of the
        kernel-image window's key and is stored rather than consumed here, so
        that a translator asked to classify an address answers from the layout
        the captured kernel was built with. Omitting it is not an error: the
        architecture then answers with the lowest of its candidate windows --
        lowest rather than narrowest, since both candidates carry the same
        image reach and are exactly as wide as each other, so what makes the
        choice safe is that either is narrower than the union spanning them.
        The error that leaves is two-sided: on a post-6.6 arm64 image the
        release-free window refuses a genuine image address and accepts a
        module address in the same band as image. A vmcoreinfo note carrying a
        module region avoids it whatever the release says, because the
        anchoring below draws the window from the measured `MODULES_END`
        instead; a note without one does not.

        *kaslr_shift* is the measured image slide; it is stored on the
        translator and moves both the anchored and the derived image window
        onto the running image (see the field).

        The width is read first because the linear-map default depends on it:
        x86_64's link-time `page_offset_base` is a 4-level answer, and an LA57
        kernel maps physical memory somewhere else entirely. Asking for the
        base before knowing the width is how a 5-level dump would be handed a
        4-level constant. What vmcoreinfo publishes about the rest of the
        layout is read by `_published_layout`.

        ``linear_map_measured`` is never True on this path: nothing here reads
        the running `page_offset_base`, so the base is always
        `arch.default_linear_map_base`. See the field's own comment for why
        that is a to-do rather than a limit, and for the two traps (kallsyms
        not vmcoreinfo; de-shifted not runtime). It is written out rather than
        left to the field default because this is where the base is chosen --
        it documents that choice, it cannot enforce it.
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

        A property rather than a stored string so the sentence and the pair it
        describes cannot drift apart, and so a caller with no warning channel
        pays nothing for it.

        This is the *only* place the sentence is rendered, and `for_dump`
        deliberately does not report the conflict itself: this module computes
        and does not log, so the surfacing that keeps a disagreement from being
        dropped in silence belongs to the caller. `synthesize_data_symbols`,
        the one caller, logs it unconditionally and adds it to its warning sink
        when it has one.
        """
        if self.va_bits_conflict is None:
            return None
        published, inferred = self.va_bits_conflict
        return VA_BITS_CONFLICT_WARNING.format(published=published, inferred=inferred)

    def with_image_delta(self, image_delta: int) -> VirtualTranslator:
        """Return a copy carrying *image_delta*, leaving everything else alone.

        `replace` rather than a field-by-field copy: the hand-written version
        silently dropped any field added after it was written, which is how a
        translator would lose its walker by being handed a delta.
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

        *anchor_va* is a runtime VA inside the image whose image arithmetic is
        already proven -- `init_task`, which the walker's own `self_test`
        checked. From its page upward the walk and the arithmetic agree until
        the image mapping ends; the first page where they part (or the walk
        declines) is the end of the image *as mapped*: `_end` on AArch64, where
        the data segment ends there, and at worst a page bound elsewhere.
        Measured only where it can matter -- a measured window with a walker
        and a delta attached -- and an error in either direction is harmless:
        above the end the walk answers first and its decline falls back to the
        same arithmetic, so reach is never removed.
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

        None means the architecture declines to state where the image is at
        this width -- `Capability.KERNEL_IMAGE_WINDOW` -- and `regime` must then
        fall through rather than name a regime it cannot place. Both bounds are
        inclusive, in either provenance.

        The derived answer is asked for with this translator's own `va_bits`
        *and* `kernel_version`, because the arm64 link base moves with both and
        answering from either alone picks a window up to 1.875 GiB away from the
        real one. It is asked for once, in `__post_init__`, and read out of
        `derived_image_window` here: this property is consulted once per address
        `regime` classifies, and re-deriving the window per address made a
        release-carrying translator 4.4x more expensive than one whose window
        was measured. Preferring the measured field over the resolved derived
        one is a two-field read, which is what keeps the two provenances
        distinguishable at no cost.
        """
        if self.image_va_range is not None:
            return self.image_va_range
        return self.derived_image_window

    @property
    def image_va_measured(self) -> bool:
        """Whether ``image_va_range`` was measured rather than derived from *arch*.

        The image regime carries its provenance in the range's own
        ``Optional``-ness rather than in a flag, because ``None`` there is
        load-bearing beyond provenance: ``_image_range`` derives the window from
        the architecture when it is absent, so replacing the field with a flag
        would mean always materialising a window and would change what
        ``regime`` classifies on. Naming the question is what lets the two
        regimes read alike at the one place that asks it.

        Read-only, unlike its sibling ``linear_map_measured``: to make a window
        measured, set ``image_va_range``, not this.
        """
        return self.image_va_range is not None

    def in_image_window(self, va: int) -> bool:
        """Whether *va* lies inside the kernel image window.

        This is the question several call sites ask; ``regime(va) is
        MapRegime.IMAGE`` is not it, and the difference is invisible until the
        windows overlap. ``regime`` names *how* an address is mapped and tests
        the linear map first, because on AArch64 and x86_64 the linear and
        image windows are disjoint and ordering by range is what lets one
        implementation serve both. On x86-32 they are not disjoint: the linear
        window ``[0xc0000000, 0xcffeffff]`` wholly *contains* the derived image
        window ``[0xc0100000, 0xcc0fffff]``, because the i386 kernel image
        genuinely lives inside lowmem. Every image address there is therefore
        classified ``LINEAR`` -- correctly, and translated correctly too, since
        the linear formula yields the right physical address -- which leaves
        ``MapRegime.IMAGE`` unreachable on i386 and makes ``is
        MapRegime.IMAGE`` answer False for every address in the image. The
        classification is right; only its use as an image-membership test is
        wrong. This predicate is that test, asked of the window directly and so
        indifferent to which regime wins the ordering.

        **A derived window is accepted here, unlike in ``translate``.** That
        asymmetry is deliberate and it is the one design choice this method
        makes. ``translate`` prefers a page-table walk wherever
        ``image_va_measured`` is False because there the window selects
        *arithmetic*: its own docstring records a derived AArch64 window, keyed
        on a release that could not be read, sitting 1.875 GiB below the true
        base and handing a module address the image delta -- a confidently
        wrong physical address that nothing downstream can tell from a right
        one. Nothing arithmetic follows this predicate. It only ever admits or
        rejects a candidate, and both error directions end in a decline the
        pipeline reports rather than in a plausible number: too small loses a
        genuine anchor, too large rejects a genuine module.

        Requiring a measured window would also not be the conservative choice
        it looks like. A measurement reaches ``image_va_range`` from exactly
        two places -- ``kallsyms_anchors._image_translator``, from live
        ``_stext``/``_end``, and ``for_dump``, where a vmcoreinfo module region
        anchors the base -- so on a translator built without either, a
        measured-only predicate would answer False everywhere and silently turn
        each caller's test into a no-op. For the one caller whose IMAGE branch
        is a *rejection* (``data_symbols._walk_module_ring``) that no-op is
        fail-open, which is the very failure this predicate exists to close. A
        filter that cannot fire is worse than an approximate one.

        Provenance stays separable regardless: ``image_va_measured`` still
        answers it, and a caller that must not act on a reconstruction should
        consult that flag rather than expect this predicate to have consulted
        it. The known cost of accepting a derivation is that a derived window
        can be too wide -- x86_64's spans ``0xffffffff80000000`` to
        ``0xffffffffbfffffff`` and so contains the non-KASLR ``MODULES_VADDR``
        of ``0xffffffffa0000000``, which is why ``_walk_module_ring``
        documents preferring a measured range where one exists.

        The window read is ``_image_range``'s -- measured ``image_va_range``
        when something set one, else the construction-time
        ``derived_image_window`` -- tested inclusively at both ends, the
        convention both publish. False when the architecture states no window
        at this width at all (``Capability.KERNEL_IMAGE_WINDOW``), matching
        ``regime``'s refusal to name IMAGE there, and False for an address that
        is not a kernel address, so no caller has to pre-filter.
        """
        masked = self.arch.mask_pointer(va)
        if not self.arch.is_kernel_va(masked):
            return False
        image = self._image_range
        return image is not None and image[0] <= masked <= image[1]

    def in_image_by_walk(self, va: int) -> bool:
        """`in_image_window`, unless a verified walker maps *va* elsewhere than the image does.

        Only the image delta maps image memory, so a walked physical address
        that differs from ``va - image_delta`` proves *va* is not image memory,
        however wide the window. That is what a *derived* window gets wrong
        (R249): on Pixel 7 Android it spans the modules loaded around the
        image, and 305 of 320 real modules counted as image-resident, so the
        real `modules` ring was rejected and a decoy ring was published. An
        unmapped *va* (the walk declines) or a translator without a walker
        keeps the window's answer, so a genuine image address is never
        reclassified.
        """
        if not self.in_image_window(va):
            return False
        if self.walker is None or self.image_delta is None:
            return True
        masked = self.arch.mask_pointer(va)
        walked = self.walker.walk(masked)
        return walked is None or walked == masked - self.image_delta

    def _walked_unless_proven(self, va: int, *, proven: bool) -> int | None:
        """The MMU's own answer, wherever a regime's constants are unproven.

        One rule serving both regimes, because both fail the same way: a
        confidently wrong number rather than a decline, undetectable from the
        address alone. ``translate`` documents the two measured failures. So
        where a *verified* walker is attached, it goes first.

        ``None`` means "no walked answer", and both callers fall back to their
        arithmetic, so reach is only ever added.
        """
        if proven or self.walker is None:
            return None
        return self.walker.walk(va)

    def regime(self, va: int) -> MapRegime | None:
        """Classify *va*, or None when it is not a kernel address at all.

        The linear map is tested first because on AArch64 it sits *below* the
        image, while on x86_64 it sits *above* the direct-map floor and below
        the image -- ordering by range rather than by architecture is what lets
        one implementation serve both.

        The window comes from `linear_map_window`, resolved once at
        construction for this translator's `va_bits`, so an LA57 dump is
        classified against the 5-level direct map rather than the 4-level one.
        Reading the resolved field rather than re-asking the architecture keeps
        this loop-body free of a method call. The image window is resolved the
        same way and for the same reason -- `_image_range` returns either the
        measured `image_va_range` or the construction-time
        `derived_image_window`, so neither branch calls into the architecture
        here.

        The image window is tested inclusively at both ends, because that is the
        convention `ArchDefinition.kernel_image_va_range` and `image_va_range`
        both publish. An absent window -- an architecture that cannot state
        where the image is at this width -- falls through to the vmalloc test
        rather than claiming IMAGE: an address it cannot place still needs a
        walk, and naming it IMAGE would hand it the image delta.

        With no published vmalloc bounds, anything in kernel space that is
        neither linear nor image is non-linearly mapped by elimination. Naming
        it VMALLOC rather than None is what lets a caller distinguish "needs a
        page-table walk" from "not a kernel address", and both still decline.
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

        None covers three distinct situations -- not a kernel address, a
        regime whose constants are unknown, and vmalloc with no walker attached
        -- and callers that need to tell them apart should ask :meth:`regime`
        first.

        ``regime`` and ``translate`` deliberately part ways whenever a regime's
        constants are known but unproven -- on IMAGE when ``image_va_range`` is
        inferred rather than measured, and on LINEAR when ``linear_map_base`` is
        the architecture's link-time default rather than something measured for
        this boot. ``regime`` still labels the address by its regime -- callers
        such as ``recovery/kobject.py`` and ``recovery/list_sentinels.py`` key
        real decisions on that label, and changing it out from under them is not
        this fix's job. But *answering* an unproven regime by arithmetic risks a
        confidently wrong number, and both regimes have been measured doing it.

        On AArch64 a derived image window is keyed on the kernel release, and a
        dump whose release could not be read takes the narrowest candidate. On a
        post-6.6 kernel that window sits 1.875 GiB below the true base and lies
        wholly inside module space, so a real module address there reads as
        IMAGE and the image delta hands back the wrong physical address. On
        x86_64 ``CONFIG_RANDOMIZE_MEMORY`` moves ``page_offset_base`` away from
        the link-time default by a per-dump amount -- 726 GiB on ``alma-8``, and
        elsewhere in this corpus anywhere from 3288 GiB to 18781 GiB -- so the
        formula is wrong about the direct map on every 4-level x86_64 dump here.

        What makes that wrongness worth a walk is that arithmetic cannot see it:
        the formula returns a number, and the number looks like an address. What
        *does* see it needs no walk at all, and is the honest argument to make.
        ``alma-8`` is an 8 GiB machine; the formula places a direct-map object
        at physical **736 GiB**, the walk at 6 GiB. A physical address two
        orders of magnitude past installed memory is the tell, and unlike the
        walk's own self-consistency it does not assume the walker is right.

        A verified page-table walk is the MMU's own answer, so where one is
        attached it goes first; its ``None`` falls back to the arithmetic
        exactly as before, so reach is never removed.

        Past the measured `_end` the image window's top is reach, not a
        measurement, so the image arithmetic is unproven there too (R245).

        VMALLOC is the one regime with no formula. A walker answers it; without
        one this declines exactly as it did before walking existed. A kernel
        address outside every published window -- the CPU entry area or the
        fixmap, past the vmalloc bounds -- has no formula either; only a
        verified walk can map it, and without one it declines. Both share the
        last two branches below, which is why the walker test comes first and
        the kernel-address test applies only when ``regime`` named nothing.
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


#: `_measured_image_end`'s memo, keyed weakly on the walker so an entry -- and
#: with it nothing of the walker's dump -- outlives the run that built it.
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

    The synthesis and every post-merge tier attach an equal walker (same dump,
    format and root) with the same delta, window and anchor, so a run measures
    once. The memo is weak on the walker rather than a process-wide
    `lru_cache`, which held up to 16 walkers -- and their dumps' mmaps -- for
    the life of the process.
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
    """The kernel image's VA-to-PA delta, measured from ``linux_banner``.

    This is `VirtualTranslator.image_delta`: the number satisfying
    ``phys = va - image_delta`` for every address in the kernel image.
    ``linux_banner`` sits in ``.rodata``, inside that image, so its own pair of
    known addresses measures the delta for all of them. The same quantity is
    also carried by ``init_task.InitTaskResult.va_pa_delta`` and
    ``recovery.ksymtab.KsymtabFacts.va_pa_delta``; it is named here so the
    banner-anchored spelling is one concept rather than another private copy of
    the arithmetic this module's header records diverging.

    Returns None rather than guessing when either half is missing, and treats a
    ``linux_banner`` of zero as missing -- that is what a failed
    ``compute_banner_va`` leaves behind. A wrong delta places every derived
    address at a plausible-looking wrong one.

    No bound is applied to the result, and that is the difference from
    ``profile_probe.resolve_init_task_phys``, which mitigates the same hazard --
    a page-cached ``linux_banner`` from a never-booted kernel image displacing
    the anchor -- with a ``max_phys`` ceiling. That mitigation does not
    transfer: it works because a displaced *physical* anchor can be pushed past
    end-of-RAM, whereas a delta from a page-cached copy is merely wrong and
    stays in range. Callers defend instead by vetting which banner offset they
    pass and by testing what the delta produces, the way `kallsyms_anchors`
    reads ``kallsyms_num_syms`` back through an address it derived.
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
    ``linux_banner``: any KASLR slide then cancels.

    ``init_task`` is placed when, with *comm_offset* (``task_struct.comm``
    from BTF), its comm reads exactly `RUNNING_IDLE_COMM`, or, without one,
    ``swapper/`` occurs within `WINDOW_CAP` of its base. Each of
    ``init_uts_ns`` / ``linux_proc_banner`` the table names showing *release*
    adds a ``"<name>:release"`` label. Unreadable addresses agree with nothing.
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
    """*target_va*'s physical address, displaced from one known pairing.

    The whole static kernel image is contiguous in both virtual and physical
    space, so for any two symbols in it the virtual distance equals the
    physical one and any KASLR slide cancels::

        phys(target) = anchor_phys + (target_va - anchor_va)

    That is the *displacement device*: it needs no page-table walker and no
    architecture VA/PA constant, only one symbol whose physical location is
    known and whose link address the same source states.

    ``max_phys`` bounds the result above, **half-open**, matching the
    convention of ``dump.format.physical_ranges()``. It is the only part of
    this function that discriminates on physical evidence, and it exists for
    one specific hazard: a ``linux_banner`` copy belonging to a never-booted
    kernel image sitting in page cache displaces the anchor by that copy's own
    distance from the running image, which can push every derived address past
    end-of-RAM. A plausibility test on the derived value alone cannot catch
    that, because the anchor-to-target displacement is identical for every copy
    of the anchor.

    Returns None when the arithmetic lands below zero or at/above *max_phys*.
    Named here, beside `banner_image_delta`, because two modules derive
    addresses this way -- `profile_probe.resolve_init_task_phys` and
    `donor_data_symbols` -- and a bounds rule with two homes is a bounds rule
    that drifts.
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

    `image_displaced_phys` locates *target_va* -- the ``max_phys`` bound applies
    to it, not to *offset* -- and the dump is read there. Any refusal, of the
    translation or of the read, is ``None`` rather than an exception, so a
    caller measuring what it reads treats an unreadable address as unmeasured
    instead of crashing. *target_va* must come from the same symbol table as
    *anchor_va*, so that whatever frame that table is in cancels.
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

    The architecture owns whether a load base determines a delta and how:
    x86_64 subtracts it from `__START_KERNEL_map`, AArch64 declines because
    `kimage_voffset` is not derivable from one.

    ``linear_map_measured`` is False because provenance belongs to the caller,
    and the callers disagree: two pass a value `DirectMappingCalibrator` voted
    on from sampled dump pointers, while `experiments/calibrate_thresholds.py`
    falls back to a hardcoded link-time default. Unproven is the safe reading
    of a mixed set, and it is inert regardless -- this site attaches no walker.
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
    """Translate a kernel VA, keyed by architecture name.

    Kept for the callers that already have a ``page_offset_base`` and an
    ``arch_name`` in hand rather than an ``ArchDefinition`` -- the research
    algorithms and the ``experiments/`` scripts. New code should build a
    :class:`VirtualTranslator` directly, which is arch-data-driven and models
    the vmalloc regime this signature cannot express.

    The image delta is the architecture's answer, not this function's: it asks
    ``arch.image_delta_from_phys_base``. The point is uniformity with the rest
    of the package, and it closes a latent hazard rather than a live bug. The
    string test this replaced compared *arch_name* against ``"x86_64"``, so a
    caller spelling the architecture ``"amd64"`` -- a spelling `get_arch`
    accepts, per `arch.registry` -- resolved to a full x86_64 translator and
    was then handed no delta, silently declining every image address. Measured:
    no in-tree caller could reach it, because both research callers pass
    ``arch.name``, which is always the canonical spelling. Only an out-of-tree
    caller passing a raw alias was exposed; it now translates them.

    Behaviour is unchanged for a caller that already spelled the architecture
    ``x86_64``. For AArch64 the linear map now has the
    upper bound it always should have had: an address above
    ``0xffff7fff_ffffffff`` is in the image or in vmalloc, and this signature
    carries no ``kimage_voffset`` with which to translate either, so it
    declines instead of subtracting the linear base from an image address.

    Four-level x86_64 only, and structurally so: there is no parameter here in
    which to state the address width, so the architecture answers with its
    default window and an LA57 dump would be classified against the wrong one.
    Callers that might see a 5-level kernel must build a
    :class:`VirtualTranslator` with ``va_bits`` instead -- which is what the
    pipeline does, and why this legacy signature is left as it is rather than
    grown a seventh parameter.
    """
    from pakunoda.arch.registry import get_arch

    arch = get_arch(arch_name)
    # An architecture with no modelled linear map cannot answer this signature
    # at all: `page_offset_base` would have nothing to be the base of.
    if arch is None or arch.linear_map_va_range() is None:
        return None
    return _legacy_translator(arch, page_offset_base, phys_base).translate(va)
