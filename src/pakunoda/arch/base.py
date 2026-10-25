"""Architecture abstractions for pakunoda.

Each supported architecture is an ArchDefinition subclass providing:
- Pointer size, endianness, page size
- Scan regions for BTF and kallsyms in physical memory
- Kernel virtual address ranges
- Byte-order-aware magic bytes for scanning
"""

from __future__ import annotations

import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import TYPE_CHECKING

# Re-exported (the `X as X` form) so callers can take the decoder vocabulary
# from the same module as `ArchDefinition.decode_data_references`.
from pakunoda.arch.data_refs import DataReference as DataReference
from pakunoda.arch.data_refs import DataRefKind as DataRefKind
from pakunoda.arch.data_refs import DecodedFunction, no_decoder

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PagingFormat

#: The "this architecture aliases nothing" answer, shared rather than rebuilt
#: per call so `required_symbol_aliases` cannot hand a caller something it
#: could mutate. Immutable for the same reason `SYMBOL_RELEASE_RANGES` is: an
#: architecture's declarations are read by every stage of the pipeline, and a
#: dict handed out by a property is exactly the shape that acquires an entry
#: from one caller and surprises the next.
_NO_SYMBOL_ALIASES: Mapping[str, tuple[str, ...]] = MappingProxyType({})

#: The generic linker names each ``init_mm`` boundary member is initialised
#: from, keyed by member: ``start_code`` is ``_text`` (``_stext`` where a port
#: has no separate ``_text`` label before it, as on arm64) and ``brk`` is
#: ``_end``. The base answer of `init_mm_boundary_aliases`; a port whose
#: ``setup_arch`` stores a name of its own appends it there. Immutable for the
#: reason `_NO_SYMBOL_ALIASES` is.
GENERIC_INIT_MM_BOUNDARY_ALIASES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {"start_code": ("_text", "_stext"), "brk": ("_end",)}
)


class Endianness(Enum):
    """Byte order. Values are struct format characters."""

    LITTLE = "<"
    BIG = ">"

    def __str__(self) -> str:
        return self.name.lower()


class Capability(Enum):
    """A translation question the pipeline asks an architecture.

    Identifiers rather than sentences, so a caller can test for one particular
    gap and deduplicate across rungs. `CAPABILITY_GAP_PROSE` renders them.

    Deliberately only the questions whose *decline* changes what the pipeline
    may do. An empty `kimage_vaddr_candidates` or `inapplicable_required_symbols`
    is not a gap: both are documented as "no opinion", and reading silence
    there as a deficiency would over-report rather than fail closed.
    """

    #: `paging_format` declined, so no virtual address outside a linear map
    #: can be translated at all.
    PAGE_TABLE_WALK = "page_table_walk"

    #: `linear_map_va_range` declined, so a direct-map address cannot be told
    #: apart from a kernel-image one and would take the image delta.
    LINEAR_MAP_WINDOW = "linear_map_window"

    #: `default_linear_map_base` declined. The window may still be known while
    #: its base is not -- x86_64 under LA57 is exactly that -- so this is a
    #: separate question from `LINEAR_MAP_WINDOW`, not a consequence of it.
    LINEAR_MAP_BASE = "linear_map_base"

    #: `kernel_image_va_range` declined, so a statically-linked address cannot
    #: be told apart from a module or a vmalloc one. Recovery must refuse such
    #: an address rather than accept it: every image predicate in the pipeline
    #: is built on that window, and an architecture that cannot state it at this
    #: width has no narrower answer left to fall back to.
    KERNEL_IMAGE_WINDOW = "kernel_image_window"


#: Operator-facing wording for each gap. Kept beside the enum, as
#: `recovery.utsname` keeps its abstention prose beside the carve, so the
#: sentence and the fact it describes cannot drift apart.
CAPABILITY_GAP_PROSE: Mapping[Capability, str] = MappingProxyType({
    Capability.PAGE_TABLE_WALK: (
        "no page-table walk: virtual addresses outside the linear map cannot "
        "be translated"
    ),
    Capability.LINEAR_MAP_WINDOW: (
        "no linear-map window: direct-map addresses cannot be distinguished "
        "from kernel-image ones"
    ),
    Capability.LINEAR_MAP_BASE: (
        "no link-time linear-map base: the direct map's start is unknown at "
        "this virtual address width"
    ),
    Capability.KERNEL_IMAGE_WINDOW: (
        "no kernel-image window: statically-linked addresses cannot be "
        "distinguished from module or vmalloc ones at this virtual address "
        "width"
    ),
})


@dataclass(frozen=True)
class KimageReading:
    """One reading of where the kernel image was linked and where it ran.

    `resolve_kaslr` returns the same first two numbers as a bare tuple, and
    that tuple is what every existing caller consumes. This carries the third
    fact the tuple cannot: on an architecture whose link bases differ by
    virtual address width, the winning base *implies* `VA_BITS`, and that
    inference is thrown away the moment it is flattened to two integers.

    `va_bits` is None on an architecture that pins one width, which is not the
    same as "the width is unknown". x86_64 answers None here and settles the
    width elsewhere; only an architecture whose candidate table is keyed by
    width has anything to say.
    """

    kaslr_shift: int
    kimage_vaddr: int
    va_bits: int | None = None


def describe_capability_gaps(gaps: Iterable[Capability]) -> tuple[str, ...]:
    """Render gaps as operator prose, in a stable order.

    Sorted by the enum's value so a caveat list reads the same on every run;
    a `frozenset` has no order of its own and an unstable one would make two
    identical verdicts look different.
    """
    return tuple(
        CAPABILITY_GAP_PROSE[gap] for gap in sorted(gaps, key=lambda g: g.value)
    )


class ScannerWave(IntEnum):
    """Execution ordering for scanners.

    Lower wave numbers run first. Scanners within the same wave
    execute sequentially (mmap is not thread-safe).
    """

    DISCOVERY = 0      # Banner, DTB, arch detection
    PRIMARY = 1        # BTF, kallsyms
    SUPPLEMENTAL = 2   # Kernel config, vmcoreinfo
    VALIDATION = 3     # Cross-validation checks


@dataclass(frozen=True)
class ScanRegion:
    """A physical address range to scan in a memory dump."""

    start: int
    end: int
    alignment: int = 4
    description: str = ""

    def __post_init__(self) -> None:
        if self.start >= self.end:
            raise ValueError(f"start ({self.start:#x}) must be < end ({self.end:#x})")
        if self.alignment < 1:
            raise ValueError(f"alignment must be >= 1, got {self.alignment}")


def physical_regions(dump: MemoryDump, description: str) -> list[ScanRegion]:
    """Every segment of *dump* believed to be memory, as byte-aligned regions.

    Named for ``physical_ranges`` rather than for the dump, because the two are
    not the same thing and the difference is what this replaces. The idiom stood
    verbatim in ``ksymtab``'s string-anchor sweep and ``system_map``'s anchor
    sweep, and two more sweeps wrote a *wrong* version of it -- ``ScanRegion(
    start=0, end=len(dump))``, which bounds a **physical** range by a **file**
    length. Those are different numbers on any format with holes: measured, that
    clip covered only 74.99 % of an 8 GB x86 LiME capture, 49.99 % of a 4 GB one
    and 49.86 % of a 2 GB arm64 one, and it changed an answer -- the IKCONFIG
    sweep on ``arch_6.19.10`` found 3 hits and no config where the whole image
    holds 9 hits and two readable configs, both past the clip.

    ``physical_ranges`` rather than ``readable_ranges``: the dump's own scanners
    clip to the latter regardless, and the extra span an anchored ``/proc/kcore``
    reports there describes virtual memory, so a hit inside it is one a physical
    read refuses on the way to decoding it. Excluding it is a policy these
    callers are right about, which is the other half of why the name says
    ``physical`` -- a name promising "the whole dump" would hide the policy from
    the next caller.

    Alignment is 1 because every caller is looking for an ASCII or magic
    literal, which no linker promises to align.

    Lives here, beside ``ScanRegion``, rather than beside any one caller: it
    constructs ``ScanRegion``s, and ``recovery``, ``scanners`` and ``core`` all
    already depend on this module, so this is the only home that does not make
    one of them reach into another's internals.
    """
    return [
        ScanRegion(start=start, end=end, alignment=1, description=description)
        for start, end in dump.format.physical_ranges()
    ]


#: Radius the banner-local orientation tier reads around each banner hit. Eight
#: megabytes because the banner, the vmlinux BTF and the kallsyms tables are all
#: emitted into ``.rodata`` and sit within a few megabytes of one another, and
#: because a byte-order probe costs a sweep per order -- roughly 20 s per
#: gigabyte for the ``token_index`` one -- so reading the whole image to answer
#: a question the neighbourhood answers would spend the run's whole budget.
ORIENTATION_RADIUS: int = 8 * 1024 * 1024

#: What a banner-local window is for, carried on every region built from one so
#: a region cannot be mistaken for a whole-image sweep further down.
ORIENTATION_DESCRIPTION: str = "banner-local orientation window"


def banner_local_regions(
    dump: MemoryDump,
    hints: Sequence[int],
    radius: int = ORIENTATION_RADIUS,
    *,
    alignment: int = 8,
) -> tuple[ScanRegion, ...]:
    """Windows of *radius* bytes around each physical address in *hints*.

    The cheap tier of the architecture cascade probes bytes near the banner
    rather than the whole image. `ORIENTATION_RADIUS` is the default reach and
    the constant carries that argument; the four properties below are what make
    a window from this function safe to hand to `arch.orientation`, and each of
    them is a measurement rather than tidiness.

    **Starts are rounded up to *alignment*, and that is correctness.**
    ``orientation._token_index_candidates`` keeps only *even* offsets, because a
    ``token_index`` is a ``u16[256]`` and is 2-byte aligned in the image -- and
    that parity is relative to the window it is handed, which is the one
    assumption that module makes about its caller. Breaking it does not produce
    silence. Shifting every window start by +1 on ``victoria-v8.memdump.img``
    and ``victoria-v8.kcore.img`` scores ``little=0, big=1`` and publishes
    `Endianness.BIG` for a little-endian i386 image, because image-odd offsets
    are exactly where that image's phantom tables sit; +3 does the same, while
    +2 and +4 give the correct 2/0 LITTLE. `ScanRegion` will not do this for a
    caller: its ``__post_init__`` validates only ``start < end`` and
    ``alignment >= 1``, and the `alignment` field filters *match* addresses
    inside `MemoryDump.scan_pattern` rather than constraining `start`. Two is
    the correctness minimum, and this function enforces it rather than merely
    documenting it: an odd *alignment* leaves the rounding a no-op on odd starts
    and publishes the inverted byte order above, so 1, 3, 5 and 7 are refused
    alongside 0. The default of eight is headroom for a later probe that wants a
    word. The alignment holds in the **physical** frame, which is
    the frame `MemoryDump.read` addresses and the frame the kernel aligned
    ``token_index`` in -- not the file frame, which a LiME segment header
    offsets by an arbitrary amount.

    **No region spans a gap between two physical ranges.** Bytes read across a
    join are not physically contiguous, so a structure "found" straddling one is
    an artefact of the join and not something the kernel wrote. Measured on the
    CentOS 7 LiME capture, ``read(0x3fedf000, 0x2000)`` once returned 8192 bytes
    and raised nothing, although the second half physically lives at
    ``0x3ff00fe0`` and a ``0x20000``-byte hole -- 128 KiB, plus LiME's own
    32-byte segment header -- was elided on the way. `MemoryDump.read` now
    refuses that span outright: ``OutOfBoundsError: Read [0x3fedf000, +8192)
    leaves the physical range [0x100000, 0x3fee0000); the bytes past its end are
    not the continuation of that address``. That changes what the split is for.
    It is no longer the difference between an honest window and a spliced one --
    the read layer settles that now -- it is the difference between a probe that
    runs and one that raises. A +/-*radius* span crossing a boundary is
    therefore split into one region per range rather than clipped to their
    union, which is what keeps the legitimate bytes on both sides of the join
    readable at all.

    **Clipped to ``physical_ranges``, not ``readable_ranges``**, for
    `physical_regions`' reason and one of this tier's own. On
    ``victoria-v8.kcore.img`` the vmalloc ``PT_LOAD`` maps the same kernel
    ``.rodata`` under a second derived physical address, so a window reaching
    both counts the same BTF header and the same ``token_index`` twice. It
    inflates ``little`` only and so cannot flip an answer, but the counts *are*
    what this cascade publishes as evidence, and a doubled count is a wrong
    number in an audit trail.

    **Overlapping and adjacent windows are merged**, after clipping and within
    one range. Measured savings on the four Linux images of the validation set:
    30 %, 0 %, 20 % and 23 %. Merging bounds redundancy and not cost -- how many
    hints to offer is the caller's policy, and this function reads every one it
    is given.

    Regions come back in ascending physical order within each range, ranges in
    the order the format reports them. An empty *hints*, a zero *radius*, or a
    hint whose whole window falls outside every physical range all yield an
    empty tuple: having nothing worth probing is a finding, not an error.

    The construction itself is `hint_local_regions`; this function is that one
    under the parity guard and the orientation description, so a second
    banner-anchored caller can reuse the windows without inheriting a rule
    written for ``token_index``.
    """
    if alignment < 2 or alignment % 2:
        raise ValueError(
            "alignment must be an even number >= 2 so a window start keeps the "
            "2-byte parity orientation's token_index sweep depends on, got "
            f"{alignment}"
        )
    return hint_local_regions(
        dump,
        hints,
        radius,
        alignment=alignment,
        description=ORIENTATION_DESCRIPTION,
    )


def hint_local_regions(
    dump: MemoryDump,
    hints: Sequence[int],
    radius: int,
    *,
    alignment: int,
    description: str,
) -> tuple[ScanRegion, ...]:
    """Windows of *radius* bytes around each hint, clipped, aligned and merged.

    The window machinery `banner_local_regions` documents, with its
    orientation-specific parity guard and description lifted off, so a caller
    searching for a byte *literal* can have the same clipping, splitting and
    merging at ``alignment=1``. `ScanRegion.alignment` filters match addresses
    inside `MemoryDump.scan_pattern`, and nothing aligns a C identifier in
    ``__ksymtab_strings`` or an ASCII banner, so an even alignment does not
    merely widen a window for those callers -- it discards every hit at an odd
    address. That is `physical_regions`' reason for ``alignment=1`` and it is
    this function's reason for taking the alignment from the caller instead of
    fixing it at the parity orientation needs.

    All four properties `banner_local_regions` states hold here unchanged,
    because they are implemented here: starts round *up* to *alignment*, no
    region spans a gap between two physical ranges, clipping is to
    ``physical_ranges`` rather than ``readable_ranges``, and overlapping or
    touching windows merge. Regions come back in ascending physical order
    within each range, ranges in the order the format reports them -- which is
    the order a hit-consuming caller like ``ksymtab._distinct_blobs`` relies on
    to test only the most recently expanded blob.
    """
    if alignment < 1:
        raise ValueError(f"alignment must be >= 1, got {alignment}")
    if radius < 0:
        raise ValueError(f"radius must be >= 0, got {radius}")

    regions: list[ScanRegion] = []
    for range_start, range_end in dump.format.physical_ranges():
        spans = _aligned_spans(
            hints, radius, range_start, range_end, alignment=alignment
        )
        regions.extend(_merged_regions(spans, alignment, description))
    return tuple(regions)


def _merged_regions(
    spans: Sequence[tuple[int, int]], alignment: int, description: str
) -> list[ScanRegion]:
    """*spans* merged and wrapped as `ScanRegion`s sharing one alignment."""
    return [
        ScanRegion(start=start, end=end, alignment=alignment, description=description)
        for start, end in merge_spans(spans)
    ]


def _aligned_spans(
    hints: Sequence[int],
    radius: int,
    range_start: int,
    range_end: int,
    *,
    alignment: int,
) -> list[tuple[int, int]]:
    """Each hint's window, clipped to one physical range and aligned upward.

    Rounding *up* rather than down is what keeps the span inside the range: a
    downward round on a range whose own start is unaligned would place the first
    byte before any byte the dump can serve.
    """
    spans: list[tuple[int, int]] = []
    for hint in hints:
        start = max(hint - radius, range_start)
        end = min(hint + radius, range_end)
        start += -start % alignment
        if start < end:
            spans.append((start, end))
    return spans


def merge_spans(spans: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Overlapping and touching spans, collapsed into the fewest that cover them.

    ``start <= previous_end`` rather than ``<``, so two windows that merely touch
    become one region instead of two abutting ones -- probing the join twice
    finds nothing new and costs a second pass. Every merged span begins at some
    input span's start, so the alignment `_aligned_spans` established survives
    the merge without being re-imposed.
    """
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
        else:
            merged.append((start, end))
    return merged


class ArchDefinition(ABC):
    """Abstract base for architecture definitions.

    To add a new architecture (e.g., x86-32, MIPS, ARM32):
    1. Create a new file in pakunoda/arch/ (e.g., mips.py)
    2. Subclass ArchDefinition and implement all abstract properties
    3. Register it in ArchRegistry
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Short architecture name (e.g., 'x86_64', 'aarch64')."""

    @property
    @abstractmethod
    def pointer_size(self) -> int:
        """Pointer width in bytes (4 or 8)."""

    @property
    @abstractmethod
    def endianness(self) -> Endianness:
        """Byte order for this architecture."""

    @property
    @abstractmethod
    def page_size(self) -> int:
        """Default page size in bytes."""

    @property
    @abstractmethod
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Priority regions for BTF scanning, ordered by likelihood."""

    @property
    @abstractmethod
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Priority regions for kallsyms scanning, ordered by likelihood."""

    @property
    @abstractmethod
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        """Expected virtual address range for kernel text (start, end)."""

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full kernel virtual address range (includes direct mapping, vmalloc, etc.)."""
        return self.kernel_text_vaddr_range

    def mask_pointer(self, value: int) -> int:
        """Strip architecture-specific tag bits from a pointer value.

        Default: identity. ARM64 with CONFIG_KASAN_SW_TAGS / MTE encodes
        an allocation tag in the top byte of every kernel pointer; that
        byte is not part of the addressable VA. Subclasses for tagged
        architectures override this to clear the tag so kernel-VA range
        checks see the canonical address.
        """
        return value

    def is_kernel_va(self, value: int) -> bool:
        """Return True if `value` falls within this architecture's kernel VA range.

        Applies `mask_pointer` first so tagged-pointer architectures
        (ARM64 KASAN_SW_TAGS / MTE) match correctly. Use this helper in
        place of inline `va_lo <= value <= va_hi` checks so the masking
        cannot be forgotten by future call sites.
        """
        masked = self.mask_pointer(value)
        va_lo, va_hi = self.kernel_va_range
        return va_lo <= masked <= va_hi

    def is_kernel_image_va(
        self,
        value: int,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> bool:
        """Return True if `value` falls within the kernel *image* window.

        Narrower than `is_kernel_va`: the image window excludes the linear map,
        vmalloc and module space, so a statically-linked symbol or an export
        target lands here while a heap or module pointer does not. Applies
        `mask_pointer` first, for the same reason `is_kernel_va` does -- so
        tagged-pointer architectures match and the masking cannot be forgotten
        by a future inline call site.

        *va_bits* and *kernel_version* are keyword-with-default so that every
        existing call site still compiles unchanged, not so that every caller
        keeps the answer it had. On AArch64 the argument-free answer moved, and
        moved deliberately: the window's floor rose 128 MiB from
        `MODULES_VADDR` to `KIMAGE_VADDR`, so the release-free window is now
        `[0xffff800008000000, 0xffff80000fffffff]` where it used to start at
        `0xffff800000000000`. The window is the image alone, with module space
        no longer beneath it, which is what lets `recovery.module_list` tell a
        list head in `.data` from a `struct module` in a module's own vmalloc
        allocation. Supplying either argument narrows it further, to the layout
        the captured kernel actually runs. Both are passed straight to
        `kernel_image_va_range`, which owns what they mean.

        A None window -- the architecture cannot state where the image is at
        this width -- answers False. Accepting an address the architecture
        cannot place is the fall-through `Capability.KERNEL_IMAGE_WINDOW` exists
        to prevent, and an over-wide default would be believed rather than
        questioned.
        """
        masked = self.mask_pointer(value)
        window = self.kernel_image_va_range(
            va_bits=va_bits, kernel_version=kernel_version
        )
        if window is None:
            return False
        return window[0] <= masked <= window[1]

    @property
    def default_kernel_base(self) -> int:
        """Default kernel text virtual base (no KASLR).

        **The floor of `kernel_text_vaddr_range` is not this number wherever
        that range is drawn as the whole kernel half**, and reading it as
        though it were is a frame conflation with a measured cost. On x86-32
        that floor is ``PAGE_OFFSET``, so ``_text - default_kernel_base`` is
        the *physical load base* by construction and never the virtual slide:
        the 4.19 i386 dump reported a de-shifted offset of ``0x5000000`` where
        the true slide is ``0x4000000``, and de-shifting a profile by the
        difference put ``linux_banner`` 16 MiB away -- physical ``0x0667f160``,
        72 zero bytes, against the correct ``0x0567f160`` which reads ``Linux
        version 4.19.0-12-686``. `default_stext` is the same question asked of
        the image rather than of the address space, and `X86_32Arch` overrides
        both for that reason.

        The default is nonetheless left reading the text floor rather than
        delegating to `default_stext`, and that is deliberate: the two differ
        on x86_64 (``0xffffffff80000000`` against ``0xffffffff81000000``) and on
        AArch64 (``0xffff000000000000`` against ``0xffff800080010000``), and
        `scanners.kallsyms_scanner._inferred_base_candidates` reads this
        property on exactly the architectures whose `kimage_vaddr_candidates`
        is empty -- x86_64 among them. Delegating here would therefore move a
        kallsyms base inference on x86_64, which is a change to be measured on
        its own evidence rather than a side effect of an i386 fix. An
        architecture whose text range is wider than its image must override,
        as `X86_32Arch` does.
        """
        return self.kernel_text_vaddr_range[0]

    def kernel_image_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
        image_base: int | None = None,
    ) -> tuple[int, int] | None:
        """Inclusive VA bounds of the kernel image, or None if unmodelled.

        Distinct from `kernel_va_range`, which spans every kernel mapping
        including the linear map and vmalloc. A statically linked kernel symbol
        lives in the image, so an address outside this window identifies a
        recovery failure rather than an unusual layout.

        Replaces the two bare properties this window used to be published as, a
        floor and a span. Nothing forced a caller to read them together, and on
        an architecture whose base moves with the kernel release that is exactly
        the mistake that was made: the one site able to re-anchor the start from
        vmcoreinfo went on to add a span derived from the base it had just
        discarded. One function returning both bounds is what makes them move
        together.

        **The bounds are inclusive**, matching `linear_map_va_range` and
        deliberately unlike the half-open ``floor <= x < floor + span`` the two
        properties implied. Every comparison against this window is ``<=`` at
        both ends.

        None means "this architecture cannot state where the image is *at this
        address width*" -- the same shape and the same meaning
        `linear_map_va_range` gives its None. `capability_gaps` reports it as
        `Capability.KERNEL_IMAGE_WINDOW`, and a caller must refuse the address
        rather than fall through: accepting one the architecture cannot place is
        the failure that capability exists to prevent.

        *va_bits* and *kernel_version* are the two halves of one key. The width
        selects the layout, exactly as in `linear_map_va_range`; the release
        selects the link-base *generation* within that layout, for an
        architecture whose base moved between kernel versions. Either may be
        None, and an architecture that cannot decide must answer with the lowest
        of its candidate windows rather than with their union. Lowest rather
        than narrowest: where the candidates share one reach they are equally
        wide, so there is no narrowest among them, and the property the choice
        rests on is that any single candidate is narrower than the union. A
        window drawn as wide as that union hands a module or vmalloc address the
        image delta and a confidently wrong physical address, which nothing
        downstream can tell from a right one.

        *image_base*, when supplied, is the image's own base as the dump
        published it, and it replaces the derived base outright -- a measured
        anchor beats a release-keyed derivation, and the release then no longer
        matters. It is a parameter rather than an adjustment made at the call
        site so that the measured window and the derived one are computed by the
        same code, at the same width, with the same reach.

        The default derives both bounds from `kernel_text_vaddr_range`, which is
        exactly right wherever that range describes the image and nothing else;
        architectures whose text range is drawn wider must override. The reach
        such an override has to supply is a stopgap: `_end` would settle it
        exactly, but it is a data symbol and `CONFIG_KALLSYMS_ALL=n` kernels do
        not carry it -- on the one dump that needs this, the highest recovered
        text symbol sits *below* both `modules` and `module_kset`, so it cannot
        serve as a ceiling either.
        """
        low, high = self.kernel_text_vaddr_range
        base = low if image_base is None else image_base
        return (base, base + (high - low) - 1)

    def linear_map_va_range(
        self, *, va_bits: int | None = None
    ) -> tuple[int, int] | None:
        """Inclusive VA bounds of the linear/direct map, or None if unmodelled.

        None means "this architecture does not describe a separate linear map
        *at this address width*", which makes translation decline rather than
        fall through to the image delta -- the fall-through being the defect
        that let an x86_64 direct-map pointer take the kernel-image path.

        *va_bits* is the virtual address width the kernel published, or None
        when it said nothing. It is a parameter and not a constant because the
        window moves with the width: an x86_64 kernel built with LA57 maps all
        of physical memory 119.5 PB lower than a 4-level one does, so answering
        with the 4-level window on a 5-level dump puts a genuine direct-map
        address outside every modelled region and leaves it classified by
        elimination. Mirrors `paging_format`, which takes the width for the same
        reason and declines widths it cannot state.
        """
        return None

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """Link-time VA the linear map starts at, before `CONFIG_RANDOMIZE_MEMORY`.

        A default, not a measurement: on x86_64 `page_offset_base` is
        randomised independently of the kernel text, so a caller that can read
        the running value must prefer it.

        *va_bits* selects the layout, exactly as in `linear_map_va_range`. An
        architecture that has a window at some width but no trustworthy default
        base there must answer None here and a range there -- the two questions
        are separate, and None means *unknown* rather than *no such mapping*.
        """
        return None

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """Inclusive VA bounds loadable-module allocations can occupy, or None.

        Expressed in the **running kernel's** frame, never the de-shifted one:
        the module region is a fixed range of the address space, and on both
        modelled 64-bit ports a module's position does not move with the
        image's KASLR slide the way a statically linked symbol does. A caller
        holding de-shifted addresses must re-shift before comparing.

        Inclusive at both ends, like `kernel_image_va_range` and
        `linear_map_va_range`. *va_bits* and *kernel_version* key the layout
        exactly as they do there.

        None is a decline -- this architecture does not state where modules
        live -- and the default. A caller must then fall back to the weaker
        tests it can still make (kernel VA, outside the linear map) rather
        than invent a window.
        """
        return None

    @property
    def default_stext(self) -> int:
        """Default _stext virtual address without KASLR.

        Subclasses should override with CONFIG_PHYSICAL_START-aware values.
        Defaults to kernel_text_vaddr_range start.
        """
        return self.kernel_text_vaddr_range[0]

    @property
    def has_absolute_percpu(self) -> bool:
        """Whether this arch uses ABSOLUTE_PERCPU kallsyms encoding."""
        return False

    @property
    def modversions_relative_crcs_before(self) -> str | None:
        """The release below which this port stored ``__kcrctab`` CRCs relatively, or None.

        ``CONFIG_MODULE_REL_CRCS`` (4.10 to 5.18, removed by the 5.19 link-time
        CRC rework) made a port's ``__kcrctab`` entry an ``s32`` self-relative
        displacement to a ``.rodata`` word holding the CRC, instead of the CRC
        itself; the kernel resolved it as ``*(u32 *)((void *)entry + *entry)``.
        The option had no prompt and was only ever *selected* by a port, so
        whether a given kernel used it is an architectural fact keyed on the
        release, and it belongs here as data rather than in a name test inside
        the carve that reads the table.

        Returns the first release that stores plain CRCs again, ``"5.19"`` on
        a port that selected the option, and None on a port that never did.
        The default is None, and so far every modelled port keeps it: x86 never
        selected the option, and arm64 is measured not to have -- the Ubuntu
        22.04 5.15 arm64 ground-truth profile carries ``__crc_jiffies`` as the
        same 32-bit value the x86_64 4.19 profile does, which is a CRC and not
        a ``.rodata`` address. A port that did select it (powerpc, s390) sets
        this when it is modelled, never as a guess.
        """
        return None

    @property
    def percpu_symbols_zero_based(self) -> bool:
        """Whether a profile addresses per-CPU variables by section offset.

        The convention a Volatility ISF follows for the symbols inside
        ``.data..percpu``, which is the linker's: x86_64 SMP links the section
        at virtual zero, so ``runqueues`` *is* its byte offset and
        ``__per_cpu_start`` is 0. Every other Linux port places the section
        with the generic ``PERCPU_SECTION`` macro, at a page-aligned kernel VA
        inside the image, so the value is ``__per_cpu_start`` plus the offset
        -- measured on every aarch64 ground-truth profile in the corpus.

        False is the default because it is the generic linker behaviour, and it
        is also the safe one: the absolute convention needs a link base to be
        *established* before anything is emitted, so a port that has never been
        measured adopts nothing rather than offsets in the wrong frame. Distinct
        from `has_absolute_percpu`, which is how kallsyms *encodes* the table,
        not where the linker put the section.
        """
        return False

    @property
    def max_kernel_text_span(self) -> int | None:
        """Largest ``_etext - _stext`` a page-table text extent may report, in bytes.

        The ceiling `recovery.text_extent.kernel_text_extent` holds an extent
        to, so a walk that runs past the end of ``.text`` -- into executable
        module space, or through a mis-read table -- is refused rather than
        published as a bound. None, the default, declines the extent entirely:
        an architecture that has not measured its text size has no ceiling to
        hold a walk to, and an unbounded one would be believed.
        """
        return None

    @property
    def cacheline_alignment_floor(self) -> int:
        """A divisor of every ``____cacheline_aligned`` object's address, in bytes.

        A *floor*, never the exact line size: a kernel built with a larger
        ``L1_CACHE_SHIFT`` aligns to a multiple of it, so any object aligned
        there is also aligned here. Defaults to 1 -- a check that cannot
        reject -- because overstating it would refuse genuine objects on an
        architecture nobody declared.
        """
        return 1

    @property
    def boots_from_device_tree(self) -> bool:
        """Whether this architecture is booted with a Flattened Device Tree.

        A platform whose firmware hands the kernel an FDT leaves that blob
        resident in RAM, which is what makes carving it worthwhile: it names
        the SoC and states the DRAM ranges outright. x86 describes the same
        hardware through ACPI and leaves no such blob, so a search for the FDT
        magic there can only find a false positive.

        Defaults to True, and deliberately in that direction. Over-scanning
        costs a pass that finds nothing; under-scanning would silently deny SoC
        and DRAM-range identification on an architecture nobody remembered to
        declare, and every ARM64 scan-region choice downstream is built on
        those ranges. Subclasses override to False only where the absence of a
        device tree is the platform's own convention.
        """
        return True

    @property
    def unsettled_build_flavour(self) -> str | None:
        """What a donor matched on version proximity alone still fails to settle.

        Some ports ship one kernel version as several *builds* that are not
        interchangeable: i386 splits PAE from non-PAE, and the two have
        different page-table geometry, so a donor from the wrong one yields no
        Volatility paging layer or a silently wrong one. A tier that only
        scored version distance never established which build it picked, and
        `profile_selector._flavour_uncertain_refusal` refuses on that -- but
        *which* ports have such a split, and what the split is called, is an
        architectural fact and belongs here rather than in an ``arch.name ==``
        test inside generic selection code.

        Returns the clause naming the unsettled property, so the refusal and
        the ``--allow-unvalidated-profile`` warning are one sentence written
        once. None means "this port has no such split", which is the default
        and the safe direction: an architecture nobody remembered to declare
        keeps accepting scored donors exactly as it did before, where the
        opposite default would silently refuse every near-match on every port.
        Subclasses override only where the split has been established from the
        kernel's own build configuration, never as a guess.
        """
        return None

    @property
    def inapplicable_required_symbols(self) -> frozenset[str]:
        """`VOL3_REQUIRED_SYMBOLS` names that cannot exist on this architecture.

        A name in this set is not a gap in the recovered profile when it is
        absent -- the architecture simply has no such symbol to recover, the
        way `idt_table` and `page_offset_base` are x86_64-only globals that no
        ARM64 kernel links. `core.constants.unsatisfied_required_symbols`
        skips these names instead of reporting them as unsatisfied.

        Defaults to the empty frozenset: an architecture that has not
        declared its exclusions is treated as requiring everything. That
        over-reports gaps rather than under-reporting them, and the two
        failure directions are not symmetric -- over-reporting costs an
        extra recovery attempt that finds nothing, while under-reporting
        would silently accept a profile that is missing a symbol Volatility
        actually needs. Subclasses override only when the exclusion has been
        measured, never as a guess.
        """
        return frozenset()

    @property
    def required_symbol_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """Target name -> ordered source names whose value *is* the target's value.

        The exact complement of `inapplicable_required_symbols`, and the two
        must not be confused. That set *excuses* a gap: the architecture has no
        such symbol, so its absence is not a deficiency. This mapping *closes*
        one: the target is a genuine requirement, its value is genuinely
        recoverable, and it is another symbol's value because the kernel
        defines it that way -- ``#define swapper_pg_dir init_top_pgt`` in
        ``arch/x86/include/asm/pgtable_64.h``. A preprocessor alias emits no
        kallsyms entry, so no amount of better scanning will ever find the
        name; the value, however, is sitting right there under the other one.

        The tuple is ordered and the first source present wins. Ordering
        encodes a version boundary, not a preference: the sources are the same
        object under the spellings different kernel releases give it, so at
        most one of them can exist in any single kernel, and "first present"
        is version selection rather than a tie-break among rivals.

        Returns ``{target: (source, ...)}``. The default is empty, which means
        "this architecture aliases nothing" -- never "this architecture has no
        such symbols". Silence here is the absence of a declaration, not a
        measurement, exactly as it is for `inapplicable_required_symbols`.
        Subclasses override only when the identity has been read out of kernel
        source or measured on real dumps, never as a guess: publishing a value
        under a name the kernel gives to something else is a silent wrong
        answer, and nothing downstream can tell it from a right one.
        """
        return _NO_SYMBOL_ALIASES

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """``init_mm`` boundary member -> the kallsyms names its initialiser may hold.

        ``init_mm.start_code`` and ``init_mm.brk`` are set by each port's
        ``setup_arch`` from linker labels, and the no-BTF layout leg pins the
        two members by matching the stored word against those labels' kallsyms
        addresses. The labels are generic (``_text``/``_stext``, ``_end``)
        except where a port stores a name of its own: x86 stores
        ``_brk_end``, whose value is ``__brk_base`` when early boot reserved
        no brk pages, and ``startup_64`` sits at ``_text`` there. Keyed by
        member (``"start_code"``, ``"brk"``), each tuple is a set of
        spellings for one address, so order carries no meaning.

        The default is the generic set, which is what every port without a
        declaration of its own matches on. A port overrides only to *append*
        a spelling measured on its own kernels, never to drop a generic one.
        """
        return GENERIC_INIT_MM_BOUNDARY_ALIASES

    @property
    def image_delta_witness_symbol(self) -> str | None:
        """A kallsyms data symbol whose stored *value* is the image VA-to-PA delta.

        A port that keeps its own image offset in a variable (AArch64's
        ``kimage_voffset``) gives a delta derived from ``init_task`` an
        independent witness: the word read at that symbol must equal the
        delta. None, the default, means the port publishes no such word and
        the cross-check is skipped.
        """
        return None

    def va_bits_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """Read the virtual address width out of vmcoreinfo's ``NUMBER()`` map.

        Which key states the width is an architectural fact, not a general one:
        AArch64 prints ``VA_BITS``, x86_64 prints ``pgtable_l5_enabled`` and
        expects the reader to know that 5-level paging is a 57-bit address. Each
        architecture therefore owns its own key names, and `core.translate` only
        hands over the raw numbers.

        None means the note said nothing about it, which leaves `paging_format`
        to apply a default and the caller to verify the resulting walk.
        """
        return None

    def image_delta_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """The kernel-image ``VA - PA`` delta the note states, or None.

        Which key states it is an architectural fact: AArch64 prints
        ``kimage_voffset`` outright, x86_64 prints ``NUMBER(phys_base)`` and
        leaves the reader to subtract it from ``__START_KERNEL_map``. Each
        architecture owns its own key names, so generic code hands over only
        the raw numbers.
        """
        return None

    @property
    def fixed_image_delta(self) -> int | None:
        """The image ``VA - PA`` delta when the port fixes it at build time.

        Answered only where the delta is independent of the load base (i386:
        ``PAGE_OFFSET`` at every load base), so a caller with no note, banner
        or load base may still translate an image address. None is the
        default and it is a decline, exactly as in `image_delta_from_phys_base`.
        """
        return None

    def image_delta_from_phys_base(self, phys_base: int) -> int | None:
        """The kernel-image ``VA - PA`` delta implied by a physical load base.

        The counterpart to `image_delta_from_vmcoreinfo` for a caller that
        holds the load base already and has no note to read it from. Whether a
        load base even determines a delta is an architectural fact: x86_64
        links its text at the fixed ``__START_KERNEL_map`` and subtracts, while
        AArch64's ``kimage_voffset`` is not derivable from a physical base at
        all and has to be stated. Each architecture therefore owns the
        arithmetic and generic code hands over only the base.

        None is the default and it is a decline: an architecture that has not
        modelled this has said nothing, and a caller must leave an image
        address untranslated rather than translate it against a fabricated
        delta.
        """
        return None

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """Describe this architecture's page tables, or None to decline.

        None is the correct answer whenever the layout cannot be *stated*, and
        the page-table walk then fails closed. That covers an architecture that
        does not model its paging at all -- the default here -- and equally a
        configuration this codebase has never seen: an AArch64 kernel built with
        a 16 KiB or 64 KiB granule, or a 39-bit virtual address. Guessing 4 KiB
        for one of those yields indices at the wrong stride, which reads real
        descriptors from the wrong offsets and can return a plausible wrong
        address rather than failing.

        *va_bits* and *page_size* come from vmcoreinfo where the kernel
        published them. Both may be None, meaning the kernel did not say, and an
        architecture may then use its own default -- but a default is an
        assumption, so callers must confirm the result with
        `PageTableWalker.self_test` before believing a walk.
        """
        return None

    @property
    def self_tested_va_bits(self) -> tuple[int, ...]:
        """Address widths a page-table self-test may choose between, default first.

        Used only when nothing *states* the width -- no vmcoreinfo key, no
        caller -- and only when this answers two or more widths: each is
        handed to `paging_format`, walked from the same root, and kept only
        if exactly one reproduces a mapping already known by other means
        (`pakunoda.paging_root`). The widths must be mutually exclusive
        under that test -- a root that walks correctly at one must fail at
        the other -- or the choice is ambiguous and the default stands.

        Empty, the default, means the architecture offers no such choice and
        an unstated width keeps `paging_format`'s own default.
        """
        return ()

    def capability_gaps(
        self, *, va_bits: int | None = None, pae: bool | None = None
    ) -> frozenset[Capability]:
        """Which translation questions this architecture cannot answer.

        Derived by asking the architecture itself rather than from a
        hand-maintained list per subclass, so it cannot drift out of step with
        what the class actually declares: a gap closes the moment the
        corresponding method stops returning its decline value.

        **A gap is a property of `(architecture, va_bits)`, not of the
        architecture alone**, which is why this takes the width and is not a
        cached property. x86_64 answers every question at 48 bits and has no
        trustworthy `default_linear_map_base` at 57; AArch64 declines all four
        at any width it has not modelled. Asking without a width answers for
        this build's default layout, which is the right answer before
        vmcoreinfo has been read and the wrong one afterwards -- callers that
        learn the real width must ask again.

        Empty means every modelled capability is answered. A non-empty set does
        **not** mean the architecture is unusable: it means a profile emitted
        for it carries those caveats, and that the pipeline must fail closed on
        exactly those steps rather than substituting another architecture's
        constants. Broadening support may only add answers; it may never widen
        an assumption.

        The image-window probe deliberately asks without a kernel release, and
        this signature deliberately has nowhere to put one. An unstated release
        is not reported as a gap: `kernel_image_va_range` answers it with the
        lowest of its candidate windows, which is a real window and a usable
        one. That is a decision rather than a free lunch, and the residual
        hazard runs in both directions. On AArch64 the release-free window is
        `[0xffff800008000000, 0xffff80000fffffff]`, so on a post-6.6 kernel --
        whose image was linked above the 2 GiB module space that starts at
        `0xffff800000000000` -- a genuine image address falls outside it and is
        refused, which fails closed, while a module address inside that same
        band is accepted as image, which fails open. The mitigation is that the
        release is available on the pipeline's own path and the callers there
        supply it; declining outright instead would turn every caller that
        cannot into a refusal, which is worse than either direction of the
        residual error. The gap is therefore reserved for a *width* at which no
        window can be stated at all, exactly as the other three reserve theirs.

        *pae* is accepted here and deliberately unread by this default, exactly
        as `resolve_kaslr` accepts a *kernel_version* it ignores: it exists
        because one architecture's paging layout turns on a config fact that
        neither *va_bits* nor a page size can carry, and only an architecture
        that models that fact can use it. x86-32 is that architecture --
        ``CONFIG_X86_PAE`` keeps the 32-bit virtual address and the 4 KiB
        granule while changing the level count, the stride *and* the descriptor
        width, so `X86_32Arch.paging_format` declines PAE and
        `X86_32Arch.capability_gaps` overrides this to publish
        `Capability.PAGE_TABLE_WALK` when PAE is stated. On x86_64 and AArch64
        the word names nothing, and passing it changes nothing: this
        implementation never reads it, so their answers are the same with the
        argument and without it.

        Without the parameter the decline would exist and be invisible, which
        is the fail-open shape every gap here is meant to remove: a PAE i386
        dump would emit a profile whose translation layer had silently declined
        to walk, and the operator would read no caveat. The measured witness is
        ``debian-12_6.1.0-50-686-pae``, whose kernel config carries
        ``CONFIG_X86_PAE=y``.

        Returns identifiers rather than sentences so a caller can test for a
        *particular* gap and deduplicate across rungs. `CAPABILITY_GAP_PROSE`
        renders them for an operator.
        """
        gaps: set[Capability] = set()
        if self.paging_format(va_bits=va_bits) is None:
            gaps.add(Capability.PAGE_TABLE_WALK)
        if self.linear_map_va_range(va_bits=va_bits) is None:
            gaps.add(Capability.LINEAR_MAP_WINDOW)
        if self.default_linear_map_base(va_bits=va_bits) is None:
            gaps.add(Capability.LINEAR_MAP_BASE)
        if self.kernel_image_va_range(va_bits=va_bits) is None:
            gaps.add(Capability.KERNEL_IMAGE_WINDOW)
        return frozenset(gaps)

    @property
    def kaslr_alignment(self) -> int:
        """KASLR randomization alignment in bytes (default 2 MB)."""
        return 2 * 1024 * 1024

    def max_kaslr_offset(self, *, va_bits: int | None = None) -> int | None:
        """One past the largest image slide KASLR can produce at this width, or None.

        None, the default, states that `kernel_image_va_range` is already drawn
        wide enough to hold the image at every slide -- true of x86_64, whose
        1 GiB text window *is* its KASLR range -- so the runtime image needs no
        window of its own. An architecture whose image window is a link-frame
        window narrower than its KASLR range (arm64: 128 MiB against up to
        96 TiB) declares the ceiling, and `runtime_kernel_image_va_range` then
        moves the window by a measured slide that stays under it.
        """
        del va_bits
        return None

    def runtime_kernel_image_va_range(
        self,
        kaslr_shift: int | None,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
        image_base: int | None = None,
    ) -> tuple[int, int] | None:
        """`kernel_image_va_range` moved to where a measured slide put the image.

        For a consumer that tests *runtime* virtual addresses -- a value read
        out of memory, or ``phys + va_pa_delta`` -- against the image window.
        The link-frame window is returned unchanged unless the architecture
        declares `max_kaslr_offset` and *kaslr_shift* is a positive,
        `kaslr_alignment`-aligned slide strictly below it; a slide outside what
        the kernel can produce is not evidence, so it leaves the window where
        every caller had it. None (no window at this width) stays None.
        *image_base* is passed through and must be a link-frame base, such as
        arm64's published ``MODULES_END``.
        """
        window = self.kernel_image_va_range(
            va_bits=va_bits, kernel_version=kernel_version, image_base=image_base
        )
        ceiling = self.max_kaslr_offset(va_bits=va_bits)
        if window is None or ceiling is None or kaslr_shift is None:
            return window
        if not 0 < kaslr_shift < ceiling or kaslr_shift % self.kaslr_alignment:
            return window
        return (window[0] + kaslr_shift, window[1] + kaslr_shift)

    @property
    def kimage_vaddr_candidates(self) -> tuple[int, ...]:
        """Known link-time kernel image bases, i.e. `_text` without KASLR.

        Empty when the architecture pins a single base and therefore has no
        candidate ambiguity to model. A non-empty tuple licenses callers to
        treat "this address is a known base plus an aligned KASLR shift" as a
        hard acceptance test; an empty one must be read as "no opinion", never
        as "reject everything".
        """
        return ()

    def select_kimage_vaddr_candidates(
        self, kernel_version: str
    ) -> tuple[int, ...]:
        """Narrow `kimage_vaddr_candidates` using the kernel release.

        Returning fewer candidates than the full set is how an architecture
        expresses that the release decides between layouts. Returning an empty
        tuple means *undecidable* and must fail the caller closed rather than
        let it pick by declaration order.
        """
        return self.kimage_vaddr_candidates

    def link_text_bases(self, kernel_version: str | None = None) -> tuple[int, ...]:
        """Link-time virtual addresses of `_text`, best first; () when unmodelled.

        Answers the one question a self-relative `kallsyms_offsets` array has to
        ask. Such a table (Linux 7.0) stores every entry as its distance from
        its own slot, so it fixes the addresses relative to each other and
        carries no absolute reference at all -- the only frame it can be read in
        is the one its link fixes, and that needs `_text`'s link VA.

        Deliberately neither `kimage_vaddr_candidates` verbatim nor
        `default_kernel_base`. The latter is the trap: `default_kernel_base` is
        the *text floor*, which on x86_64 sits 16 MiB below `_text`
        (``0xffffffff80000000`` against ``0xffffffff81000000``), and
        `scanners.kallsyms_scanner._inferred_base_candidates` reads it on
        exactly the architectures with no candidates. Anchoring a self-relative
        table there would move every symbol in the profile down by that gap,
        and no test over the address bits would notice.

        An empty tuple means the architecture has no opinion, and the caller
        must fail closed -- the same contract `select_kimage_vaddr_candidates`
        states for an undecidable release.
        """
        return self.select_kimage_vaddr_candidates(kernel_version or "")

    def resolve_kaslr(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> tuple[int, int] | None:
        """Return `(kaslr_shift, kimage_vaddr)`, or None when undeterminable.

        Distinguishes the two outcomes that `compute_kaslr_shift` collapses
        into a bare zero: a kernel genuinely loaded at its link address, and a
        symbol table from which no shift can be read at all.

        *kernel_version* is ignored here and is not a general-purpose hook: it
        exists because an architecture with several link bases may need the
        release to choose between them, and only an architecture that declares
        more than one candidate can use it. One base means nothing to choose.
        """
        stext = symbols.get("_stext") or symbols.get("_text")
        if stext is None:
            return None
        shift = stext - self.default_stext
        if shift >= 0 and shift % self.kaslr_alignment == 0:
            return (shift, self.default_stext)
        return None

    def resolve_kimage(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> KimageReading | None:
        """Return the full reading `resolve_kaslr` flattens to a tuple.

        The default answers `va_bits=None`, because an architecture that pins
        one link base infers no width from choosing it. An architecture whose
        candidates differ by width overrides this method and makes
        `resolve_kaslr` a wrapper over it, never the reverse -- this default
        calls `resolve_kaslr`, so a subclass that overrode only `resolve_kaslr`
        to delegate here would recurse.
        """
        reading = self.resolve_kaslr(symbols, kernel_version=kernel_version)
        if reading is None:
            return None
        shift, kimage_vaddr = reading
        return KimageReading(kaslr_shift=shift, kimage_vaddr=kimage_vaddr)

    def compute_kaslr_shift(self, symbols: Mapping[str, int]) -> int:
        """Compute the KASLR shift from runtime symbol addresses.

        Returns the KASLR offset (>= 0) if detectable, or 0 if no shift
        is detected or the values are not plausible. Callers that need to tell
        "no shift" from "no answer" should use `resolve_kaslr` instead.
        """
        reading = self.resolve_kaslr(symbols)
        return 0 if reading is None else reading[0]

    def deshift_va(self, value: int, kaslr_shift: int) -> int:
        """De-shift one runtime address into the link frame.

        Returns *value* untouched when it is not a kernel virtual address.
        kallsyms on a `CONFIG_ABSOLUTE_PERCPU` kernel stores per-CPU symbols as
        small positive section-relative offsets rather than addresses, and
        subtracting the KASLR shift from one of those produces a number that is
        neither an offset nor an address. The link-frame value of a per-CPU
        offset is the offset itself, so the identity is the correct answer --
        confirmed against ground truth, which carries the raw offset.

        Wraps to pointer width and re-canonicalises through `mask_pointer`, so a
        tagged ARM64 pointer survives the subtraction. Both halves are load
        bearing: the guard alone leaves the arithmetic partial for any future
        architecture whose VA floor sits below the maximum shift, and the mask
        alone is worse than the defect it fixes, because it turns a small
        per-CPU offset into a plausible-looking kernel VA that passes every
        downstream check in silence rather than failing loudly.

        Postcondition: the result is either *value* unchanged or a
        pointer-width canonical kernel VA. It is never negative.
        """
        if kaslr_shift <= 0 or not self.is_kernel_va(value):
            return value
        wrapped = (value - kaslr_shift) & ((1 << (self.pointer_size * 8)) - 1)
        return self.mask_pointer(wrapped)

    def reshift_va(self, value: int, kaslr_shift: int) -> int:
        """Re-shift one link-frame address back into the running kernel's frame.

        The exact inverse of `deshift_va`, and it exists because the two frames
        meet whenever a recovered symbol table is compared against the dump's
        own bytes: symbols reach callers already de-shifted, while the pointers
        stored in memory are runtime addresses. Doing the addition inline at
        those sites is how one of them ends up omitting the per-CPU guard.

        Mirrors `deshift_va` clause for clause -- same guard, same wrap, same
        re-canonicalisation -- so a per-CPU offset stays an offset rather than
        becoming a plausible-looking kernel VA.

        Postcondition: `reshift_va(deshift_va(v, s), s) == v` for every kernel
        VA whose de-shifted form is also a kernel VA, which is every symbol in
        the kernel image. It is not a round trip for a value the shift moves
        across the kernel-VA floor, and no such symbol exists.
        """
        if kaslr_shift <= 0 or not self.is_kernel_va(value):
            return value
        wrapped = (value + kaslr_shift) & ((1 << (self.pointer_size * 8)) - 1)
        return self.mask_pointer(wrapped)

    def deshift_symbols(
        self, symbols: Mapping[str, int], kaslr_shift: int
    ) -> dict[str, int]:
        """De-shift a whole symbol table, each entry guarded by `deshift_va`."""
        if kaslr_shift <= 0:
            return dict(symbols)
        return {
            name: self.deshift_va(va, kaslr_shift) for name, va in symbols.items()
        }

    def text_from_stext(
        self,
        stext: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> int | None:
        """The runtime `_text` implied by the runtime `_stext`, or None.

        `_text` is a data symbol under ``CONFIG_KALLSYMS_ALL=n``, so
        scripts/kallsyms.c drops it while keeping `_stext`; Volatility still
        reads `_text` as the lower kernel-text bound. *read_va* (``(va, n)``
        bytes or None) and *end* (runtime `_end`) let an architecture confirm
        its answer against the image itself. The default declines: i386 is
        the counter-example -- on 2.6.26-2-686 `_stext` sits ``0x10e8`` above
        `_text` -- so identity is not a safe generic assumption.
        """
        del stext, read_va, end
        return None

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The integer argument registers of the kernel calling convention, in order.

        Spelled as `decode_data_references` names a `DataReference.dest_reg`,
        so a consumer can ask which address was materialised into "the second
        argument" (``seq_open(file, &modules_op)``) without knowing the ABI.
        The default, empty, declines every such route: an architecture whose
        decoder does not name registers has no argument to point at.
        """
        return ()

    @property
    def syscall_bound_functions(self) -> tuple[str, ...]:
        """Functions whose swept body carries ``NR_syscalls`` as an immediate, in order.

        The syscall entry path bounds the system-call number against
        ``NR_syscalls`` (or passes it on as an argument), so the decoded body
        of one of these functions is an independent measurement of the length
        of ``sys_call_table``. The default, empty, offers no such body: the
        length then stands on the table's content alone.
        """
        return ()

    def decode_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """Data addresses the function body ``code`` (linked/loaded at ``va``) refers to.

        Pure and dump-independent. An architecture without a decoder answers
        an empty, incomplete result rather than raising, so a caller can ask
        every architecture the same question and read the stop reason.
        """
        del code, va
        return no_decoder(self.name)

    def sweep_data_references(self, code: bytes, va: int) -> DecodedFunction:
        """`decode_data_references`, but over the whole body rather than up to the first exit.

        Opt-in: the default decode stops at the first return or tail jump, and
        existing recoveries rely on that. A sweep steps over every exit and
        ends where the function does -- the end of ``code`` (a caller that
        knows the next symbol passes exactly the body), padding before the next
        function's entry, or the decoder's sweep cap -- and also reports the
        plain immediates it saw. Pure and dump-independent; the default
        declines like `decode_data_references` does.
        """
        del code, va
        return no_decoder(self.name)

    @property
    def current_task_symbols(self) -> tuple[str, ...]:
        """Data symbols whose per-CPU address a ``current`` load reads, in preference order.

        x86_64 keeps the current task in a per-CPU variable, so a body that
        loads it names that variable's address; recognising the load is how a
        decoder tells ``current->field`` from an argument's field. The
        default, empty, is for an architecture that reads the task from a
        register (arm64 ``sp_el0``) or has no decoder.
        """
        return ()

    def decode_field_accesses(
        self, code: bytes, va: int, *, current_task_vas: Collection[int] = (),
    ) -> DecodedFunction:
        """`sweep_data_references`, plus the struct fields the body touches through symbolic bases.

        ``current_task_vas`` are the addresses of `current_task_symbols` in the
        image, so a load of one of them seeds the ``current`` base. The result
        carries everything the sweep does and, in ``field_accesses``, one
        entry per access in instruction order. Pure and dump-independent; the
        default declines like `decode_data_references` does.
        """
        del code, va, current_task_vas
        return no_decoder(self.name)

    def entry_preamble_end(self, code: bytes) -> int:
        """Byte offset just past the entry preamble (incl. the ftrace slot) of *code*.

        What precedes a function's own first instruction -- branch-target and
        pointer-authentication hints, the patched ftrace call or its nop, a
        shadow-call-stack push -- so a direct call inside it names the tracer,
        not a callee. The default, 0, claims no preamble: an architecture
        without a decoder has no encoding to recognise.
        """
        del code
        return 0

    def constant_return(self, code: bytes) -> int | None:
        """The constant the function body *code* returns, if it is a constant-return stub.

        A stub is the entry preamble, a single move of an immediate into the
        return register and a return -- ``sys_ni_syscall`` returning
        ``-ENOSYS`` is the one that matters. The value is signed. Pure and
        dump-independent; it never follows a call (a caller that wants one
        level of wrapper looks through it with the decoder's call targets).
        The default, None, declines: an architecture without a decoder cannot
        recognise the stub.
        """
        del code
        return None

    def btf_magic_bytes(self) -> bytes:
        """BTF magic (0xEB9F) in this architecture's byte order."""
        return struct.pack(f"{self.endianness.value}H", 0xEB9F)

    def struct_format(self, fmt: str) -> str:
        """Prepend endianness to a struct format string.

        Example: arch.struct_format("HBBi") -> "<HBBi" for little-endian.
        """
        return f"{self.endianness.value}{fmt}"

    @property
    def pointer_format(self) -> str:
        """`struct` format for one pointer, in this architecture's width and order.

        Reading a pointer out of a dump is the single most common binary read in
        this codebase, and six sites had each spelled the width-and-endianness
        choice out for themselves -- five of them without noticing
        `struct_format` above, which exists for exactly this. One definition is
        what keeps a future 32-bit architecture from having to find all six.
        """
        return self.struct_format("Q" if self.pointer_size == 8 else "I")

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(name={self.name!r}, "
            f"ptr={self.pointer_size}, endian={self.endianness})"
        )
