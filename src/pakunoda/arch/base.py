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
from typing import TYPE_CHECKING, ClassVar

# Re-exported (the `X as X` form) so callers can take the decoder vocabulary
# from the same module as `ArchDefinition.decode_data_references`.
from pakunoda.arch.data_refs import DataReference as DataReference
from pakunoda.arch.data_refs import DataRefKind as DataRefKind
from pakunoda.arch.data_refs import DecodedFunction, no_decoder

if TYPE_CHECKING:
    import re
    from collections.abc import Callable, Collection, Iterable, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PagingFormat

#: The empty answer of `required_symbol_aliases`, shared and immutable so that no
#: caller can mutate a declaration every pipeline stage reads.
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
    #: be told apart from a module or vmalloc one; recovery must refuse such an
    #: address rather than accept it.
    KERNEL_IMAGE_WINDOW = "kernel_image_window"


#: Operator-facing wording for each gap. Kept beside the enum, as
#: `recovery.utsname` keeps its abstention prose beside the carve, so the
#: sentence and the fact it describes cannot drift apart.
CAPABILITY_GAP_PROSE: Mapping[Capability, str] = MappingProxyType(
    {
        Capability.PAGE_TABLE_WALK: (
            "no page-table walk: virtual addresses outside the linear map cannot be translated"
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
    }
)


@dataclass(frozen=True)
class KimageReading:
    """One reading of where the kernel image was linked and where it ran.

    `resolve_kaslr` returns the first two fields as a bare tuple. `va_bits` is the
    width a chosen link base implies, on an architecture whose bases differ by
    width; None means the architecture pins one width (x86_64 settles it
    elsewhere), not that the width is unknown.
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
    return tuple(CAPABILITY_GAP_PROSE[gap] for gap in sorted(gaps, key=lambda g: g.value))


class ScannerWave(IntEnum):
    """Execution ordering for scanners.

    Lower wave numbers run first. Scanners within the same wave
    execute sequentially (mmap is not thread-safe).
    """

    DISCOVERY = 0  # Banner, DTB, arch detection
    PRIMARY = 1  # BTF, kallsyms
    SUPPLEMENTAL = 2  # Kernel config, vmcoreinfo
    VALIDATION = 3  # Cross-validation checks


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

    Bounded by ``physical_ranges``: never by ``len(dump)``, a file length that is
    not a physical bound on any format with holes, and not by ``readable_ranges``,
    whose extra span on an anchored ``/proc/kcore`` is virtual memory a physical
    read refuses. Alignment is 1 because callers search for unaligned literals.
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
    """Windows of *radius* bytes around each physical hint, for `arch.orientation`.

    `hint_local_regions` with an even *alignment* enforced (ValueError otherwise):
    orientation keeps only even ``token_index`` offsets relative to the window
    start, so an odd start publishes the wrong byte order. The parity holds in the
    physical frame, the one the kernel aligned ``token_index`` in.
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

    Starts round *up* to *alignment*; a literal search passes 1, because
    `ScanRegion.alignment` discards matches at unaligned addresses. Windows are
    clipped to each ``physical_ranges`` entry (not ``readable_ranges``, whose kcore
    vmalloc alias would count ``.rodata`` twice) and never span a gap between two
    ranges, which `MemoryDump.read` refuses. Overlapping or touching windows merge.
    Regions are ascending within a range, ranges in the format's order; nothing to
    probe yields an empty tuple. Raises ValueError for *alignment* < 1 or
    *radius* < 0.
    """
    if alignment < 1:
        raise ValueError(f"alignment must be >= 1, got {alignment}")
    if radius < 0:
        raise ValueError(f"radius must be >= 0, got {radius}")

    regions: list[ScanRegion] = []
    for range_start, range_end in dump.format.physical_ranges():
        spans = _aligned_spans(hints, radius, range_start, range_end, alignment=alignment)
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

    Touching spans merge too, so a join is not probed twice. Every merged span
    starts at an input span's start, so the inputs' alignment survives.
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

    To add an architecture, subclass this in a new module under ``pakunoda/arch/``
    and add an instance to `arch.registry._PORTS`. An implementer must provide the
    abstract properties `name`, `pointer_size`, `endianness`, `page_size`,
    `btf_scan_regions`, `kallsyms_scan_regions` and `kernel_text_vaddr_range`.
    Every other member has a generic answer or a default that declines (None, an
    empty tuple, or a no-decoder result); `capability_gaps` reports which
    translation questions stay unanswered. Override a default only with a value
    read from kernel source or established on real images, never a guess: a
    decline fails closed, a wrong constant does not.

    Identity data is class data that `arch.detection`, `arch.machine`,
    `arch.kernel_config` and `arch.registry` read across `registered_archs`, so none
    needs editing: `elf_machines`, `image_header_magics`, `uname_machines`,
    `uname_machine_pattern`, `uname_family` (ports sharing a token), `name_aliases`
    (`get_arch` spellings), `kconfig_family` (``.config`` family) and
    `release_flavours` (Debian release components). Each defaults to declaring
    nothing. The banner rules (`arch.detection._BANNER_RULES`) stay one central table:
    which spelling wins in a banner naming several ports is cross-port precedence.
    """

    #: ELF ``e_machine`` values naming this port (``include/uapi/linux/elf-em.h``).
    #: Ports declaring the same value are told apart by the header's ``EI_CLASS``
    #: and ``EI_DATA``, each read only where those ports differ in pointer width or
    #: byte order; a value one port declares names it whatever those bytes say.
    elf_machines: ClassVar[tuple[int, ...]] = ()
    #: ``(offset, magic)`` pairs inside a dump's first 64 bytes that identify a
    #: raw kernel image of this port, tested only when no ELF header named one.
    image_header_magics: ClassVar[tuple[tuple[int, bytes], ...]] = ()
    #: Exact lower-case ``uname -m`` tokens this port reports. Ports declaring one
    #: token must differ only in byte order; `machine.read_machine` then fixes the
    #: width and abstains on the order (MIPS ``UTS_MACHINE`` states none).
    uname_machines: ClassVar[frozenset[str]] = frozenset()
    #: A full-match pattern for an open family of ``uname -m`` tokens (ARM's
    #: ``armv7l``), disjoint from every port's other tokens. A token resolved by
    #: pattern does not carry a supplied PAE reading.
    uname_machine_pattern: ClassVar[re.Pattern[str] | None] = None
    #: The family name an abstention on a shared `uname_machines` token quotes.
    uname_family: ClassVar[str] = ""
    #: Lower-case `arch.registry.get_arch` spellings besides `name`, such as ``amd64``.
    #: Not inherited in effect: a subclass port must restate its own, because the
    #: registry refuses a spelling two ports declare.
    name_aliases: ClassVar[tuple[str, ...]] = ()
    #: The ``arch/`` family a kernel ``.config`` names this port by (``CONFIG_ARM64`` is
    #: ``"arm64"``; see `arch.kernel_config`), or None for a port no config resolves to.
    #: Ports sharing a family must differ in `pointer_size` or `endianness`.
    kconfig_family: ClassVar[str | None] = None
    #: Whole dash-delimited Debian/Ubuntu release components naming this port (``amd64``
    #: in ``6.1.0-28-amd64``); read as anchored banner evidence by `arch.detection`.
    release_flavours: ClassVar[tuple[str, ...]] = ()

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
        """Physical regions to scan for BTF first, most likely first."""

    @property
    @abstractmethod
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        """Physical regions to scan for kallsyms first, most likely first."""

    @property
    @abstractmethod
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        """Kernel text virtual address range ``(start, end)``.

        The default source of `kernel_va_range`, `default_kernel_base`, `default_stext`
        and `kernel_image_va_range`; a port whose range is wider than its image must
        override the last three.
        """

    @property
    def kernel_va_range(self) -> tuple[int, int]:
        """Full kernel virtual address range (includes direct mapping, vmalloc, etc.)."""
        return self.kernel_text_vaddr_range

    def mask_pointer(self, value: int) -> int:
        """Strip architecture-specific tag bits from a pointer value.

        Identity by default. A port with top-byte pointer tags (ARM64
        ``CONFIG_KASAN_SW_TAGS`` / MTE) overrides this to return the canonical address
        that kernel-VA range checks expect.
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

        Narrower than `is_kernel_va`: linear map, vmalloc and module space are
        excluded. Applies `mask_pointer` first. *va_bits* and *kernel_version* go to
        `kernel_image_va_range`, which owns their meaning, and narrow the window to the
        captured kernel's layout. A None window answers False: accepting an address
        the architecture cannot place is what `Capability.KERNEL_IMAGE_WINDOW` prevents.
        """
        masked = self.mask_pointer(value)
        window = self.kernel_image_va_range(va_bits=va_bits, kernel_version=kernel_version)
        if window is None:
            return False
        return window[0] <= masked <= window[1]

    @property
    def default_kernel_base(self) -> int:
        """Default kernel text virtual base without KASLR: `kernel_text_vaddr_range`'s floor.

        Not `default_stext`: on x86_64 the two differ by 16 MiB, and
        `scanners.kallsyms_scanner._inferred_base_candidates` reads this one. A port
        whose text range is wider than its image must override, or ``_text - base``
        is a physical load base rather than a slide (`X86_32Arch` does).
        """
        return self.kernel_text_vaddr_range[0]

    def kernel_image_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
        image_base: int | None = None,
    ) -> tuple[int, int] | None:
        """Inclusive VA bounds of the kernel image, or None if unmodelled at this width.

        None makes callers refuse the address (`Capability.KERNEL_IMAGE_WINDOW`).
        *va_bits* selects the layout and *kernel_version* the link-base generation;
        when either is unknown, answer the lowest candidate window, never the union,
        which would hand a module or vmalloc address the image delta. *image_base*, a
        base the dump published, replaces the derived base. The default spans
        `kernel_text_vaddr_range`; override where that range is wider than the image.
        """
        low, high = self.kernel_text_vaddr_range
        base = low if image_base is None else image_base
        return (base, base + (high - low) - 1)

    def linear_map_va_range(self, *, va_bits: int | None = None) -> tuple[int, int] | None:
        """Inclusive VA bounds of the linear (direct) map at *va_bits*, or None.

        None means no window at this width: translation then declines rather than
        falling through to the image delta. *va_bits* is the published width, or
        None; the window moves with it (x86_64 LA57), so an unmodelled width declines.
        """
        return None

    def default_linear_map_base(self, *, va_bits: int | None = None) -> int | None:
        """Link-time VA the linear map starts at, before `CONFIG_RANDOMIZE_MEMORY`.

        A default, not a measurement: a caller that can read the running value (x86_64
        ``page_offset_base``) must prefer it. *va_bits* keys the layout as in
        `linear_map_va_range`; None means *unknown*, not *no such mapping*.
        """
        return None

    def module_va_range(
        self,
        *,
        va_bits: int | None = None,
        kernel_version: str | None = None,
    ) -> tuple[int, int] | None:
        """Inclusive VA bounds loadable-module allocations can occupy, or None.

        In the **running** kernel's frame: module space is a fixed range that does not
        move with the image's KASLR slide, so a caller holding de-shifted addresses
        must re-shift first. *va_bits* and *kernel_version* key the layout as in
        `kernel_image_va_range`. On None, fall back to weaker tests, never a window.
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
        """Release below which this port stored ``__kcrctab`` CRCs relatively, or None.

        ``CONFIG_MODULE_REL_CRCS`` (4.10 to 5.18) made each entry an ``s32``
        self-relative displacement to a ``.rodata`` word holding the CRC. Only a port
        could select it, so this is architectural data: ``"5.19"`` on such a port
        (powerpc, s390), None where it was never selected (x86, arm64).
        """
        return None

    @property
    def percpu_symbols_zero_based(self) -> bool:
        """Whether a profile addresses per-CPU variables by ``.data..percpu`` offset.

        True where the linker places the section at VA zero (x86_64 SMP), so
        ``runqueues`` *is* its offset. False, the default, is the generic
        ``PERCPU_SECTION`` placement inside the image. Distinct from
        `has_absolute_percpu`, which is how kallsyms *encodes* the table.
        """
        return False

    @property
    def max_kernel_text_span(self) -> int | None:
        """Largest ``_etext - _stext`` a page-table text extent may report, in bytes.

        `recovery.text_extent.kernel_text_extent` refuses a longer walk (one that ran
        into module space or through a mis-read table). None, the default, declines
        the extent: an unbounded walk would be believed.
        """
        return None

    @property
    def cacheline_alignment_floor(self) -> int:
        """A divisor of every ``____cacheline_aligned`` object's address, in bytes.

        A floor, not the line size: a larger ``L1_CACHE_SHIFT`` aligns to a multiple of
        it. Defaults to 1, a check that cannot reject, because overstating it would
        refuse genuine objects.
        """
        return 1

    @property
    def boots_from_device_tree(self) -> bool:
        """Whether firmware hands this kernel a Flattened Device Tree left in RAM.

        Carving it names the SoC and the DRAM ranges. True by default: over-scanning
        costs a fruitless pass, while under-scanning silently loses DRAM-range
        identification. Override to False only where the platform has none (x86: ACPI).
        """
        return True

    @property
    def unsettled_build_flavour(self) -> str | None:
        """Clause naming what a version-proximity donor fails to settle, or None.

        For a port that ships one version as non-interchangeable builds (i386 PAE and
        non-PAE differ in page-table geometry), `profile_selector` refuses scored
        donors with this clause. None, the default, means no such split; override
        only from the kernel's own build configuration.
        """
        return None

    @property
    def inapplicable_required_symbols(self) -> frozenset[str]:
        """`VOL3_REQUIRED_SYMBOLS` names that cannot exist on this architecture.

        `core.constants.unsatisfied_required_symbols` skips them instead of reporting
        them missing (``page_offset_base`` on arm64). Empty by default: over-reporting
        costs a fruitless recovery, while excusing a symbol that exists hides a real
        recovery failure.
        """
        return frozenset()

    @property
    def required_symbol_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """Target name -> ordered source names whose value *is* the target's value.

        Closes a gap where `inapplicable_required_symbols` excuses one: a preprocessor
        alias (``#define swapper_pg_dir init_top_pgt`` on x86_64) has no kallsyms
        entry, so its value is taken from the first source present; the sources are
        one object's spellings across releases. Empty by default; override only from
        kernel source, since a wrong alias is a silent wrong answer.
        """
        return _NO_SYMBOL_ALIASES

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]:
        """``init_mm`` boundary member -> kallsyms names its ``setup_arch`` initialiser may hold.

        The no-BTF layout leg pins ``start_code`` and ``brk`` by matching the stored
        word against these labels' addresses; each tuple spells one address, so order
        carries no meaning. The default is the generic set, which a port may only
        *append* to.
        """
        return GENERIC_INIT_MM_BOUNDARY_ALIASES

    @property
    def image_delta_witness_symbol(self) -> str | None:
        """A data symbol whose stored word is the image VA-to-PA delta, or None.

        An independent witness for a delta derived from ``init_task`` (AArch64
        ``kimage_voffset``). None, the default, skips the cross-check.
        """
        return None

    def va_bits_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """The virtual address width stated in vmcoreinfo's ``NUMBER()`` map, or None.

        The key is per-architecture (AArch64 ``VA_BITS``; x86_64 ``pgtable_l5_enabled``,
        meaning 57 bits), so generic code hands over the raw numbers. None leaves
        `paging_format` to its default, which the caller must verify.
        """
        return None

    def image_delta_from_vmcoreinfo(self, numbers: Mapping[str, int]) -> int | None:
        """The kernel-image ``VA - PA`` delta the note states, or None.

        Key names are per-architecture: AArch64 states ``kimage_voffset``; x86_64
        states ``phys_base``, to be subtracted from ``__START_KERNEL_map``.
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
        """The kernel-image ``VA - PA`` delta implied by physical load base *phys_base*.

        Per-architecture arithmetic: x86_64 subtracts from the fixed
        ``__START_KERNEL_map``, while AArch64 cannot derive it from a base at all.
        None, the default, is a decline: leave image addresses untranslated.
        """
        return None

    def paging_format(
        self, *, va_bits: int | None = None, page_size: int | None = None
    ) -> PagingFormat | None:
        """This architecture's page-table layout, or None to decline.

        Decline any layout that cannot be stated exactly (an unmodelled granule or
        width): a guessed stride reads real descriptors at wrong offsets and can return
        a plausible wrong address. *va_bits* and *page_size* come from vmcoreinfo or
        are None; a default chosen for None must be confirmed by the caller with
        `PageTableWalker.self_test`.
        """
        return None

    @property
    def self_tested_va_bits(self) -> tuple[int, ...]:
        """Address widths a page-table self-test may choose between, default first.

        Used only when nothing states the width and this offers two or more: each is
        walked from one root and kept only if exactly one reproduces a known mapping
        (`pakunoda.paging_root`), so the widths must be mutually exclusive under that
        test. Empty, the default, keeps `paging_format`'s own default.
        """
        return ()

    def capability_gaps(
        self, *, va_bits: int | None = None, pae: bool | None = None
    ) -> frozenset[Capability]:
        """Which translation questions this architecture cannot answer at *va_bits*.

        Derived by asking the declining methods themselves, so it cannot drift from
        what the class declares. A gap belongs to ``(architecture, va_bits)``; without
        a width this answers for the default layout, and a caller that learns the real
        width must ask again. Non-empty does not mean unusable: the profile carries
        those caveats and the pipeline fails closed on exactly those steps.

        The image probe passes no release, so `kernel_image_va_range` answers with its
        lowest candidate window; an unstated release is therefore not a gap. *pae* is
        unread here; `X86_32Arch` overrides this to report
        `Capability.PAGE_TABLE_WALK` for PAE, which no *va_bits* can express.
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

        None, the default, says `kernel_image_va_range` already spans every slide
        (x86_64's 1 GiB text window). A port whose link-frame window is narrower than
        its KASLR range (arm64) declares the ceiling `runtime_kernel_image_va_range` uses.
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
        """`kernel_image_va_range` moved by a known slide, for testing runtime VAs.

        Unchanged unless the architecture declares `max_kaslr_offset` and *kaslr_shift*
        is a positive, `kaslr_alignment`-aligned slide below it: a slide the kernel
        cannot produce is not evidence. None stays None. *image_base* is passed through
        and must be a link-frame base (arm64's published ``MODULES_END``).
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

        Non-empty licenses "a known base plus an aligned KASLR shift" as a hard
        acceptance test. Empty, the default, means "no opinion" (one pinned base),
        never "reject everything".
        """
        return ()

    def select_kimage_vaddr_candidates(self, kernel_version: str) -> tuple[int, ...]:
        """`kimage_vaddr_candidates` narrowed by the kernel release.

        Fewer candidates means the release decides between layouts. An empty tuple
        means *undecidable* and must fail the caller closed, not let it fall back to
        declaration order.
        """
        return self.kimage_vaddr_candidates

    def link_text_bases(self, kernel_version: str | None = None) -> tuple[int, ...]:
        """Link-time virtual addresses of `_text`, best first; () when unmodelled.

        What a self-relative `kallsyms_offsets` table (Linux 7.0) needs: it fixes
        symbols only relative to each other, so it can only be read in the link frame.
        Not `default_kernel_base`, the text floor, which on x86_64 sits 16 MiB below
        `_text` and would move every symbol by that gap. Empty means fail closed.
        """
        return self.select_kimage_vaddr_candidates(kernel_version or "")

    def resolve_kaslr(
        self, symbols: Mapping[str, int], *, kernel_version: str | None = None
    ) -> tuple[int, int] | None:
        """Return `(kaslr_shift, kimage_vaddr)`, or None when undeterminable.

        Unlike `compute_kaslr_shift`, this separates a kernel loaded at its link
        address (shift 0) from a table that yields no shift. *kernel_version* is
        unused here; it lets a port with several link bases choose between them.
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

        A value that is not a kernel VA is returned untouched: ``CONFIG_ABSOLUTE_PERCPU``
        kallsyms stores per-CPU symbols as small section offsets, whose link-frame
        value is the offset itself. Otherwise the result wraps to pointer width and
        passes `mask_pointer`, so it is always a canonical kernel VA, never negative.
        """
        if kaslr_shift <= 0 or not self.is_kernel_va(value):
            return value
        wrapped = (value - kaslr_shift) & ((1 << (self.pointer_size * 8)) - 1)
        return self.mask_pointer(wrapped)

    def reshift_va(self, value: int, kaslr_shift: int) -> int:
        """Re-shift one link-frame address back into the running kernel's frame.

        The inverse of `deshift_va` (same guard, wrap and re-canonicalisation), for
        comparing de-shifted symbols with runtime pointers read from memory. It
        round-trips every image symbol, but not a value the shift moves across the
        kernel-VA floor.
        """
        if kaslr_shift <= 0 or not self.is_kernel_va(value):
            return value
        wrapped = (value + kaslr_shift) & ((1 << (self.pointer_size * 8)) - 1)
        return self.mask_pointer(wrapped)

    def deshift_symbols(self, symbols: Mapping[str, int], kaslr_shift: int) -> dict[str, int]:
        """De-shift a whole symbol table, each entry guarded by `deshift_va`."""
        if kaslr_shift <= 0:
            return dict(symbols)
        return {name: self.deshift_va(va, kaslr_shift) for name, va in symbols.items()}

    def text_from_stext(
        self,
        stext: int,
        *,
        read_va: Callable[[int, int], bytes | None],
        end: int | None,
    ) -> int | None:
        """The runtime `_text` implied by the runtime `_stext`, or None.

        Volatility reads `_text`, which ``CONFIG_KALLSYMS_ALL=n`` drops as a data
        symbol. *read_va* (``(va, n)`` -> bytes or None) and *end* (runtime `_end`) let a
        port confirm against the image. Declines by default: on i386 2.6.26 `_stext`
        sits ``0x10e8`` above `_text`, so identity is not a safe generic assumption.
        """
        del stext, read_va, end
        return None

    @property
    def arg_registers(self) -> tuple[str, ...]:
        """The integer argument registers of the kernel calling convention, in order.

        Spelled as `DataReference.dest_reg` names them, so a consumer can ask what was
        passed as "the second argument". Empty, the default, declines.
        """
        return ()

    @property
    def syscall_bound_functions(self) -> tuple[str, ...]:
        """Functions whose swept body carries ``NR_syscalls`` as an immediate, in order.

        Their decoded bodies measure the length of ``sys_call_table`` independently of
        its content. Empty, the default, leaves the length to the content alone.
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
        """`decode_data_references` over the whole body rather than up to the first exit.

        Stops at the end of ``code``, padding before the next function, or the
        decoder's sweep cap, and also reports plain immediates. Pure; declines by default.
        """
        del code, va
        return no_decoder(self.name)

    @property
    def current_task_symbols(self) -> tuple[str, ...]:
        """Data symbols whose per-CPU address a ``current`` load reads, in preference order.

        Lets a decoder tell ``current->field`` from an argument's field (x86_64). Empty
        by default, for a port that keeps the task in a register (arm64 ``sp_el0``)
        or has no decoder.
        """
        return ()

    def decode_field_accesses(
        self,
        code: bytes,
        va: int,
        *,
        current_task_vas: Collection[int] = (),
    ) -> DecodedFunction:
        """`sweep_data_references`, plus struct fields reached through symbolic bases.

        ``current_task_vas`` (addresses of `current_task_symbols`) seed the ``current``
        base; ``field_accesses`` holds one entry per access in instruction order.
        Pure; declines by default.
        """
        del code, va, current_task_vas
        return no_decoder(self.name)

    def entry_preamble_end(self, code: bytes) -> int:
        """Byte offset just past the entry preamble (incl. the ftrace slot) of *code*.

        Covers BTI/PAC hints, the ftrace call or its nop and a shadow-call-stack push,
        so a direct call inside it names the tracer, not a callee. 0 by default.
        """
        del code
        return 0

    def constant_return(self, code: bytes) -> int | None:
        """The signed constant the stub body *code* returns, or None if it is no stub.

        A stub is the entry preamble, one immediate move into the return register and
        a return (``sys_ni_syscall`` returning ``-ENOSYS``). Calls are never followed.
        None by default.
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
        """`struct` format for one pointer, in this architecture's width and order."""
        return self.struct_format("Q" if self.pointer_size == 8 else "I")

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(name={self.name!r}, "
            f"ptr={self.pointer_size}, endian={self.endianness})"
        )
