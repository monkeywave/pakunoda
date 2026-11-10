"""Consistency checks over an assembled symbol table.

A reconstructed profile can be internally consistent and still wrong. A uniform
base error shifts every symbol together, so nothing inside the profile
contradicts anything else and no check can see it without an external reference.
Three things *are* detectable:

* A symbol whose address contradicts the architecture's memory layout, such as
  a static kernel symbol in the linear map (`find_layout_anomalies`).
* Two recovery paths that base the same symbol differently, so the profile
  carries two mutually inconsistent halves (`find_base_disagreements`).
* Independently recovered facts that disagree: kallsyms supplies the
  exported-symbol section bounds, BTF supplies ``sizeof(struct kernel_symbol)``,
  and the span between the bounds must be an exact multiple of the size (see the
  ``cross-source correctness`` section below).

These are reported rather than raised: a profile with one suspect symbol is
still usable for the plugins that never read it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition


class AddressClass(Enum):
    """What kind of address a symbol carries, and therefore what bounds it.

    A kernel-image floor is the right test for `init_task` and the wrong one
    for a `CONFIG_ABSOLUTE_PERCPU` per-CPU symbol, which kallsyms stores as a
    small section-relative offset. The class says which test applies.
    """

    #: A statically linked symbol in the kernel image: text, data, bss, rodata.
    KERNEL_IMAGE = "kernel-image"
    #: A `CONFIG_ABSOLUTE_PERCPU` per-CPU symbol, stored as an offset into
    #: `.data..percpu` rather than as an address.
    PERCPU_OFFSET = "percpu-offset"
    #: A symbol belonging to a loadable module, so in the module/vmalloc region
    #: rather than the image -- which on arm64 lies *below* `KIMAGE_VADDR`, so
    #: the image floor must not judge it. See `_module_anomaly`.
    MODULE = "module"
    #: A physical address the producer declares as such -- `init_task_comm`,
    #: which `research/structural/init_task_finder` reports as a file-frame
    #: location, not a VA.
    PHYSICAL = "physical"
    #: No information. Never flagged: this mirrors the convention
    #: `is_plausible_relative_base` states below, where an empty candidate tuple
    #: means "no opinion", never "reject".
    UNKNOWN = "unknown"


#: kallsyms type letters naming a statically linked kernel-image symbol: text,
#: data, bss and rodata, in both their global (upper) and file-static (lower)
#: spellings.
_KERNEL_IMAGE_TYPE_LETTERS = frozenset("TtDdBbRr")

#: Absolute: the kernel's own statement that the value is not an address. It
#: takes both this letter and the `CONFIG_ABSOLUTE_PERCPU` encoding to reach
#: PERCPU_OFFSET: `A` alone does not say per-CPU.
_ABSOLUTE_TYPE_LETTERS = frozenset("Aa")


@dataclass(frozen=True)
class SymbolAnomaly:
    """One symbol that contradicts the architecture layout or another source."""

    symbol: str
    address: int
    reason: str
    #: Which invariant was applied. UNKNOWN for anomalies that are not layout
    #: judgements (two-source disagreements), which keeps them out of the drop
    #: path.
    address_class: AddressClass = AddressClass.UNKNOWN

    def __str__(self) -> str:
        return f"{self.symbol}={self.address:#x}: {self.reason}"


def classify_kallsyms_symbols(
    symbol_types: Mapping[str, str],
    symbols: Mapping[str, int],
    arch: ArchDefinition,
) -> dict[str, AddressClass]:
    """Classify decoded kallsyms symbols from their type letters.

    Per-CPU is an encoding, not a section, so `is_percpu_encoded` decides it.
    Names absent from *symbol_types* are omitted (read as KERNEL_IMAGE).
    """
    classes: dict[str, AddressClass] = {}
    for name, letter in symbol_types.items():
        address = symbols.get(name)
        if address is None:
            continue
        classes[name] = _classify_one(letter, address, arch)
    return classes


def is_percpu_encoded(address: int, arch: ArchDefinition) -> bool:
    """Whether *address* is a value in the per-CPU encoding rather than an address.

    Under `CONFIG_KALLSYMS_ABSOLUTE_PERCPU` such a symbol is stored as a small
    section-relative offset, so a non-kernel-VA value on an architecture with
    `has_absolute_percpu` is that offset. The kallsyms type letter is not
    consulted here.
    """
    return arch.has_absolute_percpu and not arch.is_kernel_va(address)


def _classify_one(letter: str, address: int, arch: ArchDefinition) -> AddressClass:
    """Classify one symbol from its kallsyms type letter and decoded value.

    The image letters are tested first on purpose: a `d` symbol holding a value
    that is not an address is a broken data symbol, not a per-CPU offset, and
    reading the encoding before the letter would excuse it.
    """
    if letter in _KERNEL_IMAGE_TYPE_LETTERS:
        return AddressClass.KERNEL_IMAGE
    if letter in _ABSOLUTE_TYPE_LETTERS and is_percpu_encoded(address, arch):
        return AddressClass.PERCPU_OFFSET
    return AddressClass.UNKNOWN


def symbol_span(symbols: Mapping[str, int], start: str, end: str) -> int | None:
    """Return the distance from *start* to *end*, or None when it is not sound.

    Both names come from one table, so its frame (runtime, link, or an unknown
    KASLR shift) cancels: the result is a frame-independent distance in bytes,
    usable as a physical distance when the two are mapped linearly.

    None when either name is absent or *end* does not come after *start*.
    """
    start_address = symbols.get(start)
    end_address = symbols.get(end)
    if start_address is None or end_address is None or end_address <= start_address:
        return None
    return end_address - start_address


def gap_to_next_symbol(symbols: Mapping[str, int], name: str) -> int | None:
    """Bytes from *name*'s address to the next distinct address, or ``None``.

    ``None`` when the profile has no such symbol or it is the highest-addressed
    one. Aliases at the same address are skipped rather than read as a
    zero-length object.
    """
    address = symbols.get(name)
    if address is None:
        return None
    following = min((other for other in symbols.values() if other > address), default=None)
    return None if following is None else following - address


def isf_symbol_addresses(symbols: Mapping[str, Any]) -> dict[str, int]:
    """The ``{name: address}`` view of an ISF ``symbols`` block.

    An entry without an integer address is dropped rather than defaulted to
    zero.
    """
    return {
        name: entry["address"]
        for name, entry in symbols.items()
        if isinstance(entry, Mapping) and isinstance(entry.get("address"), int)
    }


def percpu_offset_span(
    symbols: Mapping[str, int],
    btf_span: int | None = None,
    *,
    alignment: int | None = None,
) -> int | None:
    """Return the width of `.data..percpu`, or None when it cannot be read.

    *btf_span* (the BTF `.data..percpu` DATASEC size) wins when supplied, but
    it ends at the last variable while the linker pads the section to a page:
    an `__per_cpu_end` within one *alignment* boundary past it answers instead.
    Otherwise `__per_cpu_start`..`__per_cpu_end` answer, and None (either
    missing) means no opinion rather than an invented bound. *alignment* is
    the default page size, so 16K/64K builds err toward flagging.
    """
    if btf_span is not None and btf_span > 0:
        return _padded_percpu_span(btf_span, symbols.get("__per_cpu_end"), alignment)
    return symbol_span(symbols, "__per_cpu_start", "__per_cpu_end")


def _padded_percpu_span(btf_span: int, end: int | None, alignment: int | None) -> int:
    """Return *end* when it is *btf_span* padded to *alignment*, else *btf_span*."""
    return (
        end
        if end is not None
        and alignment is not None
        and alignment > 0
        and btf_span < end <= _align_up(btf_span, alignment)
        else btf_span
    )


def align_up(value: int, to: int) -> int:
    """Round *value* up to the next multiple of *to*.

    Mirrors `scanners.kallsyms_scanner._align_up`; public so the ``__kcrctab``
    carve can share it.
    """
    return ((value + to - 1) // to) * to


#: Module-private alias of `align_up`.
_align_up = align_up


def find_layout_anomalies(
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    classes: Mapping[str, AddressClass] | None = None,
    physical_ranges: Sequence[tuple[int, int]] = (),
    kernel_version: str | None = None,
    percpu_span: int | None = None,
    va_bits: int | None = None,
    kaslr_shift: int = 0,
    published_module_window: tuple[int, int] | None = None,
) -> tuple[SymbolAnomaly, ...]:
    """Return symbols whose addresses contradict the layout their class implies.

    A name absent from *classes* is KERNEL_IMAGE, not UNKNOWN. *physical_ranges*
    bounds PHYSICAL (empty: no opinion). Without *kernel_version* the image
    window is the lowest candidate, erring towards not convicting, since a
    conviction deletes the symbol downstream. *percpu_span* is the BTF DATASEC
    width. *va_bits*, *kaslr_shift* (the slide *symbols* were de-shifted by)
    and *published_module_window* (vmcoreinfo's, overriding the derived one)
    serve MODULE alone; see `_module_anomaly`. Windows resolve once per table.
    """
    classes = classes or {}
    span = percpu_offset_span(symbols, percpu_span, alignment=arch.page_size)
    image_window = arch.kernel_image_va_range(kernel_version=kernel_version)
    module_frame = _resolve_module_frame(
        arch, va_bits, kernel_version, kaslr_shift, published_module_window
    )
    return _collect_class_anomalies(
        symbols, classes, arch, span, physical_ranges, image_window, module_frame
    )


def _resolve_module_frame(
    arch: ArchDefinition,
    va_bits: int | None,
    kernel_version: str | None,
    kaslr_shift: int,
    published_module_window: tuple[int, int] | None,
) -> _ModuleFrame:
    """Resolve the MODULE class's windows once per table.

    *published_module_window* replaces the architecture's derived module
    window when given; the module window is resolved before the linear one.
    """
    return _ModuleFrame(
        window=(
            published_module_window
            if published_module_window is not None
            else arch.module_va_range(va_bits=va_bits, kernel_version=kernel_version)
        ),
        linear_window=arch.linear_map_va_range(va_bits=va_bits),
        kaslr_shift=kaslr_shift,
    )


def _collect_class_anomalies(
    symbols: dict[str, int],
    classes: Mapping[str, AddressClass],
    arch: ArchDefinition,
    span: int | None,
    physical_ranges: Sequence[tuple[int, int]],
    image_window: tuple[int, int] | None,
    module_frame: _ModuleFrame,
) -> tuple[SymbolAnomaly, ...]:
    """Judge every symbol, in name order, against its class's invariant.

    A name absent from *classes* is KERNEL_IMAGE (see `find_layout_anomalies`).
    """
    anomalies = [
        anomaly
        for name, address in sorted(symbols.items())
        if (
            anomaly := _class_anomaly(
                name,
                address,
                classes.get(name, AddressClass.KERNEL_IMAGE),
                arch,
                span,
                physical_ranges,
                image_window,
                module_frame,
            )
        )
        is not None
    ]
    return tuple(anomalies)


@dataclass(frozen=True)
class _ModuleFrame:
    """What the MODULE class is judged against, resolved once per table.

    Both windows are inclusive and in the running kernel's frame; either may
    be None, the architecture's decline. *kaslr_shift* takes a de-shifted
    table address back to that frame.
    """

    window: tuple[int, int] | None
    linear_window: tuple[int, int] | None
    kaslr_shift: int


def _class_anomaly(
    name: str,
    address: int,
    address_class: AddressClass,
    arch: ArchDefinition,
    percpu_span: int | None,
    physical_ranges: Sequence[tuple[int, int]],
    image_window: tuple[int, int] | None,
    module_frame: _ModuleFrame,
) -> SymbolAnomaly | None:
    """Apply the one invariant *address_class* licenses, or none at all.

    *image_window*, *percpu_span* and *module_frame* arrive resolved once per
    table. A None window is the architecture's decline; no parameter has a
    default, so a forgotten argument cannot pass for a deliberate decline.
    """
    match address_class:
        case AddressClass.KERNEL_IMAGE:
            return _image_anomaly(name, address, arch, address_class, "static kernel", image_window)
        case AddressClass.MODULE:
            return _module_anomaly(name, address, arch, module_frame)
        case AddressClass.PERCPU_OFFSET:
            return _percpu_anomaly(name, address, percpu_span)
        case AddressClass.PHYSICAL:
            return _physical_anomaly(name, address, physical_ranges)
        case _:
            return None


def _image_anomaly(
    name: str,
    address: int,
    arch: ArchDefinition,
    address_class: AddressClass,
    noun: str,
    window: tuple[int, int] | None,
) -> SymbolAnomaly | None:
    """Flag an address that cannot belong to any kernel mapping above the floor.

    KERNEL_IMAGE only; MODULE has `_module_anomaly`, because module space is
    not above the image floor on every architecture. Only the window's low
    bound is applied: `_end` is absent under `CONFIG_KALLSYMS_ALL=n` and the
    window's top is a stopgap.

    A None *window* (no floor stated at this address width) convicts nothing
    beyond the kernel-VA test, because a conviction deletes the symbol
    downstream and an invented floor would convict on an assumption.
    """
    if not arch.is_kernel_va(address):
        return SymbolAnomaly(name, address, "not a kernel virtual address", address_class)
    if window is None:
        return None
    floor = window[0]
    if arch.mask_pointer(address) < floor:
        return SymbolAnomaly(
            name,
            address,
            f"below the kernel-image floor {floor:#x}; a {noun} symbol cannot be in the linear map",
            address_class,
        )
    return None


def _module_anomaly(
    name: str, address: int, arch: ArchDefinition, frame: _ModuleFrame
) -> SymbolAnomaly | None:
    """Flag a module address that no module allocation could have produced.

    Never the image floor (arm64 module space lies below `KIMAGE_VADDR`).
    Flags a non-kernel VA; then, re-shifted to the running frame because
    modules are not placed by the image slide, an address in the linear map or
    outside a stated module window (`_runtime_module_anomaly`).
    """
    if not arch.is_kernel_va(address):
        return SymbolAnomaly(name, address, "not a kernel virtual address", AddressClass.MODULE)
    runtime = arch.mask_pointer(arch.reshift_va(address, frame.kaslr_shift))
    return _runtime_module_anomaly(name, address, runtime, frame)


def _runtime_module_anomaly(
    name: str, address: int, runtime: int, frame: _ModuleFrame
) -> SymbolAnomaly | None:
    """The two running-frame tests of `_module_anomaly`, on the re-shifted *runtime*.

    * In the linear map: a heap object, not a module allocation.
    * Outside the architecture's module window, when it states one. A None
      window is a decline.
    """
    if _inside(runtime, frame.linear_window):
        return SymbolAnomaly(
            name,
            address,
            f"runtime address {runtime:#x} is in the linear map; a module symbol cannot be",
            AddressClass.MODULE,
        )
    window = frame.window
    if window is not None and not _inside(runtime, window):
        return SymbolAnomaly(
            name,
            address,
            f"runtime address {runtime:#x} is outside the module region "
            f"[{window[0]:#x}, {window[1]:#x}]",
            AddressClass.MODULE,
        )
    return None


def _inside(address: int, window: tuple[int, int] | None) -> bool:
    """Whether *address* lies in the inclusive *window*; never, for None."""
    return window is not None and window[0] <= address <= window[1]


def _percpu_anomaly(name: str, address: int, span: int | None) -> SymbolAnomaly | None:
    """Flag a per-CPU offset outside `.data..percpu`, when its width is known.

    The bound is inclusive because `__per_cpu_end` is itself one of these
    symbols and sits at exactly the section width. See `percpu_offset_span`
    for why a BTF span is widened to that padded end first.
    """
    if span is None or 0 <= address <= span:
        return None
    return SymbolAnomaly(
        name,
        address,
        f"outside the per-CPU section [0, {span:#x}]",
        AddressClass.PERCPU_OFFSET,
    )


def _physical_anomaly(
    name: str, address: int, ranges: Sequence[tuple[int, int]]
) -> SymbolAnomaly | None:
    """Flag a declared physical address that the dump does not actually cover."""
    if not ranges or any(low <= address < high for low, high in ranges):
        return None
    return SymbolAnomaly(
        name,
        address,
        "outside every physical range present in the dump",
        AddressClass.PHYSICAL,
    )


def omit_anomalous_symbols(
    symbols: Mapping[str, int], anomalies: Sequence[SymbolAnomaly]
) -> tuple[dict[str, int], tuple[SymbolAnomaly, ...]]:
    """Return *symbols* without the entries whose class provably rejects them.

    Only anomalies carrying a known class are acted on, so a disagreement
    between two recovery paths -- which says one of them is wrong without saying
    which -- reports and never deletes. Callers must run this after every
    recovery has had its turn, so that "still violating" means "no recovery
    replaced it" rather than "not recovered yet".
    """
    droppable = tuple(
        anomaly
        for anomaly in anomalies
        if anomaly.address_class is not AddressClass.UNKNOWN
        and symbols.get(anomaly.symbol) == anomaly.address
    )
    dropped_names = {anomaly.symbol for anomaly in droppable}
    kept = {name: address for name, address in symbols.items() if name not in dropped_names}
    return kept, droppable


def is_plausible_relative_base(base: int, arch: ArchDefinition) -> bool:
    """Return True if *base* could be a kallsyms ``relative_base`` on *arch*.

    A relative base is ``_text`` as the running kernel saw it: at or above one
    of the architecture's link bases, displaced by a multiple of the KASLR
    granule. An empty ``kimage_vaddr_candidates`` tuple means no opinion, so
    every base is plausible.
    """
    candidates = arch.kimage_vaddr_candidates
    if not candidates:
        return True
    alignment = arch.kaslr_alignment
    return any(
        base >= candidate and (base - candidate) % alignment == 0 for candidate in candidates
    )


def find_base_disagreements(
    primary: dict[str, int],
    secondary: dict[str, int],
    *,
    primary_source: str = "kallsyms",
    secondary_source: str = "pointer-following",
) -> tuple[SymbolAnomaly, ...]:
    """Return symbols the two recovery paths base differently.

    Only symbols present in both are comparable. An empty result does not prove
    the two halves share a base -- on a ``CONFIG_KALLSYMS_ALL=n`` kernel they may
    not overlap at all -- so callers should also report the overlap size.
    """
    return tuple(
        SymbolAnomaly(
            name,
            secondary[name],
            f"{secondary_source} disagrees with {primary_source} "
            f"({primary[name]:#x}) by {secondary[name] - primary[name]:+#x}",
        )
        for name in sorted(primary.keys() & secondary.keys())
        if primary[name] != secondary[name]
    )


# --- cross-source correctness -------------------------------------------------
#
# Everything above asks whether a symbol is *plausible*. The checks below ask
# whether independently recovered facts *agree*, which is a stronger question: a
# uniform base error cancels in every one of them, and each one convicts a
# specific producer rather than the profile as a whole.
#
# The ksymtab bounds come from kallsyms and `sizeof(struct kernel_symbol)` from
# BTF; the section is an array of that struct, so the span is an exact multiple
# of the size. The layout changed at 4.19: two `unsigned long`s (16 bytes on
# 64-bit) before, three `int` relative offsets (12 bytes) under
# `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`.


#: The kallsyms bound symbols that delimit an exported-symbol table, keyed by
#: the section suffix. A kernel carries as many pairs as it has tables (3.10
#: also had `_unused`, `_unused_gpl` and `_gpl_future`, often empty), so they
#: are discovered rather than enumerated.
_KSYMTAB_START_PREFIX = "__start___ksymtab"
_KSYMTAB_STOP_PREFIX = "__stop___ksymtab"

#: The per-export kallsyms symbol prefix: `___EXPORT_SYMBOL` labels every
#: export's ``kernel_symbol`` entry `__ksymtab_<name>` whatever section it
#: lands in (a GPL export is never `__ksymtab_gpl_foo`), so containment is
#: tested against the union of the tables. Shared with the kcrctab carve.
KSYMTAB_SLOT_PREFIX = "__ksymtab_"
_KSYMTAB_SLOT_PREFIX = KSYMTAB_SLOT_PREFIX


class InvariantStatus(Enum):
    """Whether an invariant held, failed, or had nothing to judge."""

    SATISFIED = "satisfied"
    #: The inputs contradict each other. Reported, never raised: a real crash
    #: dump can violate a real invariant, so a violation lowers confidence in a
    #: profile without withdrawing it.
    VIOLATED = "violated"
    #: A required input is absent -- no bound symbol, no `kernel_symbol` size,
    #: no text markers. Absence is not evidence of a defect.
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True)
class InvariantResult:
    """The verdict of one cross-source check, with the numbers it rested on."""

    name: str
    status: InvariantStatus
    detail: str
    anomalies: tuple[SymbolAnomaly, ...] = ()

    @property
    def is_violated(self) -> bool:
        return self.status is InvariantStatus.VIOLATED

    def __str__(self) -> str:
        return f"{self.name}: {self.status.value}: {self.detail}"


@dataclass(frozen=True)
class KsymtabTable:
    """One exported-symbol section, as delimited by its two kallsyms bounds."""

    suffix: str
    start_symbol: str
    stop_symbol: str
    start: int
    stop: int

    @property
    def span(self) -> int:
        """Bytes between the bounds. Negative when the pair is inverted.

        Not `symbol_span`, which collapses an empty table (`start == stop`,
        satisfied) and an inverted one (a broken bound) to the same None.
        """
        return self.stop - self.start


def find_ksymtab_tables(symbols: Mapping[str, int]) -> tuple[KsymtabTable, ...]:
    """Return every `__ksymtab*` section whose two bounds are both present.

    A lone bound delimits nothing, so it is dropped rather than paired with a
    guess. Sorted by suffix so that callers and reports are deterministic.
    """
    tables = []
    for name, start in _prefixed_symbols(symbols, _KSYMTAB_START_PREFIX):
        suffix = name[len(_KSYMTAB_START_PREFIX) :]
        stop_symbol = _KSYMTAB_STOP_PREFIX + suffix
        stop = symbols.get(stop_symbol)
        if stop is not None:
            tables.append(KsymtabTable(suffix, name, stop_symbol, start, stop))
    return tuple(tables)


def find_unpaired_ksymtab_bounds(symbols: Mapping[str, int]) -> tuple[str, ...]:
    """Return every bound symbol whose partner is absent, in name order.

    The complement of `find_ksymtab_tables`, which drops such a bound because
    half a pair delimits nothing; reporting it keeps a missing bound from being
    read as misplaced slots. `omit_anomalous_symbols` can delete one bound of a
    pair, so this is reachable on an otherwise sound profile.
    """
    starts = {
        name[len(_KSYMTAB_START_PREFIX) :]
        for name in symbols
        if name.startswith(_KSYMTAB_START_PREFIX)
    }
    stops = {
        name[len(_KSYMTAB_STOP_PREFIX) :]
        for name in symbols
        if name.startswith(_KSYMTAB_STOP_PREFIX)
    }
    return tuple(
        sorted(
            [_KSYMTAB_START_PREFIX + suffix for suffix in starts - stops]
            + [_KSYMTAB_STOP_PREFIX + suffix for suffix in stops - starts]
        )
    )


def _prefixed_symbols(symbols: Mapping[str, int], prefix: str) -> list[tuple[str, int]]:
    """The entries whose name starts with *prefix*, sorted by name.

    Filters before sorting, since a prefix selects a small fraction of a
    six-figure table.
    """
    return sorted((name, address) for name, address in symbols.items() if name.startswith(prefix))


def check_ksymtab_stride(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> tuple[InvariantResult, ...]:
    """Check each ksymtab span divides by the BTF `sizeof(struct kernel_symbol)`.

    One result per table, because a kernel with an intact `__ksymtab` and a
    damaged `__ksymtab_gpl` should say so rather than average the two.
    """
    if not kernel_symbol_size:
        return (_not_applicable("ksymtab-stride", "no kernel_symbol size available"),)
    tables = find_ksymtab_tables(symbols)
    if not tables:
        return (_not_applicable("ksymtab-stride", "no ksymtab bound pair present"),)
    return tuple(_stride_result(table, kernel_symbol_size) for table in tables)


def _stride_result(table: KsymtabTable, size: int) -> InvariantResult:
    """Judge one table's span against the struct size.

    An empty table is satisfied, not skipped: `start == stop` is how 3.10 spells
    "this kernel has no unused exports", and zero divides by anything.
    """
    name = f"ksymtab-stride{table.suffix}"
    if table.span < 0:
        return _violation(name, table, f"stop precedes start by {-table.span} bytes")
    remainder = table.span % size
    if remainder:
        return _violation(
            name,
            table,
            f"span {table.span} is not a multiple of kernel_symbol size {size} "
            f"(remainder {remainder})",
        )
    return _judgement(name, f"span {table.span} = {table.span // size} x {size}")


def _judgement(name: str, detail: str, anomalies: Sequence[SymbolAnomaly] = ()) -> InvariantResult:
    """VIOLATED when something was flagged, SATISFIED when nothing was."""
    status = InvariantStatus.VIOLATED if anomalies else InvariantStatus.SATISFIED
    return InvariantResult(name, status, detail, tuple(anomalies))


def _violation(name: str, table: KsymtabTable, reason: str) -> InvariantResult:
    """Attribute a table-level violation to its start bound, which names it."""
    return _judgement(name, reason, (SymbolAnomaly(table.start_symbol, table.start, reason),))


def _not_applicable(name: str, reason: str) -> InvariantResult:
    return InvariantResult(name, InvariantStatus.NOT_APPLICABLE, reason)


def check_ksymtab_slot_symbols(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> InvariantResult:
    """Check every `__ksymtab_<name>` sits on a slot boundary inside a table.

    Cross-checks the kallsyms bounds and the BTF size against a third source,
    the kallsyms entries that name the individual slots.
    """
    if not kernel_symbol_size:
        return _not_applicable("ksymtab-slots", "no kernel_symbol size available")
    slots = _slot_symbols(symbols)
    tables = find_ksymtab_tables(symbols)
    if not slots or not tables:
        return _not_applicable(
            "ksymtab-slots", f"{len(slots)} slot symbols, {len(tables)} bound pairs"
        )
    undelimited = bool(find_unpaired_ksymtab_bounds(symbols))
    anomalies = _slot_anomalies(slots, tables, kernel_symbol_size, undelimited)
    return _judgement(
        "ksymtab-slots", _slot_detail(slots, tables, anomalies, undelimited), anomalies
    )


def _slot_anomalies(
    slots: Sequence[tuple[str, int]],
    tables: Sequence[KsymtabTable],
    kernel_symbol_size: int,
    undelimited: bool,
) -> tuple[SymbolAnomaly, ...]:
    """Every slot symbol `_slot_anomaly` flags, in *slots* order."""
    return tuple(
        anomaly
        for name, address in slots
        if (anomaly := _slot_anomaly(name, address, tables, kernel_symbol_size, undelimited))
    )


def _slot_detail(
    slots: Sequence[tuple[str, int]],
    tables: Sequence[KsymtabTable],
    anomalies: Sequence[SymbolAnomaly],
    undelimited: bool,
) -> str:
    """One sentence about what was judged, and about what deliberately was not."""
    detail = (
        f"{len(slots) - len(anomalies)}/{len(slots)} slot symbols aligned inside "
        f"{len(tables)} ksymtab sections"
    )
    if not undelimited:
        return detail
    return (
        f"{detail}; a ksymtab bound has no partner, so slots outside those sections were not judged"
    )


def exported_names_from_kallsyms(symbols: Mapping[str, int]) -> frozenset[str]:
    """The export names kallsyms' own ``__ksymtab_<name>`` slots imply.

    The recall oracle for the `__ksymtab` carve. Empty under
    ``CONFIG_KALLSYMS_ALL=n``, where those data symbols are stripped, so an
    empty result means "no opinion", never "the carve missed everything".
    """
    return frozenset(name[len(_KSYMTAB_SLOT_PREFIX) :] for name, _ in _slot_symbols(symbols))


def _slot_symbols(symbols: Mapping[str, int]) -> list[tuple[str, int]]:
    """The `__ksymtab_<name>` entries, excluding the `__start`/`__stop` bounds.

    The bounds are spelled `__start___ksymtab*`, so the prefix test excludes
    them.
    """
    return _prefixed_symbols(symbols, _KSYMTAB_SLOT_PREFIX)


def _slot_anomaly(
    name: str,
    address: int,
    tables: Sequence[KsymtabTable],
    size: int,
    undelimited: bool = False,
) -> SymbolAnomaly | None:
    """Flag a slot outside every table, or misaligned within the one it is in.

    *undelimited* says some bound has no partner, so not every section could
    be built: a slot outside the built ones is then unplaceable rather than
    misplaced and is not flagged (`check_ksymtab_bound_pairs` reports the
    missing bound). Alignment inside a built section is still judged.
    """
    for table in tables:
        if table.start <= address < table.stop:
            offset = (address - table.start) % size
            if not offset:
                return None
            return SymbolAnomaly(name, address, f"offset {offset} into a {size}-byte slot grid")
    if undelimited:
        return None
    return SymbolAnomaly(name, address, "outside every ksymtab section")


def check_ksymtab_bound_pairs(symbols: Mapping[str, int]) -> InvariantResult:
    """Check every `__start___ksymtab*` bound has its `__stop___` partner.

    A missing bound is a hole in the profile -- Volatility cannot walk a
    section it cannot delimit -- not evidence against that section's slots.
    """
    unpaired = find_unpaired_ksymtab_bounds(symbols)
    tables = find_ksymtab_tables(symbols)
    if not unpaired and not tables:
        return _not_applicable("ksymtab-bounds", "no ksymtab bound symbols present")
    anomalies = tuple(
        SymbolAnomaly(name, symbols[name], "bound has no partner, so its section delimits nothing")
        for name in unpaired
    )
    detail = f"{len(tables)} complete bound pairs, {len(unpaired)} unpaired bounds"
    return _judgement("ksymtab-bounds", detail, anomalies)


#: The kernel-text markers in link order.
_KERNEL_TEXT_ORDER: tuple[str, ...] = (
    "_stext",
    "_etext",
    "_sinittext",
    "_einittext",
    "_end",
)

#: The one adjacent pair that may share an address: nothing in the linker script
#: forbids an empty gap between `_etext` and `_sinittext`. Every other edge is
#: strict, and a pair that skips a missing marker spans a strict edge too.
_NON_STRICT_EDGE: tuple[str, str] = ("_etext", "_sinittext")


def check_kernel_text_ordering(symbols: Mapping[str, int]) -> InvariantResult:
    """Check the kernel-image markers appear in link order.

    A single-source check, so it cannot catch a uniform error; it catches a
    marker recovered by a different path than its neighbours.
    """
    total = len(_KERNEL_TEXT_ORDER)
    present = [(name, symbols[name]) for name in _KERNEL_TEXT_ORDER if name in symbols]
    if len(present) < 2:
        return _not_applicable(
            "kernel-text-order", f"{len(present)} of {total} text markers present"
        )
    anomalies = tuple(
        anomaly
        for earlier, later in zip(present, present[1:], strict=False)
        if (anomaly := _ordering_anomaly(earlier, later))
    )
    detail = f"{len(present)} of {total} text markers present, {len(anomalies)} out of order"
    return _judgement("kernel-text-order", detail, anomalies)


def _ordering_anomaly(earlier: tuple[str, int], later: tuple[str, int]) -> SymbolAnomaly | None:
    """Flag one adjacent pair that sits the wrong way round."""
    earlier_name, earlier_address = earlier
    later_name, later_address = later
    strict = (earlier_name, later_name) != _NON_STRICT_EDGE
    if later_address > earlier_address or (later_address == earlier_address and not strict):
        return None
    relation = "after" if strict else "at or after"
    return SymbolAnomaly(
        later_name,
        later_address,
        f"must lie {relation} {earlier_name} ({earlier_address:#x})",
    )


def check_kallsyms_num_syms(stored_count: int | None, decoded_count: int | None) -> InvariantResult:
    """Check the kernel's own `kallsyms_num_syms` against what was decoded.

    The caller reads *stored_count* from the dump; this module never opens one.
    A mismatch means the decode went wrong (an off-by-one walk, a stray token
    boundary, a second table from a crash kernel).
    """
    if stored_count is None or decoded_count is None:
        return _not_applicable(
            "kallsyms-num-syms",
            f"stored={stored_count}, decoded={decoded_count}",
        )
    difference = decoded_count - stored_count
    anomalies = (
        ()
        if not difference
        else (
            SymbolAnomaly(
                "kallsyms_num_syms",
                stored_count,
                f"decode differs by {difference:+d}",
            ),
        )
    )
    detail = f"stored {stored_count}, decoded {decoded_count}"
    return _judgement("kallsyms-num-syms", detail, anomalies)


#: One symbol-table invariant: the table and `sizeof(struct kernel_symbol)` in,
#: every result it reaches out.
SymbolTableInvariant = Callable[[Mapping[str, int], int | None], tuple[InvariantResult, ...]]

#: Every invariant a symbol table alone can answer, in reporting order, under
#: the name its results carry. A new one is one line here.
SYMBOL_TABLE_INVARIANTS: tuple[tuple[str, SymbolTableInvariant], ...] = (
    ("ksymtab-stride", check_ksymtab_stride),
    ("ksymtab-bounds", lambda symbols, _size: (check_ksymtab_bound_pairs(symbols),)),
    ("ksymtab-slots", lambda symbols, size: (check_ksymtab_slot_symbols(symbols, size),)),
    ("kernel-text-order", lambda symbols, _size: (check_kernel_text_ordering(symbols),)),
)


def check_symbol_invariants(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> tuple[InvariantResult, ...]:
    """Run every invariant that a symbol table alone can answer.

    `check_kallsyms_num_syms` is deliberately absent: it needs the dump, and a
    caller that has one appends its result to this tuple.
    """
    return tuple(
        result
        for _, invariant in SYMBOL_TABLE_INVARIANTS
        for result in invariant(symbols, kernel_symbol_size)
    )
