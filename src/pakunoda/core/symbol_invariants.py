"""Consistency checks over an assembled symbol table.

A reconstructed profile can be internally consistent and still wrong. A uniform
base error shifts every symbol together, so nothing inside the profile
contradicts anything else and no check can see it without an external reference.
Two things *are* detectable, and both occurred in the corpus while being emitted
silently:

* A symbol whose address contradicts the architecture's memory layout. On ARM64
  the static kernel symbols live at or above the kernel-image floor, well above
  the linear map; ``init_mm`` was emitted as ``0xffff0000c4bf70c0``, a linear-map
  slab address, because a pointer-following fallback returned a user
  ``mm_struct``.
* Two recovery paths disagreeing about the same symbol. Symbols decoded from
  kallsyms and symbols recovered by pointer-following are based independently,
  so a profile can carry two mutually inconsistent halves -- 0x50000 apart on
  ``debian-12-arm64``, where Volatility then resolves one half correctly and
  reads garbage through the other.

These are reported rather than raised: a profile with a suspect ``init_mm`` is
still usable for the plugins that never read it, and refusing to emit anything
would be a worse outcome than emitting a flagged profile.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition


class AddressClass(Enum):
    """What kind of address a symbol carries, and therefore what bounds it.

    One scalar per architecture is the wrong shape for a layout invariant. A
    kernel image floor is the right question to ask of `init_task` and the wrong
    question to ask of a `CONFIG_ABSOLUTE_PERCPU` per-CPU symbol, which kallsyms
    stores as a small section-relative offset -- so an x86_64 run flagged a few
    hundred correct symbols as anomalies and buried every real warning in the
    noise. The class says which question to ask.
    """

    #: A statically linked symbol in the kernel image: text, data, bss, rodata.
    KERNEL_IMAGE = "kernel-image"
    #: A `CONFIG_ABSOLUTE_PERCPU` per-CPU symbol, stored as an offset into
    #: `.data..percpu` rather than as an address.
    PERCPU_OFFSET = "percpu-offset"
    #: A symbol belonging to a loadable module, so in the module/vmalloc region
    #: rather than the image. No producer attributes symbols to modules yet;
    #: the class exists so that when Phase 1.4 does, the answer has somewhere to
    #: go other than the KERNEL_IMAGE default, which would flag all of them.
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

#: Absolute: the kernel's own statement that the value is not an address.
#: Measured on `debian-12_6.1.0-28-amd64`, every one of the 355 symbols whose
#: value is not a kernel VA carries `A` and nothing else does, so the letter and
#: the `CONFIG_ABSOLUTE_PERCPU` encoding agree exactly. It takes both to reach
#: PERCPU_OFFSET: `A` alone does not say per-CPU, and on an architecture without
#: that encoding an absolute symbol is something this module has no opinion on.
_ABSOLUTE_TYPE_LETTERS = frozenset("Aa")


@dataclass(frozen=True)
class SymbolAnomaly:
    """One symbol that contradicts the architecture layout or another source."""

    symbol: str
    address: int
    reason: str
    #: Which invariant was applied. UNKNOWN for anomalies that are not layout
    #: judgements at all, such as the two-source disagreements below, and it is
    #: what keeps those out of the drop path.
    address_class: AddressClass = AddressClass.UNKNOWN

    def __str__(self) -> str:
        return f"{self.symbol}={self.address:#x}: {self.reason}"


def classify_kallsyms_symbols(
    symbol_types: Mapping[str, str],
    symbols: Mapping[str, int],
    arch: ArchDefinition,
) -> dict[str, AddressClass]:
    """Classify decoded kallsyms symbols from their type letters.

    The letter is the kernel's own statement about what the symbol is, and the
    scanner has always had it in hand at both write sites and thrown it away.
    Per-CPU is the one class a letter cannot express, because it is an encoding
    rather than a section: under `CONFIG_ABSOLUTE_PERCPU` the value arrives as a
    small offset that is not a kernel VA, and `ArchDefinition.deshift_va` already
    reasons about exactly that pair of facts. This consults that reasoning
    through `has_absolute_percpu` and `is_kernel_va` rather than restating it.

    Names absent from *symbol_types* are omitted, which the checker reads as the
    KERNEL_IMAGE default.
    """
    classes: dict[str, AddressClass] = {}
    for name, letter in symbol_types.items():
        address = symbols.get(name)
        if address is None:
            continue
        classes[name] = _classify_one(letter, address, arch)
    return classes


def _classify_one(letter: str, address: int, arch: ArchDefinition) -> AddressClass:
    """Classify one symbol from its kallsyms type letter and decoded value.

    The image letters are tested first on purpose: a `d` symbol holding a value
    that is not an address is a broken data symbol, not a per-CPU offset, and
    reading the encoding before the letter would excuse it.
    """
    if letter in _KERNEL_IMAGE_TYPE_LETTERS:
        return AddressClass.KERNEL_IMAGE
    if (
        letter in _ABSOLUTE_TYPE_LETTERS
        and arch.has_absolute_percpu
        and not arch.is_kernel_va(address)
    ):
        return AddressClass.PERCPU_OFFSET
    return AddressClass.UNKNOWN


def symbol_span(symbols: Mapping[str, int], start: str, end: str) -> int | None:
    """Return the distance from *start* to *end*, or None when it is not sound.

    Both names are read from the same symbol table, so whatever base a profile
    is expressed in -- runtime, de-shifted link, or a KASLR shift not yet known
    -- applies equally to both and cancels in the subtraction. The result is a
    frame-independent distance, never itself a runtime VA or a link-frame VA,
    which is what lets it stand in for a physical distance when the two symbols
    are also known to be mapped linearly relative to each other.

    None means the pair cannot bound anything: one or both names are absent
    from *symbols*, or *end* does not come after *start* -- a guessed distance
    used as grounds for a bound would be worse than no bound at all.
    """
    start_address = symbols.get(start)
    end_address = symbols.get(end)
    if start_address is None or end_address is None or end_address <= start_address:
        return None
    return end_address - start_address


def percpu_offset_span(symbols: Mapping[str, int]) -> int | None:
    """Return the width of `.data..percpu`, or None when it cannot be read.

    `__per_cpu_start` and `__per_cpu_end` bound the section exactly, so where
    both survive into the table a per-CPU offset can be checked properly. Where
    they do not -- `CONFIG_KALLSYMS_ALL=n`, and the ARM64 dump in the corpus --
    None means no opinion rather than an invented bound. A guessed section width
    used as grounds for *deleting* symbols would be worse than no check at all.

    Once Phase 1.8 parses BTF `DATASEC` members, the 290 `.data..percpu` VARs
    name the per-CPU variables directly and this becomes recoverable by name.
    """
    return symbol_span(symbols, "__per_cpu_start", "__per_cpu_end")


def find_layout_anomalies(
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    classes: Mapping[str, AddressClass] | None = None,
    physical_ranges: Sequence[tuple[int, int]] = (),
) -> tuple[SymbolAnomaly, ...]:
    """Return symbols whose addresses contradict the layout their class implies.

    A name absent from *classes* is KERNEL_IMAGE, not UNKNOWN. That preserves
    the behaviour of every caller that passes no map -- the check as it stood,
    which flagged an address that is not a kernel virtual address at all and one
    below the kernel-image floor, in the linear map on ARM64, where a statically
    linked symbol cannot legitimately live. The per-CPU avalanche is then fixed
    by *supplying* classes, never by weakening the default.

    *physical_ranges* bounds the PHYSICAL class and is empty by default, which
    that class reads as no opinion.
    """
    classes = classes or {}
    span = percpu_offset_span(symbols)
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
            )
        )
        is not None
    ]
    return tuple(anomalies)


def _class_anomaly(
    name: str,
    address: int,
    address_class: AddressClass,
    arch: ArchDefinition,
    percpu_span: int | None,
    physical_ranges: Sequence[tuple[int, int]],
) -> SymbolAnomaly | None:
    """Apply the one invariant *address_class* licenses, or none at all."""
    match address_class:
        case AddressClass.KERNEL_IMAGE:
            return _image_anomaly(name, address, arch, address_class, "static kernel")
        case AddressClass.MODULE:
            return _image_anomaly(name, address, arch, address_class, "module")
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
) -> SymbolAnomaly | None:
    """Flag an address that cannot belong to any kernel mapping above the floor.

    Shared by KERNEL_IMAGE and MODULE because the two differ only in a ceiling
    that is not yet knowable: `_end` is absent from every `CONFIG_KALLSYMS_ALL=n`
    kernel in the corpus, and `AArch64Arch.kernel_image_va_span` is a documented
    stopgap. Phase 1.4's page-table walker is what makes a real ceiling
    available; until then the honest bound is the floor alone.
    """
    floor = arch.kernel_image_va_floor
    if not arch.is_kernel_va(address):
        return SymbolAnomaly(
            name, address, "not a kernel virtual address", address_class
        )
    if arch.mask_pointer(address) < floor:
        return SymbolAnomaly(
            name,
            address,
            f"below the kernel-image floor {floor:#x}; a {noun} "
            f"symbol cannot be in the linear map",
            address_class,
        )
    return None


def _percpu_anomaly(
    name: str, address: int, span: int | None
) -> SymbolAnomaly | None:
    """Flag a per-CPU offset outside `.data..percpu`, when its width is known.

    The bound is inclusive because `__per_cpu_end` is itself one of these
    symbols and sits at exactly the section width -- measured `0x34000` on
    `debian-12_6.1.0-28-amd64` -- so a half-open range would convict the very
    symbol that defines it.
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
    kept = {
        name: address
        for name, address in symbols.items()
        if name not in dropped_names
    }
    return kept, droppable


def is_plausible_relative_base(base: int, arch: ArchDefinition) -> bool:
    """Return True if *base* could be a kallsyms ``relative_base`` on *arch*.

    A relative base is ``_text`` as the running kernel saw it, so it is one of
    the architecture's link bases displaced by an aligned KASLR shift. Both
    halves of that statement are cheap to check and together they reject bases
    that every range test in the scanner accepts: the linear-map floor, a
    candidate the kernel could not have been linked below, and any value whose
    displacement is not a multiple of the randomisation granule.

    Architectures that do not model their link bases -- x86_64, whose base is
    single-valued -- return an empty candidate tuple, and this is a no-op for
    them. An empty tuple means "no opinion", never "reject".
    """
    candidates = arch.kimage_vaddr_candidates
    if not candidates:
        return True
    alignment = arch.kaslr_alignment
    return any(
        base >= candidate and (base - candidate) % alignment == 0
        for candidate in candidates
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
