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

A third class asks a different question: not whether a symbol is plausible, but
whether facts recovered by mutually ignorant producers agree. The exported-symbol
tables give that for free -- kallsyms supplies the section bounds, BTF supplies
``sizeof(struct kernel_symbol)``, and the span between the bounds is an exact
multiple of the size on every kernel ever built. See the ``cross-source
correctness`` section below.

These are reported rather than raised: a profile with a suspect ``init_mm`` is
still usable for the plugins that never read it, and refusing to emit anything
would be a worse outcome than emitting a flagged profile.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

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
    #: rather than the image. The pipeline assigns it to every capture-specific
    #: module-resident address the /proc/net routes publish; judged against the
    #: image floor instead, each one is convicted on arm64, where module space
    #: lies *below* `KIMAGE_VADDR`. See `_module_anomaly`.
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


def is_percpu_encoded(address: int, arch: ArchDefinition) -> bool:
    """Whether *address* is a value in the per-CPU encoding rather than an address.

    The single home for what "per-CPU encoding" means: under
    `CONFIG_KALLSYMS_ABSOLUTE_PERCPU` the kernel stores such a symbol as a small
    section-relative offset, so a value that is not a kernel VA on an
    architecture with `has_absolute_percpu` is that offset. Every caller that
    needs the question asked -- `_classify_one` here, and the pipeline's
    `_percpu_oracle` where no type letter was recorded -- asks it through this
    function, so the two cannot drift apart.

    This is the encoding test alone. It says nothing about the kallsyms type
    letter, which `_classify_one` weighs first and for its own reasons.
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


def gap_to_next_symbol(symbols: Mapping[str, int], name: str) -> int | None:
    """Bytes from *name*'s address to the next distinct address, or ``None``.

    ``None`` when this profile has no such symbol, and when it is the
    highest-addressed one -- in both cases the symbol table says nothing about
    how large the object is. Aliases at the same address are skipped rather
    than read as a zero-length object, which is what makes the answer a span
    and not merely a difference.
    """
    address = symbols.get(name)
    if address is None:
        return None
    following = min((other for other in symbols.values() if other > address), default=None)
    return None if following is None else following - address


def isf_symbol_addresses(symbols: Mapping[str, Any]) -> dict[str, int]:
    """The ``{name: address}`` view of an ISF ``symbols`` block.

    An entry without a usable integer address is dropped rather than defaulted:
    every invariant here is an arithmetic statement about addresses, and a
    substituted zero would be a fact nobody measured.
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

    `__per_cpu_start` and `__per_cpu_end` bound the section exactly, so where
    both survive into the table a per-CPU offset can be checked properly. Where
    they do not -- `CONFIG_KALLSYMS_ALL=n`, and the ARM64 dump in the corpus --
    None means no opinion rather than an invented bound. A guessed section width
    used as grounds for *deleting* symbols would be worse than no check at all.

    *btf_span* is the `size` of the BTF `.data..percpu` DATASEC, which the
    parser reads directly, and it wins where it is supplied. It survives a
    table that lost one bound, and it is available on exactly the kernels the
    pair is not -- the DATASEC is in the BTF blob whether or not
    `CONFIG_KALLSYMS_ALL` was set. On the `nokallsyms` target build the
    DATASEC size is 184,104 and `__per_cpu_end` is `0x2cf28`, the same number,
    with `__per_cpu_start` at zero. Do not read a *count* of DATASEC variables
    out of that agreement: that number is per-kernel (296 on this vmlinux) and
    nothing here depends on it.

    The DATASEC size is the end of the last *variable*, so it is only a lower
    bound on the section width: the linker pads `.data..percpu` out to a page
    boundary and `__per_cpu_end` is that padded end. Measured pairs (DATASEC
    size, `__per_cpu_end`): RHEL 9 5.14 `0x36100` / `0x37000` (the last
    variable is `apf_reason` at `0x360c0`, 64 bytes), Debian 6.1 `0x33104` /
    `0x34000`, Ubuntu 6.8 `0x37104` / `0x38000`. Reading the DATASEC size alone
    convicted `__per_cpu_end` itself and deleted it. So where *alignment* is
    supplied and `__per_cpu_end` lies past the DATASEC size but no further than
    its next *alignment* boundary, the marker answers instead. A marker more
    than one boundary past still leaves BTF answering, so a garbage
    `__per_cpu_end` is still flagged.

    *alignment* is the architecture's *default* page size, not the running
    kernel's, so on a 16K or 64K build the padding window is too narrow and the
    check errs toward flagging rather than toward trusting a stray marker.

    None from both sources still means no opinion, as before.
    """
    if btf_span is not None and btf_span > 0:
        return _padded_percpu_span(
            btf_span, symbols.get("__per_cpu_end"), alignment
        )
    return symbol_span(symbols, "__per_cpu_start", "__per_cpu_end")


def _padded_percpu_span(
    btf_span: int, end: int | None, alignment: int | None
) -> int:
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

    Mirrors `scanners.kallsyms_scanner._align_up`. Public because the
    ``__kcrctab`` carve aligns its table start the same way and should not
    carry a third copy.
    """
    return ((value + to - 1) // to) * to


#: The name this module used before `align_up` was published; kept so nothing
#: that imported it has to change.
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

    A name absent from *classes* is KERNEL_IMAGE, not UNKNOWN. That preserves
    the behaviour of every caller that passes no map -- the check as it stood,
    which flagged an address that is not a kernel virtual address at all and one
    below the kernel-image floor, in the linear map on ARM64, where a statically
    linked symbol cannot legitimately live. The per-CPU avalanche is then fixed
    by *supplying* classes, never by weakening the default.

    *physical_ranges* bounds the PHYSICAL class and is empty by default, which
    that class reads as no opinion.

    *kernel_version* is the kernel release these addresses belong to, and it
    reaches `kernel_image_va_range`, where it picks the link-base generation on
    an architecture whose image base moved between kernel versions. A caller
    holding no release passes nothing and the architecture answers with the
    *lowest* of its candidate windows, which is narrower than their union but
    no narrower than any one of them. That is the direction this check wants to
    fail in: a floor lower than the real one declines to convict an address the
    release would have convicted, where a floor guessed too high would convict
    one it should have cleared, and a conviction here deletes the symbol
    downstream.

    *percpu_span* is a `.data..percpu` width from outside the symbol table --
    in practice the BTF DATASEC's own `size` -- and it reaches
    `percpu_offset_span`, which prefers it. A caller with no BTF passes
    nothing and the section bounds in *symbols* answer as they always did.

    *va_bits*, *kaslr_shift* and *published_module_window* serve the MODULE
    class alone; see `_module_anomaly`. *va_bits* keys
    `ArchDefinition.module_va_range` and `linear_map_va_range`. *kaslr_shift*
    is the image slide *symbols* were de-shifted by, which a module address
    must be re-shifted by before it meets either window, because both are
    stated in the running frame. *published_module_window* is a measured,
    inclusive module window -- vmcoreinfo's -- and replaces the architecture's
    derived one when given. Their defaults reproduce the derived window in an
    unshifted table, which is what every caller that classes nothing MODULE
    gets anyway.

    The release is resolved into a window once, here, rather than per symbol.
    `percpu_offset_span` is hoisted for the same reason and threads the same
    way: a table holds six figures of names, both answers are the same for
    every one of them, and re-deriving the window per symbol re-runs the
    release parse behind it a hundred thousand times.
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

    *image_window* is the architecture's already-resolved kernel-image bounds,
    spent only on KERNEL_IMAGE because no other invariant here consults that
    window. It arrives resolved rather than as the kernel release it was keyed
    on, so the caller's loop derives it once instead of once per symbol;
    *percpu_span* and *module_frame* reach here the same way and for the same
    reason.
    None is the architecture's decline, and it carries no default, like every
    other parameter here -- a default would make a forgotten argument
    indistinguishable from a deliberate decline.
    """
    match address_class:
        case AddressClass.KERNEL_IMAGE:
            return _image_anomaly(
                name, address, arch, address_class, "static kernel", image_window
            )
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

    KERNEL_IMAGE only; MODULE has its own test (`_module_anomaly`), because
    module space is not above the image floor on every architecture. The
    ceiling is not yet knowable: `_end` is absent from every `CONFIG_KALLSYMS_ALL=n`
    kernel in the corpus, and the reach an architecture overriding
    `kernel_image_va_range` has to supply in its place is a documented stopgap.
    Phase 1.4's page-table walker is what makes a real ceiling available; until
    then the honest bound is the low bound of that window alone, which is why
    the message below names one address rather than a range.

    *window* is what the architecture answered for the image bounds, resolved by
    the caller. A None window -- an architecture that cannot state the window at
    this address width -- is not made to accuse anything. Its decline is the
    absence of a published floor, not the claim that every address is below one,
    and the verdict this function returns deletes the symbol downstream, so a
    floor invented for an unmodelled width would convict on an assumption. The
    kernel-VA test below still runs first, and it is the half of the check that
    never depended on the image window.
    """
    if not arch.is_kernel_va(address):
        return SymbolAnomaly(
            name, address, "not a kernel virtual address", address_class
        )
    if window is None:
        return None
    floor = window[0]
    if arch.mask_pointer(address) < floor:
        return SymbolAnomaly(
            name,
            address,
            f"below the kernel-image floor {floor:#x}; a {noun} "
            f"symbol cannot be in the linear map",
            address_class,
        )
    return None


def _module_anomaly(
    name: str, address: int, arch: ArchDefinition, frame: _ModuleFrame
) -> SymbolAnomaly | None:
    """Flag a module address that no module allocation could have produced.

    Never the image floor: on arm64 `MODULES_VADDR` is `MODULES_VSIZE` *below*
    `KIMAGE_VADDR`, so that test convicted every real module address the
    /proc/net routes published. Three tests instead, the last two in the
    running frame. The table holds the address de-shifted by the image slide
    (`ArchDefinition.deshift_symbols` subtracts it from every kernel VA), but a
    module is not placed by that slide -- x86_64 randomises it separately
    inside its own region, arm64 clamps it to `MODULES_VADDR` -- so a large
    slide can carry a de-shifted module address below its window, or into the
    linear map. Re-shifting restores the address the kernel actually used.

    * Not a kernel VA: no module can be there.
    * In the linear map: a heap object, not a module allocation -- the
      failure the image floor was originally drawn to catch.
    * Outside the architecture's module window, when it states one. A None
      window is a decline and leaves only the two tests above, which is the
      conservative answer for an architecture that does not model modules.
    """
    if not arch.is_kernel_va(address):
        return SymbolAnomaly(
            name, address, "not a kernel virtual address", AddressClass.MODULE
        )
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
            f"runtime address {runtime:#x} is in the linear map; a module "
            f"symbol cannot be",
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


def _percpu_anomaly(
    name: str, address: int, span: int | None
) -> SymbolAnomaly | None:
    """Flag a per-CPU offset outside `.data..percpu`, when its width is known.

    The bound is inclusive because `__per_cpu_end` is itself one of these
    symbols and sits at exactly the section width -- measured `0x34000` on
    `debian-12_6.1.0-28-amd64` -- so a half-open range would convict the very
    symbol that defines it. See `percpu_offset_span` for why a BTF span is
    widened to that padded end first.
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


# --- cross-source correctness -------------------------------------------------
#
# Everything above asks whether a symbol is *plausible*. The checks below ask
# whether independently recovered facts *agree*, which is a stronger question: a
# uniform base error cancels in every one of them, and each one convicts a
# specific producer rather than the profile as a whole.
#
# The ksymtab pair is the sharpest instrument available. `__start___ksymtab` and
# `__stop___ksymtab` come from kallsyms; `sizeof(struct kernel_symbol)` comes
# from BTF. Neither producer consults the other, yet the distance between the
# bounds is an exact multiple of the size, because the section is an array of
# that struct and nothing else. The layout changed once, at 4.19: before it,
# two `unsigned long`s (16 bytes on 64-bit); after `CONFIG_HAVE_ARCH_PREL32_
# RELOCATIONS`, three `int` relative offsets (12 bytes). Measured spans divide
# exactly under each kernel's own size and *fail* to divide under the other's --
# Debian 6.12's 61,656 is 5,138 x 12 but leaves 8 over 16 -- so the check
# separates a right answer from a wrong one rather than merely accepting both.


#: The kallsyms bound symbols that delimit an exported-symbol table, keyed by
#: the section suffix. A kernel carries as many pairs as it has tables: two on
#: 4.19+, but five on 3.10, which still had `__ksymtab_unused`,
#: `__ksymtab_unused_gpl` and `__ksymtab_gpl_future`. On CentOS 7 those three
#: are empty (`start == stop`), so they are discovered rather than enumerated.
_KSYMTAB_START_PREFIX = "__start___ksymtab"
_KSYMTAB_STOP_PREFIX = "__stop___ksymtab"

#: Kallsyms names *every* exported-symbol slot `__ksymtab_<name>`, whatever
#: section it lands in: `___EXPORT_SYMBOL` emits the label `__ksymtab_##sym`
#: and varies only the section, so a GPL export is `__ksymtab_foo`, never
#: `__ksymtab_gpl_foo`. Containment therefore has to be tested against the union
#: of the tables. Measured, the union accounts for the names exactly -- Debian
#: 6.12: 5,138 + 6,144 = 11,282 names, none left over.
#: The per-export kallsyms symbol prefix (``__ksymtab_<name>`` names the
#: export's ``kernel_symbol`` entry); the one home, shared with the kcrctab carve.
KSYMTAB_SLOT_PREFIX = "__ksymtab_"
_KSYMTAB_SLOT_PREFIX = KSYMTAB_SLOT_PREFIX


class InvariantStatus(Enum):
    """Whether an invariant held, failed, or had nothing to judge."""

    SATISFIED = "satisfied"
    #: The inputs contradict each other. Reported, never raised: the `list_head`
    #: precedent is that a real crash dump can violate a real invariant, so a
    #: violation lowers confidence in a profile without withdrawing it.
    VIOLATED = "violated"
    #: A required input is absent -- no bound symbol, no `kernel_symbol` size,
    #: no text markers. Absence is not evidence of a defect and must not read as
    #: one, in the same sense that an empty candidate tuple means "no opinion"
    #: above.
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

        `symbol_span` is deliberately not used here. It collapses both an empty
        table and an inverted one to None, and those are opposite verdicts: 3.10
        spells "no unused exports" as `start == stop`, which is satisfied, while
        `stop < start` is a broken bound and must be reported.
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
    half a pair delimits nothing. Dropping it is right; dropping it *silently*
    is what let the missing bound be mistaken for several thousand misplaced
    slots. `omit_anomalous_symbols` runs over a live profile and can convict
    exactly one bound of a pair, so this is reachable on a profile whose slots
    are all exactly where they belong.
    """
    starts = {name[len(_KSYMTAB_START_PREFIX) :] for name in symbols
              if name.startswith(_KSYMTAB_START_PREFIX)}
    stops = {name[len(_KSYMTAB_STOP_PREFIX) :] for name in symbols
             if name.startswith(_KSYMTAB_STOP_PREFIX)}
    return tuple(sorted(
        [_KSYMTAB_START_PREFIX + suffix for suffix in starts - stops]
        + [_KSYMTAB_STOP_PREFIX + suffix for suffix in stops - starts]
    ))


def _prefixed_symbols(
    symbols: Mapping[str, int], prefix: str
) -> list[tuple[str, int]]:
    """The entries whose name starts with *prefix*, sorted by name.

    Filter first, then sort. A kernel symbol table holds six figures of names
    and every prefix here selects at most a few thousand of them, so sorting
    the whole mapping and discarding almost all of it is work done for nothing.
    Measured on a real 108,075-symbol profile: 10.5 ms to sort then filter
    against 3.2 ms this way, and `check_symbol_invariants` reaches here three
    times per profile.
    """
    return sorted(
        (name, address)
        for name, address in symbols.items()
        if name.startswith(prefix)
    )


def check_ksymtab_stride(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> tuple[InvariantResult, ...]:
    """Check each ksymtab span divides by the BTF `sizeof(struct kernel_symbol)`.

    One result per table, because a kernel with an intact `__ksymtab` and a
    damaged `__ksymtab_gpl` should say so rather than average the two.
    """
    if not kernel_symbol_size:
        return (
            _not_applicable("ksymtab-stride", "no kernel_symbol size available"),
        )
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


def _judgement(
    name: str, detail: str, anomalies: Sequence[SymbolAnomaly] = ()
) -> InvariantResult:
    """VIOLATED when something was flagged, SATISFIED when nothing was.

    Every check here ends the same way -- a name, one sentence about the
    numbers it rested on, and the anomalies it found -- and the status is a
    function of the last of those. Stating it once leaves each check computing
    only its detail string.
    """
    status = InvariantStatus.VIOLATED if anomalies else InvariantStatus.SATISFIED
    return InvariantResult(name, status, detail, tuple(anomalies))


def _violation(name: str, table: KsymtabTable, reason: str) -> InvariantResult:
    """Attribute a table-level violation to its start bound, which names it."""
    return _judgement(
        name, reason, (SymbolAnomaly(table.start_symbol, table.start, reason),)
    )


def _not_applicable(name: str, reason: str) -> InvariantResult:
    return InvariantResult(name, InvariantStatus.NOT_APPLICABLE, reason)


def check_ksymtab_slot_symbols(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> InvariantResult:
    """Check every `__ksymtab_<name>` sits on a slot boundary inside a table.

    This is the same three sources again -- the two bounds from kallsyms and the
    size from BTF -- cross-checked against a fourth, the several thousand
    kallsyms entries that name the individual slots. A wrong size shows up as a
    scattered offset histogram long before it shows up as a wrong plugin result.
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
        if (
            anomaly := _slot_anomaly(
                name, address, tables, kernel_symbol_size, undelimited
            )
        )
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
        f"{detail}; a ksymtab bound has no partner, so slots outside those "
        f"sections were not judged"
    )


def exported_names_from_kallsyms(symbols: Mapping[str, int]) -> frozenset[str]:
    """The export names kallsyms' own ``__ksymtab_<name>`` slots imply.

    The recall oracle for the `__ksymtab` carve. ``___EXPORT_SYMBOL`` emits the
    label ``__ksymtab_##sym`` whichever of the tables the export lands in, so
    stripping the prefix yields the set the carve *should* have produced --
    derived from the kernel's own symbol table rather than from a corpus
    constant.

    Empty under ``CONFIG_KALLSYMS_ALL=n``, where those slots are data symbols
    and are stripped. An empty result is therefore "no opinion", never "the
    carve missed everything", and a caller that reads it the second way would
    report a perfect table as a total failure.
    """
    return frozenset(
        name[len(_KSYMTAB_SLOT_PREFIX):] for name, _ in _slot_symbols(symbols)
    )


def _slot_symbols(symbols: Mapping[str, int]) -> list[tuple[str, int]]:
    """The `__ksymtab_<name>` entries, excluding the `__start`/`__stop` bounds.

    The bounds are spelled `__start___ksymtab*`, so the prefix test already
    excludes them; the sort only makes reports deterministic.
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

    *undelimited* says at least one bound symbol has no partner, so
    `find_ksymtab_tables` could not build every section this kernel has. A slot
    outside the sections that *were* built is then unplaceable rather than
    misplaced, and convicting it would blame the slot for the missing bound.
    `check_ksymtab_bound_pairs` reports that as the condition it is. Alignment
    inside a section that *was* built is still judged: that answer does not
    depend on the bound that went missing.
    """
    for table in tables:
        if table.start <= address < table.stop:
            offset = (address - table.start) % size
            if not offset:
                return None
            return SymbolAnomaly(
                name, address, f"offset {offset} into a {size}-byte slot grid"
            )
    if undelimited:
        return None
    return SymbolAnomaly(name, address, "outside every ksymtab section")


def check_ksymtab_bound_pairs(symbols: Mapping[str, int]) -> InvariantResult:
    """Check every `__start___ksymtab*` bound has its `__stop___` partner.

    Its own condition, because it is its own defect. A missing bound is a hole
    in the profile -- Volatility cannot walk a section it cannot delimit -- and
    it is not evidence against the slot symbols that section would have held.
    """
    unpaired = find_unpaired_ksymtab_bounds(symbols)
    tables = find_ksymtab_tables(symbols)
    if not unpaired and not tables:
        return _not_applicable("ksymtab-bounds", "no ksymtab bound symbols present")
    anomalies = tuple(
        SymbolAnomaly(
            name, symbols[name], "bound has no partner, so its section delimits nothing"
        )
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

#: The one adjacent pair that may share an address. The linker script puts
#: rodata and data between `_etext` and `_sinittext`, so they are far apart in
#: every measured profile, but nothing in the script forbids an empty gap.
#: Every other edge is strict, and relations compose -- `<=` followed by `<` is
#: `<` -- so a pair that skips a missing marker spans more than this one edge
#: and is therefore strict, which is exactly what `!=` says.
_NON_STRICT_EDGE: tuple[str, str] = ("_etext", "_sinittext")


def check_kernel_text_ordering(symbols: Mapping[str, int]) -> InvariantResult:
    """Check the kernel-image markers appear in link order.

    Unlike the ksymtab checks this one has a single source, so it cannot catch a
    uniform error. It catches the non-uniform one: a marker recovered by a
    different path than its neighbours, which is how a profile ends up with two
    independently based halves.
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
    detail = (
        f"{len(present)} of {total} text markers present, "
        f"{len(anomalies)} out of order"
    )
    return _judgement("kernel-text-order", detail, anomalies)


def _ordering_anomaly(
    earlier: tuple[str, int], later: tuple[str, int]
) -> SymbolAnomaly | None:
    """Flag one adjacent pair that sits the wrong way round."""
    earlier_name, earlier_address = earlier
    later_name, later_address = later
    strict = (earlier_name, later_name) != _NON_STRICT_EDGE
    if later_address > earlier_address or (
        later_address == earlier_address and not strict
    ):
        return None
    relation = "after" if strict else "at or after"
    return SymbolAnomaly(
        later_name,
        later_address,
        f"must lie {relation} {earlier_name} ({earlier_address:#x})",
    )


def check_kallsyms_num_syms(
    stored_count: int | None, decoded_count: int | None
) -> InvariantResult:
    """Check the kernel's own `kallsyms_num_syms` against what was decoded.

    The stored value has to be read from the dump at the `kallsyms_num_syms`
    address, so the call site belongs where the dump is in hand -- the scanner or
    the pipeline -- and not here, where nothing may open a dump. The comparison
    itself is arithmetic and is kept with its three siblings so that all four
    invariants report through one type.

    A mismatch is the sharpest possible statement that the decode went wrong: an
    off-by-one in the table walk, a stray token boundary, or a second table
    picked up from a crash kernel all move the count and nothing else visible.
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


def check_symbol_invariants(
    symbols: Mapping[str, int], kernel_symbol_size: int | None
) -> tuple[InvariantResult, ...]:
    """Run every invariant that a symbol table alone can answer.

    `check_kallsyms_num_syms` is deliberately absent: it needs the dump, and a
    caller that has one appends its result to this tuple.
    """
    return (
        *check_ksymtab_stride(symbols, kernel_symbol_size),
        check_ksymtab_bound_pairs(symbols),
        check_ksymtab_slot_symbols(symbols, kernel_symbol_size),
        check_kernel_text_ordering(symbols),
    )
