"""Publishing the ``kallsyms_*`` table symbols the scan already measured.

The kernel's own ``scripts/kallsyms.c`` excludes the ``kallsyms_*`` family from
the table it emits on older kernels: those symbols' addresses still move
between the generator's two passes, so naming them would make the output
depend on itself. A profile built from such a kernel's kallsyms therefore
carries ``init_task``, ``modules``, ``linux_banner`` and eighty-five thousand
others, and none of ``kallsyms_num_syms``, ``kallsyms_names``,
``kallsyms_markers``, ``kallsyms_token_table`` or ``kallsyms_token_index``.
Volatility's ``linux.kallsyms.Kallsyms`` reads
``get_symbol("kallsyms_num_syms").type.size`` with no guard, so the plugin is
unusable on exactly those profiles -- the pre-BTF donor leg, in practice.

The decode had to locate every one of those tables to expand a single symbol
name, so their physical offsets are a measurement already made and thrown
away. This module turns them into virtual addresses. It is a measurement, not
a donor import: it needs no exact-banner match, and it assumes no KASLR shift.

The one thing it does need is the kernel image's VA-to-PA delta, which it asks
`core.translate.banner_image_delta` for rather than subtracting again here.
That delta comes from the pair the pipeline already trusts for this purpose --
``linux_banner``'s virtual address as kallsyms reports it, against the physical
offset the banner scan settled on (``profile_probe`` anchors the entire donor
gate on that same pair). Because the banner address arrives in whatever frame
the caller's table is in, the delta comes out in that frame too, and the
anchors land in it without a separate de-shift.

Two gates decide whether anything is published at all, and they prove
different amounts:

* the count the kernel stored at ``kallsyms_num_syms`` must equal the number
  of entries the decode expanded. This is a completeness gate, not a location
  gate: the decode was told how many entries to expand by that same stored
  word, so what it rules out is a candidate whose names region does not in
  fact hold the number of entries it claims -- a truncated walk, a stray token
  boundary, a second table picked up from a crash kernel. It does not, on its
  own, prove the word was ``kallsyms_num_syms``. `_validate_count` says so
  again at the point of the comparison;
* every published address must satisfy
  `core.translate.VirtualTranslator.in_image_window`, since a kallsyms table
  lives in ``.rodata``, inside the image. That is ``[_stext, _end)`` where
  kallsyms named the pair, and the architecture's own image window where it did
  not. The test is the window predicate and not ``regime(va) is
  MapRegime.IMAGE``: the two agree only where the linear and image windows are
  disjoint, which on x86-32 they are not.

What does confirm the location is measured elsewhere and arrives already
applied. The scanner walks the region from the ``kallsyms_token_table`` end
and refuses to report a ``kallsyms_markers`` offset unless ``markers[1]``
equals the byte span of the first 256 entries of ``kallsyms_names``, walked
from the other end (`scanners.kallsyms_scanner` ``_validated_markers_phys``).
Those two ends share no read, so their agreement ties the whole layout
together; ``kallsyms_num_syms`` sits one aligned word below
``kallsyms_names``. Externally, the published addresses have been checked
against ground truth on four images across two architectures -- Debian 12
ARM64 6.1 and Ubuntu 24.04 ARM64 6.8 against dwarf2json, CentOS 7 3.10
against its DWARF donor, and Debian 6.12 x86_64 against the kernel's own
kallsyms-named symbols -- with no mismatch.

Anchors are only ever *offered*. The merge is `adopt_gap_symbols`, which fills
gaps and never overrides, so a kernel whose kallsyms does name these symbols
keeps its own answer. Where both exist they must agree, and a disagreement is
reported loudly: it means one of the two is wrong.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.core.symbol_invariants import (
    InvariantStatus,
    check_kallsyms_num_syms,
    symbol_span,
)
from pakunoda.core.symbol_merge import adopt_gap_symbols
from pakunoda.core.translate import VirtualTranslator, banner_image_delta
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.kallsyms_scanner import ANCHOR_PHYS_KEY, DECODED_ENTRIES_KEY

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.deshift import SymbolReportSink
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: The tier label `adopt_gap_symbols` logs and `KALLSYMS_ANCHORS_KEY` records.
ANCHOR_PROVENANCE = "kallsyms table anchors"

#: ``PipelineResult.metadata`` key holding `AnchorResolution.to_metadata`.
#:
#: Recorded whether or not anything was published, for the reason
#: `pipeline.VMCOREINFO_ADOPTED_KEY` is: "the anchors were measured and
#: declined" is a distinct, meaningful state from "the step never ran", and a
#: reader auditing a profile that lacks ``kallsyms_num_syms`` needs to tell
#: them apart.
KALLSYMS_ANCHORS_KEY = "kallsyms_anchors"

#: Warning text for an anchor that contradicts the live kallsyms table. Kept as
#: a constant because the disagreement is the whole point of the cross-check
#: and a test pins the wording.
DISAGREEMENT_WARNING = "kallsyms anchor disagreement"


@dataclass(frozen=True)
class AnchorResolution:
    """What the anchor step measured, published, and refused to publish."""

    #: Anchor name to virtual address, in the frame *symbols* was given in.
    #: Empty whenever `declined` is set.
    symbols: dict[str, int] = field(default_factory=dict)
    #: Kernel-image VA-to-PA delta the addresses were computed with.
    va_pa_delta: int | None = None
    #: Entries the decode expanded. The count the kernel stored at the
    #: published ``kallsyms_num_syms`` address equals this, or nothing is
    #: published -- so one number states both, and stating it twice would
    #: present one measurement as two independent ones.
    decoded_entries: int | None = None
    #: One entry per anchor the live kallsyms table also named and disagreed
    #: with. Empty is the expected state.
    disagreements: tuple[str, ...] = ()
    #: Why nothing was published, or None when something was.
    declined: str | None = None
    #: Physical offset of the banner copy the delta was measured from, as the
    #: caller passed it (`profile_selector.settle_banner_copy`'s vetted copy).
    banner_phys: int | None = None

    def to_metadata(self) -> dict[str, Any]:
        """A JSON-safe record of this resolution for ``--json`` readers.

        ``declined`` is the only place a refusal is stated. An earlier
        ``num_syms_validated`` key restated ``declined is None`` and misnamed
        it: a set refused for landing outside the kernel image reported
        ``false`` for a count that was never read.
        """
        return {
            "published": sorted(self.symbols),
            "va_pa_delta": self.va_pa_delta,
            "decoded_entries": self.decoded_entries,
            "disagreements": list(self.disagreements),
            "declined": self.declined,
            "banner_phys": self.banner_phys,
        }


def _image_window(symbols: Mapping[str, int], arch: ArchDefinition) -> tuple[int, int] | None:
    """The image window ``_stext .. _end - 1`` as kallsyms reports it, or None.

    Every kallsyms table is emitted into ``.rodata``, which lies between these
    two, so this is the tightest containment test available without a profile.
    `symbol_span` decides whether the pair is usable at all -- it is the shared
    statement of "both names present and ``_end`` after ``_stext``".

    **The returned bounds are inclusive**, because that is the convention
    `VirtualTranslator.image_va_range` publishes and this window is written
    straight into that field: `VirtualTranslator.regime` tests it as
    ``start <= va <= end``. The kernel's own pair is half-open -- ``_end`` is
    one past the last byte of the image -- so the last address *in* the image
    is ``_end - 1``, and that is what the second bound carries. Returning
    ``_end`` itself would classify the first address after the image as IMAGE
    and hand it the image delta. The subtraction cannot underflow: `symbol_span`
    already refuses a pair whose ``_end`` does not come strictly after
    ``_stext``, so the span it returns is at least one.

    A ``_stext`` that is not a kernel address describes no window, and None
    hands the question to the architecture's own image range rather than to a
    measurement already known to be wrong.
    """
    start = symbols.get("_stext")
    span = symbol_span(symbols, "_stext", "_end")
    if start is None or span is None or not arch.is_kernel_va(start):
        return None
    return start, start + span - 1


def _image_translator(
    symbols: Mapping[str, int], arch: ArchDefinition, delta: int
) -> VirtualTranslator:
    """The shared classifier for "is this address in the kernel image?".

    `VirtualTranslator` already models both states this needs: a measured
    window in ``image_va_range``, and the architecture's own derived window
    when there is none. Its ``image_delta`` is exactly the delta the anchors
    were computed with, so the translator is the inverse of that arithmetic
    rather than a second opinion about it.
    """
    return VirtualTranslator(
        arch=arch,
        image_delta=delta,
        image_va_range=_image_window(symbols, arch),
    )


def _stored_counts(dump: MemoryDump, arch: ArchDefinition, phys: int) -> tuple[int, ...]:
    """Every reading of the count the kernel stored at *phys*.

    ``kallsyms_num_syms`` is an ``unsigned long`` up to 4.19 and an
    ``unsigned int`` from 4.20 (commit 80ffbaa5b1bd, "kallsyms: reduce size by
    ~50%"), and nothing in the dump announces which. Both widths are read at
    the same offset and a match at either satisfies the caller, which is
    correct on both byte orders because each read uses ``arch.endianness``:

    * little-endian -- the declared width is genuinely ambiguous. Any count
      below 2**32 satisfies the narrow read whatever the declared width is,
      because the low half sits first;
    * big-endian -- exactly the read whose width matches the C type yields the
      count. A narrow read of a wide field returns the high half, and a wide
      read of a narrow field returns the count shifted left by 32 or-ed with
      the next word. Neither is a near miss, so "either matches" resolves to
      the one right answer rather than declining.

    *Which* one matched is therefore not reported: it identifies the C type on
    a big-endian image and says nothing on a little-endian one, and a value
    that means two different things is worse than no value. The declared width
    belongs to the ISF type, which comes from a source that knows the kernel
    release.

    An empty tuple means neither width could be read at all.
    """
    widths = (arch.pointer_size, 4) if arch.pointer_size != 4 else (4,)
    values = []
    for width in widths:
        read = dump.read_u64 if width == 8 else dump.read_u32
        try:
            values.append(read(phys, arch.endianness))
        except (OutOfBoundsError, OSError):
            continue
    return tuple(values)


def _anchor_virtual_addresses(
    offsets: Mapping[str, int], delta: int, arch: ArchDefinition
) -> dict[str, int]:
    """Map each measured physical offset to a virtual address."""
    return {name: arch.mask_pointer(phys + delta) for name, phys in offsets.items()}


def _outside_image(addresses: Mapping[str, int], translator: VirtualTranslator) -> list[str]:
    """Names whose computed address is not where a kallsyms table can be.

    Asked as ``in_image_window`` rather than as ``regime(va) is
    MapRegime.IMAGE``, which is the same question only where the linear and
    image windows are disjoint. On x86-32 they are not -- lowmem contains the
    image -- so every genuine anchor classified ``LINEAR`` and this function
    reported all of them outside, discarding a correct table. The predicate
    tests the image window itself and is indifferent to that ordering.
    """
    return [name for name, va in addresses.items() if not translator.in_image_window(va)]


def _disagreements(addresses: Mapping[str, int], symbols: Mapping[str, int]) -> tuple[str, ...]:
    """Report every anchor the live kallsyms table names differently.

    Both sides claim to be the same kernel address reached two ways, so a
    difference means one is wrong and the profile cannot be trusted silently.
    """
    return tuple(
        f"{name}: kallsyms says {symbols[name]:#x}, the scan measured {va:#x}"
        for name, va in sorted(addresses.items())
        if name in symbols and symbols[name] != va
    )


def resolve_kallsyms_anchors(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    kallsyms_metadata: Mapping[str, Any],
    symbols: Mapping[str, int],
    banner_phys: int | None,
) -> AnchorResolution:
    """Turn the scan's measured table offsets into publishable ISF addresses.

    *symbols* is the assembled table in whatever frame it is kept in; the
    returned addresses come out in that same frame, because the delta is
    measured against a ``linux_banner`` taken from it. The resolution records
    *banner_phys*, so a reader can tell which banner copy set the delta.
    """
    offsets = kallsyms_metadata.get(ANCHOR_PHYS_KEY)
    if arch is None or not isinstance(offsets, dict) or not offsets:
        return AnchorResolution(
            declined="the scan reported no table offsets", banner_phys=banner_phys
        )
    delta = banner_image_delta(symbols, banner_phys)
    if delta is None:
        return AnchorResolution(
            declined="no kernel-image delta: linux_banner is not in both frames",
            banner_phys=banner_phys,
        )

    return _resolve_from_delta(
        dump, arch, kallsyms_metadata, symbols, offsets, delta, banner_phys=banner_phys
    )


def _resolve_from_delta(
    dump: MemoryDump,
    arch: ArchDefinition,
    kallsyms_metadata: Mapping[str, Any],
    symbols: Mapping[str, int],
    offsets: dict[str, int],
    delta: int,
    *,
    banner_phys: int | None,
) -> AnchorResolution:
    """Place the measured offsets with *delta*, then gate them on the image."""
    addresses = _anchor_virtual_addresses(offsets, delta, arch)
    stray = _outside_image(addresses, _image_translator(symbols, arch, delta))
    if stray:
        return AnchorResolution(
            va_pa_delta=delta,
            declined=f"outside the kernel image: {', '.join(sorted(stray))}",
            banner_phys=banner_phys,
        )
    return _validate_count(
        dump,
        arch,
        addresses,
        delta,
        symbols,
        num_syms_phys=offsets.get("kallsyms_num_syms"),
        expected=kallsyms_metadata.get(DECODED_ENTRIES_KEY),
        banner_phys=banner_phys,
    )


def _validate_count(
    dump: MemoryDump,
    arch: ArchDefinition,
    addresses: dict[str, int],
    delta: int,
    symbols: Mapping[str, int],
    *,
    num_syms_phys: int | None,
    expected: Any,
    banner_phys: int | None,
) -> AnchorResolution:
    """Require the decode to be complete, and publish only if it is.

    The word the kernel stored at ``kallsyms_num_syms`` must equal the number
    of entries the decode expanded. Be precise about what that shows. The
    decode was told how many entries to expand by reading that same word at
    that same offset, so the comparison reduces to "the walk produced every
    entry the word asked for". It rejects a candidate whose names region runs
    out early, or whose walk desynchronises on a token boundary; it does not
    by itself establish that the word was ``kallsyms_num_syms`` rather than
    some other integer that happens to be followed by decodable names.

    The location evidence is separate and already applied by the time this
    runs: `_outside_image` above, the scanner's markers-against-names
    cross-check described in the module docstring, and `_disagreements` below
    wherever the live kallsyms names one of these symbols itself.

    Failing this gate withholds the whole set, not one member: one delta and
    one table position produced all of them, so if this one is wrong the rest
    are too.

    *expected* arrives straight off the scan's metadata and is therefore typed
    as it is read: a caller with no `DECODED_ENTRIES_KEY` at all, and one whose
    value is not a usable count, are the same refusal.

    The verdict itself is `core.symbol_invariants.check_kallsyms_num_syms`, so
    the comparison is stated once for every caller that makes it; only the dump
    read, which that module may not do, happens here.
    """
    if not isinstance(expected, int) or expected <= 0 or num_syms_phys is None:
        return AnchorResolution(
            va_pa_delta=delta,
            declined="kallsyms_num_syms was not located, so nothing validates the set",
            banner_phys=banner_phys,
        )
    if not _stored_count_matches(dump, arch, num_syms_phys, expected):
        return AnchorResolution(
            va_pa_delta=delta,
            decoded_entries=expected,
            declined=(
                f"the count stored at kallsyms_num_syms ({num_syms_phys:#x}) does "
                f"not equal the {expected} entries the decode expanded"
            ),
            banner_phys=banner_phys,
        )
    return AnchorResolution(
        symbols=addresses,
        va_pa_delta=delta,
        decoded_entries=expected,
        disagreements=_disagreements(addresses, symbols),
        banner_phys=banner_phys,
    )


def _stored_count_matches(
    dump: MemoryDump, arch: ArchDefinition, num_syms_phys: int, expected: int
) -> bool:
    """Whether any word stored at *num_syms_phys* equals *expected*."""
    return any(
        check_kallsyms_num_syms(stored, expected).status is InvariantStatus.SATISFIED
        for stored in _stored_counts(dump, arch, num_syms_phys)
    )


def merge_kallsyms_anchors(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    kallsyms_metadata: Mapping[str, Any],
    symbols: dict[str, int],
    banner_phys: int | None,
    sink: SymbolReportSink,
) -> AnchorResolution:
    """Resolve the anchors, gap-fill *symbols*, and record the outcome on *sink*.

    `SymbolReportSink` is the structural surface `core.deshift.apply_report`
    writes into -- ``warnings`` plus ``metadata`` -- and it is named here for
    the same reason it is named there: this runs on the donor leg, which has no
    `PipelineResult` type to import without a cycle. Naming the Protocol rather
    than ``Any`` is what makes mypy check the duck type instead of trusting a
    docstring.
    """
    resolution = resolve_kallsyms_anchors(dump, arch, kallsyms_metadata, symbols, banner_phys)
    for disagreement in resolution.disagreements:
        message = f"{DISAGREEMENT_WARNING}: {disagreement}"
        sink.warnings.append(message)
        logger.error("%s", message)
    if resolution.declined is not None:
        logger.info("kallsyms anchors not published: %s", resolution.declined)
    else:
        adopt_gap_symbols(symbols, resolution.symbols, ANCHOR_PROVENANCE)
    sink.metadata[KALLSYMS_ANCHORS_KEY] = resolution.to_metadata()
    return resolution
