"""Publishing the ``kallsyms_*`` table symbols the scan already located.

On older kernels ``scripts/kallsyms.c`` leaves the ``kallsyms_*`` family out of
its table (their addresses move between its two passes), so such a profile lacks
``kallsyms_num_syms``, ``kallsyms_names``, ``kallsyms_markers``,
``kallsyms_token_table`` and ``kallsyms_token_index``, and Volatility's
``linux.kallsyms.Kallsyms`` cannot run on it.

The decode already located those tables physically; this module maps them to
virtual addresses with `core.translate.banner_image_delta`. That delta is measured
against the caller's ``linux_banner``, so the anchors land in the caller's frame
with no separate de-shift. Two gates decide whether anything is published:

* the count stored at ``kallsyms_num_syms`` equals the entries the decode
  expanded -- a completeness gate, not a location gate (`_validate_count`);
* every address is in `core.translate.VirtualTranslator.in_image_window`
  (``[_stext, _end)`` when kallsyms named the pair, else the arch's window).

The location is confirmed by the scanner, which publishes ``kallsyms_markers`` only
when ``markers[1]`` equals the byte span of the first 256 ``kallsyms_names`` entries
(`scanners.kallsyms_scanner` ``_validated_markers_phys``). Anchors only gap-fill
(`adopt_gap_symbols`); a disagreement with the live kallsyms is reported loudly.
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
#: Recorded whether or not anything was published, so "measured and declined"
#: stays distinguishable from "never ran".
KALLSYMS_ANCHORS_KEY = "kallsyms_anchors"

#: Warning prefix for an anchor that contradicts the live kallsyms table; a test
#: pins the wording.
DISAGREEMENT_WARNING = "kallsyms anchor disagreement"


@dataclass(frozen=True)
class AnchorResolution:
    """What the anchor step measured, published, and refused to publish."""

    #: Anchor name to virtual address, in the frame *symbols* was given in.
    #: Empty whenever `declined` is set.
    symbols: dict[str, int] = field(default_factory=dict)
    #: Kernel-image VA-to-PA delta the addresses were computed with.
    va_pa_delta: int | None = None
    #: Entries the decode expanded. Nothing is published unless the count stored
    #: at ``kallsyms_num_syms`` equals this, so it is not recorded separately.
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
        """A JSON-safe record of this resolution; ``declined`` states any refusal."""
        return {
            "published": sorted(self.symbols),
            "va_pa_delta": self.va_pa_delta,
            "decoded_entries": self.decoded_entries,
            "disagreements": list(self.disagreements),
            "declined": self.declined,
            "banner_phys": self.banner_phys,
        }


def _image_window(symbols: Mapping[str, int], arch: ArchDefinition) -> tuple[int, int] | None:
    """The inclusive image window ``(_stext, _end - 1)`` as kallsyms reports it, or None.

    Inclusive because it is written into `VirtualTranslator.image_va_range`, which
    `VirtualTranslator.regime` tests as ``start <= va <= end``; the kernel's pair is
    half-open. `symbol_span` refuses a pair whose ``_end`` is not after ``_stext``,
    so the subtraction cannot underflow. A ``_stext`` that is not a kernel VA gives
    None, leaving the question to the architecture's own image range.
    """
    start = symbols.get("_stext")
    span = symbol_span(symbols, "_stext", "_end")
    if start is None or span is None or not arch.is_kernel_va(start):
        return None
    return start, start + span - 1


def _image_translator(
    symbols: Mapping[str, int], arch: ArchDefinition, delta: int
) -> VirtualTranslator:
    """A translator whose image window and *delta* are the ones the anchors used.

    It falls back to the architecture's derived window when kallsyms names no
    ``_stext``/``_end`` pair.
    """
    return VirtualTranslator(
        arch=arch,
        image_delta=delta,
        image_va_range=_image_window(symbols, arch),
    )


def _stored_counts(dump: MemoryDump, arch: ArchDefinition, phys: int) -> tuple[int, ...]:
    """Every reading of the count stored at *phys* (physical); empty if none reads.

    ``kallsyms_num_syms`` is an ``unsigned long`` up to 4.19 and an ``unsigned
    int`` from 4.20 (commit 80ffbaa5b1bd), and the dump does not say which, so both
    widths are read in ``arch.endianness``. On little-endian any count below 2**32
    satisfies the narrow read whatever the C type; on big-endian only the read of
    the right width yields the count. Which width matched is not reported, since it
    means nothing on little-endian.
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
    """Names whose computed address lies outside the image window.

    Uses ``in_image_window``, not ``regime(va) is MapRegime.IMAGE``: on x86-32
    lowmem contains the image, so the regime classifies genuine anchors LINEAR.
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
    """Publish *addresses* only if the stored ``kallsyms_num_syms`` equals *expected*.

    The decode read that same word to know how many entries to expand, so this
    proves the walk completed, not the location. Failure withholds the whole set,
    since one delta and one table produced it. A missing or non-int *expected*
    declines. The verdict is `core.symbol_invariants.check_kallsyms_num_syms`.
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

    *sink* is the `SymbolReportSink` Protocol rather than `PipelineResult`, which
    the donor leg cannot import without a cycle.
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
