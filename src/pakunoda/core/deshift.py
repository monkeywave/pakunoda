"""De-shift a kallsyms symbol table into the link frame, and report how.

Volatility expects link-time addresses, so a table read out of a running
kernel has to have its KASLR shift removed. Every caller that de-shifts a
kallsyms table goes through `deshift_and_report`, so each one reports which
frame the base came from and has its output checked against the architecture
layout.

`deshift_and_report` gathers the facts about one de-shift into a
`DeshiftReport`; `apply_report` writes them into whatever object carries the
run's warnings. The split exists because one caller lives in
`profile_selector` and has no `PipelineResult`, and because `core` must not
import `pipeline`. The module also owns the metadata keys the report is
published under and the accessors that read them back.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from pakunoda.core.symbol_invariants import (
    AddressClass,
    SymbolAnomaly,
    classify_kallsyms_symbols,
    find_layout_anomalies,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition, KimageReading

logger = logging.getLogger(__name__)

#: Emitted when no shift can be read at all, which is not the same as reading a
#: shift of zero.
UNDETERMINABLE_SHIFT_WARNING = (
    "KASLR shift is undeterminable from these symbols; reported as 0, which is "
    "not the same as a kernel loaded at its link address"
)

#: Emitted when the addresses were already in the link frame, so the de-shift
#: was a no-op by construction and the reported shift of 0 is an assumption.
LINK_FRAME_WARNING = (
    "Symbol addresses come from a link-time base, so the reported KASLR shift "
    "of 0 is an assumption, not a measurement"
)

#: Appended to the base strategy when the reported slide came from another
#: source in the same run (the vmcoreinfo ``KERNELOFFSET``) rather than from
#: this de-shift. A link-frame decode measures no slide of its own, so the
#: strategy has to name where the number came from. A suffix rather than a
#: replacement, so the container-shaped half of the strategy stays intact.
EXTERNAL_SLIDE_SUFFIX = "+vmcoreinfo_kerneloffset"

#: The two frames a symbol address can be expressed in. `FRAME_LINK` is the
#: frame the linker emitted, which every donor profile and Volatility ISF uses;
#: `FRAME_RUNTIME` is where the running kernel was loaded, which differs from
#: the link frame by the KASLR slide. Constants because a misspelt literal in a
#: comparison fails open: the test is simply never true.
FRAME_LINK = "link"
FRAME_RUNTIME = "runtime"

#: Where `apply_report` publishes the width the winning link base implied, and
#: where `inferred_va_bits` reads it back. A missing key reads exactly like an
#: architecture that infers no width, so both ends must use this name.
KALLSYMS_VA_BITS_KEY = "kallsyms_va_bits"

#: Where `apply_report` and `kallsyms._report_base_frame` publish the frame the
#: kallsyms `relative_base` word came from, and where `kaslr_shift_is_assumed`
#: reads it back.
#:
#: This answers "where did one word come from", not "what frame does the
#: de-shifted table hold" -- that is `LIVE_SYMBOL_FRAME_KEY`, and the two
#: routinely disagree. It is also the run's republication of the scan's own
#: ``"base_frame"`` key, which `base_frame_is_link` reads from a `ScanResult`'s
#: metadata; neither accessor works on the other's mapping.
KALLSYMS_BASE_FRAME_KEY = "kallsyms_base_frame"

#: Where `apply_report` publishes the KASLR slide the de-shift measured, and
#: where downstream consumers read it back.
#:
#: The value is the shift when `arch.resolve_kimage` answered and ``None`` when
#: it did not -- a distinction `DeshiftReport.kaslr_shift` cannot carry, since
#: that field is 0 both for a kernel at its link address and for a table no base
#: could be read from. ``0`` means "measured, and this kernel sits at its link
#: address"; ``None`` means "nothing measured a slide". Only the first licenses
#: arithmetic on a donor's link addresses, so the two must not be collapsed.
KALLSYMS_KASLR_SHIFT_KEY = "kallsyms_kaslr_shift"

#: Which frame the run's live kallsyms symbols ended up in, published as
#: operator-facing metadata.
#:
#: A rendering, not an input: no production code reads it back. Consumers call
#: `live_symbol_frame`, which derives the answer from `KALLSYMS_KASLR_SHIFT_KEY`,
#: so metadata carrying only the slide key still answers correctly.
#:
#: `FRAME_LINK` means `arch.resolve_kimage` answered and the table now holds
#: link addresses. `FRAME_RUNTIME` means it declined, so the de-shift was an
#: identity and the table still holds runtime addresses. Absent means no
#: de-shift ran, so there are no live symbols in any frame; it is not
#: `FRAME_RUNTIME`.
#:
#: Same ``"link"``/``"runtime"`` vocabulary as `KALLSYMS_BASE_FRAME_KEY`, for a
#: different question: a ``"runtime"`` base frame is exactly the input a
#: successful de-shift turns into a ``"link"`` live frame. Do not read one for
#: the other.
LIVE_SYMBOL_FRAME_KEY = "kallsyms_live_symbol_frame"

#: Published when no container was identified because no base was resolved.
#: Deliberately not a member of `scanners.kallsyms_scanner.ContainerShape`: it
#: is the absence of a container, not another one. It lives here because `core`
#: never imports `scanners`; the scanner imports it from here.
CONTAINER_UNKNOWN = "unknown"

#: Where the kallsyms scan publishes which container shape it decoded, and where
#: `apply_report` republishes it into the run's metadata. The value is a
#: `scanners.kallsyms_scanner.ContainerShape` or `CONTAINER_UNKNOWN`. Unlike the
#: base-frame keys, the scanner's key and the run's key answer the same question
#: about the same decode, so they are deliberately one string.
KALLSYMS_CONTAINER_KEY = "kallsyms_container"

#: Where the run publishes the KASLR slide it finally adopted, whichever source
#: measured it: the kallsyms de-shift, an accepted vmcoreinfo ``KERNELOFFSET``,
#: or -- on a ``CONFIG_KALLSYMS_ALL=n`` kernel where neither says anything --
#: the donor witnesses in `donor_data_symbols`. `KALLSYMS_KASLR_SHIFT_KEY` is
#: one source's reading, not the run's conclusion.
#:
#: ``None`` means no source measured one, and is not the same as ``0``.
KASLR_SHIFT_KEY = "kaslr_shift"

#: Cap on anomaly warnings per de-shift. An x86_64 profile carries a few hundred
#: per-CPU symbols that are legitimately not kernel VAs, so an uncapped list
#: buries every other warning in the run.
_ANOMALY_WARNING_LIMIT = 10


@dataclass(frozen=True)
class DeshiftReport:
    """One de-shift, plus everything worth reporting about it."""

    symbols: dict[str, int]
    kaslr_shift: int
    #: The link base the shift was measured against, or None when
    #: `resolve_kimage` declined.
    kimage_vaddr: int | None
    base_frame: str
    base_strategy: str
    warnings: tuple[str, ...]
    anomalies: tuple[SymbolAnomaly, ...]
    #: Address class per symbol, read off the kallsyms type letters, so the
    #: pipeline's final check uses the same classification as this de-shift.
    #: Empty when the scan reported no type letters; consumers then default every
    #: symbol to KERNEL_IMAGE.
    symbol_classes: dict[str, AddressClass] = field(default_factory=dict)
    #: The virtual address width the winning link base implies, on an
    #: architecture whose link bases differ by width. None where the
    #: architecture pins one width, which is not "unknown" -- see
    #: `arch.base.KimageReading`.
    va_bits: int | None = None
    #: Which kallsyms container shape the scan decoded. Defaulted because a
    #: de-shift can run over metadata that never named a container.
    container: str = CONTAINER_UNKNOWN


class SymbolReportSink(Protocol):
    """The surface a report needs to write itself into a pipeline result.

    Structural rather than nominal so `core` does not import `pipeline`, which
    would be a cycle.
    """

    warnings: list[str]
    metadata: dict[str, Any]


def base_provenance(
    metadata: Mapping[str, Any], kaslr_shift: int
) -> tuple[str, str, tuple[str, ...]]:
    """Return `(base_frame, base_strategy, warnings)` for a kallsyms scan.

    Symbols based on a stored `relative_base` are runtime addresses, and the
    de-shift turns them into link addresses. Symbols based on a link-time
    constant are already in the link frame, so the de-shift does nothing and a
    shift of zero must be reported as an assumption (`LINK_FRAME_WARNING`), not
    a measurement. The frame reported here is the `KALLSYMS_BASE_FRAME_KEY`
    question, not the `LIVE_SYMBOL_FRAME_KEY` one.
    """
    frame = str(metadata.get("base_frame", "unknown"))
    strategy = str(metadata.get("base_strategy", "unknown"))
    warnings = (LINK_FRAME_WARNING,) if frame == FRAME_LINK and kaslr_shift == 0 else ()
    return frame, strategy, warnings


def _classes_from_metadata(
    kallsyms_metadata: Mapping[str, Any],
    deshifted: Mapping[str, int],
    arch: ArchDefinition,
) -> dict[str, AddressClass]:
    """Classify *deshifted* from the type letters the scan reported.

    Without the letters every per-CPU offset on an ABSOLUTE_PERCPU kernel reads
    as a kernel-image symbol that is not a kernel VA. A scan that reported no
    letters yields an empty map.
    """
    raw_types = kallsyms_metadata.get("symbol_types")
    symbol_types = raw_types if isinstance(raw_types, dict) else {}
    return classify_kallsyms_symbols(symbol_types, deshifted, arch)


def _release_that_chose_the_base(kallsyms_metadata: Mapping[str, Any]) -> str | None:
    """The kernel release the scan's link-base gate saw, or None.

    Read from the scan metadata rather than the pipeline's final banner, because
    the pipeline may re-select the banner after the scan and the release wanted
    is the one that chose these addresses' base.
    """
    release = kallsyms_metadata.get("base_kernel_version")
    return release if isinstance(release, str) and release else None


def deshift_and_report(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kallsyms_metadata: Mapping[str, Any],
    *,
    link_frame_slide: int | None = None,
) -> DeshiftReport:
    """De-shift *symbols* and collect every fact worth reporting about it.

    One release (the one that chose the base) drives both `resolve_kimage` and
    the layout check. Anomalies are returned, not warned; the caller decides.
    *link_frame_slide* (vmcoreinfo ``KERNELOFFSET``) is adopted only for a
    link-frame decode that read exactly zero; the symbols are then copied
    unchanged, since a re-shift round trip would wrap ``__vsyscall_page``.
    """
    release = _release_that_chose_the_base(kallsyms_metadata)
    reading = arch.resolve_kimage(symbols, kernel_version=release)
    deshifted, provenance = _deshift_with_provenance(
        symbols, arch, kallsyms_metadata, reading, link_frame_slide
    )
    return _assemble_deshift_report(
        deshifted, arch, kallsyms_metadata, release, reading, provenance
    )


def _deshift_with_provenance(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kallsyms_metadata: Mapping[str, Any],
    reading: KimageReading | None,
    link_frame_slide: int | None,
) -> tuple[dict[str, int], _ShiftProvenance]:
    """Settle the shift `deshift_and_report` applies, and apply it.

    Either the measured *reading* (or zero when there is none, with
    `UNDETERMINABLE_SHIFT_WARNING`) de-shifts *symbols*, or an adopted
    *link_frame_slide* is reported beside an unchanged copy of them.
    """
    shift = 0 if reading is None else reading.kaslr_shift
    frame, strategy, warnings = base_provenance(kallsyms_metadata, shift)
    if reading is None:
        warnings += (UNDETERMINABLE_SHIFT_WARNING,)

    external_slide = _external_slide_on_offer(link_frame_slide, frame, reading, shift)
    if external_slide is not None:
        shift = external_slide
        frame, strategy, warnings = _provenance_for_external_slide(kallsyms_metadata, shift)
        deshifted = dict(symbols)
    else:
        deshifted = arch.deshift_symbols(symbols, shift)
    if shift > 0:
        logger.info("De-shifted KASLR offset: 0x%x", shift)
    return deshifted, _ShiftProvenance(shift, frame, strategy, warnings)


def _external_slide_on_offer(
    link_frame_slide: int | None,
    frame: str,
    reading: KimageReading | None,
    shift: int,
) -> int | None:
    """*link_frame_slide* when `deshift_and_report` should adopt it, else None.

    Adopted only for a link-frame decode (*frame* as `base_provenance`
    normalised it) whose reading measured exactly zero. This is the safety
    guard; `base_frame_is_link` is a cost gate and deliberately differs.
    """
    if (
        link_frame_slide is not None
        and link_frame_slide > 0
        and frame == FRAME_LINK
        and reading is not None
        and shift == 0
    ):
        return link_frame_slide
    return None


def _provenance_for_external_slide(
    kallsyms_metadata: Mapping[str, Any], shift: int
) -> tuple[str, str, tuple[str, ...]]:
    """`base_provenance` for an adopted external slide, strategy suffixed.

    Re-derives the warnings from scratch, which is safe because the only other
    warning (`UNDETERMINABLE_SHIFT_WARNING`) needs `reading is None`, and the
    adopting branch excludes that.
    """
    frame, strategy, warnings = base_provenance(kallsyms_metadata, shift)
    return frame, strategy + EXTERNAL_SLIDE_SUFFIX, warnings


@dataclass(frozen=True)
class _ShiftProvenance:
    """The shift `deshift_and_report` settled on and how it was arrived at."""

    shift: int
    frame: str
    strategy: str
    warnings: tuple[str, ...]


def _assemble_deshift_report(
    deshifted: dict[str, int],
    arch: ArchDefinition,
    kallsyms_metadata: Mapping[str, Any],
    release: str | None,
    reading: KimageReading | None,
    provenance: _ShiftProvenance,
) -> DeshiftReport:
    """Classify *deshifted*, judge its layout, and package the `DeshiftReport`.

    Classes are computed before the layout check because the check consumes
    them; both run on the de-shifted table, with the same *release* that chose
    the base.
    """
    symbol_classes = _classes_from_metadata(kallsyms_metadata, deshifted, arch)
    return DeshiftReport(
        symbols=deshifted,
        kaslr_shift=provenance.shift,
        kimage_vaddr=None if reading is None else reading.kimage_vaddr,
        va_bits=None if reading is None else reading.va_bits,
        base_frame=provenance.frame,
        base_strategy=provenance.strategy,
        warnings=provenance.warnings,
        anomalies=find_layout_anomalies(
            deshifted, arch, classes=symbol_classes, kernel_version=release
        ),
        symbol_classes=symbol_classes,
        container=container_from_metadata(kallsyms_metadata),
    )


def _published_int(metadata: Mapping[str, Any], key: str) -> int | None:
    """*key* read out of a run's metadata as an integer, or None.

    An absent key, an explicit ``None`` and a non-integer all mean "nothing was
    published", and all stay distinguishable from a published ``0``. ``bool``
    passes the ``isinstance`` test; nothing writes one into these keys.
    """
    value = metadata.get(key)
    return value if isinstance(value, int) else None


def container_from_metadata(metadata: Mapping[str, Any]) -> str:
    """Which kallsyms container *metadata* names, or `CONTAINER_UNKNOWN`.

    An explicitly stored ``None`` answers `CONTAINER_UNKNOWN` like an absent
    key, rather than rendering as the string ``"None"``.
    """
    container = metadata.get(KALLSYMS_CONTAINER_KEY)
    return CONTAINER_UNKNOWN if container is None else str(container)


def base_frame_is_link(metadata: Mapping[str, Any]) -> bool:
    """Whether a kallsyms scan's *metadata* reports a link-frame base.

    The callers' cost gate for a vmcoreinfo sweep that could supply a
    `link_frame_slide`. Deliberately not the safety guard inside
    `deshift_and_report`, which also requires `resolve_kimage` to read zero.
    """
    return metadata.get("base_frame") == FRAME_LINK


def measured_kaslr_shift(metadata: Mapping[str, Any]) -> int | None:
    """The slide the de-shift measured, read back out of a run's metadata.

    ``None`` when no de-shift ran, when `arch.resolve_kimage` declined, or when
    the stored value is not an integer. A returned ``0`` is a measurement -- a
    kernel at its link address; see `KALLSYMS_KASLR_SHIFT_KEY`.
    """
    return _published_int(metadata, KALLSYMS_KASLR_SHIFT_KEY)


def kaslr_shift_is_assumed(metadata: Mapping[str, Any]) -> bool:
    """Whether the slide under `KALLSYMS_KASLR_SHIFT_KEY` is an assumption.

    True for a link-frame base with a shift of exactly zero -- the condition
    `LINK_FRAME_WARNING` fires on -- where the de-shift was a no-op by
    construction. A link-frame decode that adopted a vmcoreinfo slide is
    non-zero and so answers False. Takes the run's metadata, not a scan's.
    """
    return (
        metadata.get(KALLSYMS_BASE_FRAME_KEY) == FRAME_LINK and measured_kaslr_shift(metadata) == 0
    )


def live_symbol_frame(metadata: Mapping[str, Any]) -> str | None:
    """Which frame this run's live kallsyms symbols are in, or None.

    `FRAME_LINK` when the de-shift measured a slide (zero included),
    `FRAME_RUNTIME` when `arch.resolve_kimage` declined, ``None`` when no
    de-shift ran. Derived from `KALLSYMS_KASLR_SHIFT_KEY`, never stored, so it
    cannot disagree with `measured_kaslr_shift` on any metadata.
    """
    if KALLSYMS_KASLR_SHIFT_KEY not in metadata:
        return None
    return FRAME_LINK if measured_kaslr_shift(metadata) is not None else FRAME_RUNTIME


def donor_link_addresses_are_safe(frame: str | None, slide: int | None) -> bool:
    """Whether a donor's link-frame addresses may join this run's symbol table.

    Volatility applies one displacement (from ``init_task``/``init_files``, see
    its ``automagic/linux.py: find_aslr``) to every symbol, so a mixed-frame
    table silently mislocates. Needs a non-None slide and `live_frame_corrected`;
    refusing an absent *frame* is a deliberate over-refusal.
    """
    return slide is not None and live_frame_corrected(frame, slide)


def live_frame_corrected(frame: str | None, slide: int | None) -> bool:
    """Whether the live symbols sit in the same frame as a donor's addresses.

    True for `FRAME_LINK`, or for a slide of exactly zero (runtime frame equals
    link frame). Kept apart from `donor_link_addresses_are_safe` because
    `_carry_donor_symbols` reports an absent slide as a separate refusal.
    """
    return frame == FRAME_LINK or slide == 0


def adopted_kaslr_shift(metadata: Mapping[str, Any]) -> int | None:
    """The slide the run adopted, read back out of its metadata.

    ``None`` when nothing published one; see `KASLR_SHIFT_KEY` for why that is
    distinct from a published ``0``.
    """
    return _published_int(metadata, KASLR_SHIFT_KEY)


def inferred_va_bits(metadata: Mapping[str, Any]) -> int | None:
    """The width a de-shift inferred, read back out of a pipeline's metadata, or None.

    A ``VA_BITS_MIN``, not a ``VA_BITS``: what `AArch64Arch.kernel_image_va_range`
    filters on. Do not substitute vmcoreinfo's ``VA_BITS``, which is 52 on a
    ``CONFIG_ARM64_VA_BITS_52`` kernel whose ``VA_BITS_MIN`` is 48 and matches
    no candidate.
    """
    return _published_int(metadata, KALLSYMS_VA_BITS_KEY)


def _capped(messages: tuple[str, ...], noun: str, limit: int) -> tuple[str, ...]:
    """Return *messages* truncated to *limit*, with a count of what was cut.

    Silent truncation would read as "there were only ten", so the tail states
    how many are missing and what they were.
    """
    if len(messages) <= limit:
        return messages
    return messages[:limit] + (f"... and {len(messages) - limit} more {noun}",)


def format_anomaly_warnings(
    anomalies: Sequence[SymbolAnomaly], limit: int = _ANOMALY_WARNING_LIMIT
) -> tuple[str, ...]:
    """Render anomalies as warnings, capped so a per-CPU table cannot flood."""
    return _capped(
        tuple(f"Symbol layout anomaly: {anomaly}" for anomaly in anomalies),
        "symbol layout anomalies",
        limit,
    )


def format_drop_warnings(
    dropped: Sequence[SymbolAnomaly], limit: int = _ANOMALY_WARNING_LIMIT
) -> tuple[str, ...]:
    """Render omitted symbols as auditable warnings, capped the same way.

    A dropped symbol is a hole in the profile, so the warning carries everything
    needed to argue with the decision: the name, the class whose invariant
    rejected it, the address that was rejected, and the range that was expected.
    """
    return _capped(
        tuple(
            f"symbol_dropped: {anomaly.symbol} "
            f"[{anomaly.address_class.value}] {anomaly.address:#x} "
            f"-- {anomaly.reason}"
            for anomaly in dropped
        ),
        "dropped symbols",
        limit,
    )


def apply_report(
    sink: SymbolReportSink,
    report: DeshiftReport,
    *,
    report_anomalies: bool = False,
) -> None:
    """Write *report* into a pipeline result.

    Set *report_anomalies* on paths that have no later layout check of their
    own. Leave it off where one runs downstream over a superset of these
    symbols, so anomalies are reported once rather than twice.
    """
    _publish_report_metadata(sink.metadata, report)
    sink.warnings.extend(report.warnings)

    if report_anomalies:
        for warning in format_anomaly_warnings(report.anomalies):
            sink.warnings.append(warning)
            logger.warning("%s", warning)


def _publish_report_metadata(metadata: dict[str, Any], report: DeshiftReport) -> None:
    """Write *report*'s published facts into a pipeline result's *metadata*.

    `kimage_vaddr is None` is exactly "`resolve_kimage` declined", which is what
    separates a measured zero shift from an unreadable one. The live symbol
    frame is written last because `live_symbol_frame` derives it from the shift
    key written just before it.
    """
    metadata[KALLSYMS_BASE_FRAME_KEY] = report.base_frame
    metadata["kallsyms_base_strategy"] = report.base_strategy
    metadata["kallsyms_kimage_vaddr"] = report.kimage_vaddr
    metadata[KALLSYMS_VA_BITS_KEY] = report.va_bits
    metadata[KALLSYMS_CONTAINER_KEY] = report.container
    metadata[KALLSYMS_KASLR_SHIFT_KEY] = None if report.kimage_vaddr is None else report.kaslr_shift
    metadata[LIVE_SYMBOL_FRAME_KEY] = live_symbol_frame(metadata)
