"""De-shifting a kallsyms symbol table into the link frame, and saying so.

Volatility expects link-time addresses, so a table read out of a running
kernel's memory has to have its KASLR shift removed. Three call sites did that
independently, and they had drifted: only one reported which frame the base came
from, only one had its output checked against the architecture layout, and each
recomputed the shift with its own pair of `resolve_kaslr` / `compute_kaslr_shift`
calls. The result was that two of the three paths could emit a wrongly based
profile in complete silence.

This module is the single de-shift-and-report step all three now share.
`deshift_and_report` gathers everything worth saying about one de-shift into a
`DeshiftReport`; `apply_report` writes it into whatever object carries the run's
warnings. The split exists because one of the three callers lives in
`profile_selector` and has no `PipelineResult` to write to -- and because `core`
must not import `pipeline`.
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
#: shift of zero. Kept as a constant because two call sites assert on its text.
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

#: Appended to the base strategy when the slide this report carries was not
#: measured by this de-shift at all. A link-frame decode measures no slide of
#: its own -- its addresses are already the answer, so `resolve_kimage` reads
#: zero and `LINK_FRAME_WARNING` is the honest report of that. When some other
#: source in the same run does hold a real slide, the report can carry it, and
#: the strategy then has to say which source supplied it: the number is no
#: longer a property of the kallsyms container the rest of the strategy names.
#: A suffix rather than a replacement, so the container-shaped half of the
#: strategy that every other consumer reads stays intact and greppable.
EXTERNAL_SLIDE_SUFFIX = "+vmcoreinfo_kerneloffset"

#: The two frames a symbol address can be expressed in. `FRAME_LINK` is the
#: frame the linker emitted and the frame every donor profile and every
#: Volatility ISF is written in; `FRAME_RUNTIME` is the frame a running kernel
#: actually loaded at, which differs from the link frame by the KASLR slide.
#: Spelled as constants because the comparison is written in three places and a
#: typo in a string literal fails open -- an `== "linkk"` test is simply never
#: true, and the caller then reads "not corrected" for a table that was.
FRAME_LINK = "link"
FRAME_RUNTIME = "runtime"

#: Where `apply_report` publishes the width the winning link base implied, and
#: where `inferred_va_bits` reads it back. Named rather than spelled twice
#: because the two ends must agree and nothing else would notice if they stopped
#: agreeing -- a missing key reads exactly like an architecture that infers no
#: width.
KALLSYMS_VA_BITS_KEY = "kallsyms_va_bits"

#: Where `apply_report` and `Pipeline._report_base_frame` publish the frame the
#: kallsyms `relative_base` word came from, and where `kaslr_shift_is_assumed`
#: reads it back. Named rather than spelled at each of the three seams for the
#: reason `KALLSYMS_VA_BITS_KEY` gives: the ends must agree, and nothing would
#: notice if one of them stopped agreeing.
#:
#: **Read the naming-trap note on `LIVE_SYMBOL_FRAME_KEY` before using this.**
#: This key answers "where did one word come from", not "what does the whole
#: de-shifted table now hold", and the two disagree routinely.
#:
#: It is also not the key `base_frame_is_link` reads. That one is the *scan's*
#: own ``"base_frame"``, published by `KallsymsScanner` into a `ScanResult`;
#: this is the run's republication of it under a `kallsyms_`-prefixed name.
#: Same vocabulary, same fact, two different mappings -- a scan result and a
#: `PipelineResult.metadata` -- so neither accessor works on the other's input.
KALLSYMS_BASE_FRAME_KEY = "kallsyms_base_frame"

#: Where `apply_report` publishes the KASLR slide the de-shift *measured*, and
#: where every downstream consumer of "what slide does this run hold" reads it
#: back.
#:
#: The value is the shift when `arch.resolve_kimage` answered and ``None`` when
#: it did not, which is the distinction `DeshiftReport.kaslr_shift` alone cannot
#: carry: that field is 0 both for a kernel loaded at its link address and for a
#: symbol table no base could be read from. Before this key existed the measured
#: slide reached `apply_report` and was dropped -- `base_frame`,
#: `base_strategy`, `kimage_vaddr` and the inferred width were all published and
#: the one number the de-shift exists to produce was not. On
#: ``debian32-memdump3.raw`` that is a measured ``0x4000000``, correct in the
#: report and absent from the run's own metadata, so a consumer asking whether
#: the image was relocated could only answer "no".
#:
#: ``None`` and ``0`` therefore mean different things here and must not be
#: collapsed: ``0`` is "measured, and this kernel sits at its link address",
#: ``None`` is "nothing measured a slide". Only the first licenses arithmetic
#: on a donor's link addresses.
KALLSYMS_KASLR_SHIFT_KEY = "kallsyms_kaslr_shift"

#: Which frame the run's *live kallsyms symbols* ended up in, published as
#: operator-facing forensic metadata: a person reading a run's record can see
#: whether the live half was corrected without reconstructing it from a slide.
#:
#: **A rendering, not an input.** No production code reads this key back, and
#: none may start: both consumers call ``live_symbol_frame(result.metadata)``,
#: which derives the answer from `KALLSYMS_KASLR_SHIFT_KEY`. Reading the key
#: instead would make hand-built metadata carrying only the slide key report
#: *absent* where `live_symbol_frame` reports `FRAME_LINK`, and the donor gate
#: would then over-refuse a run whose live half was in fact corrected.
#:
#: `FRAME_LINK` means the de-shift ran and `arch.resolve_kimage` answered, so
#: `deshift_and_report` subtracted a real measurement and the table now holds
#: link addresses. `FRAME_RUNTIME` means the de-shift ran and `resolve_kimage`
#: declined, so `arch.deshift_symbols(symbols, 0)` was an *identity* and the
#: table still holds the addresses the kernel was running at -- which is the
#: 2.6.26 `victoria-v8` case, where only `_stext` is published and no candidate
#: base explains it at 2 MiB alignment.
#:
#: **Absent is a third state and is not `FRAME_RUNTIME`.** It means no de-shift
#: ran at all on this run, so there are no live symbols to be in any frame --
#: not that there are live symbols sitting in the runtime frame. A consumer
#: that collapses the two answers "the table is mixed" for a run whose table is
#: entirely the donor's.
#:
#: **Naming trap.** `apply_report` publishes `kallsyms_base_frame` ten lines
#: away, and it carries the same ``"link"``/``"runtime"``/``"unknown"``
#: vocabulary for a *different* question: whether the kallsyms `relative_base`
#: word was read out of the running kernel or inferred from a link-time
#: constant because the stored value was 0 (see
#: `scanners/kallsyms_scanner.py:2472` and `:2605`). That is a fact about where
#: one word came from; this is a fact about what the whole symbol table now
#: holds, and the two disagree routinely -- a `base_frame` of ``"runtime"`` is
#: exactly the input a successful de-shift turns into a live frame of
#: ``"link"``. Do not read one for the other, and do not shorten this name to
#: anything a reader could mistake for the other.
LIVE_SYMBOL_FRAME_KEY = "kallsyms_live_symbol_frame"

#: Published when no container was identified because no base was resolved at
#: all. Deliberately NOT a member of `scanners.kallsyms_scanner.ContainerShape`:
#: it is the *absence* of a container, not a sixth one, and typing it as one
#: would let a reader return it as if it had matched a layout.
#:
#: It lives here rather than beside `ContainerShape` at its producer because
#: `core` imports only `core`, `arch` and `errors` -- never `scanners` -- and
#: this module is where the run's de-shift half needs the default. The scanner
#: imports both names back from here, which is the direction the package
#: layering already runs in.
CONTAINER_UNKNOWN = "unknown"

#: Where the kallsyms scan publishes which container shape it decoded, and where
#: `apply_report` republishes it into the run's own metadata so a reader of a
#: finished profile can answer "which container did this kernel use" without
#: re-running the scan. The value is a
#: `scanners.kallsyms_scanner.ContainerShape` or `CONTAINER_UNKNOWN`.
#:
#: **This key is NOT subject to the `kallsyms_base_frame` naming trap above.**
#: That trap exists because `kallsyms_base_frame` and `LIVE_SYMBOL_FRAME_KEY`
#: share a ``"link"``/``"runtime"`` vocabulary while answering two different
#: questions, so they disagree routinely. Here the scanner's key and the
#: pipeline's key ask the *same* question about the *same* decode, so the two
#: are deliberately one string and must stay one string -- the neighbouring key
#: is the counterexample, not the model.
KALLSYMS_CONTAINER_KEY = "kallsyms_container"

#: Where the run publishes the KASLR slide it finally *adopted*, whichever
#: source measured it: the kallsyms de-shift, an accepted vmcoreinfo note's
#: ``KERNELOFFSET``, or -- on a ``CONFIG_KALLSYMS_ALL=n`` kernel where the first
#: two say nothing -- the self-referential donor witnesses in
#: `donor_data_symbols`. Separate from `KALLSYMS_KASLR_SHIFT_KEY`, which is one
#: source's reading and not the run's conclusion.
#:
#: ``None`` means no source measured one, and is not the same as ``0``. Only a
#: non-``None`` value may be reported as this image's relocation.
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
    #: The link base the shift was measured against. `resolve_kaslr` has always
    #: returned this and no production caller has ever read it.
    kimage_vaddr: int | None
    base_frame: str
    base_strategy: str
    warnings: tuple[str, ...]
    anomalies: tuple[SymbolAnomaly, ...]
    #: Address class per symbol, read off the kallsyms type letters. Carried on
    #: the report rather than recomputed downstream so the table the pipeline
    #: finally checks is judged by the same classification this de-shift used.
    #: Empty means the scan reported no type letters, which every consumer reads
    #: as the KERNEL_IMAGE default -- the behaviour before classes existed.
    symbol_classes: dict[str, AddressClass] = field(default_factory=dict)
    #: The virtual address width the winning link base implies, on an
    #: architecture whose link bases differ by width. None where the
    #: architecture pins one width, which is not the same as "unknown" -- see
    #: `arch.base.KimageReading`. It belongs beside `kimage_vaddr`, which it
    #: comes from; it sits here only because a defaulted field cannot precede
    #: an undefaulted one, and every existing caller builds this by keyword.
    va_bits: int | None = None
    #: Which kallsyms container shape the scan decoded, carried through so the
    #: run's metadata can state it. Defaulted -- unlike the scanner's own
    #: publication of the same fact, which is undefaulted on purpose because the
    #: scanner always knows -- because every existing caller of this constructor
    #: predates the field and a de-shift can legitimately run over metadata that
    #: never named a container.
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
    de-shift turns them into the link addresses Volatility expects. Symbols
    based on a link-time constant are already in the link frame, so the de-shift
    correctly does nothing -- but the KASLR shift then reads as zero for a kernel
    that may well have been randomised, and that number must not be presented as
    a measurement.

    The ``"link"`` token is `FRAME_LINK`, shared so that one spelling serves
    both, but the *question* is not shared: this reports where one
    `relative_base` word came from, while `LIVE_SYMBOL_FRAME_KEY` reports what
    the whole de-shifted table now holds. See that key's naming-trap note.
    """
    frame = str(metadata.get("base_frame", "unknown"))
    strategy = str(metadata.get("base_strategy", "unknown"))
    warnings = (
        (LINK_FRAME_WARNING,) if frame == FRAME_LINK and kaslr_shift == 0 else ()
    )
    return frame, strategy, warnings


def _classes_from_metadata(
    kallsyms_metadata: Mapping[str, Any],
    deshifted: Mapping[str, int],
    arch: ArchDefinition,
) -> dict[str, AddressClass]:
    """Classify *deshifted* from the type letters the scan reported.

    The letters ride along in the same metadata the base provenance came from,
    so the classes cost nothing extra. Without them every per-CPU offset on an
    ABSOLUTE_PERCPU kernel reads as a kernel-image symbol that is not a kernel
    VA -- the avalanche `_ANOMALY_WARNING_LIMIT` exists to contain rather than
    to fix. A scan that reported no letters yields an empty map, which every
    consumer reads as the pre-classes behaviour.
    """
    raw_types = kallsyms_metadata.get("symbol_types")
    symbol_types = raw_types if isinstance(raw_types, dict) else {}
    return classify_kallsyms_symbols(symbol_types, deshifted, arch)


def _release_that_chose_the_base(kallsyms_metadata: Mapping[str, Any]) -> str | None:
    """The kernel release the scan's link-base gate saw, if it saw one.

    Read from the scan metadata rather than from the pipeline's final banner on
    purpose: the release wanted here is the one that chose the base these
    addresses are expressed in, and the pipeline may re-select the banner after
    the scan. An empty or absent value answers None, which every architecture
    reads as "no release information" rather than as an empty release.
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

    Reads the shift with a single `resolve_kimage` call and keeps the link base
    and implied address width it returns, rather than computing the shift twice
    and discarding both. `reading is None` implies a shift of zero, so testing
    the reading alone is exactly equivalent to the `kaslr_shift == 0 and ... is
    None` conjunction it replaces.

    The release that chose the link base is spent twice, on purpose and from one
    local: `resolve_kimage` uses it to pick the base these addresses are
    expressed in, and the layout check uses it to pick the kernel-image window
    they are then judged against. Reading it twice would let the two disagree,
    and a window keyed on a different release than the base is a floor drawn for
    a layout the addresses are not in.

    Anomalies are computed but deliberately not turned into warnings here. The
    caller decides, because one of the three paths runs a strictly stronger
    check further downstream and would otherwise report every anomaly twice.

    *link_frame_slide* is a slide measured somewhere else in the same run -- on
    Linux 7.0 the kernel's own vmcoreinfo note states one -- offered for the
    case this de-shift cannot measure a slide at all. A self-relative kallsyms
    container is decoded against the architecture's link text base, so it
    publishes `FRAME_LINK` and `resolve_kimage` reads exactly zero; the
    addresses are already the answer, and the only thing missing is the number
    saying how far the kernel had in fact moved. When the offer is taken the
    report carries that number and the symbols are copied through **unchanged**.

    **The identity is written out rather than routed through
    `deshift_symbols(symbols, 0)`, and re-expressing the table into the runtime
    frame first is not an option.** `reshift_va`/`deshift_va`
    (`arch/base.py:1007-1055`) round-trip only while ``is_kernel_va(v + slide)``
    holds, so any link-frame address near the top of the kernel window wraps on
    the way out and comes back as low garbage -- ``__vsyscall_page`` links at
    ``0xffffffffff600000`` and does not survive the trip. The table this branch
    hands on is therefore the table it was given, byte for byte, and the slide
    rides on the report beside it.

    The guard is internal on purpose: the offer is taken only when the metadata
    really says `FRAME_LINK` *and* `resolve_kimage` really read zero. A caller
    that mis-gates its own side therefore falls through to today's behaviour --
    a measured de-shift, or an honest `LINK_FRAME_WARNING` -- rather than
    stamping an unrelated number onto a table that had a slide of its own.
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
        frame, strategy, warnings = _provenance_for_external_slide(
            kallsyms_metadata, shift
        )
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

    `shift == 0` rather than `reading.kaslr_shift == 0`: the two are the same
    number here, since `shift` was assigned from the reading just before.

    `frame`, not a raw ``metadata["base_frame"]`` read: this is the *derived*
    frame from `base_provenance`, paired with `resolve_kimage` having read
    exactly zero. `base_frame_is_link` is the cost gate the callers use and is
    deliberately a different expression -- do not "unify" the two.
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

    Re-derives `warnings` from scratch, so anything appended to it between the
    two `base_provenance` calls is discarded. Safe only because the one
    interleaved append is under `reading is None`, which the adopting branch
    has already excluded.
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

    The single statement of the rule every metadata accessor below shares: an
    absent key, an explicit ``None`` and a value of some other type all mean
    "nothing was published", and all stay distinguishable from a published
    ``0``. Each accessor spelled that read out itself before this existed, so
    the rule stood written three times and could have drifted in one of them.

    ``isinstance(value, int)`` admits ``bool``. Nothing writes one into these
    keys, and this deliberately preserves the behaviour of the three reads it
    replaces rather than tightening it in passing.
    """
    value = metadata.get(key)
    return value if isinstance(value, int) else None


def container_from_metadata(metadata: Mapping[str, Any]) -> str:
    """Which kallsyms container *metadata* names, or `CONTAINER_UNKNOWN`.

    The single statement of a rule that stood written at two seams -- the
    de-shift here and `Pipeline._report_base_frame` -- each spelling out the
    same ``str(...get(KALLSYMS_CONTAINER_KEY, CONTAINER_UNKNOWN))``, for the
    reason `_published_int` gives about its own three copies.

    Both copies also rendered an explicitly stored ``None`` as the string
    ``"None"``, which is neither a `ContainerShape` nor `CONTAINER_UNKNOWN` and
    would reach a reader of the finished profile as a sixth container. Absent
    and null now answer the same way, which is what every caller already meant.
    """
    container = metadata.get(KALLSYMS_CONTAINER_KEY)
    return CONTAINER_UNKNOWN if container is None else str(container)


def base_frame_is_link(metadata: Mapping[str, Any]) -> bool:
    """Whether a kallsyms scan's *metadata* reports a link-frame base.

    The single statement of the `link_frame_slide` cost gate, which stood
    written at two seams -- `Pipeline._execute`'s BTF branch and
    `extract_and_deshift_kallsyms` -- each spelling out the same
    ``metadata.get("base_frame") == FRAME_LINK``. Both decide the identical
    question (is it worth paying for a vmcoreinfo sweep?) off the identical raw
    key, so they are given one name for the same reason `container_from_metadata`
    and `_unaliased_symbols` were: two copies of one predicate can drift apart,
    and this one carries the whole feature.

    **Not** the same expression as the guard inside `deshift_and_report`, which
    tests the ``frame`` that `base_provenance` *derived* -- a normalised value
    with an ``"unknown"`` default, checked together with `resolve_kimage`
    having read exactly zero. That guard is the safety property; this is a cost
    gate over the raw scan report. Do not unify them.
    """
    return metadata.get("base_frame") == FRAME_LINK


def measured_kaslr_shift(metadata: Mapping[str, Any]) -> int | None:
    """The slide the de-shift measured, read back out of a run's metadata.

    ``None`` when no de-shift ran, when `arch.resolve_kimage` declined, or when
    the stored value is not an integer. A returned ``0`` is a *measurement* --
    a kernel at its link address -- and is the one case a caller must not treat
    as "unknown"; see `KALLSYMS_KASLR_SHIFT_KEY`.

    A function rather than a bare dictionary read because two consumers need
    the same "absent, null or malformed all mean no measurement" rule, which
    `_published_int` now states once for every accessor here.
    """
    return _published_int(metadata, KALLSYMS_KASLR_SHIFT_KEY)


def kaslr_shift_is_assumed(metadata: Mapping[str, Any]) -> bool:
    """Whether the slide under `KALLSYMS_KASLR_SHIFT_KEY` is an assumption.

    `KALLSYMS_KASLR_SHIFT_KEY` carries two states -- a number and ``None`` --
    for three facts, and this is the third one. ``None`` is "`resolve_kimage`
    declined, so nothing was read at all". A non-zero number is always a
    measurement. A **zero** is either "the kernel sits at its link address",
    which is a measurement, or "the addresses were already link-frame, so the
    de-shift was a no-op by construction", which measures nothing -- and the
    stored key cannot tell those apart on its own.

    The separating fact is already published beside it: a de-shift whose base
    came from a link-time constant reports `FRAME_LINK`, and that pairing with
    a shift of exactly zero is the same condition `base_provenance` fires
    `LINK_FRAME_WARNING` on. So this is *derived*, never stored, for the reason
    `live_symbol_frame` gives about its own key: a second written key would be
    a second source of truth for one fact, and the two would drift the moment
    metadata reached a consumer without passing through `apply_report`.

    It also means the predicate stays exactly aligned with the warning the run
    already prints. A promoted link-frame decode -- `deshift_and_report`'s
    `link_frame_slide` branch, which stamps a vmcoreinfo ``KERNELOFFSET`` onto a
    table that measured nothing itself -- carries a *non-zero* shift, so
    `base_provenance` re-derives without the warning and this answers False.
    The number is a measurement; the note made it one. Do not widen this to
    ``base_frame == FRAME_LINK`` alone, which would call that case assumed and
    resurrect the very warning the promotion exists to retire.

    Takes the run's metadata, not a kallsyms `ScanResult`'s -- see
    `KALLSYMS_BASE_FRAME_KEY` on why `base_frame_is_link` is not this function
    with a different name.
    """
    return (
        metadata.get(KALLSYMS_BASE_FRAME_KEY) == FRAME_LINK
        and measured_kaslr_shift(metadata) == 0
    )


def live_symbol_frame(metadata: Mapping[str, Any]) -> str | None:
    """Which frame this run's live kallsyms symbols are in, or None.

    `FRAME_LINK` when the de-shift measured a slide -- including a measured
    zero, which is a de-shift that ran and found the kernel at its link address
    -- and `FRAME_RUNTIME` when it ran and `arch.resolve_kimage` declined,
    leaving `arch.deshift_symbols(symbols, 0)` to do nothing. ``None`` when no
    de-shift ran; see `LIVE_SYMBOL_FRAME_KEY` for why that third state must not
    be folded into `FRAME_RUNTIME`.

    **Derived from `KALLSYMS_KASLR_SHIFT_KEY`, never stored independently.** A
    separately written key would be a second source of truth for one fact, and
    the two would drift the moment metadata reached a consumer without passing
    through `apply_report` -- which is not hypothetical: the suite hand-builds
    result objects whose metadata is either ``{}`` or holds
    `KALLSYMS_KASLR_SHIFT_KEY` alone, in
    ``tests/unit/test_donor_data_symbols.py``'s
    ``TestCarryingTheDonorsSymbolsIsWiredIn._result`` and
    ``TestTheCarryIsWiredIntoTheInstallStep._result``. Named rather than cited
    by line, because a line number in that file moves the moment a case is
    inserted above it. Deriving keeps
    ``live_symbol_frame(md) == FRAME_LINK`` exactly equivalent to
    ``measured_kaslr_shift(md) is not None`` for *all* metadata rather than
    only for the metadata `apply_report` happened to produce, so a caller may
    switch from one to the other without changing behaviour anywhere.
    """
    if KALLSYMS_KASLR_SHIFT_KEY not in metadata:
        return None
    return FRAME_LINK if measured_kaslr_shift(metadata) is not None else FRAME_RUNTIME


def donor_link_addresses_are_safe(frame: str | None, slide: int | None) -> bool:
    """Whether a donor's link-frame addresses may join this run's symbol table.

    Donor addresses are link addresses by construction -- dwarf2json reads them
    out of an unrelocated vmlinux. Volatility derives **one** displacement and
    applies it to every symbol it loads, so a table holding both frames has one
    half displaced twice and the other half once.

    That displacement is **not** read from ``linux_banner``.
    ``automagic/linux.py``'s ``find_aslr`` subtracts the ISF's own
    ``init_files`` address from ``init_task.files`` read out of the dump, and
    installs the difference once as the layer's ``kernel_virtual_offset``; it
    derives a second, physical shift as the scanned ``init_task`` minus the
    ISF's ``init_task`` address. The ARM64 fork computes the same pair and
    hands ``swapper_pg_dir`` plus that shift to TTBR1. ``linux_banner`` is what
    the stacker *matches* a profile on, and what the ARM64 fork re-reads to
    check its translation -- not where the number comes from. The correction
    sharpens this gate rather than softening it: three of the five names it
    protects (``init_task``, ``init_files``, ``swapper_pg_dir``) are the very
    inputs the displacement is computed from, so a wrong-frame address there
    mislocates the whole layer rather than one symbol.

    Nothing reports that; the profile loads, `pslist` runs, and the rows are
    wrong. On ``debian32-memdump3.raw`` the mixed half would be off by the
    measured ``0x4000000``.

    So the gate wants evidence that the live half really was corrected, and a
    measured displacement is that evidence: `FRAME_LINK` says
    `arch.resolve_kimage` answered and the subtraction happened. A slide of
    exactly zero is the one case needing no evidence at all, because the two
    frames coincide -- ``victoria-v8`` runs at its link address, so the identity
    de-shift left its symbols exactly where the donor's already are. A ``None``
    slide is never safe: no displacement was measured, so nothing establishes
    what the donor's addresses would have to be corrected by.

    An **absent** frame (``None``) is refused here alongside `FRAME_RUNTIME`,
    and that is a deliberate over-refusal rather than the sharp rule: a run with
    no live symbols has no runtime half to mix, so a widened gate would be
    sound. This preserves today's behaviour exactly -- `profile_selector`
    open-coded ``measured_kaslr_shift(...) is not None or slide == 0``, which
    answers False for absent metadata too -- and widening it is opened
    separately on the roadmap. Do not quietly widen it here.

    Takes a frame string rather than a metadata mapping on purpose.
    `donor_data_symbols` is handed a dump, an arch, an ISF dict and two numbers,
    and must not start accepting pipeline metadata to answer this;
    `live_symbol_frame` is the half that reads metadata, and this is the half
    that decides.
    """
    return slide is not None and live_frame_corrected(frame, slide)


def live_frame_corrected(frame: str | None, slide: int | None) -> bool:
    """Whether the live symbols sit in the same frame as a donor's addresses.

    The frame half of `donor_link_addresses_are_safe`, named apart from it
    because the two answer different questions and one caller needs each. This
    one asks only "are the two halves in one frame", which `FRAME_LINK` answers
    directly and a *slide of exactly zero* answers by coincidence -- an
    unrelocated kernel's runtime frame **is** its link frame.

    `_carry_donor_symbols` needs this one rather than the fuller predicate, and
    the distinction is not cosmetic. It reports its refusal one closed gate part
    at a time (`donor_data_symbols._carry_refusal`), and an absent slide is
    already a part of its own there. Folding ``slide is not None`` into the
    frame answer would make a run whose de-shift measured a slide but whose
    donor witnesses did not print "the running kernel's own displacement was
    never measured" -- false, and precisely the third-of-the-truth failure that
    refusal exists to avoid.
    """
    return frame == FRAME_LINK or slide == 0


def adopted_kaslr_shift(metadata: Mapping[str, Any]) -> int | None:
    """The slide the run adopted, read back out of its metadata.

    ``None`` when nothing published one; see `KASLR_SHIFT_KEY` for why that is
    distinct from a published ``0``.
    """
    return _published_int(metadata, KASLR_SHIFT_KEY)


def inferred_va_bits(metadata: Mapping[str, Any]) -> int | None:
    """The width a de-shift inferred, read back out of a pipeline's metadata.

    The pipeline's synthesis step runs a long way downstream of the de-shift
    that produced this, in a different block of the same function, so it reads
    the published fact rather than reaching for a `DeshiftReport` that may
    never have been built on this path. An absent, null or non-integer value
    answers None -- the same answer an architecture that infers no width gives,
    which is what every consumer already handles.

    **This is a `VA_BITS_MIN`, not a `VA_BITS`, and the difference is a trap.**
    On arm64 the value originates as `KimageCandidate.va_bits_min`, and
    `AArch64Arch.kernel_image_va_range` filters its candidate table on exactly
    that field -- so this is the width that function means. `translate.
    _reconcile_va_bits` deliberately prefers vmcoreinfo's published `VA_BITS`
    over this one, which is right for paging and wrong here: a
    `CONFIG_ARM64_VA_BITS_52` kernel publishes 52 while its `VA_BITS_MIN` is
    48, and 52 matches no candidate, so `kernel_image_va_range(va_bits=52)`
    answers **None** and every window test built on it declines wholesale.
    Measured on this tree. A future change that "upgrades" an image-window
    caller from this accessor to the reconciled width is therefore a
    regression, not an improvement.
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

    The container is republished under the scanner's own key, deliberately
    unrenamed: see `KALLSYMS_CONTAINER_KEY` for why this one is *not* an
    instance of the `kallsyms_base_frame` naming trap two keys above it.

    `kimage_vaddr is None` is exactly "`resolve_kimage` declined", so it is
    what separates a measured zero from an unreadable one -- see
    `KALLSYMS_KASLR_SHIFT_KEY`.

    Ordering is load-bearing: the live-symbol-frame write reads the shift key
    written just before it, so what lands there is a *rendering* of an
    already-published fact rather than a second source of truth for it.
    Hoisting that call above the shift write would publish the frame of the
    previous run's metadata, or of no run at all -- see `live_symbol_frame` on
    why the value is derived and not stored.
    """
    metadata[KALLSYMS_BASE_FRAME_KEY] = report.base_frame
    metadata["kallsyms_base_strategy"] = report.base_strategy
    metadata["kallsyms_kimage_vaddr"] = report.kimage_vaddr
    metadata[KALLSYMS_VA_BITS_KEY] = report.va_bits
    metadata[KALLSYMS_CONTAINER_KEY] = report.container
    metadata[KALLSYMS_KASLR_SHIFT_KEY] = (
        None if report.kimage_vaddr is None else report.kaslr_shift
    )
    metadata[LIVE_SYMBOL_FRAME_KEY] = live_symbol_frame(metadata)
