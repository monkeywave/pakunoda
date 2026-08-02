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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from pakunoda.core.symbol_invariants import SymbolAnomaly, find_layout_anomalies

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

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
    """
    frame = str(metadata.get("base_frame", "unknown"))
    strategy = str(metadata.get("base_strategy", "unknown"))
    warnings = (LINK_FRAME_WARNING,) if frame == "link" and kaslr_shift == 0 else ()
    return frame, strategy, warnings


def deshift_and_report(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kallsyms_metadata: Mapping[str, Any],
) -> DeshiftReport:
    """De-shift *symbols* and collect every fact worth reporting about it.

    Reads the shift with a single `resolve_kaslr` call and keeps the link base
    it returns, rather than computing the shift twice and discarding the base.
    `reading is None` implies a shift of zero, so testing the reading alone is
    exactly equivalent to the `kaslr_shift == 0 and ... is None` conjunction it
    replaces.

    Anomalies are computed but deliberately not turned into warnings here. The
    caller decides, because one of the three paths runs a strictly stronger
    check further downstream and would otherwise report every anomaly twice.
    """
    reading = arch.resolve_kaslr(symbols)
    shift = 0 if reading is None else reading[0]
    frame, strategy, warnings = base_provenance(kallsyms_metadata, shift)
    if reading is None:
        warnings += (UNDETERMINABLE_SHIFT_WARNING,)

    deshifted = arch.deshift_symbols(symbols, shift)
    if shift > 0:
        logger.info("De-shifted KASLR offset: 0x%x", shift)

    return DeshiftReport(
        symbols=deshifted,
        kaslr_shift=shift,
        kimage_vaddr=None if reading is None else reading[1],
        base_frame=frame,
        base_strategy=strategy,
        warnings=warnings,
        anomalies=find_layout_anomalies(deshifted, arch),
    )


def format_anomaly_warnings(
    anomalies: Sequence[SymbolAnomaly], limit: int = _ANOMALY_WARNING_LIMIT
) -> tuple[str, ...]:
    """Render anomalies as warnings, capped so a per-CPU table cannot flood."""
    head = tuple(f"Symbol layout anomaly: {anomaly}" for anomaly in anomalies[:limit])
    if len(anomalies) > limit:
        return head + (
            f"... and {len(anomalies) - limit} more symbol layout anomalies",
        )
    return head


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
    sink.metadata["kallsyms_base_frame"] = report.base_frame
    sink.metadata["kallsyms_base_strategy"] = report.base_strategy
    sink.metadata["kallsyms_kimage_vaddr"] = report.kimage_vaddr
    sink.warnings.extend(report.warnings)

    if report_anomalies:
        for warning in format_anomaly_warnings(report.anomalies):
            sink.warnings.append(warning)
            logger.warning("%s", warning)
