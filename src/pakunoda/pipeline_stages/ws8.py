"""WS8: structural type recovery, the last-resort leg when BTF and every profile fail.

The research run that recovers types, their labelling into a
`ResearchTypeTable`, the leg's records and warnings, and the kallsyms scan a
WS8 entry point runs for itself. The leg's orchestration is `ws8_leg`. The
research modules are imported lazily, inside the functions that use them.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import apply_report
from pakunoda.core.scan_result import btf_hint
from pakunoda.errors import ScanTimeoutError
from pakunoda.pipeline_stages.keys import WS8_RECOVERY_KEY
from pakunoda.pipeline_stages.research import research_context
from pakunoda.pipeline_stages.symbol_table import _warn_and_log
from pakunoda.profile_selector import (
    banner_scans,
    extract_and_deshift_kallsyms,
    running_kernel_hints,
    vmcoreinfo_note_hint,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.deshift import DeshiftReport
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import BTFHint
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.research.base import ResearchResult
    from pakunoda.research.research_type_table import ResearchTypeTable

#: One recovered type set, keyed by type name, as `ResearchResult.discovered_types`.
_TypeSet = dict[str, dict[str, Any]]


def run_ws8_research(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
) -> list[ResearchResult]:
    """Run the research pipeline for WS8, carrying forward prior research results."""
    from pakunoda.research.runner import run_research

    ws8_context = research_context(dump, arch, config, result)
    ws8_results = run_research(ws8_context)
    result.research_results.extend(ws8_results)
    return ws8_results


def collect_ws8_types(
    ws8_results: Sequence[ResearchResult],
) -> tuple[_TypeSet, _TypeSet]:
    """Collect FieldProber and ProfileHMM discovered types."""
    fp_types: _TypeSet = {}
    hmm_types: _TypeSet = {}
    for r in ws8_results:
        if r.algorithm_name == "field_prober" and r.discovered_types:
            fp_types.update(r.discovered_types)
        elif r.algorithm_name == "profile_hmm" and r.discovered_types:
            hmm_types.update(r.discovered_types)
    return fp_types, hmm_types


def ws8_type_table(
    result: PipelineResult, fp_types: _TypeSet, hmm_types: _TypeSet, t0: float
) -> ResearchTypeTable | None:
    """The labelled type table, or None -- with the leg's timing recorded -- if empty."""
    if not fp_types and not hmm_types:
        pipeline_logger.warning("WS8: no types recovered from structural analysis or HMM")
        result.warnings.append("WS8 structural recovery found no types")
        result.timings["ws8_structural_recovery"] = time.monotonic() - t0
        return None
    rtt = _label_ws8_types(fp_types, hmm_types)
    if not rtt.structs:
        pipeline_logger.warning("WS8: ResearchTypeTable produced no structs")
        result.timings["ws8_structural_recovery"] = time.monotonic() - t0
        return None
    return rtt


def _label_ws8_types(fp_types: _TypeSet, hmm_types: _TypeSet) -> ResearchTypeTable:
    """Name the recovered types: chains after HMM names, fields after conservation data."""
    from pakunoda.research.research_type_table import ResearchTypeTable
    from pakunoda.research.structural.field_mapper import FieldMapper
    from pakunoda.research.structural.type_labeler import TypeLabeler

    # TypeLabeler: match anonymous chains to HMM names.
    labeled = TypeLabeler().label(fp_types, hmm_types)

    # FieldMapper: assign real field names from conservation data.
    mapped, field_overrides = FieldMapper().map_fields(labeled)

    return ResearchTypeTable(mapped, field_name_overrides=field_overrides)


def record_ws8_success(
    result: PipelineResult, rtt: ResearchTypeTable, symbols: dict[str, int], t0: float
) -> None:
    """Record the leg's timing, its metadata flag and the approximate-layouts warning.

    The timing is whole-leg and nests ``vmcoreinfo`` and, on the corrupt-BTF
    branch, ``ws8_kallsyms``, which record their own keys; a reader summing
    the timings must not add them to this one. On the no-BTF branch the
    kallsyms scan is booked under ``no_btf_live_kallsyms`` by the donor attempt.
    """
    result.timings["ws8_structural_recovery"] = time.monotonic() - t0
    result.metadata[WS8_RECOVERY_KEY] = True
    result.warnings.append(
        f"WS8: Structural recovery produced {len(rtt.structs)} types and "
        f"{len(symbols)} symbols. Layouts are approximate."
    )
    pipeline_logger.info(
        "WS8: structural recovery produced %d types and %d symbols in %.1fs",
        len(rtt.structs),
        len(symbols),
        time.monotonic() - t0,
    )


def scan_kallsyms_for_ws8(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    *,
    deadline: Deadline | None,
) -> DeshiftReport | None:
    """Run, for a WS8 entry point, the kallsyms scan the BTF leg would have run.

    Both WS8 entry points sit upstream of `Pipeline._kallsyms_frame`. A BTF blob
    that failed to parse is still a strong .rodata anchor (`_ws8_scan_hints`).
    A raising scanner degrades this last-resort leg to "no symbols", as in
    `profile_selector._scan_live_kallsyms`; `ScanTimeoutError` is re-raised
    first, as `errors.py` requires around a scan given the clock.

    Anomalies are left for `_check_and_omit_layout_anomalies` on the merged table.
    """
    t0 = time.monotonic()
    try:
        extraction = extract_and_deshift_kallsyms(
            dump,
            arch,
            config,
            *_ws8_scan_hints(result),
            kernel_version=result.kernel_version or "",
            deadline=deadline,
            vmcoreinfo_note=vmcoreinfo_note_hint(result),
            **running_kernel_hints(result),
        )
    except ScanTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 - see the docstring
        _report_ws8_scan_failure(result, exc)
        return None
    finally:
        result.timings["ws8_kallsyms"] = time.monotonic() - t0
    if extraction.report is None:
        return None
    apply_report(result, extraction.report)
    return extraction.report


def _report_ws8_scan_failure(result: PipelineResult, exc: Exception) -> None:
    """Degrade a raising scanner to "no symbols", warning that it did."""
    _warn_and_log(result, f"WS8 kallsyms scan failed: {exc}", level=logging.WARNING)


def _ws8_scan_hints(result: PipelineResult) -> tuple[list[int], list[BTFHint]]:
    """Every banner copy's offset and a `BTFHint` per BTF scan result, for the scan.

    `BTFHint`s rather than offsets, so `KallsymsScanner` ranks kernel-sized
    blobs ahead of program BTFs before it applies `MAX_BTF_HINTS`; eBPF
    program BTFs can outscore the vmlinux blob that anchors ``.rodata``.
    """
    return (
        [sr.offset for sr in banner_scans(result)],
        [btf_hint(sr) for sr in result.scan_results if sr.scanner_name == "btf"],
    )
