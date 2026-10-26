"""WS8: structural type recovery, the last-resort leg when BTF and every profile fail.

The research run that recovers types, their labelling into a
`ResearchTypeTable`, the leg's records and warnings, and the kallsyms scan a
WS8 entry point runs for itself. Moved out of `pakunoda.pipeline`, which keeps
the leg's orchestration as `Pipeline` methods; the names the tests patch on
that module (`extract_and_deshift_kallsyms`, `apply_report`) reach the scan
as explicit keyword collaborators. The research modules stay imported
lazily, inside the function that uses them.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from pakunoda.core.scan_result import btf_hint
from pakunoda.errors import ScanTimeoutError
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import WS8_RECOVERY_KEY
from pakunoda.pipeline_stages.research import research_context
from pakunoda.profile_selector import (
    banner_scans,
    running_kernel_hints,
    vmcoreinfo_note_hint,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.deshift import DeshiftReport
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import BTFHint
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.profile_selector import KallsymsExtraction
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
        LOGGER.warning("WS8: no types recovered from structural analysis or HMM")
        result.warnings.append("WS8 structural recovery found no types")
        result.timings["ws8_structural_recovery"] = time.monotonic() - t0
        return None
    rtt = _label_ws8_types(fp_types, hmm_types)
    if not rtt.structs:
        LOGGER.warning("WS8: ResearchTypeTable produced no structs")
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

    The timing is whole-leg, and it now nests `vmcoreinfo` and -- on the
    corrupt-BTF branch -- `ws8_kallsyms`, both of which record their own key. A
    reader summing `STAGE_ORDER` must not add those to this one, the way `total`
    already must not be added to anything. Note also that the same kallsyms
    scan is booked under `no_btf_live_kallsyms` on the no-BTF branch, because
    there it is the donor attempt that pays for it.
    """
    result.timings["ws8_structural_recovery"] = time.monotonic() - t0
    result.metadata[WS8_RECOVERY_KEY] = True
    result.warnings.append(
        f"WS8: Structural recovery produced {len(rtt.structs)} types and "
        f"{len(symbols)} symbols. Layouts are approximate."
    )
    LOGGER.info(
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
    extract: Callable[..., KallsymsExtraction],
    apply: Callable[[PipelineResult, DeshiftReport], None],
) -> DeshiftReport | None:
    """Run, for a WS8 entry point, the kallsyms scan step 5 would have run.

    Both WS8 entry points sit upstream of step 5, so on the corrupt-BTF
    branch no kallsyms scan has happened at all. The banner hints are the
    ones step 5 uses. The BTF offsets are worth passing too and are
    available precisely on this branch: a BTF blob that failed to *parse* is
    still a blob at a known offset, and on ARM64 with full physical KASLR it
    is a far stronger .rodata anchor than a page-cached banner copy.

    The `except Exception` is deliberately as broad as its sibling in
    `profile_selector._scan_live_kallsyms`, and for the same reason: this is
    a last-resort leg, and a scanner that raises must degrade it to "no
    symbols" rather than abort the run that was already the fallback.

    **It now carries the sibling's `except ScanTimeoutError: raise` arm,
    because it now carries a clock.** Until R163 nothing inside this `try`
    did: the call below passes no `link_frame_slide`, and
    `extract_and_deshift_kallsyms` took no deadline of its own, so no
    `ScanTimeoutError` could reach the broad arm. *deadline* changed that,
    so the narrow arm goes ahead of the broad one -- without it a run that
    reached its limit would return None here, emit a symbol-less profile,
    and report `timed_out` False: a wrong answer presented as a complete
    one. The rule is stated once in `errors.py` beside `ScanTimeoutError`:
    any broad handler placed around a scan the clock is passed to needs
    this arm.

    *deadline* is optional on `Pipeline._scan_kallsyms_for_ws8`, and every
    production caller supplies the run's clock. It stays optional for the
    tests that drive this leg directly, and for any future caller that
    genuinely has no clock in scope.

    *extract* and *apply* are `extract_and_deshift_kallsyms` and `apply_report`,
    resolved by the caller. The report is applied with the anomaly flag off,
    per `apply_report`'s own rule: this report's symbols are a subset of the
    table `_ws8_symbol_table` hands to `_check_and_omit_layout_anomalies`, so
    the anomalies are reported there, once, and against the merged and aliased
    table rather than this pre-merge one. An anomaly vmcoreinfo goes on to
    repair is then not reported at all, which is the right answer.
    """
    t0 = time.monotonic()
    try:
        extraction = extract(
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
    apply(result, extraction.report)
    return extraction.report


def _report_ws8_scan_failure(result: PipelineResult, exc: Exception) -> None:
    """Degrade a raising scanner to "no symbols", warning that it did."""
    result.warnings.append(f"WS8 kallsyms scan failed: {exc}")
    LOGGER.warning("WS8 kallsyms scan failed: %s", exc)


def _ws8_scan_hints(result: PipelineResult) -> tuple[list[int], list[BTFHint]]:
    """The banner offsets and BTF hints step 5 would pass the kallsyms scan.

    `BTFHint`s, so `KallsymsScanner` ranks kernel-sized blobs
    ahead of program BTFs before it applies `MAX_BTF_HINTS`. This
    leg used to hand over bare offsets and truncate in confidence
    order, which on a dump whose eBPF program BTFs outscore the
    vmlinux blob dropped the `.rodata` anchor this argument
    exists to supply (R162).
    """
    return (
        [sr.offset for sr in banner_scans(result)],
        [btf_hint(sr) for sr in result.scan_results if sr.scanner_name == "btf"],
    )
