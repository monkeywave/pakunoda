"""The WS8 leg's run: structural recovery, its symbol table, and its profile.

The research run and type labelling live in `pipeline_stages.ws8`; this
module drives them, assembles the symbol table WS8 emits (kallsyms, the
vmcoreinfo note, aliases, the layout-anomaly check) and accepts the
profile. Reached from `no_btf._no_btf_donor_or_ws8` and from
`Pipeline._types_without_parsed_btf`.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.pipeline_stages import emit as _emit
from pakunoda.pipeline_stages import post_merge as _post_merge
from pakunoda.pipeline_stages import vmcoreinfo as _vmcoreinfo_stage
from pakunoda.pipeline_stages.kaslr import _publish_kaslr_slide
from pakunoda.pipeline_stages.keys import SYMBOL_ALIASES_KEY
from pakunoda.pipeline_stages.provenance import (
    _publish_vol3_compat_tombstones,
    stamp_reconstructed_provenance,
)
from pakunoda.pipeline_stages.symbol_table import _apply_symbol_aliases
from pakunoda.pipeline_stages.ws8 import (
    collect_ws8_types,
    record_ws8_success,
    run_ws8_research,
    scan_kallsyms_for_ws8,
    ws8_type_table,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.deadline import Deadline
    from pakunoda.core.deshift import DeshiftReport
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.pipeline_stages.result import PipelineResult


def _try_ws8_recovery(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    *,
    kallsyms_sink: list[DeshiftReport] | None = None,
    vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
    deadline: Deadline | None = None,
) -> bool:
    """Attempt WS8 structural recovery; return True if successful.

    *vmcoreinfo_candidates* is the no-BTF branch's already-swept candidate
    list, so `_ws8_symbol_table`'s merge does not repeat the dump-wide
    ``OSRELEASE=`` sweep; None on the corrupt-BTF entry point, upstream of
    every vmcoreinfo scan. *kallsyms_sink* is the sink `no_btf_fallback`
    fills: None means nobody has scanned (the leg scans lazily), an empty
    list means a scan found nothing (not repeated), a filled list is the
    table. *deadline* is passed on to that lazy full-dump scan.
    """
    if arch is None:
        # No architecture, so `--research` would have declined here too.
        # Recording eligibility would advertise a leg that cannot run.
        return False
    if not config.research_enabled:
        result.research_leg_untried = True
        return False
    isf_json = _ws8_structural_recovery(
        dump,
        arch,
        config,
        result,
        kallsyms_sink=kallsyms_sink,
        vmcoreinfo_candidates=vmcoreinfo_candidates,
        deadline=deadline,
    )
    if isf_json is not None:
        _accept_ws8_profile(dump, arch, result, isf_json)
        return True
    return False


def _accept_ws8_profile(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    isf_json: dict[str, Any],
) -> None:
    """Seal, validate and adopt WS8's emitted profile.

    Structural recovery borrows no donor: it is a reconstruction. Stamping
    precedes validation so the checked dict is byte-for-byte the emitted one,
    and the dangling check reads ``reconstructed`` and holds WS8 to
    authorship: every type here was inferred, so none is inherited.
    """
    _emit._seal_emitted_isf(dump, arch, result, isf_json, stamp_reconstructed_provenance)
    _emit._record_validation(result, isf_json)
    result.isf_json = isf_json
    result.success = True


def _ws8_symbol_table(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    kallsyms_sink: list[DeshiftReport] | None,
    *,
    vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
    deadline: Deadline | None = None,
) -> dict[str, int]:
    """The symbol table WS8 emits, post-processed the way any other one is.

    Applied: the KASLR de-shift and its anomaly report (by whoever produced
    the table), `_apply_symbol_aliases` around the gap-filling vmcoreinfo
    merge, and `_check_and_omit_layout_anomalies`. Not applied: the init_task,
    data-symbol and banner synthesis, which follow ``task_struct`` offsets
    from a real type table that WS8's anonymous chain types lack, so they
    could return a confidently wrong address; and
    `_merge_page_cache_system_map`, which only adds names for another
    full-dump scan. *deadline* reaches only `ws8.scan_kallsyms_for_ws8`.
    """
    kallsyms, already_reported = _ws8_kallsyms(
        dump, arch, config, result, kallsyms_sink, deadline=deadline
    )
    if kallsyms is None or not kallsyms.symbols:
        result.warnings.append(
            "WS8: no kallsyms symbols recovered, so the emitted profile "
            "carries no symbol table and Volatility will not load it."
        )
        return {}

    symbols = dict(kallsyms.symbols)
    _ws8_merge_and_publish(result, dump, arch, config, symbols, vmcoreinfo_candidates)
    return _post_merge._check_and_omit_layout_anomalies(
        result,
        dump,
        arch,
        symbols,
        classes=kallsyms.symbol_classes,
        already_reported=already_reported,
    )


def _ws8_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    kallsyms_sink: list[DeshiftReport] | None,
    *,
    deadline: Deadline | None,
) -> tuple[DeshiftReport | None, frozenset[str]]:
    """Obtain WS8's kallsyms table and the anomalies already warned about.

    Deferred to here, the last thing WS8 does, so the full-dump scan runs only
    once types were recovered. Only the sink arrives pre-reported
    (`profile_selector._scan_live_kallsyms` warns as it de-shifts); the scan
    run here leaves its anomalies for the layout check to report.
    """
    if kallsyms_sink is not None:
        kallsyms = kallsyms_sink[0] if kallsyms_sink else None
        if kallsyms is None:
            return None, frozenset()
        return kallsyms, frozenset(a.symbol for a in kallsyms.anomalies)
    return scan_kallsyms_for_ws8(dump, arch, config, result, deadline=deadline), frozenset()


def _ws8_merge_and_publish(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    vmcoreinfo_candidates: Sequence[ScanResult] | None,
) -> None:
    """Alias, merge the vmcoreinfo note, re-alias, and publish the slide.

    The merge's *candidates* is None on the corrupt-BTF entry point, which
    has swept nothing yet (see `_merge_vmcoreinfo`). The second aliasing pass
    exists because the note can supply ``init_top_pgt`` where kallsyms had
    none, and only aliasing supplies ``swapper_pg_dir`` (a ``#define``). The
    slide is published here, where all three ways of obtaining kallsyms
    converge and after the merge assigns `result.vmcoreinfo`; published
    earlier, its ``setdefault`` would lock in an assumed zero ahead of the
    note. On the no-BTF branch, which already published, it is a no-op.
    """
    aliased = _apply_symbol_aliases(symbols, arch)
    _vmcoreinfo_stage._merge_vmcoreinfo(
        result,
        dump,
        arch,
        config,
        symbols,
        aliases=aliased,
        candidates=vmcoreinfo_candidates,
    )
    aliased.update(_apply_symbol_aliases(symbols, arch))
    result.metadata[SYMBOL_ALIASES_KEY] = aliased
    _publish_kaslr_slide(result)


def _ws8_structural_recovery(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    *,
    kallsyms_sink: list[DeshiftReport] | None = None,
    vmcoreinfo_candidates: Sequence[ScanResult] | None = None,
    deadline: Deadline | None = None,
) -> dict[str, Any] | None:
    """Reconstruct types structurally when both BTF and profile fail.

    Runs the full structural pipeline (PointerOracle -> ChainClassifier
    -> FieldProber) combined with ProfileHMM in COMPLEMENT mode, then
    uses TypeLabeler and FieldMapper to name recovered types.

    Returns ISF JSON dict, or None on failure.

    *deadline* is only passed on, to `_ws8_symbol_table`: the research
    pipeline observes no clock of its own, so a deadline landing inside it
    is noticed at the next stage boundary.
    """
    pipeline_logger.info("WS8: attempting structural recovery (no BTF, no profile)")
    t0 = time.monotonic()

    fp_types, hmm_types = collect_ws8_types(run_ws8_research(dump, arch, config, result))
    rtt = ws8_type_table(result, fp_types, hmm_types, t0)
    if rtt is None:
        return None

    symbols = _ws8_symbol_table(
        dump,
        arch,
        config,
        result,
        kallsyms_sink,
        vmcoreinfo_candidates=vmcoreinfo_candidates,
        deadline=deadline,
    )
    isf_dict = _emit_ws8_profile(result, arch, rtt, symbols)
    record_ws8_success(result, rtt, symbols, t0)
    return isf_dict


def _emit_ws8_profile(
    result: PipelineResult,
    arch: ArchDefinition,
    rtt: BTFTypeTable,
    symbols: dict[str, int],
) -> dict[str, Any]:
    """Generate WS8's ISF from the labelled types and the symbol table."""
    generator = ISFGenerator(
        btf_table=rtt,
        arch=arch,
        symbols=symbols,
        banner_bytes=result.banner_bytes,
        kernel_release=result.kernel_version,
    )
    type_store = generator.generate()
    _publish_vol3_compat_tombstones(result, generator)
    return type_store.to_isf_dict()
