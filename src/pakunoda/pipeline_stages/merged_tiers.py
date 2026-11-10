"""The BTF leg's symbol tiers on the merged table: System.map, residue, text bounds.

The page-cache ``System.map`` and its build-verified residue, then the `_text`
and `_etext` gap-fills, which read memory through the post-merge anchor
(`TierInputs.context`). The spec-driven object tiers are
`post_merge_tiers`; their records and gates are `post_merge`.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from pakunoda.errors import PakunodaError
from pakunoda.pipeline_stages.keys import (
    ETEXT_KEY,
    ETEXT_NO_ANCHOR,
    TEXT_FROM_STEXT_DECLINED,
    TEXT_FROM_STEXT_KEY,
    TEXT_FROM_STEXT_PROVENANCE,
)
from pakunoda.pipeline_stages.post_merge import (
    _absorb_page_cache_map,
    _merge_text_bound,
    _page_cache_map_wanted,
    _record_residue,
    _residue_inputs,
    _residue_missing,
)
from pakunoda.pipeline_stages.symbol_table import _reject_tier, _warn_and_log
from pakunoda.recovery.etext import ETEXT_PROVENANCE
from pakunoda.recovery.system_map import recover_page_cache_system_map
from pakunoda.recovery.system_map_residue import adopt_system_map_residue
from pakunoda.symbol_synthesis.text_bounds import recover_etext_symbol, recover_text_symbol

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.pipeline_stages.post_merge_tiers import TierInputs
    from pakunoda.pipeline_stages.result import PipelineResult


def _merge_page_cache_system_map(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
) -> None:
    """Find, validate and merge a stale ``/boot/System.map`` from the page cache.

    Mutates *symbols* in place, filling gaps only, so whatever kallsyms,
    vmcoreinfo and the earlier tiers answered is left untouched.

    Gated on *symbols* as they stand now, after `_merge_vmcoreinfo`: the map
    has no bounded location, so finding it costs a full-dump scan, which runs
    only while a required symbol is unsatisfied or under
    ``--force-recovery page-cache-map``.
    """
    if not _page_cache_map_wanted(result, arch, config, symbols):
        return
    t0 = time.monotonic()
    try:
        facts, reason = recover_page_cache_system_map(dump, arch, config, symbols)
    except PakunodaError as exc:
        _warn_and_log(result, f"System.map recovery failed: {exc}", level=logging.WARNING)
        return
    finally:
        result.timings["system_map"] = time.monotonic() - t0
    if facts is None:
        _reject_tier(result, "page-cache-map", f"System.map rejected: {reason}")
        return
    _absorb_page_cache_map(result, symbols, facts)


def _merge_text_symbol(inputs: TierInputs) -> None:
    """Gap-fill `_text` from `_stext` through `ArchDefinition.text_from_stext`.

    Reads build the run's `PostMergeContext` lazily: x86_64 answers
    without reading, so it never pays for an init_task anchor. Records
    `TEXT_FROM_STEXT_KEY`.
    """

    result, arch, symbols, kaslr_shift = (
        inputs.result,
        inputs.arch,
        inputs.symbols,
        inputs.kaslr_shift,
    )

    def read_va(va: int, length: int) -> bytes | None:
        context = inputs.context()
        return None if context is None else context.reader.raw(va, length)

    def recover() -> tuple[int | None, str]:
        try:
            text = recover_text_symbol(arch, symbols, kaslr_shift, read_va)
        except PakunodaError as exc:
            result.warnings.append(f"_text recovery failed: {exc}")
            text = None
        return text, TEXT_FROM_STEXT_DECLINED

    _merge_text_bound(
        result, symbols, "_text", TEXT_FROM_STEXT_PROVENANCE, TEXT_FROM_STEXT_KEY, recover
    )


def _merge_etext_symbol(inputs: TierInputs) -> None:
    """Gap-fill `_etext` from core_kernel_text's bounds (`recover_etext_symbol`).

    Records `ETEXT_KEY`.
    """

    def recover() -> tuple[int | None, str]:
        try:
            context = inputs.context()
            if context is None:
                return None, ETEXT_NO_ANCHOR
            return recover_etext_symbol(context, inputs.symbols)
        except PakunodaError as exc:
            return None, f"_etext recovery failed: {exc}"

    _merge_text_bound(inputs.result, inputs.symbols, "_etext", ETEXT_PROVENANCE, ETEXT_KEY, recover)


def _merge_system_map_residue(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    symbols: dict[str, int],
    kallsyms_results: Sequence[ScanResult],
    kaslr_shift: int,
) -> None:
    """Gap-fill *symbols* from build-verified ``System.map`` residue pages.

    Demand-gated: the sweep runs only while a required symbol is still
    unsatisfied, under ``--force-recovery residue``, or when
    ``verify_data_symbol_recovery`` asks every recovery to run so it can be
    compared with kallsyms. The page-cache map's adoptions are kept out of the
    oracle: they read the same kind of residue and must not vouch for it.
    Records `SYSTEM_MAP_RESIDUE_KEY` only when it ran.
    """
    missing = _residue_missing(result, arch, symbols)
    if not missing and not config.lifts_demand_gate("residue"):
        return
    types, window_tier, offered = _residue_inputs(result, config, kallsyms_results)
    t0 = time.monotonic()
    try:
        record = adopt_system_map_residue(
            dump,
            arch,
            symbols,
            symbol_types=types,
            kaslr_shift=kaslr_shift,
            exclude=window_tier,
            offered_sink=offered,
        )
    except PakunodaError as exc:
        result.warnings.append(f"System.map residue recovery failed: {exc}")
        return
    finally:
        result.timings["system_map_residue"] = time.monotonic() - t0
    _record_residue(result, config, symbols, record, missing, offered)
