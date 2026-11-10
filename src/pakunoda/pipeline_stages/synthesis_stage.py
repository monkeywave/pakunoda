"""The BTF leg's synthesis stage: init_task, the data symbols, linux_banner.

The steps `Pipeline._symbol_tiers` runs between the pre-synthesis and the
post-synthesis tiers: anchor ``init_task`` when kallsyms lacks it (or another
synthesizable symbol is missing), run `synthesize_data_symbols` from that
anchor, then place ``linux_banner``. Also the anchor the post-merge tiers
translate through when the synthesis computed none -- the table's own
``init_task`` validated in place, else the same ``swapper/0`` sweep -- memoised
with its `PostMergeContext` on the result. The demand records, the pre-merge
oracle and the absorption these steps read live in `pipeline_stages.synthesis`.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.core.deshift import inferred_va_bits
from pakunoda.init_task import (
    InitTaskResult,
    btf_member_offset,
    compute_banner_va,
    synthesize_init_task_va,
    validate_init_task_at,
)
from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.pipeline_stages import table_carves as _table_carves
from pakunoda.pipeline_stages.kaslr import _image_delta_candidates
from pakunoda.pipeline_stages.library_view import record_library_view
from pakunoda.pipeline_stages.post_merge import _reads_swapper_comm, _walker_root
from pakunoda.pipeline_stages.post_merge_tiers import TierInputs, forces_nothing
from pakunoda.pipeline_stages.symbol_table import _translation_facts
from pakunoda.pipeline_stages.synthesis import (
    SynthesisDemand,
    _forces_synthesis,
    _hardware_anchor_text_base,
    _record_forced_hardware_carve,
    _seeks_hardware_tables,
    absorb_data_symbols,
    absorb_init_task_anchor,
    publish_pre_merge_oracle,
    synthesis_demand,
    synthesis_symbol_view,
)
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.post_merge import PostMergeContext, post_merge_context

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.pipeline_stages.state import BtfTypes, Demand, KernelFrame


def _init_task_stage(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    types: BtfTypes,
    frame: KernelFrame,
    demand: Demand,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
) -> InitTaskResult | None:
    """Synthesize init_task VA if absent from kallsyms, or None when not attempted.

    Vol3 needs init_task to walk the process list, and CONFIG_KALLSYMS_ALL=n
    kernels lack it. It is also computed when any other synthesizable symbol
    is missing, because every recovery below is positioned by it, and always
    under verification or forced synthesis. When kallsyms supplied neither
    ``_stext`` nor ``_text``, `_sweep_for_init_task` bounds the candidate by
    the hardware anchor's text base; with no anchor either, only
    `arch.is_kernel_va()` bounds it.
    """
    if arch is None or not (
        not demand.init_task_known or demand.absent or _forces_synthesis(config)
    ):
        return None
    clock.begin("init_task_synthesis")
    t0 = time.monotonic()
    symbols, kaslr_shift = frame.table.symbols, frame.kaslr_shift
    init_task_result = _sweep_for_init_task(result, dump, arch, symbols, types.table, kaslr_shift)
    absorb_init_task_anchor(
        result, symbols, init_task_result, init_task_known=demand.init_task_known
    )
    result.timings["init_task_synthesis"] = time.monotonic() - t0
    return init_task_result


def _sweep_for_init_task(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None,
    kaslr_shift: int,
) -> InitTaskResult | None:
    """The whole-dump ``swapper/0`` sweep, bounded by the hardware anchor's text base."""
    return synthesize_init_task_va(
        dump,
        arch,
        kaslr_shift,
        symbols,
        btf_table=btf_table,
        text_base=_hardware_anchor_text_base(result, kaslr_shift),
    )


def _data_symbol_stage(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    types: BtfTypes,
    frame: KernelFrame,
    demand: Demand,
    init_task: InitTaskResult | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
) -> None:
    """Synthesize data symbols via pointer-following from init_task.

    Follows init_task.files -> init_files, init_task.active_mm -> init_mm ->
    pgd -> swapper_pg_dir and init_task.nsproxy -> net_ns -> init_net, and
    scans near init_task for ``modules``. Demand comes from `synthesis_demand`;
    aliased names stay needed (see `_symbols_needing_recovery`). With no
    synthesis to name a forced carve's table, the carve is recorded on its
    own (`_record_forced_hardware_carve`).
    """
    symbols, aliased = frame.table.symbols, frame.table.aliased
    if init_task is None or types.table is None:
        _record_forced_hardware_carve(result, symbols)
        return
    demanded = synthesis_demand(
        symbols,
        aliased,
        arch,
        kernel_version=demand.running_release,
        btf_table=types.witness,
    )
    if demanded.needed or _forces_synthesis(config):
        assert arch is not None  # guaranteed by init_task gate
        _synthesize_data_symbols(
            dump,
            arch,
            types.table,
            frame,
            demand,
            init_task,
            config,
            result,
            clock,
            demanded=demanded,
        )


def _synthesize_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    btf_table: BTFTypeTable,
    frame: KernelFrame,
    demand: Demand,
    init_task: InitTaskResult,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    *,
    demanded: SynthesisDemand,
) -> None:
    """Run the data-symbol synthesis and absorb what it found, refused and warned.

    The refusals are published by reference before the synthesis runs (see
    `publish_pre_merge_oracle`). The warning sink carries symbols the
    synthesis deliberately withheld, which the returned dict cannot express;
    the synthesis filters it to *demanded*'s ``needed``, so a symbol kallsyms
    already supplied is never reported as refused.
    """
    clock.begin("data_symbol_synthesis")
    t0 = time.monotonic()
    symbols = frame.table.symbols
    symbol_refusals = publish_pre_merge_oracle(result, symbols, demanded)
    synthesis_warnings: list[str] = []
    synthesis_symbols = synthesis_symbol_view(
        result,
        symbols,
        arch,
        config,
        symbol_table_present=demand.symbol_table_present,
    )
    seek_hardware_tables = _seeks_hardware_tables(result, arch, symbols, config)
    data_syms = _call_data_symbol_synthesis(
        dump,
        arch,
        init_task,
        frame.kaslr_shift,
        btf_table,
        config,
        result,
        warnings=synthesis_warnings,
        refusals=symbol_refusals,
        needed=demanded.needed,
        symbols=synthesis_symbols,
        seek_tables=seek_hardware_tables,
    )
    absorb_data_symbols(result, symbols, data_syms, symbol_refusals, synthesis_warnings)
    result.timings["data_symbol_synthesis"] = time.monotonic() - t0


def _call_data_symbol_synthesis(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    config: PakunodaConfig,
    result: PipelineResult,
    *,
    warnings: list[str],
    refusals: dict[str, str],
    needed: frozenset[str],
    symbols: Mapping[str, int] | None,
    seek_tables: bool,
) -> dict[str, int]:
    """The `synthesize_data_symbols` call itself, with what each input is for.

    *needed* is `SynthesisDemand.needed`. ``vmcoreinfo`` supplies the
    kernel's own `kimage_voffset`/`PHYS_OFFSET` and the module/vmalloc bounds
    the translator must decline. *symbols* is link frame (de-shifted by
    `apply_report`), or None when no tier supplied a table, which the
    synthesis reports as "not attempted" (`FINGERPRINTS_NO_SYMBOLS_WARNING`)
    rather than as a fingerprint miss; the caller tests
    ``symbol_table_present`` because the init_task synthesis may already
    have written a key into an empty table.

    ``inferred_va_bits`` is read from metadata and used only where
    vmcoreinfo published no width. ``hardware_anchor`` is the table carve
    itself (its address is `idt_table`, exact where the text base is
    rounded), None when `_maybe_carve_hardware_anchor` declined the sweep;
    ``carve_hardware_anchor`` is the deferred sweep the synthesis calls only
    when the `idt_descr` route is silent. ``ksymtab_values`` and
    ``ksymtab_table_va`` are runtime frame (the carve's pre-de-shift reading
    and its physical start plus the image delta); they only gate the
    page-table text extent and are None without a named carve.
    """
    ksymtab = result.ksymtab
    return synthesize_data_symbols(
        dump,
        arch,
        init_task,
        kaslr_shift,
        btf_table,
        warning_sink=warnings,
        refusal_sink=refusals,
        needed=needed,
        vmcoreinfo=result.vmcoreinfo,
        symbols=symbols,
        inferred_va_bits=inferred_va_bits(result.metadata),
        kernel_version=result.kernel_version or None,
        hardware_anchor=result.hardware_anchor,
        carve_hardware_anchor=_table_carves._on_demand_table_carver(
            dump,
            arch,
            result,
            seek_tables=seek_tables,
        ),
        seek_hardware_tables=seek_tables,
        metadata_sink=result.metadata,
        force_proc_net=config.forces("proc-net"),
        force_timekeeping=config.forces("synthesis"),
        ksymtab_values=None if ksymtab is None else tuple(ksymtab.symbols.values()),
        ksymtab_table_va=None if ksymtab is None else ksymtab.runtime_table_va,
    )


def _banner_va_stage(
    arch: ArchDefinition | None,
    frame: KernelFrame,
    init_task: InitTaskResult | None,
    result: PipelineResult,
) -> None:
    """Synthesize linux_banner VA if kallsyms missed it.

    Vol3's ARM64 automagic derives VA_BITS from its address, so a zero breaks
    translation. The VA is the banner's physical address plus init_task's
    image delta, taken only for a copy that lands in the kernel-image window,
    which the VA width and release size. Only a real VA is stored: a 0 would
    shadow the System.map tier (its gap-fill keys on name presence) and then
    be deleted by `_check_and_omit_layout_anomalies`.
    """
    symbols = frame.table.symbols
    if not result.banner_bytes or "linux_banner" in symbols:
        return
    banner_va = compute_banner_va(
        result.scan_results,
        result.banner_bytes,
        init_task,
        arch,
        frame.kaslr_shift,
        va_bits=inferred_va_bits(result.metadata),
        kernel_version=result.kernel_version or None,
    )
    if banner_va:
        symbols["linux_banner"] = banner_va
    else:
        pipeline_logger.debug(
            "Not storing linux_banner: no kernel-image copy of the "
            "banner was located, and a zero would shadow the "
            "later gap-filling tiers"
        )


def _known_init_task_anchor(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    btf_table: BTFTypeTable,
    kaslr_shift: int,
) -> InitTaskResult | None:
    """Anchor on the table's own ``init_task`` instead of sweeping the dump.

    When the merged table already names ``init_task``, the whole-dump
    ``swapper/0`` sweep in `synthesize_init_task_va` would only rediscover it.
    Each delta from `_image_delta_candidates` places the struct physically; the
    first whose ``comm`` reads ``swapper`` and passes `validate_init_task_at`
    wins. None (the caller falls back to the sweep) when nothing validates.
    """
    va = symbols.get("init_task")
    comm_offset = btf_member_offset(btf_table, "task_struct", "comm")
    if not va or comm_offset is None:
        return None
    runtime_va = arch.mask_pointer(arch.reshift_va(va, kaslr_shift))
    for delta in _image_delta_candidates(result, arch, symbols, kaslr_shift):
        comm_phys = runtime_va - delta + comm_offset
        if (
            _reads_swapper_comm(dump, comm_phys)
            and validate_init_task_at(dump, comm_phys, arch) is not None
        ):
            return InitTaskResult(va=va, phys=runtime_va - delta, va_to_pa_delta=delta)
    return None


def _post_merge_init_task_anchor(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable,
    kaslr_shift: int,
    init_task: InitTaskResult | None,
) -> InitTaskResult | None:
    """The anchor a post-merge tier translates through: known, table-placed, or swept.

    The synthesis' own anchor; else the table's ``init_task`` validated in
    place (`_known_init_task_anchor`); else the whole-dump ``swapper/0`` sweep.
    Shared by the /proc/net and timekeeping tiers; the fallback is computed
    once per run and memoised on *result* (`PipelineResult.post_merge_anchor`).
    """
    if init_task is not None:
        return init_task
    if not result.post_merge_anchor_settled:
        result.post_merge_anchor = _known_init_task_anchor(
            result, dump, arch, symbols, btf_table, kaslr_shift
        ) or _sweep_for_init_task(result, dump, arch, symbols, btf_table, kaslr_shift)
        result.post_merge_anchor_settled = True
    return result.post_merge_anchor


def _post_merge_tier_inputs(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None,
    kaslr_shift: int,
    init_task: InitTaskResult | None,
    *,
    forces: Callable[[str], bool] = forces_nothing,
) -> TierInputs:
    """The `TierInputs` a post-merge tier runs on, bound to this run's memoised anchors."""

    def anchor() -> InitTaskResult | None:
        if btf_table is None:
            return None
        return _post_merge_init_task_anchor(
            result, dump, arch, symbols, btf_table, kaslr_shift, init_task
        )

    def context() -> PostMergeContext | None:
        return _post_merge_context(result, dump, arch, symbols, btf_table, kaslr_shift, init_task)

    return TierInputs(result, dump, arch, symbols, btf_table, kaslr_shift, anchor, context, forces)


def _post_merge_context(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None,
    kaslr_shift: int,
    init_task: InitTaskResult | None,
) -> PostMergeContext | None:
    """The run's `PostMergeContext`, built on first use and memoised on *result*.

    None, and nothing memoised, when there is no real BTF to anchor through or
    no anchor (`_post_merge_init_task_anchor`, itself memoised) is found.
    """
    if result.post_merge_context is None:
        anchor = (
            None
            if not isinstance(btf_table, BTFTypeTable)
            else (
                _post_merge_init_task_anchor(
                    result, dump, arch, symbols, btf_table, kaslr_shift, init_task
                )
            )
        )
        if anchor is None:
            return None
        result.post_merge_context = post_merge_context(
            dump,
            arch,
            anchor,
            kaslr_shift,
            symbols,
            swapper_pg_dir=_walker_root(symbols),
            facts=_translation_facts(result),
        )
    return result.post_merge_context


def _record_btf_leg_library_view(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition | None,
    types: BtfTypes,
    frame: KernelFrame,
    init_task: InitTaskResult | None,
) -> None:
    """Publish `PipelineResult.init_task` / `.paging` for the BTF leg; the table is only read.

    The anchor is whichever this leg already holds -- the synthesis', else the
    post-merge tiers' -- and only failing both, the table's ``init_task``
    validated in place (`_known_init_task_anchor`, a few reads). Never the
    whole-dump ``swapper/0`` sweep: a library field is not worth that cost.
    """
    if arch is None:
        return
    symbols, kaslr_shift = frame.table.symbols, frame.kaslr_shift
    anchor = init_task or result.post_merge_anchor
    if anchor is None and types.witness is not None:
        anchor = _known_init_task_anchor(result, dump, arch, symbols, types.witness, kaslr_shift)
    record_library_view(result, dump, arch, anchor, symbols, kaslr_shift)
