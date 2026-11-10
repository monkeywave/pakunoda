"""The layout-recovery leg's run: place ``init_task``, solve, emit, accept.

The no-BTF leg that reconstructs a profile from layout claims anchored on
kallsyms' ``init_task``. Its gates, placement records and metadata live in
`pipeline_stages.layout_leg`; the accept tail it ends on is
`emit._accept_synthesized_profile`.
"""

from __future__ import annotations

import time
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.layout_claims import RecoveredLayout
from pakunoda.errors import PakunodaError
from pakunoda.generators.vmcoreinfo_types import build_layout_type_store
from pakunoda.pipeline_stages import emit as _emit
from pakunoda.pipeline_stages.kaslr import _image_delta_candidates
from pakunoda.pipeline_stages.keys import (
    LAYOUT_LEG_REGIME,
    LAYOUT_STAGE1_PLUGINS,
    LAYOUT_TYPES_KEY,
    LAYOUT_TYPES_PROBE_KEY,
    LAYOUT_TYPES_PROVENANCE,
)
from pakunoda.pipeline_stages.layout_leg import (
    _decline_layout_leg,
    _describe_refused_delta,
    _idle_comm_in_window,
    _InitTaskPlacement,
    _layout_leg_gate,
    _layout_va_bits,
    _log_layout_leg_accepted,
    _note_page_size,
    _record_layout_run,
    _runtime_frame_symbols,
    _synthesise_layout_banner,
    _task_struct_size_record,
    _unwalkable_reason,
)
from pakunoda.pipeline_stages.library_view import placed_init_task, record_library_view
from pakunoda.recovery.layout.leg import run_layout_legs
from pakunoda.recovery.layout.merge import BoundedSizeOracle
from pakunoda.recovery.layout.reads import image_reads_for

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.recovery.layout.leg import LayoutLegRun


def _try_layout_types(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    syms: dict[str, int],
    kaslr_shift: int,
) -> bool:
    """Recover the pslist/pstree layout from the image itself; True if used.

    For kallsyms without BTF, DWARF or a note publishing ``task_struct``; ordered
    before the donor because its facts are this build's own, read out of
    ``init_task`` and the task ring. Every outcome is recorded under
    `LAYOUT_TYPES_KEY`; a decline, a `PakunodaError` included, falls through.
    """
    t0 = time.monotonic()
    try:
        return _run_layout_leg(dump, arch, config, result, syms, kaslr_shift)
    except PakunodaError as exc:
        pipeline_logger.warning("Layout-recovery leg failed: %s", exc)
        return _decline_layout_leg(result, f"leg failed: {exc}")
    finally:
        result.timings["layout_types"] = time.monotonic() - t0


def _run_layout_leg(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    syms: dict[str, int],
    kaslr_shift: int,
) -> bool:
    """`_try_layout_types` without the timing and error envelope.

    Gate (`_layout_leg_gate`), place ``init_task`` physically, solve
    (`run_layout_legs`), then emit through `_emit_layout_profile`.
    """
    reason = _layout_leg_gate(result, config, arch, syms)
    if reason is not None or arch is None:
        return _decline_layout_leg(result, reason or "no architecture resolved")
    runtime = _runtime_frame_symbols(arch, syms, kaslr_shift)
    placed = _place_init_task_for_layout(result, dump, arch, syms, runtime, kaslr_shift)
    if placed.image is None or placed.report is None or placed.phys is None:
        return _decline_layout_leg(
            result, "init_task could not be placed physically: " + "; ".join(placed.tried)
        )
    synthesised = _synthesise_layout_banner(result, arch, syms, runtime, kaslr_shift, placed)
    run = run_layout_legs(
        image=placed.image,
        image_report=placed.report,
        arch=arch,
        symbols=runtime,
        init_task_phys=placed.phys,
        kernel_version=result.kernel_version,
        va_bits=_layout_va_bits(result, arch),
        page_size=_note_page_size(result),
    )
    record = _record_layout_run(result, arch, syms, kaslr_shift, run, synthesised, placement=placed)
    record_library_view(
        result,
        dump,
        arch,
        placed_init_task(arch, placed.phys, placed.image.va_pa_delta, kaslr_shift),
        syms,
        kaslr_shift,
        derived_root_va=run.walker_report.derived_pgd_va,
        derived_root_source=run.walker_report.derived_from,
    )
    return _emit_layout_profile(dump, arch, result, syms, kaslr_shift, run, record, placed.phys)


def _emit_layout_profile(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    syms: dict[str, int],
    kaslr_shift: int,
    run: LayoutLegRun,
    record: dict[str, Any],
    init_task_phys: int,
) -> bool:
    """Emit the merged claims as a profile through the shared tail; True if accepted."""
    oracle = BoundedSizeOracle(RecoveredLayout(run.claims, regime=LAYOUT_LEG_REGIME))
    store = build_layout_type_store(
        oracle,
        arch,
        symbols=syms,
        banner_bytes=result.banner_bytes,
        provenance=LAYOUT_TYPES_PROVENANCE,
    )
    if store is None:
        return _decline_layout_leg(result, _unwalkable_reason(oracle, run.walker_report))
    record["task_struct_size"] = _task_struct_size_record(oracle)
    refusal = _emit._accept_synthesized_profile(
        dump,
        arch,
        result,
        syms,
        kaslr_shift,
        store,
        probe_key=LAYOUT_TYPES_PROBE_KEY,
        provenance_key=LAYOUT_TYPES_KEY,
        provenance=record,
        init_task_phys=init_task_phys,
        required_plugins=LAYOUT_STAGE1_PLUGINS,
    )
    if refusal is not None:
        return _decline_layout_leg(result, refusal)
    _log_layout_leg_accepted(run, record)
    return True


def _place_init_task_for_layout(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    syms: Mapping[str, int],
    runtime: Mapping[str, int],
    kaslr_shift: int,
) -> _InitTaskPlacement:
    """``init_task``'s physical base from the deltas the run already holds.

    Each `_image_delta_candidates` delta (ksymtab, note, settled banner)
    places the table's ``init_task`` and is acceptable when `image_reads_for`'s
    self-tests pass and `_idle_comm_in_window` finds an idle comm. The first
    delta showing the running ``swapper/0`` wins, else the first showing bare
    ``swapper``, with every delta refused or passed over noted in ``tried``.
    The blind ``swapper/0`` finder is not consulted: without a ``comm`` offset
    `find_init_task_blind` returns a pid-proxy, not the base.
    """
    tried: list[str] = []
    fallback: _InitTaskPlacement | None = None
    for delta in _image_delta_candidates(result, arch, syms, kaslr_shift):
        placed, refusal = _placement_at(dump, arch, runtime, delta)
        if placed is None:
            tried.extend([refusal] if refusal else [])
            continue
        if placed.running:
            return replace(placed, tried=tuple(tried))
        outcome = "kept as fallback" if fallback is None else "an earlier fallback is kept"
        tried.append(
            f"delta {delta:#x} -> init_task phys {placed.phys:#x}: bare swapper comm, {outcome}"
        )
        fallback = fallback or placed
    if fallback is not None:
        return replace(fallback, tried=tuple(tried))
    return _InitTaskPlacement(None, None, None, tuple(tried) or ("no image delta held by the run",))


def _placement_at(
    dump: MemoryDump, arch: ArchDefinition, runtime: Mapping[str, int], delta: int
) -> tuple[_InitTaskPlacement | None, str | None]:
    """The placement *delta* yields with its idle comm, else None and why (None when skipped)."""
    phys = runtime["init_task"] - delta
    if phys < 0:
        return None, None
    image, report = image_reads_for(dump, arch, runtime, phys)
    idle_comm = _idle_comm_in_window(dump, phys) if image is not None else None
    if idle_comm is None:
        return None, _describe_refused_delta(delta, phys, report)
    return _InitTaskPlacement(image, report, phys, (), idle_comm), None
