"""`PipelineResult.init_task` and `PipelineResult.paging`: the run's facts, for library callers.

Both are *reports*. They are filled from what a leg already computed -- the
``init_task`` anchor, the merged symbol table, the accepted note -- and nothing
in the run reads them back, so the emitted profile cannot depend on them. The
one piece of new work is the page-table root's self-test (a handful of
descriptor reads), done by the same `pakunoda.paging_root.page_table_root`
that `pakunoda.probes.find_page_table_root` uses, so the pipeline and a probe
report a root identically.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda._logging import pipeline_logger
from pakunoda.init_task import InitTaskResult
from pakunoda.paging_root import page_table_root
from pakunoda.pipeline_stages.layout_leg import _runtime_frame_symbols

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.pipeline_stages.result import PipelineResult

#: `PagingResult.source` label for the run's merged (kallsyms + note + synthesis) table.
RUN_TABLE_LABEL = "symbols"
#: `PagingResult.source` label for a root a leg derived without naming it, when
#: the leg does not say where it came from (the layout leg does: ``init_mm+0x80``
#: or the ``init_mm.pgd``-shaped data word, its walker report's ``derived_from``).
DERIVED_ROOT_LABEL = "derived root"


def record_library_view(
    result: PipelineResult,
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult | None,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    *,
    derived_root_va: int | None = None,
    derived_root_source: str | None = None,
) -> None:
    """Publish *init_task* and the root it proves on *result*; first caller wins.

    *symbols* is the run's link-frame table and *kaslr_shift* the slide that
    moves it to the runtime frame the page tables are written in.
    *derived_root_va* is a runtime root VA a leg derived without naming it,
    and *derived_root_source* where it came from (the `PagingResult.source`
    prefix; `DERIVED_ROOT_LABEL` when not given).
    """
    if result.init_task is not None or init_task is None:
        return
    result.init_task = init_task
    labelled = [(RUN_TABLE_LABEL, _runtime_frame_symbols(arch, symbols, kaslr_shift))]
    if derived_root_va is not None:
        label = derived_root_source or DERIVED_ROOT_LABEL
        labelled.append((label, {"swapper_pg_dir": derived_root_va}))
    note = result.vmcoreinfo
    try:
        result.paging = page_table_root(
            dump,
            arch,
            init_task,
            labelled,
            numbers={} if note is None else note.numbers,
            page_size=None if note is None else note.page_size,
        )
    except Exception as exc:  # noqa: BLE001 -- a report must never end the run that it reports on
        pipeline_logger.warning("Page-table root not reported: %s", exc)


def placed_init_task(
    arch: ArchDefinition,
    phys: int,
    va_to_pa_delta: int,
    kaslr_shift: int,
) -> InitTaskResult:
    """An `InitTaskResult` for a struct placed at *phys* under an image delta.

    For legs that place ``init_task`` physically without building the record;
    ``va`` is moved into the link frame by *kaslr_shift* like the synthesis'.
    """
    runtime_va = arch.mask_pointer(phys + va_to_pa_delta)
    return InitTaskResult(
        va=arch.deshift_va(runtime_va, kaslr_shift),
        phys=phys,
        va_to_pa_delta=va_to_pa_delta,
    )
