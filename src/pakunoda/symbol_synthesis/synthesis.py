"""The data-symbol synthesis, phase by phase (R251).

`pakunoda.data_symbols.synthesize_data_symbols` is the entry point and keeps
its signature and docstring; it sequences the phases defined here. This module
never imports the façade (the façade imports this one, and the reverse edge
would be a partial-init cycle): every step class, the namespace family's and
``iomem_resource``'s included, is imported from its own family module.

The gap-fill tuples (`NAMESPACE_STEPS`, `_READER_STEPS`, `_LATE_STEPS`) are
single-sourced: each both binds its phase's steps (`registry.bind_steps`) and
spells their names in `SYNTHESIS_ORDER` (`registry.step_names`), so adding a
gap-fill family means writing its step class and appending it to one tuple.

The anchor steps hand values on, so they are called explicitly and their
names (`_IMAGE_STEPS`, `_MODULE_HEAD_STEPS`) are declared beside those calls,
not derived from them; `test_every_step_of_the_synthesis_runs_in_synthesis_order`
pins that the calls run in the declared order. The image anchors
(``init_files``, the borrowed ``init_mm``, ``init_net``, the one-hop globals)
are imported into this module and called by that global name, so their patch
seam is `pakunoda.symbol_synthesis.synthesis`, not `pointer_chains`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.symbol_synthesis.context import (
    _LateInputs,
    _NamespaceInputs,
    _Phases,
    _SynthesisRun,
)
from pakunoda.symbol_synthesis.function_tables import FunctionTablesStep
from pakunoda.symbol_synthesis.hardware import HardwareTablesStep
from pakunoda.symbol_synthesis.init_mm import SwapperPgDirStep
from pakunoda.symbol_synthesis.iomem import IomemStep
from pakunoda.symbol_synthesis.log_buf import LogBufStep
from pakunoda.symbol_synthesis.mod_tree import ModTreeStep
from pakunoda.symbol_synthesis.modules import ModuleKsetStep, ModulesStep
from pakunoda.symbol_synthesis.mount_hash import MountHashStep
from pakunoda.symbol_synthesis.namespaces import NAMESPACE_STEPS
from pakunoda.symbol_synthesis.phases import _shared_reads, _walker_phase
from pakunoda.symbol_synthesis.pointer_chains import (
    BORROWED_INIT_MM_STEP,
    INIT_FILES_STEP,
    INIT_NET_STEP,
    ONE_HOP_GLOBALS_STEP,
    adopt_one_hop_globals,
    recover_borrowed_init_mm,
    recover_init_files,
    recover_init_net,
)
from pakunoda.symbol_synthesis.proc_net import ProcNetStep
from pakunoda.symbol_synthesis.readers import _PhysMemory
from pakunoda.symbol_synthesis.registry import bind_steps, run_steps, step_names
from pakunoda.symbol_synthesis.reporting import UNEXPLAINED_ABSENCE_WARNING
from pakunoda.symbol_synthesis.static_objects import StaticObjectsStep
from pakunoda.symbol_synthesis.superblocks import SockfsOpsStep, SuperBlocksStep
from pakunoda.symbol_synthesis.symbol_sets import MOD_TREE, SYNTHESIZABLE_SYMBOLS
from pakunoda.symbol_synthesis.sysctl_root import SysctlRootStep
from pakunoda.symbol_synthesis.table_end import TableEndStep
from pakunoda.symbol_synthesis.timekeeping import TimekeepingStep
from pakunoda.symbol_synthesis.translation import _image_translation

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame
    from pakunoda.symbol_synthesis.hardware import _HardwareAnchorSupply
    from pakunoda.symbol_synthesis.init_mm import _PgdAnchors
    from pakunoda.symbol_synthesis.phases import _Gaps, _TableEvidence
    from pakunoda.symbol_synthesis.pointer_chains import _ChainAnchors
    from pakunoda.symbol_synthesis.registry import GapFillStepClass
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.translation import _ImageTranslation


#: ``init_files`` through the one-hop globals, run explicitly by `_image_phase`
#: because each hands a value on.
_IMAGE_STEPS: tuple[str, ...] = (
    INIT_FILES_STEP,
    BORROWED_INIT_MM_STEP,
    SwapperPgDirStep.name,
    INIT_NET_STEP,
    ONE_HOP_GLOBALS_STEP,
)

#: The reader phase's gap-fill steps, before the ``modules`` head is known.
_READER_STEPS: tuple[GapFillStepClass[_Phases], ...] = (HardwareTablesStep, IomemStep)

#: The anchor steps between the reader steps and `_LATE_STEPS`, run explicitly
#: because ``modules`` hands ``mod_tree`` its head and ``mod_tree`` says
#: whether it was sought.
_MODULE_HEAD_STEPS: tuple[str, ...] = (ModulesStep.name, ModTreeStep.name)

#: ``module_kset`` through the ``sys_call_table`` end, after the module heads.
#:
#: From ``super_blocks`` on these are the CONFIG_KALLSYMS_ALL=n statics, all
#: read through the walking translator. Every one of them follows a pointer
#: into the slab (superblocks, /proc/net entries) or into memory
#: `alloc_large_system_hash` placed (memblock or vmalloc), and on a
#: CONFIG_RANDOMIZE_MEMORY or LA57 kernel the linear map's base is unproven
#: arithmetic that only a verified walk replaces. One reader, one publication
#: point, and one text reader shared by every code-anchored route, which is
#: disabled -- not faked -- without a symbol table. R242's optional static
#: objects and the ``sys_call_table`` end come last, so the end step sees
#: every address this synthesis published.
_LATE_STEPS: tuple[GapFillStepClass[_LateInputs], ...] = (
    ModuleKsetStep,
    FunctionTablesStep,
    SuperBlocksStep,
    SockfsOpsStep,
    ProcNetStep,
    LogBufStep,
    TimekeepingStep,
    SysctlRootStep,
    MountHashStep,
    StaticObjectsStep,
    TableEndStep,
)

#: The order `synthesize` runs its steps in, derived from the phases above.
SYNTHESIS_ORDER: tuple[str, ...] = (
    "<translation>",
    *_IMAGE_STEPS,
    "<walker>",
    *step_names(NAMESPACE_STEPS),
    "<readers>",
    *step_names(_READER_STEPS),
    *_MODULE_HEAD_STEPS,
    *step_names(_LATE_STEPS),
    "<backstop>",
)


@dataclass(frozen=True)
class SynthesisRequest:
    """What the caller asked of the synthesis beyond the dump, in narrow bundles.

    Each bundle reaches only the phases that read it: *facts* the
    translation, *evidence* the walker and the reader phase, *gaps* the
    gap-only steps, *hardware* and *seek_hardware_tables* the ``idt_table``
    step.
    """

    facts: TranslationFacts
    evidence: _TableEvidence
    gaps: _Gaps
    hardware: _HardwareAnchorSupply
    seek_hardware_tables: bool


def synthesize(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    btf_table: BTFTypeTable,
    frame: _KaslrFrame,
    out: _Publication,
    request: SynthesisRequest,
) -> dict[str, int]:
    """Run every step in `SYNTHESIS_ORDER`, publishing through *out*; the result."""
    run = _SynthesisRun(dump, arch, init_task, btf_table, frame, out, request)
    mod_tree_sought = _reader_phase(_anchor_phases(run))
    _backstop(out, mod_tree_sought)
    return out.synthesized


def _anchor_phases(run: _SynthesisRun) -> _Phases:
    """``<translation>`` through ``<readers>``: the anchors every later step reads.

    The arithmetic translator serves only the image phase; the namespace
    steps and everything after them read through the walking one.
    """
    evidence, frame = run.request.evidence, run.frame
    mem = _PhysMemory(run.dump, run.arch)
    image = _image_translation(
        run.dump, run.arch, run.init_task, frame, run.request.facts, run.out.reporter.warning_sink
    )
    pgd, anchors = _image_phase(run, mem, image)
    walking = _walker_phase(
        run.dump,
        run.arch,
        run.init_task,
        image.translator,
        pgd,
        run.request.facts.vmcoreinfo,
        frame,
        evidence,
    )
    namespace_inputs = _NamespaceInputs(
        btf_table=run.btf_table,
        init_task_phys=run.init_task.phys,
        anchors=anchors,
        mem=mem,
        translator=walking.translator,
        image_window=image.image_window,
        symbols=run.symbols,
        frame=frame,
    )
    run_steps(bind_steps(NAMESPACE_STEPS, namespace_inputs), run.out)
    reads = _shared_reads(
        run.dump,
        run.arch,
        run.init_task,
        run.btf_table,
        mem,
        walking,
        evidence,
        frame,
        image.release,
    )
    return _Phases(run, mem, image, anchors, walking, reads)


def _image_phase(
    run: _SynthesisRun,
    mem: _PhysMemory,
    image: _ImageTranslation,
) -> tuple[_PgdAnchors, _ChainAnchors]:
    """``init_files`` through the one-hop globals, through the arithmetic translator."""
    btf_table, init_task_phys, out = run.btf_table, run.init_task.phys, run.out
    recover_init_files(btf_table, init_task_phys, mem, out)
    borrowed_init_mm = recover_borrowed_init_mm(btf_table, init_task_phys, mem, out)
    pgd = SwapperPgDirStep(
        run.dump,
        run.arch,
        run.init_task,
        btf_table,
        mem,
        image,
        run.frame.shift,
        run.request.facts.vmcoreinfo,
        borrowed_init_mm,
    ).run(out)
    chain = recover_init_net(btf_table, init_task_phys, mem, image.translator.translate, out)
    anchors = adopt_one_hop_globals(btf_table, init_task_phys, mem, chain, image.image_window, out)
    return pgd, anchors


def _reader_phase(phases: _Phases) -> bool:
    """``idt_table`` through the ``sys_call_table`` end; whether ``mod_tree`` was sought."""
    out = phases.run.out
    run_steps(bind_steps(_READER_STEPS, phases), out)
    modules_head = ModulesStep.bind(phases).run(out)
    mod_tree_sought = ModTreeStep.bind(phases).run(out, modules_head)
    run_steps(bind_steps(_LATE_STEPS, _LateInputs(phases, modules_head)), out)
    return mod_tree_sought


def _backstop(out: _Publication, mod_tree_sought: bool) -> None:
    """Refusal totality, structurally rather than per-branch.

    Every recovery has the shape `if <precondition>: produce ... else:
    (nothing)`, and only the ones that got as far as reading memory ever
    learned to refuse. That left a symbol able to go missing in silence
    whenever BTF lacked a member or a pointer failed to translate -- and
    `refusal_sink` exists precisely so an abstention can be explained, so a
    hole in it is worse than no channel at all. Rather than hand-write an
    else-branch per precondition and rediscover the next omission the same
    way (7 dumps abstaining with no recorded cause), this sweeps up whatever
    is left. A specific reason always wins; this one only ever fills a gap,
    and a `refusal_sink` entry naming it is a defect report about this
    module. Roadmap R26. A ``mod_tree`` that was not sought is not swept.
    """
    not_sought = set() if mod_tree_sought else {MOD_TREE}
    for name in sorted(SYNTHESIZABLE_SYMBOLS - out.synthesized.keys() - not_sought):
        out.reporter.refuse_if_unexplained(name, UNEXPLAINED_ABSENCE_WARNING.format(name))
