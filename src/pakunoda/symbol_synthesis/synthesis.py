"""The data-symbol synthesis, phase by phase.

`entry.synthesize_data_symbols` is the entry point and calls `synthesize`
here. Every step class is imported from its own family module.

`STEP_SPECS` is the one table of steps: each row names a step (its class,
or the registry name of a bare image-anchor function), the phase it runs in
and the `families.FAMILIES` keys it publishes. `SYNTHESIS_ORDER` and the
per-phase tuples are derived from it, so adding a gap-fill step means writing
its step class and adding one row.

The gap-fill phases (namespace, reader, late) bind and run their rows'
classes generically (`registry.bind_steps`). The anchor rows (image,
module-head) hand values on, so they are called explicitly below and their
rows only name them; `test_every_step_of_the_synthesis_runs_in_synthesis_order`
pins that the calls run in the declared order. The image anchors
(``init_files``, the borrowed ``init_mm``, ``init_net``, the one-hop globals)
are imported into this module and called by that global name, so their patch
seam is `pakunoda.symbol_synthesis.synthesis`, not `pointer_chains`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.symbol_synthesis.context import (
    _ImageInputs,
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
from pakunoda.symbol_synthesis.namespaces import NetNamespaceListStep, PidUserNsStep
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
from pakunoda.symbol_synthesis.registry import bind_steps, run_steps
from pakunoda.symbol_synthesis.reporting import UNEXPLAINED_ABSENCE_WARNING
from pakunoda.symbol_synthesis.static_objects import (
    STATIC_OBJECT_ROUTE_FAMILIES,
    StaticObjectsStep,
)
from pakunoda.symbol_synthesis.superblocks import SockfsOpsStep, SuperBlocksStep
from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS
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
    from pakunoda.symbol_synthesis.registry import GapFillStepClass, StepClass
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.translation import _ImageTranslation


class Phase(Enum):
    """Where in `synthesize` a step runs, which fixes what it can bind from."""

    #: ``init_files`` through the one-hop globals, through the arithmetic
    #: translator; run explicitly by `_image_phase` because each hands a value on.
    IMAGE = "image"
    #: After the walker, binding `context._NamespaceInputs`.
    NAMESPACE = "namespace"
    #: After the shared reads, before the ``modules`` head is known (`context._Phases`).
    READER = "reader"
    #: ``modules`` hands the late steps its head, so `_reader_phase` runs it explicitly.
    MODULE_HEAD = "module_head"
    #: After the ``modules`` head, binding `context._LateInputs`; ``mod_tree`` first.
    LATE = "late"


@dataclass(frozen=True)
class StepSpec:
    """One step of the synthesis: what runs, in which phase, publishing which families.

    *step* is the step class, or for a bare image-anchor function its registry
    name (the function is called by its global name in this module, never held
    here). *families* are the `families.FAMILIES` keys the step publishes.
    """

    step: StepClass[Any, Any] | str
    phase: Phase
    families: tuple[str, ...]

    @property
    def name(self) -> str:
        """The step's entry in `SYNTHESIS_ORDER`."""
        return self.step if isinstance(self.step, str) else self.step.name


#: Every step, in run order within each phase.
#:
#: From ``super_blocks`` on, the late steps are the CONFIG_KALLSYMS_ALL=n
#: statics, all read through the walking translator. Every one of them follows
#: a pointer into the slab (superblocks, /proc/net entries) or into memory
#: `alloc_large_system_hash` placed (memblock or vmalloc), and on a
#: CONFIG_RANDOMIZE_MEMORY or LA57 kernel the linear map's base is unproven
#: arithmetic that only a verified walk replaces. One text reader is shared by
#: every code-anchored route, and is disabled -- not faked -- without a symbol
#: table. The optional static objects and the ``sys_call_table`` end come last,
#: so the end step sees every address this synthesis published: `TableEndStep`
#: is the fixed tail of the table (pinned by `test_symbol_families`).
STEP_SPECS: tuple[StepSpec, ...] = (
    StepSpec(INIT_FILES_STEP, Phase.IMAGE, ("init_files",)),
    StepSpec(BORROWED_INIT_MM_STEP, Phase.IMAGE, ("init_mm",)),
    StepSpec(SwapperPgDirStep, Phase.IMAGE, ("swapper_pg_dir", "init_mm")),
    StepSpec(INIT_NET_STEP, Phase.IMAGE, ("init_net",)),
    StepSpec(ONE_HOP_GLOBALS_STEP, Phase.IMAGE, ("one_hop_globals",)),
    StepSpec(NetNamespaceListStep, Phase.NAMESPACE, ("net_namespace_list",)),
    StepSpec(PidUserNsStep, Phase.NAMESPACE, ("pid_user_ns",)),
    StepSpec(HardwareTablesStep, Phase.READER, ("hardware_tables",)),
    StepSpec(IomemStep, Phase.READER, ("iomem_resource",)),
    StepSpec(ModulesStep, Phase.MODULE_HEAD, ("modules",)),
    StepSpec(ModTreeStep, Phase.LATE, ("mod_tree",)),
    StepSpec(ModuleKsetStep, Phase.LATE, ("module_kset",)),
    StepSpec(FunctionTablesStep, Phase.LATE, ("sockfs_ops", "sys_call_table")),
    StepSpec(SuperBlocksStep, Phase.LATE, ("super_blocks",)),
    StepSpec(SockfsOpsStep, Phase.LATE, ("sockfs_ops",)),
    StepSpec(ProcNetStep, Phase.LATE, ("seq_afinfo", "seq_ops")),
    StepSpec(LogBufStep, Phase.LATE, ("log_buf",)),
    StepSpec(TimekeepingStep, Phase.LATE, ("timekeeping",)),
    StepSpec(SysctlRootStep, Phase.LATE, ("sysctl_table_root",)),
    StepSpec(MountHashStep, Phase.LATE, ("mount_hash",)),
    StepSpec(StaticObjectsStep, Phase.LATE, STATIC_OBJECT_ROUTE_FAMILIES),
    StepSpec(TableEndStep, Phase.LATE, ("vdso_mapping",)),
)


def _step_names(phase: Phase) -> tuple[str, ...]:
    """The registry names of *phase*'s rows, in table order."""
    return tuple(spec.name for spec in STEP_SPECS if spec.phase is phase)


def _gap_fill_classes(phase: Phase) -> tuple[GapFillStepClass[Any], ...]:
    """*phase*'s step classes, in table order; a gap-fill phase holds no bare names."""
    return tuple(
        spec.step for spec in STEP_SPECS if spec.phase is phase and not isinstance(spec.step, str)
    )


_IMAGE_STEPS: tuple[str, ...] = _step_names(Phase.IMAGE)

_NAMESPACE_STEPS: tuple[GapFillStepClass[_NamespaceInputs], ...] = _gap_fill_classes(
    Phase.NAMESPACE
)

#: The reader phase's gap-fill steps, before the ``modules`` head is known.
_READER_STEPS: tuple[GapFillStepClass[_Phases], ...] = _gap_fill_classes(Phase.READER)

_MODULE_HEAD_STEPS: tuple[str, ...] = _step_names(Phase.MODULE_HEAD)

#: ``mod_tree`` through the ``sys_call_table`` end, after the ``modules`` head.
_LATE_STEPS: tuple[GapFillStepClass[_LateInputs], ...] = _gap_fill_classes(Phase.LATE)

#: The order `synthesize` runs its steps in, derived from `STEP_SPECS`.
SYNTHESIS_ORDER: tuple[str, ...] = (
    "<translation>",
    *_IMAGE_STEPS,
    "<walker>",
    *_step_names(Phase.NAMESPACE),
    "<readers>",
    *_step_names(Phase.READER),
    *_MODULE_HEAD_STEPS,
    *_step_names(Phase.LATE),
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
    _reader_phase(_anchor_phases(run))
    _backstop(out)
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
    run_steps(bind_steps(_NAMESPACE_STEPS, namespace_inputs), run.out)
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
    pgd = SwapperPgDirStep.bind(_ImageInputs(run, mem, image, borrowed_init_mm)).run(out)
    chain = recover_init_net(btf_table, init_task_phys, mem, image.translator.translate, out)
    anchors = adopt_one_hop_globals(btf_table, init_task_phys, mem, chain, image.image_window, out)
    return pgd, anchors


def _reader_phase(phases: _Phases) -> None:
    """``idt_table`` through the ``sys_call_table`` end."""
    out = phases.run.out
    run_steps(bind_steps(_READER_STEPS, phases), out)
    late = _LateInputs(phases, ModulesStep.bind(phases).run(out))
    run_steps(bind_steps(_LATE_STEPS, late), out)


def _backstop(out: _Publication) -> None:
    """Refuse every demanded symbol still neither published nor explained.

    A recovery whose precondition fails may return without refusing, so this
    sweep guarantees every absence is explained; a specific reason always wins.
    A step that deliberately did not seek a name excuses it
    (`_RefusalReporter.excuse`), so it is not swept.
    """
    for name in sorted(SYNTHESIZABLE_SYMBOLS - out.synthesized.keys()):
        out.reporter.refuse_if_unexplained(name, UNEXPLAINED_ABSENCE_WARNING.format(name))
