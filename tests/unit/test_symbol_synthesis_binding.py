"""The step classes bind themselves, and their tuples spell `SYNTHESIS_ORDER` (R251).

`test_data_symbols_registry` proves the synthesis *runs* in `SYNTHESIS_ORDER`;
this pins the derived order to the literal it replaced and checks that each
``bind`` builds its step with the same arguments the hand-written builders
passed.
"""

from __future__ import annotations

from dataclasses import fields
from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.symbol_synthesis import synthesis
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
from pakunoda.symbol_synthesis.namespaces import (
    NAMESPACE_STEPS,
    NetNamespaceListStep,
    PidUserNsStep,
    _namespace_steps,
)
from pakunoda.symbol_synthesis.proc_net import ProcNetStep
from pakunoda.symbol_synthesis.registry import bind_steps
from pakunoda.symbol_synthesis.static_objects import StaticObjectsStep
from pakunoda.symbol_synthesis.superblocks import SockfsOpsStep, SuperBlocksStep
from pakunoda.symbol_synthesis.sysctl_root import SysctlRootStep
from pakunoda.symbol_synthesis.table_end import TableEndStep, _TableEndInputs
from pakunoda.symbol_synthesis.timekeeping import TimekeepingStep

#: The hand-written `SYNTHESIS_ORDER` literal the derived tuple replaced.
_PINNED_ORDER: tuple[str, ...] = (
    "<translation>",
    "init_files",
    "init_mm.active_mm",
    "swapper_pg_dir",
    "init_net",
    "one_hop_globals",
    "<walker>",
    "net_namespace_list",
    "pid_user_ns",
    "<readers>",
    "idt_table",
    "iomem_resource",
    "modules",
    "mod_tree",
    "module_kset",
    "function_tables",
    "super_blocks",
    "sockfs_ops",
    "proc_net",
    "log_buf",
    "timekeeping",
    "sysctl_table_root",
    "mount_hash",
    "static_objects",
    "sys_call_table_end",
    "<backstop>",
)


def _values(step: Any) -> tuple[Any, ...]:
    return tuple(getattr(step, field.name) for field in fields(step))


def _run() -> _SynthesisRun:
    return _SynthesisRun(
        MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock()
    )


def _phases() -> _Phases:
    return _Phases(_run(), MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock())


def _late() -> _LateInputs:
    return _LateInputs(_phases(), 0xFFFF_FFFF_C000_0000)


class TestDerivedOrder:
    def test_the_derived_order_equals_the_pinned_literal(self) -> None:
        assert synthesis.SYNTHESIS_ORDER == _PINNED_ORDER

    def test_the_reader_and_late_tuples_are_their_slices(self) -> None:
        order = synthesis.SYNTHESIS_ORDER
        readers = order.index("<readers>") + 1
        assert tuple(cls.name for cls in synthesis._READER_STEPS) == order[readers : readers + 2]
        late = order.index("modules") + 1
        assert tuple(cls.name for cls in synthesis._LATE_STEPS) == order[late:-1]


class TestRegistryHelpers:
    def test_bind_steps_binds_all_before_returning_in_order(self) -> None:
        ctx, classes = object(), [MagicMock(), MagicMock()]
        steps = bind_steps(classes, ctx)
        assert steps == tuple(cls.bind.return_value for cls in classes)
        for cls in classes:
            cls.bind.assert_called_once_with(ctx)
            cls.bind.return_value.run.assert_not_called()


class TestNamespaceBinds:
    def _inputs(self) -> _NamespaceInputs:
        return _NamespaceInputs(
            MagicMock(),
            0x1000,
            MagicMock(),
            MagicMock(),
            MagicMock(),
            (1, 2),
            {"a": 1},
            MagicMock(),
        )

    def test_net_namespace_list(self) -> None:
        ctx = self._inputs()
        step = NetNamespaceListStep.bind(ctx)
        assert _values(step) == (ctx.anchors.init_net, ctx.btf_table, ctx.mem, ctx.translator)

    def test_pid_user_ns(self) -> None:
        ctx = self._inputs()
        assert _values(PidUserNsStep.bind(ctx)) == (
            ctx.btf_table,
            ctx.init_task_phys,
            ctx.anchors.nsproxy,
            ctx.anchors.init_cred,
            ctx.mem,
            ctx.translator,
            ctx.image_window,
            ctx.symbols,
            ctx.frame.reshift,
        )

    def test_the_pinned_builder_binds_the_family_in_order(self) -> None:
        ctx = self._inputs()
        steps = _namespace_steps(*_values(ctx))
        assert tuple(type(step) for step in steps) == NAMESPACE_STEPS
        assert [_values(step) for step in steps] == [
            _values(cls.bind(ctx)) for cls in (NetNamespaceListStep, PidUserNsStep)
        ]


class TestReaderPhaseBinds:
    def test_hardware_tables(self) -> None:
        ctx = _phases()
        run, reads = ctx.run, ctx.reads
        assert _values(HardwareTablesStep.bind(ctx)) == (
            run.dump,
            run.arch,
            ctx.walking.translator,
            run.init_task.va_to_pa_delta,
            ctx.image.image_window,
            reads.data_window,
            reads.reader,
            run.symbols,
            run.frame.reshift,
            run.request.hardware,
            run.request.seek_hardware_tables,
        )

    def test_iomem(self) -> None:
        ctx = _phases()
        run = ctx.run
        step = IomemStep.bind(ctx)
        assert isinstance(step, IomemStep)
        assert _values(step) == (
            run.dump,
            run.arch,
            run.init_task.phys,
            run.init_task.va_to_pa_delta,
            run.btf_table,
            ctx.walking.translator,
            ctx.image.image_window,
            run.symbols,
            run.frame.reshift,
        )

    def test_modules(self) -> None:
        ctx = _phases()
        run = ctx.run
        assert _values(ModulesStep.bind(ctx)) == (
            run.dump,
            run.arch,
            run.init_task,
            run.btf_table,
            ctx.walking.translator,
            ctx.reads,
            ctx.anchors.init_net,
            run.symbols,
            run.frame.reshift,
            ctx.walking.text_extent,
        )

    def test_mod_tree(self) -> None:
        ctx = _late()
        phases, run = ctx.phases, ctx.run
        assert _values(ModTreeStep.bind(ctx)) == (
            phases.reads.static,
            run.arch,
            phases.walking.translator,
            phases.image.release,
            run.request.facts.vmcoreinfo,
            run.symbols,
            run.frame.reshift,
            run.request.gaps.static.return_value,
            ctx.modules_head,
        )

    def test_swapper_pg_dir(self) -> None:
        run = _run()
        ctx = _ImageInputs(run, MagicMock(), MagicMock(), 0xFFFF_8000_0000_2000)
        assert _values(SwapperPgDirStep.bind(ctx)) == (
            run.dump,
            run.arch,
            run.init_task,
            run.btf_table,
            ctx.mem,
            ctx.image,
            run.frame.shift,
            run.request.facts.vmcoreinfo,
            ctx.borrowed_mm_va,
        )


def _late_expectations(ctx: _LateInputs) -> list[tuple[Any, tuple[Any, ...]]]:
    phases, run = ctx.phases, ctx.phases.run
    reads, walking, gaps = phases.reads, phases.walking, run.request.gaps
    return [
        (
            ModTreeStep,
            (
                reads.static,
                run.arch,
                walking.translator,
                phases.image.release,
                run.request.facts.vmcoreinfo,
                run.symbols,
                run.frame.reshift,
                gaps.static.return_value,
                ctx.modules_head,
            ),
        ),
        (
            ModuleKsetStep,
            (
                run.dump,
                run.arch,
                run.init_task,
                run.btf_table,
                phases.mem,
                walking.translator,
                run.symbols,
            ),
        ),
        (
            FunctionTablesStep,
            (
                run.dump,
                run.arch,
                run.symbols,
                run.frame.shift,
                run.btf_table,
                walking.translator,
                reads.name_free,
            ),
        ),
        (SuperBlocksStep, (phases.anchors.init_fs, run.btf_table, reads)),
        (SockfsOpsStep, (run.symbols, reads, run.frame.reshift)),
        (
            ProcNetStep,
            (
                phases.anchors.init_net,
                run.btf_table,
                reads,
                run.symbols,
                run.frame,
                run.request.evidence.ksymtab_values,
                gaps.proc_net.return_value,
                ctx.modules_head,
            ),
        ),
        (LogBufStep, (reads,)),
        (
            TimekeepingStep,
            (run.btf_table, reads, walking.translator, gaps.timekeeping.return_value),
        ),
        (SysctlRootStep, (run.btf_table, reads)),
        (
            MountHashStep,
            (
                run.btf_table,
                reads,
                walking.translator,
                walking.text_extent,
                run.frame.reshift,
                phases.anchors.nsproxy.nsproxy_va,
                phases.image.page_size,
            ),
        ),
        (StaticObjectsStep, (reads.static, gaps.static.return_value)),
        (
            TableEndStep,
            (
                reads.static,
                _TableEndInputs(reads.name_free, walking.text_extent, run.frame),
                run.symbols,
            ),
        ),
    ]


class TestLateBinds:
    @pytest.mark.parametrize("index", range(len(_late_expectations(_late()))))
    def test_each_late_step_binds_its_inputs(self, index: int) -> None:
        ctx = _late()
        cls, expected = _late_expectations(ctx)[index]
        step = cls.bind(ctx)
        assert isinstance(step, cls)
        assert _values(step) == expected

    def test_the_late_tuple_is_every_late_step_in_order(self) -> None:
        assert tuple(cls for cls, _ in _late_expectations(_late())) == synthesis._LATE_STEPS


class TestSynthesisRun:
    def test_symbols_are_the_evidence_table(self) -> None:
        run = _run()
        assert run.symbols is run.request.evidence.symbols


class TestLateInputs:
    def test_run_is_the_phases_run(self) -> None:
        ctx = _late()
        assert ctx.run is ctx.phases.run
