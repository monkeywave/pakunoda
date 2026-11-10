"""The synthesis runs its steps in `synthesis.SYNTHESIS_ORDER` (R251).

`TestStepOrder` in `test_r242_wiring` pins the reader-phase behaviour; this
pins the whole order by spying on every step, the registry's own order, the
step adapters' call-by-name contract and the package's import hygiene.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from pakunoda.symbol_synthesis import iomem, namespaces, synthesis
from pakunoda.symbol_synthesis.frames import _KaslrFrame
from pakunoda.symbol_synthesis.iomem import IomemStep, _iomem_step
from pakunoda.symbol_synthesis.namespaces import PidUserNsStep, _namespace_steps
from pakunoda.symbol_synthesis.pointer_chains import NsproxyChain, _ChainAnchors
from pakunoda.symbol_synthesis.registry import run_steps
from pakunoda.symbol_synthesis.reporting import UNEXPLAINED_ABSENCE_WARNING, _RefusalReporter
from pakunoda.symbol_synthesis.sources import DerivationSource
from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS
from pakunoda.symbol_synthesis.synthesis import STEP_SPECS, SYNTHESIS_ORDER, Phase, StepSpec
from tests.unit import test_data_symbols_static_recoveries as base

if TYPE_CHECKING:
    from collections.abc import Callable


#: The global each bare image-anchor row of `STEP_SPECS` is called by, in
#: `synthesis` (its patch seam).
_FUNCTION_STEPS: dict[str, str] = {
    "init_files": "recover_init_files",
    "init_mm.active_mm": "recover_borrowed_init_mm",
    "init_net": "recover_init_net",
    "one_hop_globals": "adopt_one_hop_globals",
}

#: The phase markers that open a phase, and what the synthesis calls for them.
_PHASE_MARKERS: dict[Phase, tuple[str, Any, str]] = {
    Phase.NAMESPACE: ("<walker>", synthesis, "_walker_phase"),
    Phase.READER: ("<readers>", synthesis, "_shared_reads"),
}


def _spec_row(spec: StepSpec) -> tuple[str, Any, str]:
    """A spy row for one `STEP_SPECS` row: its name, its owner, the attribute called."""
    if isinstance(spec.step, str):
        return (spec.name, synthesis, _FUNCTION_STEPS[spec.name])
    return (spec.name, spec.step, "run")


def _ordered_steps() -> tuple[tuple[str, Any, str], ...]:
    """Every entry of `SYNTHESIS_ORDER` as a spy row, read from `STEP_SPECS`."""
    rows: list[tuple[str, Any, str]] = [("<translation>", synthesis, "_image_translation")]
    opened: set[Phase] = set()
    for spec in STEP_SPECS:
        if spec.phase in _PHASE_MARKERS and spec.phase not in opened:
            rows.append(_PHASE_MARKERS[spec.phase])
        opened.add(spec.phase)
        rows.append(_spec_row(spec))
    rows.append(("<backstop>", synthesis, "_backstop"))
    return tuple(rows)


#: Every entry of `SYNTHESIS_ORDER`, each with the name the synthesis calls
#: for it and the module (or step class) that name is looked up in.
_ORDERED_STEPS: tuple[tuple[str, Any, str], ...] = _ordered_steps()


def _anchors() -> _ChainAnchors:
    silent = DerivationSource("x")
    return _ChainAnchors(NsproxyChain(None, "n", None, "n"), silent, silent, silent)


def _spy(order: list[str], name: str, real: Callable[..., Any]) -> Callable[..., Any]:
    def called(*args: Any, **kwargs: Any) -> Any:
        order.append(name)
        return real(*args, **kwargs)

    return called


class TestSynthesisOrder:
    def test_the_order_is_unique_and_framed_by_its_phases(self) -> None:
        assert len(set(SYNTHESIS_ORDER)) == len(SYNTHESIS_ORDER)
        assert SYNTHESIS_ORDER[0] == "<translation>"
        assert SYNTHESIS_ORDER[-1] == "<backstop>"

    def test_the_namespace_steps_are_the_slice_between_walker_and_readers(self) -> None:
        start = SYNTHESIS_ORDER.index("<walker>") + 1
        stop = SYNTHESIS_ORDER.index("<readers>")
        steps = _namespace_steps(
            MagicMock(),
            0,
            _anchors(),
            MagicMock(),
            MagicMock(),
            None,
            None,
            _KaslrFrame(base._ARCH, 0),
        )
        assert tuple(step.name for step in steps) == SYNTHESIS_ORDER[start:stop]

    def test_every_step_of_the_synthesis_runs_in_synthesis_order(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        order: list[str] = []
        for name, owner, attr in _ORDERED_STEPS:
            monkeypatch.setattr(owner, attr, _spy(order, name, getattr(owner, attr)))
        base._run()
        assert order == list(SYNTHESIS_ORDER)

    @pytest.mark.parametrize(
        ("name", "step"), [(name, owner) for name, owner, attr in _ORDERED_STEPS if attr == "run"]
    )
    def test_each_step_class_carries_its_registry_name(self, name: str, step: Any) -> None:
        assert step.name == name


class TestRunSteps:
    def test_steps_run_in_the_order_given(self) -> None:
        seen: list[str] = []
        steps = [MagicMock(run=lambda out, n=n: seen.append(n)) for n in "abc"]
        run_steps(steps, MagicMock())
        assert seen == ["a", "b", "c"]


class TestNetNamespaceListStep:
    def test_run_calls_the_recovery_by_its_global_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recovery = MagicMock()
        monkeypatch.setattr(namespaces, "_recover_net_namespace_list_step", recovery)
        init_net, btf_table, translator, out = MagicMock(), MagicMock(), MagicMock(), MagicMock()
        namespaces.NetNamespaceListStep(init_net, btf_table, MagicMock(), translator).run(out)
        source, table, _read_ptr, walker, sink = recovery.call_args.args
        assert (source, table, walker, sink) == (init_net, btf_table, translator, out)
        assert namespaces.NetNamespaceListStep.name == "net_namespace_list"


class TestPidUserNsStep:
    def test_run_calls_the_recovery_by_its_global_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recovery = MagicMock()
        monkeypatch.setattr(namespaces, "_recover_pid_and_user_ns_step", recovery)
        mem, out = MagicMock(), MagicMock()
        PidUserNsStep(
            MagicMock(), 0x1000, MagicMock(), MagicMock(), mem, MagicMock(), None, None, MagicMock()
        ).run(out)
        reads = recovery.call_args.args[4]
        assert (reads.ptr, reads.u32) == (mem.ptr, mem.u32)
        assert recovery.call_args.kwargs["out"] is out
        assert PidUserNsStep.name == "pid_user_ns"


class TestIomemStep:
    def test_run_calls_the_recovery_by_its_global_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recovery = MagicMock(return_value=(None, "why"))
        monkeypatch.setattr(iomem, "_recover_iomem_resource", recovery)
        out = MagicMock()
        IomemStep(
            MagicMock(),
            MagicMock(),
            0x1000,
            0x10,
            MagicMock(),
            MagicMock(),
            None,
            None,
            MagicMock(),
        ).run(out)
        assert recovery.call_args.kwargs["image_delta"] == 0x10
        out.reporter.refuse.assert_called_once_with("iomem_resource", "why")

    def test_a_published_root_is_de_shifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(iomem, "_recover_iomem_resource", MagicMock(return_value=(0x2000, "")))
        out = MagicMock(synthesized={}, de_shift=lambda va: va - 0x100)
        IomemStep(
            MagicMock(), MagicMock(), 0, 0, MagicMock(), MagicMock(), None, None, MagicMock()
        ).run(out)
        assert out.synthesized == {"iomem_resource": 0x1F00}

    def test_the_pinned_builder_binds_the_frame_and_the_task(self) -> None:
        task, frame = MagicMock(phys=0x1000, va_to_pa_delta=0x10), MagicMock()
        step = _iomem_step(
            MagicMock(), MagicMock(), task, MagicMock(), MagicMock(), None, None, frame
        )
        assert isinstance(step, IomemStep)
        assert (step.init_task_phys, step.image_delta, step.reshift) == (
            0x1000,
            0x10,
            frame.reshift,
        )


class TestBackstop:
    def test_every_unpublished_demanded_name_is_offered_to_the_sweep(self) -> None:
        out = MagicMock(synthesized={"init_files": 0x1000})
        synthesis._backstop(out)
        swept = {call.args[0] for call in out.reporter.refuse_if_unexplained.call_args_list}
        assert swept == set(SYNTHESIZABLE_SYMBOLS) - {"init_files"}

    def test_an_excused_mod_tree_is_not_refused(self) -> None:
        sink: dict[str, str] = {}
        reporter = _RefusalReporter(refusal_sink=sink)
        reporter.excuse("mod_tree")
        synthesis._backstop(MagicMock(synthesized={}, reporter=reporter))
        assert "mod_tree" not in sink
        assert "init_files" in sink

    def test_an_unexcused_mod_tree_is_swept(self) -> None:
        sink: dict[str, str] = {}
        synthesis._backstop(MagicMock(synthesized={}, reporter=_RefusalReporter(refusal_sink=sink)))
        assert sink["mod_tree"] == UNEXPLAINED_ABSENCE_WARNING.format("mod_tree")


class TestImportHygiene:
    """No `symbol_synthesis` module imports the pipeline: the pipeline calls the synthesis."""

    def test_no_submodule_imports_the_pipeline(self) -> None:
        package = Path(synthesis.__file__).parent
        offenders = [
            path.name
            for path in sorted(package.glob("*.py"))
            if any(_imports_pipeline(node) for node in ast.walk(ast.parse(path.read_text())))
        ]
        assert offenders == []


def _is_pipeline_module(module: str) -> bool:
    return module in {"pakunoda.pipeline", "pakunoda.pipeline_stages"} or module.startswith(
        "pakunoda.pipeline_stages."
    )


def _imports_pipeline(node: ast.AST) -> bool:
    if isinstance(node, ast.ImportFrom):
        return _is_pipeline_module(node.module or "") or (
            node.module == "pakunoda"
            and any(a.name in {"pipeline", "pipeline_stages"} for a in node.names)
        )
    if isinstance(node, ast.Import):
        return any(_is_pipeline_module(alias.name) for alias in node.names)
    return False
