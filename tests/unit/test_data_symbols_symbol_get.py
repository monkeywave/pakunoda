"""The ``__symbol_get`` chain's plumbing in `data_symbols`: gate, merge, note, publish.

`_symbol_get_bodies` sits behind the same `_gated_extra_bodies` gate as
`_proc_modules_bodies`; the merged chains go to `_modules_by_xref`, which then
publishes an empty ``modules`` head only when both chains name it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.recovery.code_anchored import MODULES_FUNCTIONS, SYMBOL_GET_CHAIN, LabelledBody
from pakunoda.symbol_synthesis.modules import (
    MODULES_PROC_CHAIN_NOTE,
    MODULES_SYMBOL_GET_CHAIN_NOTE,
    _ExtraModulesBodies,
    _gated_extra_bodies,
    _merged_extra_bodies,
    _modules_by_xref,
    _symbol_get_bodies,
)
from tests.unit.recovery import synthetic_proc_modules as syn
from tests.unit.recovery import synthetic_symbol_get as sg
from tests.unit.test_data_symbols_proc_modules import _extras as _proc_extras
from tests.unit.test_data_symbols_proc_modules import _functions, _probe

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.symbol_synthesis.code_reads import _KernelFunctions

ARCHES = pytest.mark.parametrize("arch", syn.ARCHES, ids=lambda a: a.name)
_EMPTY_MODULES = {syn.MODULES: syn.MODULES, syn.MODULES + 8: syn.MODULES, sg.COUNTER: 1}


def _sg_extras(functions: _KernelFunctions | None) -> _ExtraModulesBodies:
    return _gated_extra_bodies(functions, _symbol_get_bodies)


def _xref(functions: _KernelFunctions, extras: _ExtraModulesBodies) -> tuple[int | None, str]:
    return _modules_by_xref(
        _probe(_EMPTY_MODULES),
        functions,
        scan_heads=frozenset(),  # type: ignore[arg-type]
        extra_bodies=extras,
    )


class TestGate:
    @ARCHES
    def test_bodies_are_sought_when_no_named_function_reads(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        extras = _sg_extras(_functions(w, sg.install(w)))
        assert [(b.chain, b.va) for b in extras.bodies] == [
            (SYMBOL_GET_CHAIN, sg.FIND_SYMBOL),
            (SYMBOL_GET_CHAIN, sg.PREEMPT),
        ]
        assert extras.note == ""

    def test_one_named_function_keeps_the_old_evidence(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = {**sg.install(w), MODULES_FUNCTIONS[0]: (b"\xc3", syn.TEXT)}
        assert _sg_extras(_functions(w, names)) == _ExtraModulesBodies()

    def test_no_text_reader_means_no_bodies(self) -> None:
        assert _sg_extras(None) == _ExtraModulesBodies()

    def test_a_short_chain_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        extras = _sg_extras(_functions(w, {}))
        assert extras == _ExtraModulesBodies(
            (),
            MODULES_SYMBOL_GET_CHAIN_NOTE.format(
                "__symbol_get: not present; __symbol_put: not present"
            ),
        )


def test_merge_keeps_order_and_joins_notes() -> None:
    a = LabelledBody("proc_modules", 1, None)  # type: ignore[arg-type]
    b = LabelledBody("symbol_get", 2, None)  # type: ignore[arg-type]
    merged = _merged_extra_bodies(
        _ExtraModulesBodies((a,), "x"), _ExtraModulesBodies(), _ExtraModulesBodies((b,), "y")
    )
    assert merged == _ExtraModulesBodies((a, b), "x; y")
    assert _merged_extra_bodies(_ExtraModulesBodies(), _ExtraModulesBodies()) == (
        _ExtraModulesBodies()
    )


class TestModulesByXref:
    @ARCHES
    def test_both_chains_publish_the_empty_head(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        functions = _functions(w, sg.install(w))
        extras = _merged_extra_bodies(_proc_extras(w, functions), _sg_extras(functions))
        assert _xref(functions, extras) == (syn.MODULES, "")

    @ARCHES
    def test_proc_modules_alone_withholds_it(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        functions = _functions(w, {})
        extras = _merged_extra_bodies(_proc_extras(w, functions), _sg_extras(functions))
        found, note = _xref(functions, extras)
        assert found is None
        assert "symbol_get is missing" in note
        assert note.endswith(
            MODULES_SYMBOL_GET_CHAIN_NOTE.format(
                "__symbol_get: not present; __symbol_put: not present"
            )
        )

    @ARCHES
    def test_symbol_get_alone_withholds_it(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        functions = _functions(w, sg.install(w))
        w.ptrs[syn.PROC_NET_PDE + syn.PARENT_OFF] = 0  # break /proc/modules
        extras = _merged_extra_bodies(_proc_extras(w, functions), _sg_extras(functions))
        found, note = _xref(functions, extras)
        assert found is None
        assert "proc_modules is missing" in note
        assert MODULES_PROC_CHAIN_NOTE.format("") in note


class TestGatedExtraBodies:
    def test_chains_run_in_order_and_merge(self) -> None:
        w = syn.world(syn.ARCHES[0])
        calls: list[str] = []

        def chain(name: str) -> Callable[[_KernelFunctions], _ExtraModulesBodies]:
            def run(functions: _KernelFunctions) -> _ExtraModulesBodies:
                calls.append(name)
                return _ExtraModulesBodies(note=name)

            return run

        merged = _gated_extra_bodies(_functions(w, {}), chain("a"), chain("b"))
        assert (calls, merged) == (["a", "b"], _ExtraModulesBodies((), "a; b"))

    def test_a_gated_out_table_runs_no_chain(self) -> None:
        w = syn.world(syn.ARCHES[0])
        named = _functions(w, {MODULES_FUNCTIONS[0]: (b"\xc3", syn.TEXT)})

        def never(functions: _KernelFunctions) -> _ExtraModulesBodies:
            raise AssertionError("the gate must keep every chain from running")

        assert _gated_extra_bodies(named, never) == _ExtraModulesBodies()
        assert _gated_extra_bodies(None, never) == _ExtraModulesBodies()
