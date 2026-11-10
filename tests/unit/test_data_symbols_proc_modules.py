"""The /proc/modules plumbing in `data_symbols`: reading by address, the gate, the note.

`_KernelFunctions.at` reads a body by runtime VA; `_gated_extra_bodies` asks
`_proc_modules_bodies` for the /proc/modules iterator bodies only when no
`MODULES_FUNCTIONS` name reads; `_modules_by_xref` hands them on and appends
the chain's note to a refusal.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.data_refs import DecodedFunction
from pakunoda.recovery.code_anchored import MODULES_FUNCTIONS, PROC_MODULES_CHAIN
from pakunoda.recovery.proc_modules import NO_PROC_ROOT_REFUSAL
from pakunoda.recovery.text_extent import TextExtent
from pakunoda.symbol_synthesis.code_reads import _function_reader, _KernelFunctions
from pakunoda.symbol_synthesis.modules import (
    MODULES_PROC_CHAIN_NOTE,
    _ExtraModulesBodies,
    _gated_extra_bodies,
    _modules_by_xref,
    _proc_modules_bodies,
)
from pakunoda.symbol_synthesis.sources import DerivationSource
from pakunoda.symbol_synthesis.symbol_sets import COMPLETION_TARGETS
from tests.unit.recovery import synthetic_proc_modules as syn

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition

ARCHES = pytest.mark.parametrize("arch", syn.ARCHES, ids=lambda a: a.name)
_DONE = DecodedFunction((), True, "ret")


def _functions(w: syn.World, names: dict[str, tuple[bytes, int]] | None = None):  # type: ignore[no-untyped-def]
    def read_at(va: int) -> tuple[bytes, int] | None:
        return (w.code[va], va) if va in w.code else None

    return _KernelFunctions((names or {}).get, w.kit.arch.decode_data_references, read_at)


def _reader(w: syn.World) -> SimpleNamespace:
    return SimpleNamespace(ptr=w.ptrs.get, raw=w.raw, arch=w.kit.arch)


def _extras(  # type: ignore[no-untyped-def]
    w: syn.World,
    functions,
    init_net: int | None = syn.INIT_NET,
    text_extent=lambda: None,
    kernel_text=lambda: syn.is_text,
):
    source = DerivationSource("init_net", init_net, "" if init_net else "walk refused")
    return _gated_extra_bodies(
        functions,
        lambda f: _proc_modules_bodies(
            source,
            syn.btf(),
            _reader(w),
            f,
            syn.in_image,
            kernel_text,  # type: ignore[arg-type]
            text_extent,
        ),
    )


class TestKernelFunctionsAt:
    def test_reads_by_address_once(self) -> None:
        reads: list[int] = []

        def read_at(va: int) -> tuple[bytes, int] | None:
            reads.append(va)
            return (b"\xc3", va) if va == 0x1000 else None

        functions = _KernelFunctions({}.get, lambda code, va: _DONE, read_at)
        for _ in range(2):
            assert functions.at(0x1000) == (b"\xc3", 0x1000)
            assert functions.at(0x2000) is None
        assert reads == [0x1000, 0x2000]

    def test_a_body_read_by_name_is_not_read_again_by_address(self) -> None:
        reads: list[int] = []

        def read_at(va: int) -> tuple[bytes, int] | None:
            reads.append(va)
            return (b"\x90", va)

        functions = _KernelFunctions({"f": (b"\xc3", 0x1000)}.get, lambda code, va: _DONE, read_at)
        assert functions("f") == (b"\xc3", 0x1000)
        assert functions.at(0x1000) == (b"\xc3", 0x1000)
        assert functions("missing") is None
        assert reads == []

    def test_without_an_address_reader_nothing_is_read(self) -> None:
        assert _KernelFunctions({}.get, lambda code, va: _DONE).at(0x1000) is None

    def test_function_reader_reads_by_address_even_where_names_are_refused(self) -> None:
        target = sorted(COMPLETION_TARGETS)[0]
        reader = SimpleNamespace(
            raw=lambda va, size: b"\xc3" if va == 0x5000 else None, arch=syn.ARCHES[0]
        )
        functions = _function_reader({target: 0x5000, "f": 0x5000}, lambda va: va, reader)  # type: ignore[arg-type]
        assert functions(target) is None
        assert functions("f") == (b"\xc3", 0x5000)
        assert functions.at(0x5000) == (b"\xc3", 0x5000)
        assert functions.at(0x6000) is None


class TestGate:
    @ARCHES
    def test_bodies_are_sought_when_no_named_function_reads(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        extras = _extras(w, _functions(w))
        assert [(b.chain, b.va) for b in extras.bodies] == [
            (PROC_MODULES_CHAIN, syn.START),
            (PROC_MODULES_CHAIN, syn.NEXT),
        ]
        assert extras.note == ""

    @ARCHES
    def test_one_named_function_keeps_the_old_evidence(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        named = _functions(w, {MODULES_FUNCTIONS[2]: (b"\xc3", syn.TEXT)})
        assert _extras(w, named) == _ExtraModulesBodies()

    def test_no_text_reader_means_no_bodies(self) -> None:
        assert _extras(syn.world(syn.ARCHES[0]), None) == _ExtraModulesBodies()

    def test_missing_init_net_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        extras = _extras(w, _functions(w), init_net=None)
        assert extras.bodies == ()
        assert extras.note == MODULES_PROC_CHAIN_NOTE.format("no init_net (walk refused)")

    def test_a_broken_chain_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        w.ptrs[syn.PROC_NET_PDE + syn.PARENT_OFF] = 0
        extras = _extras(w, _functions(w))
        assert extras == _ExtraModulesBodies(
            (), MODULES_PROC_CHAIN_NOTE.format(NO_PROC_ROOT_REFUSAL)
        )


class TestTextExtentPredicate:
    """A measured extent, not the coarse fallback, decides which callbacks are text."""

    def test_an_extent_holding_every_callback_finds_the_bodies(self) -> None:
        w = syn.world(syn.ARCHES[0])
        extent = TextExtent(syn.TEXT, syn.SHOW + 0x1000)
        extras = _extras(w, _functions(w), text_extent=lambda: extent)
        assert [b.va for b in extras.bodies] == [syn.START, syn.NEXT]

    def test_an_extent_ending_before_a_callback_refuses_where_the_fallback_accepts(self) -> None:
        w = syn.world(syn.ARCHES[0])
        assert syn.is_text(syn.SHOW)
        extent = TextExtent(syn.TEXT, syn.SHOW)
        extras = _extras(w, _functions(w), text_extent=lambda: extent)
        assert extras.bodies == ()
        assert "puts 0 validating" in extras.note

    def test_the_extent_is_not_measured_behind_the_gate(self) -> None:
        w = syn.world(syn.ARCHES[0])
        named = _functions(w, {MODULES_FUNCTIONS[2]: (b"\xc3", syn.TEXT)})

        def never() -> TextExtent | None:
            raise AssertionError("the gate must keep the walk from running")

        assert _extras(w, named, text_extent=never) == _ExtraModulesBodies()

    def test_the_extent_narrows_the_fallback_rather_than_replacing_it(self) -> None:
        """A callback inside the extent but outside the fallback is still refused."""
        w = syn.world(syn.ARCHES[0])
        extent = TextExtent(syn.TEXT, syn.SHOW + 0x1000)
        extras = _extras(
            w,
            _functions(w),
            text_extent=lambda: extent,
            kernel_text=lambda: lambda va: syn.is_text(va) and va != syn.SHOW,
        )
        assert extras.bodies == ()
        assert "puts 0 validating" in extras.note

    def test_the_fallback_predicate_is_not_built_behind_the_gate(self) -> None:
        w = syn.world(syn.ARCHES[0])
        named = _functions(w, {MODULES_FUNCTIONS[2]: (b"\xc3", syn.TEXT)})

        def never() -> Callable[[int], bool]:
            raise AssertionError("the gate must keep the predicate from being built")

        assert _extras(w, named, kernel_text=never) == _ExtraModulesBodies()


def _probe(memory: dict[int, int]) -> SimpleNamespace:
    return SimpleNamespace(
        read_ptr_at_va=memory.get,
        in_image=syn.in_image,
        arch=syn.ARCHES[0],
        prev_off=8,
        accepts_head=lambda va: False,
    )


class TestModulesByXref:
    def test_one_chain_withholds_an_empty_head_and_names_symbol_get(self) -> None:
        w = syn.world(syn.ARCHES[0])
        functions = _functions(w)
        extras = _extras(w, functions)
        memory = {syn.MODULES: syn.MODULES, syn.MODULES + 8: syn.MODULES}
        found, note = _modules_by_xref(
            _probe(memory),
            functions,
            scan_heads=frozenset(),  # type: ignore[arg-type]
            extra_bodies=extras,
        )
        assert found is None
        assert "chain(s) proc_modules only" in note
        assert note.endswith("symbol_get is missing")

    def test_a_scan_head_nominated_by_the_chain_is_confirmed(self) -> None:
        w = syn.world(syn.ARCHES[0])
        functions = _functions(w)
        memory = {syn.MODULES: 0xFFFFFFFFC0001000, syn.MODULES + 8: 0xFFFFFFFFC0002000}
        found, note = _modules_by_xref(
            _probe(memory),
            functions,
            scan_heads=frozenset({syn.MODULES}),  # type: ignore[arg-type]
            extra_bodies=_extras(w, functions),
        )
        assert (found, note) == (syn.MODULES, "")

    def test_the_chain_note_is_appended_to_a_refusal(self) -> None:
        w = syn.world(syn.ARCHES[0])
        extras = _ExtraModulesBodies(note=MODULES_PROC_CHAIN_NOTE.format("why"))
        found, note = _modules_by_xref(
            _probe({}),
            _functions(w),
            scan_heads=frozenset(),  # type: ignore[arg-type]
            extra_bodies=extras,
        )
        assert found is None
        assert note.startswith("no candidate: print_modules: not present")
        assert note.endswith("; /proc/modules chain: why")
