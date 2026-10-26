"""The ``__symbol_get`` -> ``find_symbol`` chain and the two-chain empty-head rule.

`recover_symbol_get_bodies` follows the exported entry points' direct callees
one level by address; together with the /proc/modules chain an *empty*
``modules`` head becomes publishable, and only then.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.data_refs import DecodedFunction
from pakunoda.recovery.code_anchored import (
    EXPORTED_MODULES_ENTRYPOINTS,
    MAX_CALLEES_PER_ENTRYPOINT,
    SYMBOL_GET_CHAIN,
    LabelledBody,
    callee_bodies,
    decode_whole_at,
    direct_callees,
    recover_modules_by_xref,
    recover_symbol_get_bodies,
)
from pakunoda.recovery.proc_modules import recover_proc_modules_bodies
from tests.unit.recovery import synthetic_proc_modules as syn
from tests.unit.recovery import synthetic_symbol_get as sg
from tests.unit.recovery.test_code_anchored_modules import PTR, _checks, _empty_head

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

ARCHES = pytest.mark.parametrize("arch", syn.ARCHES, ids=lambda a: a.name)


def _chain(
    w: syn.World, names: dict[str, tuple[bytes, int]], reads: list[int] | None = None
) -> tuple[tuple[LabelledBody, ...], str]:
    def read_at(va: int) -> tuple[bytes, int] | None:
        if reads is not None:
            reads.append(va)
        return (w.code[va], va) if va in w.code else None

    return recover_symbol_get_bodies(
        read_function=names.get,
        read_at=read_at,
        decode=w.kit.arch.decode_data_references,
    )


def _proc_bodies(w: syn.World) -> tuple[LabelledBody, ...]:
    bodies, why = recover_proc_modules_bodies(
        syn.INIT_NET,
        btf_table=syn.btf(),
        reads=w.reads(),
        arg_registers=w.kit.arch.arg_registers,
    )
    assert why == ""
    return bodies


def _never(code: bytes, va: int) -> DecodedFunction:
    raise AssertionError("no named MODULES_FUNCTIONS body exists")


def _publish(bodies: tuple[LabelledBody, ...], memory: dict[int, int]) -> tuple[int | None, str]:
    return recover_modules_by_xref(
        read_function={}.get,
        decode=_never,
        checks=_checks(memory),
        extra_bodies=bodies,
    )


def test_entry_points_are_the_two_exports() -> None:
    assert EXPORTED_MODULES_ENTRYPOINTS == ("__symbol_get", "__symbol_put")


def test_direct_callees_dedupe_and_append_the_tail() -> None:
    decoded = DecodedFunction((), True, "jmp", (3, 1, 3), 2)
    assert direct_callees(decoded) == (3, 1, 2)
    assert direct_callees(DecodedFunction((), True, "jmp", (1,), 1)) == (1,)


class TestChain:
    @ARCHES
    def test_both_entries_yield_one_find_symbol_body(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        reads: list[int] = []
        bodies, note = _chain(w, sg.install(w), reads)
        assert [(b.chain, b.va) for b in bodies] == [
            (SYMBOL_GET_CHAIN, sg.FIND_SYMBOL),
            (SYMBOL_GET_CHAIN, sg.PREEMPT),
        ]
        assert note == ""
        assert sorted(reads) == [sg.FIND_SYMBOL, sg.PREEMPT]  # once each, tracer never

    @ARCHES
    def test_the_ftrace_slot_is_not_followed(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        w.code[sg.FTRACE] = sg.load_body(arch, sg.FTRACE, syn.MODULES)
        bodies, _ = _chain(w, sg.install(w))
        assert sg.FTRACE not in {b.va for b in bodies}

    def test_a_missing_entry_point_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = sg.install(w)
        del names["__symbol_put"]
        bodies, note = _chain(w, names)
        assert [b.va for b in bodies] == [sg.FIND_SYMBOL, sg.PREEMPT]
        assert note == "__symbol_put: not present"

    def test_no_entry_point_no_bodies(self) -> None:
        bodies, note = _chain(syn.world(syn.ARCHES[0]), {})
        assert bodies == ()
        assert note == "__symbol_get: not present; __symbol_put: not present"

    @ARCHES
    def test_an_incomplete_entry_decode_still_names_its_callees(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        names = sg.install(w)
        cut = {name: (code[:-4], va) for name, (code, va) in names.items()}  # drop the ret
        assert not arch.decode_data_references(*cut["__symbol_get"]).complete
        bodies, _ = _chain(w, cut)
        assert sg.FIND_SYMBOL in {b.va for b in bodies}

    def test_an_incomplete_callee_is_noted_not_kept(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = sg.install(w)
        w.code[sg.PREEMPT] = b"\x90\x62\x00"  # EVEX: the decode stops
        bodies, note = _chain(w, names)
        assert [b.va for b in bodies] == [sg.FIND_SYMBOL]
        assert note.startswith(f"callee {sg.PREEMPT:#x}: incomplete decode (")

    def test_an_unreadable_entry_without_calls_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = sg.install(w, callees=())
        bodies, note = _chain(w, names)
        assert bodies == ()
        assert note == (
            "__symbol_get: no direct call decoded; __symbol_put: no direct call decoded"
        )

    def test_an_unreadable_callee_is_noted(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = sg.install(w)
        del w.code[sg.PREEMPT]
        assert _chain(w, names)[1] == f"callee {sg.PREEMPT:#x}: unreadable"

    @ARCHES
    def test_callees_past_the_cap_are_dropped_with_a_note(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        count = MAX_CALLEES_PER_ENTRYPOINT + 4
        many = tuple(syn.TEXT + 0x10_0000 + 0x100 * i for i in range(count))
        names = sg.install(w, callees=many)
        reads: list[int] = []
        _, note = _chain(w, names, reads)
        assert sorted(set(reads)) == list(many[:MAX_CALLEES_PER_ENTRYPOINT])
        assert "__symbol_get: 4 callee(s) past the cap" in note
        assert "__symbol_put: 4 callee(s) past the cap" in note


class TestEmptyHeadRule:
    @ARCHES
    def test_both_chains_publish_an_empty_head(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        symbol_get, _ = _chain(w, sg.install(w))
        memory = {**_empty_head(syn.MODULES), sg.COUNTER: 1}
        assert _publish((*_proc_bodies(w), *symbol_get), memory) == (syn.MODULES, "")

    @ARCHES
    def test_proc_modules_alone_withholds_it(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        found, note = _publish(_proc_bodies(w), _empty_head(syn.MODULES))
        assert found is None and "symbol_get is missing" in note

    @ARCHES
    def test_symbol_get_alone_withholds_it(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        symbol_get, _ = _chain(w, sg.install(w))
        found, note = _publish(symbol_get, {**_empty_head(syn.MODULES), sg.COUNTER: 1})
        assert found is None
        assert f"empty list_head at {syn.MODULES:#x} is nominated by chain(s) symbol_get" in note
        assert "and proc_modules is missing" in note

    @ARCHES
    def test_find_symbol_naming_a_different_empty_list_is_withheld(
        self,
        arch: ArchDefinition,
    ) -> None:
        # The chains disagree: each nominates its own empty list_head, and
        # neither head has a body from both chains.
        w = syn.world(arch)
        other = syn.MODULES + 0x1000
        symbol_get, _ = _chain(w, sg.install(w, find_symbol_target=other))
        memory = {**_empty_head(syn.MODULES), **_empty_head(other), sg.COUNTER: 1}
        found, note = _publish((*_proc_bodies(w), *symbol_get), memory)
        assert found is None
        assert note.count("is missing") == 2

    @ARCHES
    def test_non_list_globals_a_callee_touches_are_rejected(self, arch: ArchDefinition) -> None:
        # PREEMPT loads COUNTER (value 1, not a list_head); it is nominated
        # but never confirmed, and does not make `modules` ambiguous.
        w = syn.world(arch)
        symbol_get, _ = _chain(w, sg.install(w))
        assert any(sg.COUNTER in (r.target for r in b.decoded.refs) for b in symbol_get)
        memory = {**_empty_head(syn.MODULES), sg.COUNTER: 1, sg.COUNTER + PTR: 1}
        assert _publish((*_proc_bodies(w), *symbol_get), memory)[0] == syn.MODULES

    @ARCHES
    def test_a_non_empty_head_still_needs_the_ring(self, arch: ArchDefinition) -> None:
        w = syn.world(arch)
        symbol_get, _ = _chain(w, sg.install(w))
        memory = {syn.MODULES: 0xFFFFFFFFC0001000, syn.MODULES + PTR: 0xFFFFFFFFC0002000}
        bodies = (*_proc_bodies(w), *symbol_get)
        assert _publish(bodies, memory)[0] is None
        found, _ = recover_modules_by_xref(
            read_function={}.get,
            decode=_never,
            checks=_checks(memory, ring_ok=frozenset({syn.MODULES})),
            extra_bodies=bodies,
        )
        assert found == syn.MODULES


class TestCalleeBodies:
    """The generic one-level callee walk `recover_symbol_get_bodies` is built on."""

    def test_the_chain_label_and_cap_are_the_callers(self) -> None:
        w = syn.world(syn.ARCHES[0])
        names = sg.install(w)
        bodies, note = callee_bodies(
            ("__symbol_get",),
            chain="other",
            read_function=names.get,
            read_at=lambda va: (w.code[va], va) if va in w.code else None,
            decode=w.kit.arch.decode_data_references,
            cap=1,
        )
        assert [(b.chain, b.va) for b in bodies] == [("other", sg.FIND_SYMBOL)]
        assert note == "__symbol_get: 1 callee(s) past the cap"


class TestDecodeWholeAt:
    def test_an_unreadable_va_says_so(self) -> None:
        assert decode_whole_at(0x1000, lambda va: None, _never) == "unreadable"

    def test_a_whole_body_decodes(self) -> None:
        done = DecodedFunction((), True, "ret")
        assert decode_whole_at(0x1000, lambda va: (b"\xc3", va), lambda c, va: done) is done

    def test_an_incomplete_body_gives_the_stop_reason(self) -> None:
        cut = DecodedFunction((), False, "empty input")
        assert decode_whole_at(0x1000, lambda va: (b"", va), lambda c, va: cut) == (
            "incomplete decode (empty input)"
        )
