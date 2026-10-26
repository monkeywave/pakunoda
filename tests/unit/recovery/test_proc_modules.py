"""Tests for `recovery.proc_modules`: /proc/modules -> modules_op -> m_start/m_next.

Both architectures run the same synthetic kernel (`synthetic_proc_modules`),
with bodies encoded for each and decoded by that architecture's own decoder.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.recovery.code_anchored import (
    PROC_MODULES_CHAIN,
    address_targets_into,
    nominate_modules_from_bodies,
)
from pakunoda.recovery.proc_modules import (
    NO_ARG_REGISTER_REFUSAL,
    NO_CALLBACKS_REFUSAL,
    NO_CHILDREN_REFUSAL,
    NO_LAYOUT_REFUSAL,
    NO_OPEN_REFUSAL,
    NO_PROC_ROOT_REFUSAL,
    OPEN_SLOTS,
    decode_at,
    find_modules_open,
    iterator_bodies,
    modules_seq_operations,
    open_slot_offsets,
    proc_root,
    recover_proc_modules_bodies,
    resolve_proc_modules_layout,
)
from tests.unit.recovery import synthetic_proc_modules as syn

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

ARCHES = pytest.mark.parametrize("arch", syn.ARCHES, ids=lambda a: a.name)


def _bodies(w: syn.World, **btf_kwargs: bool):  # type: ignore[no-untyped-def]
    return recover_proc_modules_bodies(
        syn.INIT_NET,
        btf_table=syn.btf(**btf_kwargs),
        reads=w.reads(),
        arg_registers=w.kit.arch.arg_registers,
    )


def _layout(**btf_kwargs: bool):  # type: ignore[no-untyped-def]
    layout = resolve_proc_modules_layout(syn.btf(**btf_kwargs))
    assert not isinstance(layout, str)
    return layout


@ARCHES
def test_the_chain_yields_m_start_and_m_next(arch: ArchDefinition) -> None:
    bodies, note = _bodies(syn.world(arch))
    assert note == ""
    assert [(b.chain, b.va) for b in bodies] == [
        (PROC_MODULES_CHAIN, syn.START),
        (PROC_MODULES_CHAIN, syn.NEXT),
    ]
    assert all(b.decoded.complete for b in bodies)


@ARCHES
def test_the_bodies_nominate_modules_and_module_mutex(arch: ArchDefinition) -> None:
    bodies, _ = _bodies(syn.world(arch))
    nominated = nominate_modules_from_bodies(bodies, arch.pointer_size)
    assert nominated == {
        syn.MODULES: frozenset({PROC_MODULES_CHAIN}),
        syn.MODULE_MUTEX: frozenset({PROC_MODULES_CHAIN}),
    }


@ARCHES
def test_pre_5_6_proc_fops_slot_is_followed(arch: ArchDefinition) -> None:
    w = syn.world(arch, open_offset=syn.FOPS_OPEN_OFF)
    bodies, note = _bodies(w, proc_ops=False, proc_fops=True)
    assert note == ""
    assert [b.va for b in bodies] == [syn.START, syn.NEXT]


def test_open_slots_prefer_proc_ops_when_both_are_described() -> None:
    assert OPEN_SLOTS[0].pde_member == "proc_ops"
    both = syn.btf(proc_ops=True, proc_fops=True)
    assert open_slot_offsets(both) == (syn.PDE_OPS_OFF, syn.PROC_OPEN_OFF)
    assert open_slot_offsets(syn.btf(proc_ops=False)) is None


def test_missing_btf_member_refuses_the_layout() -> None:
    assert resolve_proc_modules_layout(syn.btf(parent=False)) == NO_LAYOUT_REFUSAL
    assert resolve_proc_modules_layout(syn.btf(proc_ops=False)) == NO_LAYOUT_REFUSAL


@ARCHES
def test_no_second_argument_register_declines(arch: ArchDefinition) -> None:
    bodies, note = recover_proc_modules_bodies(
        syn.INIT_NET,
        btf_table=syn.btf(),
        reads=syn.world(arch).reads(),
        arg_registers=("x0",),
    )
    assert (bodies, note) == ((), NO_ARG_REGISTER_REFUSAL)


@ARCHES
def test_the_first_argument_decoy_is_ignored(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    assert modules_seq_operations(syn.OPEN, _layout(), w.reads(), w.kit.reg(1)) == syn.MODULES_OP


@ARCHES
def test_seq_operations_in_the_wrong_register_is_refused(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    kit = w.kit
    w.code[syn.OPEN] = kit.body(syn.OPEN, [(kit.reg(2), syn.MODULES_OP)], call=True)
    found = modules_seq_operations(syn.OPEN, _layout(), w.reads(), kit.reg(1))
    assert isinstance(found, str) and "puts 0 validating seq_operations" in found


@ARCHES
def test_two_validating_seq_operations_are_ambiguous(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    kit = w.kit
    w.code[syn.OPEN] = kit.body(
        syn.OPEN, [(kit.reg(1), syn.DECOY_OPS), (kit.reg(1), syn.MODULES_OP)], call=True
    )
    found = modules_seq_operations(syn.OPEN, _layout(), w.reads(), kit.reg(1))
    assert isinstance(found, str) and "puts 2 validating" in found


@ARCHES
def test_a_non_text_callback_disqualifies_the_seq_operations(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    w.ptrs[syn.MODULES_OP + syn.CALLBACK_OFFS["show"]] = syn.MODULES
    bodies, note = _bodies(w)
    assert bodies == ()
    assert "puts 0 validating" in note


@ARCHES
def test_an_open_body_without_an_end_is_not_trusted(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    kit = w.kit
    w.code[syn.OPEN] = kit.body(syn.OPEN, [(kit.reg(1), syn.MODULES_OP)], call=True, end=False)
    bodies, note = _bodies(w)
    assert bodies == ()
    assert note.startswith(
        f"the body at {syn.OPEN:#x} could not be read whole: incomplete decode ("
    )


@ARCHES
def test_an_undecodable_iterator_is_dropped_with_a_note(arch: ArchDefinition) -> None:
    w = syn.world(arch)
    del w.code[syn.NEXT]
    bodies, note = _bodies(w)
    assert [b.va for b in bodies] == [syn.START]
    assert note == f"modules_op.next: the body at {syn.NEXT:#x} could not be read whole: unreadable"


def test_missing_and_duplicate_modules_entries_are_refused() -> None:
    w = syn.world(syn.ARCHES[0])
    w.name(syn.MODULES_PDE, "modulez")
    assert find_modules_open(syn.INIT_NET, _layout(), w.reads()) == (
        "proc_root has 0 entries named 'modules' (need exactly one)"
    )
    w.name(syn.MODULES_PDE, "modules")
    w.name(syn.PROC_NET_PDE, "modules")
    assert "has 2 entries" in str(find_modules_open(syn.INIT_NET, _layout(), w.reads()))


def test_proc_root_must_be_an_image_object() -> None:
    w = syn.world(syn.ARCHES[0])
    assert proc_root(syn.INIT_NET, _layout(), w.reads()) == syn.PROC_ROOT
    w.ptrs[syn.PROC_NET_PDE + syn.PARENT_OFF] = syn.EXTRA_PDE
    assert find_modules_open(syn.INIT_NET, _layout(), w.reads()) == NO_PROC_ROOT_REFUSAL
    w.ptrs[syn.INIT_NET + syn.PROC_NET_OFF] = 0
    assert proc_root(syn.INIT_NET, _layout(), w.reads()) is None


def test_open_callback_must_be_text() -> None:
    w = syn.world(syn.ARCHES[0])
    w.ptrs[syn.MODULES_PROC_OPS + syn.PROC_OPEN_OFF] = syn.MODULES
    assert find_modules_open(syn.INIT_NET, _layout(), w.reads()) == NO_OPEN_REFUSAL
    w.ptrs[syn.MODULES_PDE + syn.PDE_OPS_OFF] = 0
    assert find_modules_open(syn.INIT_NET, _layout(), w.reads()) == NO_OPEN_REFUSAL


def test_address_targets_into_ignore_loads_into_the_register() -> None:
    refs = (
        DataReference(0, 0x1000, DataRefKind.LOAD, 8, "rsi"),
        DataReference(1, 0x2000, DataRefKind.ADDRESS_OF, None, "rsi"),
        DataReference(2, 0x3000, DataRefKind.IMMEDIATE_ADDRESS, 8, "rdi"),
        DataReference(3, 0x2000, DataRefKind.IMMEDIATE_ADDRESS, 8, "rsi"),
    )
    assert address_targets_into(DecodedFunction(refs, True, "ret"), "rsi") == (0x2000,)


def test_decode_at_reports_unreadable_code() -> None:
    w = syn.world(syn.ARCHES[0])
    assert decode_at(0xDEAD, w.reads()) == "the body at 0xdead could not be read whole: unreadable"


def test_iterator_bodies_read_start_and_next_offsets() -> None:
    w = syn.world(syn.ARCHES[1])
    bodies, note = iterator_bodies(syn.MODULES_OP, _layout(), w.reads())
    assert note == ""
    assert [b.va for b in bodies] == [syn.START, syn.NEXT]


def test_iterator_bodies_refuse_an_unreadable_callback() -> None:
    w = syn.world(syn.ARCHES[0])
    w.ptrs[syn.MODULES_OP + syn.CALLBACK_OFFS["stop"]] = 0
    bodies, note = iterator_bodies(syn.MODULES_OP, _layout(), w.reads())
    assert (bodies, note) == ((), NO_CALLBACKS_REFUSAL.format(va=syn.MODULES_OP))


@ARCHES
def test_an_unresolvable_layout_refuses_through_the_entry_point(arch: ArchDefinition) -> None:
    assert _bodies(syn.world(arch), parent=False) == ((), NO_LAYOUT_REFUSAL)


@ARCHES
def test_a_cyclic_proc_root_tree_is_its_own_refusal(arch: ArchDefinition) -> None:
    """A failed rbtree walk is not "zero entries named modules"."""
    w = syn.world(arch)
    net_node = syn.PROC_NET_PDE + syn.SUBDIR_NODE_OFF
    w.ptrs[net_node + syn.RB_LEFT] = syn.MODULES_PDE + syn.SUBDIR_NODE_OFF
    assert _bodies(w) == ((), NO_CHILDREN_REFUSAL)
