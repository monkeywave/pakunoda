"""Tests for recovering ``ftrace_mod_maps`` from its two read-only walkers.

The bodies mirror the measured 6.8 x86_64 shape: ``ftrace_mod_address_lookup``
loads only the head (plus a per-CPU word), ``ftrace_mod_get_kallsym`` loads the
head and ``ftrace_ops_trampoline_list``. Memory and the fake `SweptBodies`
come from `synthetic_swept`.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.ftrace_mod_maps import (
    FTRACE_MOD_MAPS_AMBIGUOUS_WARNING,
    FTRACE_MOD_MAPS_NO_BODY_WARNING,
    FTRACE_MOD_MAPS_NO_BTF_WARNING,
    FTRACE_MOD_MAPS_NOT_A_RING_WARNING,
    recover_ftrace_mod_maps,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, ref

_HEAD = 0xFFFF_FFFF_833F_9CA0  # measured 6.8 S2alln ftrace_mod_maps
_TRAMPOLINES = 0xFFFF_FFFF_833F_9F40  # measured ftrace_ops_trampoline_list
_PERCPU = 0x34008  # the per-CPU preempt count both bodies store
_FLAG = 0xFFFF_FFFF_835F_6BDB  # a one-byte flag
_OTHER = 0xFFFF_FFFF_833F_A000
_MAPS = (0xFFFF_8880_0200_0010, 0xFFFF_8880_0200_4010)  # slab ftrace_mod_map.list
_MODULE = 0xFFFF_FFFF_C000_1000
_PREV = 8
_LIST = 16
_MOD = 32


def _btf_table(*, with_mod_map: bool = True) -> BTFTypeTable:
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        BTFType(
            id=1,
            kind=BTFKind.STRUCT,
            name="list_head",
            size=16,
            members=[
                BTFMember(name="next", type_id=0, bit_offset=0),
                BTFMember(name="prev", type_id=0, bit_offset=_PREV * 8),
            ],
        ),
    ]
    if with_mod_map:
        types.append(
            BTFType(
                id=2,
                kind=BTFKind.STRUCT,
                name="ftrace_mod_map",
                size=64,
                members=[
                    BTFMember(name="list", type_id=1, bit_offset=_LIST * 8),
                    BTFMember(name="mod", type_id=0, bit_offset=_MOD * 8),
                ],
            )
        )
    return BTFTypeTable(types)


def _load(target: int, width: int = 8) -> DataReference:
    return ref(target, DataRefKind.LOAD, width=width)


def _lookup_body(*extra: DataReference) -> DecodedFunction:
    return body(ref(_PERCPU, DataRefKind.STORE), _load(_HEAD), *extra, stop_reason="end")


def _kallsym_body(*extra: DataReference) -> DecodedFunction:
    return body(
        ref(_PERCPU, DataRefKind.STORE),
        _load(_HEAD),
        _load(_TRAMPOLINES),
        _load(_FLAG, width=1),
        *extra,
        stop_reason="end",
    )


def _ring(memory: FakeReads, head: int, members: tuple[int, ...]) -> FakeReads:
    nodes = (head, *members)
    for i, node in enumerate(nodes):
        memory.put(node, nodes[(i + 1) % len(nodes)])
        memory.put(node + _PREV, nodes[i - 1])
    for node in members:
        memory.put(node - _LIST + _MOD, _MODULE)
    return memory


def _recover(
    lookup: DecodedFunction | None,
    kallsym: DecodedFunction | None,
    memory: FakeReads,
    table: BTFTypeTable | None = None,
) -> tuple[int | None, str]:
    named = {
        name: decoded
        for name, decoded in (
            ("ftrace_mod_address_lookup", lookup),
            ("ftrace_mod_get_kallsym", kallsym),
        )
        if decoded is not None
    }
    return recover_ftrace_mod_maps(
        bodies=FakeSweptBodies(named=named),
        reads=memory,
        btf_table=table or _btf_table(),
    )


def _populated() -> FakeReads:
    return _ring(FakeReads(), _HEAD, _MAPS)


def test_shared_pointer_load_heading_a_ring_is_recovered() -> None:
    assert _recover(_lookup_body(), _kallsym_body(), _populated()) == (_HEAD, "")


def test_empty_ring_is_accepted() -> None:
    memory = _ring(FakeReads(), _HEAD, ())
    assert _recover(_lookup_body(), _kallsym_body(), memory) == (_HEAD, "")


def test_trampoline_list_loaded_by_one_walker_only_is_not_a_candidate() -> None:
    # The decoy: get_kallsym alone would name two heads.
    _, reason = _recover(_kallsym_body(), _kallsym_body(), _populated())
    assert reason == FTRACE_MOD_MAPS_AMBIGUOUS_WARNING.format(2, f"{_HEAD:#x}, {_TRAMPOLINES:#x}")


def test_a_shared_narrow_load_is_ignored() -> None:
    decoded = _lookup_body(_load(_FLAG, width=1))
    assert _recover(decoded, _kallsym_body(), _populated()) == (_HEAD, "")


def test_two_shared_pointer_loads_are_refused() -> None:
    _, reason = _recover(_lookup_body(_load(_OTHER)), _kallsym_body(_load(_OTHER)), _populated())
    assert reason == FTRACE_MOD_MAPS_AMBIGUOUS_WARNING.format(2, f"{_HEAD:#x}, {_OTHER:#x}")


def test_no_shared_load_is_refused() -> None:
    lookup = body(_load(_OTHER), stop_reason="end")
    _, reason = _recover(lookup, _kallsym_body(), _populated())
    assert reason == FTRACE_MOD_MAPS_AMBIGUOUS_WARNING.format(0, "none")


def test_broken_back_pointer_is_refused() -> None:
    memory = _populated()
    memory.put(_MAPS[0] + _PREV, _OTHER)
    _, reason = _recover(_lookup_body(), _kallsym_body(), memory)
    assert reason == FTRACE_MOD_MAPS_NOT_A_RING_WARNING.format(_HEAD)


def test_ring_that_does_not_close_is_refused() -> None:
    memory = _populated()
    memory.put(_MAPS[1], _OTHER)
    _, reason = _recover(_lookup_body(), _kallsym_body(), memory)
    assert reason == FTRACE_MOD_MAPS_NOT_A_RING_WARNING.format(_HEAD)


def test_entry_without_a_module_is_refused() -> None:
    memory = _populated()
    memory.put(_MAPS[1] - _LIST + _MOD, 0)
    _, reason = _recover(_lookup_body(), _kallsym_body(), memory)
    assert reason == FTRACE_MOD_MAPS_NOT_A_RING_WARNING.format(_HEAD)


def test_null_head_is_refused() -> None:
    memory = FakeReads()
    memory.put(_HEAD, 0)
    memory.put(_HEAD + _PREV, 0)
    _, reason = _recover(_lookup_body(), _kallsym_body(), memory)
    assert reason == FTRACE_MOD_MAPS_NOT_A_RING_WARNING.format(_HEAD)


def test_either_missing_body_is_refused() -> None:
    expected = (None, FTRACE_MOD_MAPS_NO_BODY_WARNING)
    assert _recover(None, _kallsym_body(), _populated()) == expected
    assert _recover(_lookup_body(), None, _populated()) == expected


def test_missing_element_btf_is_refused() -> None:
    table = _btf_table(with_mod_map=False)
    assert _recover(_lookup_body(), _kallsym_body(), _populated(), table) == (
        None,
        FTRACE_MOD_MAPS_NO_BTF_WARNING,
    )
