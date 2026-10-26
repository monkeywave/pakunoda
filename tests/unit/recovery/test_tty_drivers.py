"""Tests for recovering ``tty_drivers`` from ``tty_register_driver``'s list_add.

The body mirrors the measured shape: ``tty_mutex`` passed as an immediate
address to ``mutex_lock`` (argument 0, several times), the list head both
loaded and stored by `list_add`, plus an unrelated load-only reference.
Memory and the fake `SweptBodies` come from `synthetic_swept`.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.tty_drivers import (
    TTY_DRIVERS_AMBIGUOUS_WARNING,
    TTY_DRIVERS_NO_BODY_WARNING,
    TTY_DRIVERS_NO_BTF_WARNING,
    TTY_DRIVERS_NOT_A_RING_WARNING,
    recover_tty_drivers,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, ref

_HEAD = 0xFFFF_FFFF_8350_DCC0  # measured 6.8 S2alln tty_drivers
_MUTEX = 0xFFFF_FFFF_8350_DCA0  # measured tty_mutex beside it
_OTHER = 0xFFFF_FFFF_8350_E000
_COUNTER = 0xFFFF_FFFF_8350_E100
_DRIVERS = (0xFFFF_8880_0100_0040, 0xFFFF_8880_0100_2040)  # slab tty_driver.tty_drivers
_PREV = 8


def _btf_table() -> BTFTypeTable:
    return BTFTypeTable(
        [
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
    )


def _ref(target: int, kind: DataRefKind, dest: str | None = None) -> DataReference:
    return ref(target, kind, dest)


def _register_body(*extra: DataReference) -> DecodedFunction:
    mutex = _ref(_MUTEX, DataRefKind.IMMEDIATE_ADDRESS, "rdi")
    return body(
        mutex,
        mutex,
        _ref(_COUNTER, DataRefKind.LOAD, "rax"),
        _ref(_HEAD, DataRefKind.LOAD, "rax"),
        _ref(_HEAD, DataRefKind.STORE),
        mutex,
        mutex,
        *extra,
        stop_reason="sweep end",
    )


def _ring(memory: FakeReads, head: int, members: tuple[int, ...]) -> FakeReads:
    nodes = (head, *members)
    for i, node in enumerate(nodes):
        memory.put(node, nodes[(i + 1) % len(nodes)])
        memory.put(node + _PREV, nodes[i - 1])
    return memory


def _recover(
    decoded: DecodedFunction | None, memory: FakeReads, table: BTFTypeTable | None = None
) -> tuple[int | None, str]:
    named = {} if decoded is None else {"tty_register_driver": decoded}
    return recover_tty_drivers(
        bodies=FakeSweptBodies(named=named),
        reads=memory,
        btf_table=table or _btf_table(),
    )


def test_load_and_store_target_heading_a_ring_is_recovered() -> None:
    assert _recover(_register_body(), _ring(FakeReads(), _HEAD, _DRIVERS)) == (_HEAD, "")


def test_empty_ring_is_accepted() -> None:
    assert _recover(_register_body(), _ring(FakeReads(), _HEAD, ())) == (_HEAD, "")


def test_tty_mutex_read_and_written_is_dropped_as_a_decoy() -> None:
    # mutex_lock's fast path inlined: the mutex word is loaded and stored too.
    decoded = _register_body(_ref(_MUTEX, DataRefKind.LOAD, "rax"), _ref(_MUTEX, DataRefKind.STORE))
    assert _recover(decoded, _ring(FakeReads(), _HEAD, _DRIVERS)) == (_HEAD, "")


def test_two_load_and_store_targets_are_refused() -> None:
    decoded = _register_body(_ref(_OTHER, DataRefKind.LOAD, "rax"), _ref(_OTHER, DataRefKind.STORE))
    _, reason = _recover(decoded, _ring(FakeReads(), _HEAD, _DRIVERS))
    assert reason == TTY_DRIVERS_AMBIGUOUS_WARNING.format(2, f"{_HEAD:#x}, {_OTHER:#x}")


def test_no_load_and_store_target_is_refused() -> None:
    decoded = body(_ref(_HEAD, DataRefKind.LOAD, "rax"), stop_reason="sweep end")
    _, reason = _recover(decoded, FakeReads())
    assert reason == TTY_DRIVERS_AMBIGUOUS_WARNING.format(0, "none")


def test_broken_back_pointer_is_refused() -> None:
    memory = _ring(FakeReads(), _HEAD, _DRIVERS)
    memory.put(_DRIVERS[0] + _PREV, _OTHER)
    _, reason = _recover(_register_body(), memory)
    assert reason == TTY_DRIVERS_NOT_A_RING_WARNING.format(_HEAD)


def test_ring_that_does_not_close_is_refused() -> None:
    memory = _ring(FakeReads(), _HEAD, _DRIVERS)
    memory.put(_DRIVERS[1], _OTHER)  # next leads off into unreadable memory
    _, reason = _recover(_register_body(), memory)
    assert reason == TTY_DRIVERS_NOT_A_RING_WARNING.format(_HEAD)


def test_null_head_is_refused() -> None:
    memory = FakeReads()
    memory.put(_HEAD, 0)
    memory.put(_HEAD + _PREV, 0)
    _, reason = _recover(_register_body(), memory)
    assert reason == TTY_DRIVERS_NOT_A_RING_WARNING.format(_HEAD)


def test_missing_body_is_refused() -> None:
    assert _recover(None, FakeReads()) == (None, TTY_DRIVERS_NO_BODY_WARNING)


def test_missing_btf_is_refused() -> None:
    table = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
    assert _recover(_register_body(), FakeReads(), table) == (None, TTY_DRIVERS_NO_BTF_WARNING)
