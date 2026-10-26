"""Tests for recovering ``keyboard_notifier_list`` from its exported wrappers.

The bodies are hand-built `DecodedFunction` objects shaped like the measured
encodings: x86_64 passes the head as an immediate address into ``rdi``; arm64
builds a section anchor in ``x2`` and the argument in ``x0``. Memory is a
byte map by runtime VA. The BTF fixture nests the arch lock word as
``lock.rlock.raw_lock`` the way ``spinlock_t`` does, with a debug ``magic``
beside it so that "the whole lock is zero" would be the wrong test.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.notifier_heads import (
    KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING,
    KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING,
    KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING,
    KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING,
    KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING,
    KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING,
    recover_keyboard_notifier_list,
)
from tests.unit.recovery.synthetic_swept import (
    X86_64_ARGS,
    FakeReads,
    FakeSweptBodies,
    body,
    ref,
)

_HEAD = 0xFFFF_FFFF_83D1_FEF0  # measured 6.8 S2alln
_OTHER = 0xFFFF_FFFF_83D1_FF00
_ANCHOR = 0xFFFF_FFFF_83D1_FEE8
_NB = 0xFFFF_FFFF_C000_1000  # a module's notifier_block
_CALLBACK = 0xFFFF_FFFF_C000_0040
_ARM64_ARGS = ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7")
_REG = "register_keyboard_notifier"
_UNREG = "unregister_keyboard_notifier"

#: Offsets implied by the BTF fixture.
_MAGIC = 4
_HEAD_MEMBER = 16


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _btf_table() -> BTFTypeTable:
    """``atomic_notifier_head`` with a debug-spinlock-sized lock."""
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            BTFType(id=1, kind=BTFKind.INT, name="unsigned int", size=4),
            BTFType(id=2, kind=BTFKind.STRUCT, name="qspinlock", size=4, members=[_m("val", 1, 0)]),
            BTFType(id=3, kind=BTFKind.TYPEDEF, name="arch_spinlock_t", type_id=2),
            BTFType(
                id=4,
                kind=BTFKind.STRUCT,
                name="raw_spinlock",
                size=16,
                members=[
                    _m("raw_lock", 3, 0),
                    _m("magic", 1, _MAGIC),
                    _m("owner_cpu", 1, 8),
                ],
            ),
            BTFType(
                id=5, kind=BTFKind.STRUCT, name="spinlock", size=16, members=[_m("rlock", 4, 0)]
            ),
            BTFType(id=6, kind=BTFKind.TYPEDEF, name="spinlock_t", type_id=5),
            BTFType(
                id=7,
                kind=BTFKind.STRUCT,
                name="atomic_notifier_head",
                size=24,
                members=[
                    _m("lock", 6, 0),
                    _m("head", 0, _HEAD_MEMBER),
                ],
            ),
            BTFType(
                id=8,
                kind=BTFKind.STRUCT,
                name="notifier_block",
                size=24,
                members=[
                    _m("notifier_call", 0, 0),
                    _m("next", 0, 8),
                    _m("priority", 1, 16),
                ],
            ),
        ]
    )


def _bodies(arg_registers: tuple[str, ...], named: dict[str, DecodedFunction]) -> FakeSweptBodies:
    return FakeSweptBodies(named=named, arg_registers=arg_registers)


def _ref(target: int, kind: DataRefKind, dest: str) -> DataReference:
    return ref(target, kind, dest, width=None)


def _x86_body(target: int) -> DecodedFunction:
    """``mov rsi, rdi; mov rdi, imm32; jmp atomic_notifier_chain_register``."""
    return body(_ref(target, DataRefKind.IMMEDIATE_ADDRESS, "rdi"), stop_reason="tail jump")


def _arm64_body(target: int) -> DecodedFunction:
    """``adrp x2, anchor; add x2, x2, #lo; add x0, x2, #8; b ...``."""
    return body(
        _ref(_ANCHOR, DataRefKind.ADDRESS_OF, "x2"),
        _ref(target, DataRefKind.ADDRESS_OF, "x0"),
        stop_reason="tail jump",
    )


def _idle_head(memory: FakeReads, head: int = _HEAD, first: int = 0) -> FakeReads:
    memory.put(head, 0, 4)
    memory.put(head + _MAGIC, 0xDEAD4EAD, 4)  # SPINLOCK_MAGIC beside an unlocked word
    memory.put(head + 8, 0xFFFFFFFF, 4)
    memory.put(head + 12, 0, 4)
    memory.put(head + _HEAD_MEMBER, first)
    return memory


def _recover(
    bodies: FakeSweptBodies,
    memory: FakeReads,
    **kwargs: object,
) -> tuple[int | None, str]:
    return recover_keyboard_notifier_list(
        bodies=bodies,
        reads=memory,
        btf_table=_btf_table(),
        **kwargs,  # type: ignore[arg-type]
    )


def _x86(reg: int | None = _HEAD, unreg: int | None = _HEAD) -> FakeSweptBodies:
    named = {n: _x86_body(t) for n, t in ((_REG, reg), (_UNREG, unreg)) if t is not None}
    return _bodies(X86_64_ARGS, named)


def test_x86_immediate_argument_is_recovered() -> None:
    assert _recover(_x86(), _idle_head(FakeReads())) == (_HEAD, "")


def test_arm64_anchor_is_not_chosen_x0_is() -> None:
    bodies = _bodies(_ARM64_ARGS, {_REG: _arm64_body(_HEAD), _UNREG: _arm64_body(_HEAD)})
    assert _recover(bodies, _idle_head(FakeReads())) == (_HEAD, "")


def test_wrappers_that_disagree_are_refused() -> None:
    _, reason = _recover(_x86(unreg=_OTHER), _idle_head(FakeReads()))
    assert reason == KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING.format(_HEAD, _OTHER)


def test_missing_unregister_falls_back_to_register_alone() -> None:
    assert _recover(_x86(unreg=None), _idle_head(FakeReads())) == (_HEAD, "")


def test_no_wrapper_body_is_refused() -> None:
    assert _recover(_x86(None, None), FakeReads()) == (None, KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING)


def test_two_argument_targets_are_refused() -> None:
    decoded = body(
        _ref(_HEAD, DataRefKind.IMMEDIATE_ADDRESS, "rdi"),
        _ref(_OTHER, DataRefKind.ADDRESS_OF, "rdi"),
        stop_reason="tail jump",
    )
    _, reason = _recover(_bodies(X86_64_ARGS, {_REG: decoded}), _idle_head(FakeReads()))
    assert reason == KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING.format(
        _REG, 2, f"{_HEAD:#x}, {_OTHER:#x}"
    )


def test_locked_lock_is_refused() -> None:
    memory = _idle_head(FakeReads())
    memory.put(_HEAD, 1, 4)
    _, reason = _recover(_x86(), memory)
    assert reason == KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING.format(_HEAD)


def test_unreadable_lock_is_refused() -> None:
    _, reason = _recover(_x86(), FakeReads())
    assert reason == KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING.format(_HEAD)


def test_chained_notifier_with_text_callback_is_accepted() -> None:
    memory = _idle_head(FakeReads(), first=_NB)
    memory.put(_NB, _CALLBACK)
    assert _recover(_x86(), memory, is_text=lambda va: va == _CALLBACK) == (_HEAD, "")


def test_chained_notifier_with_null_callback_is_refused() -> None:
    memory = _idle_head(FakeReads(), first=_NB)
    memory.put(_NB, 0)
    _, reason = _recover(_x86(), memory)
    assert reason == KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING.format(_HEAD)


def test_chained_notifier_with_non_text_callback_is_refused() -> None:
    memory = _idle_head(FakeReads(), first=_NB)
    memory.put(_NB, _CALLBACK)
    _, reason = _recover(_x86(), memory, is_text=lambda va: False)
    assert reason == KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING.format(_HEAD)


def test_unreadable_head_member_is_refused() -> None:
    memory = FakeReads()
    memory.put(_HEAD, 0, 4)
    _, reason = _recover(_x86(), memory)
    assert reason == KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING.format(_HEAD)


def test_missing_btf_is_refused() -> None:
    table = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
    result = recover_keyboard_notifier_list(
        bodies=_x86(), reads=_idle_head(FakeReads()), btf_table=table
    )
    assert result == (None, KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING)
