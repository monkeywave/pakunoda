"""Tests for recovering the ``ftrace_ops_list`` / ``ftrace_list_end`` pair.

The addresses mirror the measured 6.8 S2alln dump: head ``...8c10``,
``function_trace_op`` ``...8c20`` (named by neither function), sentinel
``...8c40``. ``struct ftrace_ops`` is a cut-down BTF struct whose offsets
differ from the kernel's on purpose, so a hard-coded offset would fail; the
``FTRACE_OPS_FL_STUB`` enumerator lives in an *anonymous* enum, as in the
kernel. Memory is a dict of word-aligned values standing in for runtime VAs.
"""

from __future__ import annotations

from typing import Literal

import pytest

from pakunoda.arch.data_refs import (
    DataRefKind,
    DecodedFunction,
)
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFEnumValue, BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.ftrace_ops import (
    FTRACE_ABSENT_BY_CONFIG_WARNING,
    FTRACE_LIST_END,
    FTRACE_NO_BTF_LAYOUT_WARNING,
    FTRACE_NO_CODE_ROUTE_WARNING,
    FTRACE_NO_STUB_FLAG_WARNING,
    FTRACE_OPS_LIST,
    recover_ftrace_pair,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, imm, ref

HEAD = 0xFFFF_FFFF_8364_8C10
TRACE_OP = 0xFFFF_FFFF_8364_8C20
END = 0xFFFF_FFFF_8364_8C40
GLOBAL_OPS = 0xFFFF_FFFF_8364_9000
HEAP_OP = 0xFFFF_8880_0123_4000
STUB_FUNC = 0xFFFF_FFFF_8100_1000

#: Offsets inside the fixture's ``struct ftrace_ops``.
FUNC, NEXT, FLAGS, LOCAL_HASH, FUNC_HASH = 0, 16, 24, 40, 72
STUB = 0x20
KERNEL_HALF = 1 << 63


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _btf(
    *, with_ops: bool = True, with_local_hash: bool = True, stub_values: tuple[int, ...] = (STUB,)
) -> BTFTypeTable:
    members = [
        _m("func", 0, FUNC),
        _m("next", 0, NEXT),
        _m("flags", 1, FLAGS),
        _m("func_hash", 0, FUNC_HASH),
    ]
    if with_local_hash:
        members.append(_m("local_hash", 2, LOCAL_HASH))
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        BTFType(id=1, kind=BTFKind.INT, name="long unsigned int", size=8),
        BTFType(
            id=2,
            kind=BTFKind.STRUCT,
            name="ftrace_ops_hash",
            size=24,
            members=[_m("notrace_hash", 0, 0)],
        ),
        BTFType(
            id=3,
            kind=BTFKind.STRUCT,
            name="ftrace_ops" if with_ops else "other",
            size=96,
            members=members,
        ),
    ]
    types += [
        BTFType(
            id=4 + i,
            kind=BTFKind.ENUM,
            name="",
            size=4,
            values=[
                BTFEnumValue("FTRACE_OPS_FL_ENABLED", 1),
                BTFEnumValue("FTRACE_OPS_FL_STUB", value),
            ],
        )
        for i, value in enumerate(stub_values)
    ]
    return BTFTypeTable(types)


def _put_ops(
    reads: FakeReads,
    va: int,
    *,
    next_: int = 0,
    flags: int = STUB,
    self_hash: bool = True,
    func: int = STUB_FUNC,
) -> None:
    """Write one ``struct ftrace_ops`` at *va*: the sentinel's shape by default."""
    reads.put(va + NEXT, next_)
    reads.put(va + FLAGS, flags)
    reads.put(va + FUNC, func)
    reads.put(va + FUNC_HASH, va + LOCAL_HASH if self_hash else 0)


def _reads(byteorder: Literal["little", "big"] = "little") -> FakeReads:
    """Memory read like `data_symbols._VaReader`.

    ``ptr`` mirrors `decode_pointer`: 0 for NULL, None for any value that is
    not a kernel-half address, so a flags word such as 0x20 is unreadable
    through it -- the S2alln defect.
    """
    return FakeReads(byteorder=byteorder, pointer_floor=KERNEL_HALF)


def _register(*heads: int) -> DecodedFunction:
    refs = [ref(h, k) for h in heads for k in (DataRefKind.LOAD, DataRefKind.STORE)]
    return body(*refs, ref(TRACE_OP, DataRefKind.STORE))


def _x86_list_func(*, extra_loads: tuple[int, ...] = ()) -> DecodedFunction:
    """Loads the head, compares against the sentinel as a sign-extended imm32."""
    loads = [ref(va, DataRefKind.LOAD) for va in (HEAD, *extra_loads)]
    return body(*loads, immediates=(imm(END - (1 << 64)), imm(0x10)))


def _arm_list_func() -> DecodedFunction:
    """Loads the head, materialises the sentinel with adrp+add."""
    return body(ref(HEAD, DataRefKind.LOAD), ref(END, DataRefKind.ADDRESS_OF))


def _world(
    chain: tuple[int, ...] = (HEAP_OP,), byteorder: Literal["little", "big"] = "little"
) -> FakeReads:
    """Head -> *chain* -> sentinel, plus a sentinel-valued function_trace_op."""
    reads = _reads(byteorder)
    reads.put(HEAD, chain[0] if chain else END)
    reads.put(TRACE_OP, END)
    for node, nxt in zip(chain, (*chain[1:], END), strict=False):
        _put_ops(reads, node, next_=nxt, flags=0x2, self_hash=False)
    _put_ops(reads, END)
    return reads


def _run(
    bodies: FakeSweptBodies | None, reads: FakeReads | None = None, btf: BTFTypeTable | None = None
) -> tuple[dict[str, int], dict[str, str]]:
    return recover_ftrace_pair(
        btf_table=btf or _btf(), reads=reads or _world(), bodies=bodies, word_bytes=8
    )


def _bodies(list_func: DecodedFunction, register: DecodedFunction | None = None) -> FakeSweptBodies:
    return FakeSweptBodies(
        named={
            "arch_ftrace_ops_list_func": list_func,
            "__register_ftrace_function": register or _register(HEAD),
        }
    )


def _assert_both_refused(result: tuple[dict[str, int], dict[str, str]]) -> dict[str, str]:
    found, refusals = result
    assert found == {}
    assert set(refusals) == {FTRACE_OPS_LIST, FTRACE_LIST_END}
    assert refusals[FTRACE_OPS_LIST] == refusals[FTRACE_LIST_END]
    return refusals


def test_x86_compare_immediate_recovers_pair() -> None:
    assert _run(_bodies(_x86_list_func())) == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_arm_address_of_recovers_pair() -> None:
    assert _run(_bodies(_arm_list_func())) == ({FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}, {})


def test_head_pointing_straight_at_sentinel_is_accepted() -> None:
    found, _ = _run(_bodies(_x86_list_func()), _world(chain=()))
    assert found == {FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}


def test_global_ops_decoy_rejected_by_flags() -> None:
    reads = _world()
    _put_ops(reads, GLOBAL_OPS, flags=0x2040)
    list_func = body(
        ref(HEAD, DataRefKind.LOAD),
        ref(END, DataRefKind.ADDRESS_OF),
        ref(GLOBAL_OPS, DataRefKind.ADDRESS_OF),
    )
    assert _run(_bodies(list_func), reads)[0][FTRACE_LIST_END] == END


def test_function_trace_op_decoy_is_never_the_head() -> None:
    found, _ = _run(_bodies(_x86_list_func()))
    assert found[FTRACE_OPS_LIST] == HEAD != TRACE_OP


def test_two_sentinel_shaped_candidates_refuse_both() -> None:
    reads = _world()
    _put_ops(reads, GLOBAL_OPS)
    list_func = body(
        ref(HEAD, DataRefKind.LOAD),
        ref(END, DataRefKind.ADDRESS_OF),
        ref(GLOBAL_OPS, DataRefKind.ADDRESS_OF),
    )
    assert "2 addresses" in _assert_both_refused(_run(_bodies(list_func), reads))[FTRACE_LIST_END]


@pytest.mark.parametrize(
    "field_override",
    [
        {"next_": HEAP_OP},
        {"self_hash": False},
        {"func": 0},
    ],
)
def test_each_sentinel_validator_refuses(field_override: dict[str, int]) -> None:
    reads = _world()
    _put_ops(reads, END, **field_override)  # type: ignore[arg-type]
    if "next_" in field_override:
        _put_ops(reads, HEAP_OP, next_=HEAP_OP, flags=0x2, self_hash=False)
    refusals = _assert_both_refused(_run(_bodies(_x86_list_func()), reads))
    assert "0 addresses" in refusals[FTRACE_LIST_END]


def test_chain_not_reaching_sentinel_refuses_both() -> None:
    reads = _world()
    _put_ops(reads, HEAP_OP, next_=0, flags=0x2, self_hash=False)
    refusals = _assert_both_refused(_run(_bodies(_x86_list_func()), reads))
    assert "does not reach" in refusals[FTRACE_OPS_LIST]


def test_missing_struct_is_absent_by_config() -> None:
    refusals = _assert_both_refused(_run(_bodies(_x86_list_func()), btf=_btf(with_ops=False)))
    assert refusals[FTRACE_OPS_LIST] == FTRACE_ABSENT_BY_CONFIG_WARNING


def test_missing_member_refuses_layout() -> None:
    refusals = _assert_both_refused(
        _run(_bodies(_x86_list_func()), btf=_btf(with_local_hash=False))
    )
    assert refusals[FTRACE_LIST_END] == FTRACE_NO_BTF_LAYOUT_WARNING


@pytest.mark.parametrize("stub_values", [(), (0x20, 0x40)])
def test_missing_or_conflicting_stub_flag_refuses(stub_values: tuple[int, ...]) -> None:
    refusals = _assert_both_refused(
        _run(_bodies(_x86_list_func()), btf=_btf(stub_values=stub_values))
    )
    assert refusals[FTRACE_OPS_LIST] == FTRACE_NO_STUB_FLAG_WARNING


@pytest.mark.parametrize(
    "bodies",
    [
        None,
        FakeSweptBodies(),
        FakeSweptBodies(named={"arch_ftrace_ops_list_func": _x86_list_func()}),
    ],
)
def test_no_code_route_refuses_both(bodies: FakeSweptBodies | None) -> None:
    refusals = _assert_both_refused(_run(bodies))
    assert refusals[FTRACE_OPS_LIST] == FTRACE_NO_CODE_ROUTE_WARNING


def test_two_load_store_targets_refuse_both() -> None:
    bodies = _bodies(_x86_list_func(extra_loads=(TRACE_OP,)), _register(HEAD, TRACE_OP))
    assert "2 addresses" in _assert_both_refused(_run(bodies))[FTRACE_OPS_LIST]


def test_head_not_loaded_by_list_func_refuses_both() -> None:
    list_func = body(ref(END, DataRefKind.ADDRESS_OF))
    assert "0 addresses" in _assert_both_refused(_run(_bodies(list_func)))[FTRACE_OPS_LIST]


def test_small_compare_immediate_is_not_a_candidate() -> None:
    reads = _world()
    _put_ops(reads, 0x10)
    found, _ = _run(_bodies(_x86_list_func()), reads)
    assert found[FTRACE_LIST_END] == END


def test_word_flags_not_kernel_pointer_still_validates() -> None:
    """Regression (S2alln 6.8): ``flags`` is ``unsigned long`` holding 0x20.

    It was read through ``ptr``, which rejects non-kernel values, so the one
    real sentinel at ``...8c40`` was refused with "0 addresses".
    """
    reads = _world()
    assert reads.ptr(END + FLAGS) is None
    found, _ = _run(_bodies(_x86_list_func()), reads)
    assert found == {FTRACE_OPS_LIST: HEAD, FTRACE_LIST_END: END}


def test_big_endian_reader_decodes_word_flags() -> None:
    reads = _world(byteorder="big")
    assert _run(_bodies(_arm_list_func()), reads)[0][FTRACE_LIST_END] == END


def test_wrong_word_flags_refuse() -> None:
    reads = _world()
    _put_ops(reads, END, flags=STUB << 32)
    refusals = _assert_both_refused(_run(_bodies(_x86_list_func()), reads))
    assert "0 addresses" in refusals[FTRACE_LIST_END]


def test_unreadable_flags_refuse() -> None:
    reads = _world()
    reads.forget(END + FLAGS)
    assert (
        "0 addresses"
        in _assert_both_refused(_run(_bodies(_x86_list_func()), reads))[FTRACE_LIST_END]
    )


def test_golden_arm64_swept_bodies_recover_pair() -> None:
    """The real debian-12 6.1.0 arm64 bodies, swept: the head is stored by ``stlr``.

    Before the sweep decoded ``stlr`` the register function only loaded the
    head, so 0 addresses were loaded+stored and the pair was withheld.
    """
    from pakunoda.arch.decode_aarch64 import sweep_data_references
    from tests.unit.arch.test_decode_aarch64_sweep import (
        ARCH_FTRACE_OPS_LIST_FUNC,
        ARCH_FTRACE_OPS_LIST_FUNC_VA,
        REGISTER_FTRACE_FUNCTION,
        REGISTER_FTRACE_FUNCTION_VA,
        golden_code,
    )

    head, end = 0xFFFF80000984EBE0, 0xFFFF80000984EBE8
    bodies = FakeSweptBodies(
        named={
            "arch_ftrace_ops_list_func": sweep_data_references(
                golden_code(ARCH_FTRACE_OPS_LIST_FUNC), ARCH_FTRACE_OPS_LIST_FUNC_VA
            ),
            "__register_ftrace_function": sweep_data_references(
                golden_code(REGISTER_FTRACE_FUNCTION), REGISTER_FTRACE_FUNCTION_VA
            ),
        }
    )
    reads = _reads()
    reads.put(head, end)
    _put_ops(reads, end)
    assert _run(bodies, reads) == ({FTRACE_OPS_LIST: head, FTRACE_LIST_END: end}, {})
