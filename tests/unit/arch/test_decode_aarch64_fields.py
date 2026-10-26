"""Tests for the AArch64 symbolic field-access tracker (`decode_field_accesses`).

The sweep is seeded with ``x0``-``x7`` as the function's arguments, and every
load, store or ``add`` through a register holding a symbolic base is reported
as a `FieldAccess`. The regression half proves the tracker changes nothing
else: on every golden body of the decoder and sweep tests, the field sweep
minus its ``field_accesses`` equals the plain sweep, and the plain sweep
reports no field access at all.
"""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.decode_aarch64 import decode_field_accesses, sweep_data_references
from pakunoda.arch.field_access import BaseKind, FieldAccess, SymbolicBase
from tests.unit.arch.test_decode_aarch64 import (
    BODIES,
    BTI_C,
    EPILOGUES,
    MOV_X9_X30,
    PACIASP,
    PROLOGUES,
    RET,
    TARGET,
    VA,
    add_imm,
    adrp,
    bl,
    ldp_x,
    ldr_w,
    ldr_x,
    ldst,
    ldur_x,
    mov_x,
    movz,
    words,
)
from tests.unit.arch.test_decode_aarch64_sweep import (
    ARCH_FTRACE_OPS_LIST_FUNC,
    ARCH_FTRACE_OPS_LIST_FUNC_VA,
    EL0_SVC_COMMON,
    REGISTER_FTRACE_FUNCTION,
    REGISTER_FTRACE_FUNCTION_VA,
    REGISTER_KEYBOARD_NOTIFIER,
    golden_code,
)

LOAD, STORE, ADDR = DataRefKind.LOAD, DataRefKind.STORE, DataRefKind.ADDRESS_OF
ARGS = tuple(f"x{n}" for n in range(8))
ARG0, ARG1, CURRENT = SymbolicBase.arg(0), SymbolicBase.arg(1), SymbolicBase.current()
OTHER = 0xFFFF_8000_0815_F000


# ---------------------------------------------------------------------------
# Encoders on top of `test_decode_aarch64`'s
# ---------------------------------------------------------------------------


def sub_imm(rd: int, rn: int, imm: int) -> int:
    return 0xD1000000 | imm << 10 | rn << 5 | rd


def mrs_sp_el0(rt: int) -> int:
    return 0xD5384100 | rt


def strb(rt: int, rn: int, off: int) -> int:
    return ldst(0x39000000, 0, rt, rn, off)


def ldrh(rt: int, rn: int, off: int) -> int:
    return ldst(0x79400000, 1, rt, rn, off)


def ldrsw(rt: int, rn: int, off: int) -> int:
    return ldst(0xB9800000, 2, rt, rn, off)


def str_x(rt: int, rn: int, off: int) -> int:
    return ldst(0xF9000000, 3, rt, rn, off)


def stp_x(rt: int, rt2: int, rn: int, off: int, opcode: int = 0xA9000000) -> int:
    return ldp_x(rt, rt2, rn, off, opcode)


def ldar_x(rt: int, rn: int) -> int:
    return 0xC8DFFC00 | rn << 5 | rt


def ldr_x_register(rt: int, rn: int, rm: int) -> int:
    """``ldr xT, [xN, xM]``."""
    return 0xF8606800 | rm << 16 | rn << 5 | rt


#: ``stp x29, x30, [sp, #-0x20]!``: a frame push.
FRAME_PUSH = stp_x(29, 30, 31, -0x20, opcode=0xA9800000)


def at(index: int) -> int:
    return VA + 4 * index


def fields(*ws: int, va: int = VA) -> tuple[FieldAccess, ...]:
    return decode_field_accesses(words(*ws), va, arg_registers=ARGS).field_accesses


def access(
    index: int,
    base: SymbolicBase,
    disp: int,
    width: int | None,
    kind: DataRefKind,
    dest: str | None,
) -> FieldAccess:
    return FieldAccess(at(index), base, disp, width, kind, dest)


# ---------------------------------------------------------------------------
# Loads, stores and widths
# ---------------------------------------------------------------------------


def test_ldr_x_from_an_argument_loads_and_names_the_dereference() -> None:
    deref = SymbolicBase.deref(ARG0, 0xAD0)
    assert fields(ldr_x(1, 0, 0xAD0), ldr_x(2, 1, 8), RET) == (
        access(0, ARG0, 0xAD0, 8, LOAD, "x1"),
        access(1, deref, 8, 8, LOAD, "x2"),
    )
    assert deref.key == "deref(arg0+0xad0)"


def test_strb_is_a_one_byte_store() -> None:
    assert fields(strb(1, 0, 0xB28), RET) == (access(0, ARG0, 0xB28, 1, STORE, None),)


@pytest.mark.parametrize(
    ("word", "width", "dest"),
    [(ldrh(1, 0, 0x10), 2, "w1"), (ldrsw(1, 0, 0x10), 4, "x1"), (ldr_w(1, 0, 0x10), 4, "w1")],
    ids=["ldrh", "ldrsw", "ldr_w"],
)
def test_narrow_loads_have_their_width_and_name_no_dereference(
    word: int,
    width: int,
    dest: str,
) -> None:
    assert fields(word, ldr_x(2, 1, 0), RET) == (access(0, ARG0, 0x10, width, LOAD, dest),)


def test_store_of_an_argument_into_another() -> None:
    assert fields(str_x(1, 0, 0x18), RET) == (access(0, ARG0, 0x18, 8, STORE, None),)


def test_a_dereference_is_one_level_only() -> None:
    got = fields(ldr_x(1, 0, 0x20), ldr_x(2, 1, 0x30), ldr_x(3, 2, 0x40), RET)
    assert [a.insn_va for a in got] == [at(0), at(1)]


def test_load_through_a_dereference_with_the_same_register() -> None:
    got = fields(ldr_x(0, 0, 0x8A8), ldr_x(1, 0, 0x10), RET)
    assert got[1].base == SymbolicBase.deref(ARG0, 0x8A8)


# ---------------------------------------------------------------------------
# Shifting a base: add, sub, write-back
# ---------------------------------------------------------------------------


def test_add_is_an_address_of_and_shifts_the_base() -> None:
    got = fields(add_imm(1, 0, 0x8D0), ldr_x(2, 1, 0), RET)
    assert got[0] == access(0, ARG0, 0x8D0, None, ADDR, "x1")
    assert got[1] == access(1, ARG0.shifted(0x8D0), 0, 8, LOAD, "x2")
    assert got[1].offset == 0x8D0


def test_a_load_through_a_shifted_base_names_no_dereference() -> None:
    got = fields(add_imm(1, 0, 0x8D0), ldr_x(2, 1, 0), ldr_x(3, 2, 8), RET)
    assert len(got) == 2


def test_sub_shifts_the_base_down() -> None:
    got = fields(sub_imm(0, 0, 8), ldr_x(1, 0, 0x10), RET)
    assert got == (access(1, ARG0.shifted(-8), 0x10, 8, LOAD, "x1"),)
    assert got[0].offset == 8


def test_sub_on_an_absolute_base_still_forgets_it() -> None:
    swept = decode_field_accesses(
        words(adrp(1, at(0), TARGET), sub_imm(1, 1, 8), ldr_x(2, 1, 0), RET),
        VA,
        arg_registers=ARGS,
    )
    assert swept.refs == () and swept.field_accesses == ()


def test_pre_index_write_back_shifts_the_base() -> None:
    got = fields(ldur_x(1, 0, 0x10, mode=3), ldr_x(2, 0, 8), RET)
    assert got == (
        access(0, ARG0, 0x10, 8, LOAD, "x1"),
        access(1, ARG0.shifted(0x10), 8, 8, LOAD, "x2"),
    )


def test_post_index_accesses_offset_zero_then_shifts() -> None:
    got = fields(ldur_x(1, 0, 0x10, mode=1), ldr_x(2, 0, 0), RET)
    assert [(a.offset, a.base.delta) for a in got] == [(0, 0), (0x10, 0x10)]


# ---------------------------------------------------------------------------
# current, pairs, ordered and register-offset forms
# ---------------------------------------------------------------------------


def test_mrs_sp_el0_is_current() -> None:
    got = fields(mrs_sp_el0(0), ldr_x(1, 0, 0x9A8), RET)
    assert got[0] == access(1, CURRENT, 0x9A8, 8, LOAD, "x1")
    assert got[0].base.kind is BaseKind.CURRENT


def test_other_mrs_forgets_the_register() -> None:
    mrs_tpidr_el1 = 0xD538D080
    assert fields(mrs_tpidr_el1, ldr_x(1, 0, 8), RET) == ()


def test_ldp_is_two_accesses_one_slot_apart() -> None:
    assert fields(ldp_x(1, 2, 0, 0x20), RET) == (
        access(0, ARG0, 0x20, 8, LOAD, "x1"),
        access(0, ARG0, 0x28, 8, LOAD, "x2"),
    )


def test_ldp_destinations_are_forgotten_not_dereferenced() -> None:
    assert len(fields(ldp_x(1, 2, 0, 0x20), ldr_x(3, 1, 0), RET)) == 2


def test_stp_through_an_argument_is_two_stores() -> None:
    got = fields(stp_x(1, 2, 0, 0x30), RET)
    assert [(a.disp, a.kind) for a in got] == [(0x30, STORE), (0x38, STORE)]


def test_frame_push_emits_nothing() -> None:
    assert fields(FRAME_PUSH, mov_x(29, 31), RET) == ()


def test_ldar_is_an_offset_zero_load() -> None:
    assert fields(ldar_x(1, 0), RET) == (access(0, ARG0, 0, 8, LOAD, "x1"),)


def test_register_offset_load_emits_nothing_and_forgets() -> None:
    assert fields(ldr_x_register(1, 0, 2), ldr_x(3, 1, 0), RET) == ()


# ---------------------------------------------------------------------------
# Calls, the preamble and register copies
# ---------------------------------------------------------------------------


def test_pac_bti_ftrace_preamble_keeps_the_arguments() -> None:
    got = fields(PACIASP, BTI_C, MOV_X9_X30, bl(at(3), OTHER), ldr_x(1, 0, 0x10), RET)
    assert got == (access(4, ARG0, 0x10, 8, LOAD, "x1"),)


def test_call_drops_x0_but_a_callee_saved_copy_survives() -> None:
    got = fields(
        mov_x(19, 0),
        FRAME_PUSH,
        bl(at(2), OTHER),
        ldr_x(1, 0, 8),
        ldr_x(1, 19, 0x10),
        RET,
    )
    assert got == (access(4, ARG0, 0x10, 8, LOAD, "x1"),)


def test_mov_from_an_untracked_register_drops_the_base() -> None:
    assert fields(mov_x(0, 9), ldr_x(1, 0, 8), RET) == ()


def test_absolute_overwrite_drops_the_base() -> None:
    assert fields(movz(1, 0x10, 0), ldr_x(2, 1, 8), RET) == ()


def test_second_argument_is_arg1() -> None:
    assert fields(ldr_x(2, 1, 8), RET)[0].base == ARG1


def test_absolute_refs_unchanged_beside_symbolic_fields() -> None:
    ws = (adrp(1, at(0), TARGET), ldr_x(2, 1, TARGET & 0xFFF), ldr_x(3, 0, 0x40), RET)
    swept = decode_field_accesses(words(*ws), VA, arg_registers=ARGS)
    assert swept.refs == (DataReference(at(1), TARGET, LOAD, 8, "x2"),)
    assert swept.field_accesses == (access(2, ARG0, 0x40, 8, LOAD, "x3"),)


def test_no_argument_registers_still_tracks_current() -> None:
    swept = decode_field_accesses(
        words(ldr_x(1, 0, 8), mrs_sp_el0(2), ldr_x(3, 2, 8), RET),
        VA,
        arg_registers=(),
    )
    assert [a.base for a in swept.field_accesses] == [CURRENT]


@pytest.mark.parametrize("name", ["w0", "rdi", "x31", "sp", "x"])
def test_non_x_register_name_is_rejected(name: str) -> None:
    with pytest.raises(ValueError, match="argument register"):
        decode_field_accesses(words(RET), VA, arg_registers=(name,))


def test_arch_delegates_with_its_argument_registers() -> None:
    arch = AArch64Arch()
    code = words(ldr_x(1, 7, 8), RET)
    assert arch.decode_field_accesses(code, VA, current_task_vas={VA}).field_accesses == (
        access(0, SymbolicBase.arg(7), 8, 8, LOAD, "x1"),
    )
    assert arch.current_task_symbols == ()


def test_golden_arch_ftrace_ops_list_func_reads_current() -> None:
    code = golden_code(ARCH_FTRACE_OPS_LIST_FUNC)
    got = decode_field_accesses(code, ARCH_FTRACE_OPS_LIST_FUNC_VA, arg_registers=ARGS)
    assert any(a.base == CURRENT for a in got.field_accesses)


# ---------------------------------------------------------------------------
# Regression: the tracker changes nothing but field_accesses
# ---------------------------------------------------------------------------


def _golden_bodies() -> list[tuple[bytes, int]]:
    bodies = [
        (
            golden_code("e9031eaa 1f2003d5 c0b800d0 3f2303d5 bf2303d5 002442f9 c0035fd6"),
            0xFFFF80000815E500,
        ),
        (words(*REGISTER_KEYBOARD_NOTIFIER), 0xFFFF8000087D8384),
        (golden_code(EL0_SVC_COMMON), 0xFFFF800008029260),
        (golden_code(REGISTER_FTRACE_FUNCTION), REGISTER_FTRACE_FUNCTION_VA),
        (golden_code(ARCH_FTRACE_OPS_LIST_FUNC), ARCH_FTRACE_OPS_LIST_FUNC_VA),
    ]
    for prologue in PROLOGUES.values():
        for epilogue, _ in EPILOGUES.values():
            for build in BODIES.values():
                pc = VA + 4 * len(prologue)
                bodies.append((words(*prologue, *build(pc)[0], *epilogue), VA))
    return bodies


def _assert_unchanged(code: bytes, va: int) -> None:
    plain = sweep_data_references(code, va)
    tracked = decode_field_accesses(code, va, arg_registers=ARGS)
    assert dataclasses.replace(tracked, field_accesses=()) == plain
    assert plain.field_accesses == ()


@pytest.mark.parametrize(("code", "va"), _golden_bodies())
def test_golden_bodies_are_unchanged_by_the_tracker(code: bytes, va: int) -> None:
    _assert_unchanged(code, va)


@settings(max_examples=300, deadline=None)
@given(code=st.binary(max_size=256), va=st.integers(0, (1 << 64) - 1))
def test_random_bytes_are_unchanged_by_the_tracker(code: bytes, va: int) -> None:
    _assert_unchanged(code, va & ~3)


def test_plain_sweep_never_tracks_current() -> None:
    swept: DecodedFunction = sweep_data_references(words(mrs_sp_el0(0), ldr_x(1, 0, 8), RET), VA)
    assert swept.field_accesses == ()


# ---------------------------------------------------------------------------
# The new encoders, against Capstone (skipped where it is not installed)
# ---------------------------------------------------------------------------


def test_new_encoders_agree_with_capstone() -> None:
    capstone = pytest.importorskip("capstone")
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    cases = {
        sub_imm(0, 0, 8): "sub x0, x0, #8",
        mrs_sp_el0(0): "mrs x0, sp_el0",
        strb(1, 0, 0xB28): "strb w1, [x0, #0xb28]",
        ldrh(1, 0, 0x10): "ldrh w1, [x0, #0x10]",
        ldrsw(1, 0, 0x10): "ldrsw x1, [x0, #0x10]",
        str_x(1, 0, 0x18): "str x1, [x0, #0x18]",
        stp_x(1, 2, 0, 0x30): "stp x1, x2, [x0, #0x30]",
        FRAME_PUSH: "stp x29, x30, [sp, #-0x20]!",
        ldar_x(1, 0): "ldar x1, [x0]",
        ldr_x_register(1, 0, 2): "ldr x1, [x0, x2]",
        ldur_x(1, 0, 0x10, mode=3): "ldr x1, [x0, #0x10]!",
    }
    for word, text in cases.items():
        insn = next(md.disasm(words(word), VA))
        assert f"{insn.mnemonic} {insn.op_str}" == text
