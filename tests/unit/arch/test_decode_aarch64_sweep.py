"""Tests for the opt-in whole-body AArch64 sweep (`sweep_data_references`).

The default decode stops at the first exit; the sweep steps over every exit,
ends where the function does and reports plain immediates. The golden vectors
were read off debian-12 ``6.1.0-44-cloud-arm64``
(``experiments/dumps/acquired/debian-12_6.1.0-28-arm64.lime``) at the link
addresses its dwarf2json ISF names.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.data_refs import (
    DataReference,
    DataRefKind,
    DecodedFunction,
    ImmediateKind,
    ImmediateOperand,
)
from pakunoda.arch.decode_aarch64 import (
    MAX_SWEEP_BYTES,
    decode_data_references,
    sweep_data_references,
)
from tests.unit.arch.synthetic_aarch64 import LDP_FP_LR, STP_FP_LR
from tests.unit.arch.test_decode_aarch64 import (
    BTI_C,
    MOV_X9_X30,
    NOP,
    PACIASP,
    RET,
    VA,
    add_imm,
    adrp,
    bl,
    ldr_x,
    movk,
    movz,
    words,
)

ADDR, LOAD = DataRefKind.ADDRESS_OF, DataRefKind.LOAD
MOVE, COMPARE = ImmediateKind.MOVE, ImmediateKind.COMPARE
TARGET = 0xFFFF_8000_0987_8448
BRK_BUG = 0xD4210000


def b(pc: int, target: int) -> int:
    return 0x14000000 | ((target - pc) >> 2) & 0x3FFFFFF


def mov_w(rd: int, imm16: int, hw: int = 0) -> int:
    """``movz wN, #imm16, lsl #(16 * hw)``."""
    return 0x52800000 | hw << 21 | imm16 << 5 | rd


def movn_w(rd: int, imm16: int) -> int:
    return 0x12800000 | imm16 << 5 | rd


def movn_x(rd: int, imm16: int) -> int:
    return 0x92800000 | imm16 << 5 | rd


def cmp_imm(rn: int, imm12: int, *, wide: bool, shift12: bool = False) -> int:
    """``cmp wN|xN, #imm12{, lsl 12}`` (``subs wzr|xzr``)."""
    return (0xF100001F if wide else 0x7100001F) | int(shift12) << 22 | imm12 << 10 | rn << 5


def sweep_words(*ws: int, va: int = VA) -> DecodedFunction:
    return sweep_data_references(words(*ws), va)


def at(index: int, va: int = VA) -> int:
    return va + 4 * index


def adrp_ldr(index: int, rd: int = 0) -> list[int]:
    """``adrp xN, TARGET; ldr xN, [xN, #lo]`` placed at word *index*."""
    return [adrp(rd, at(index), TARGET), ldr_x(rd, rd, TARGET & 0xFF8)]


# ---------------------------------------------------------------------------
# Stepping over exits
# ---------------------------------------------------------------------------


def test_early_ret_then_load_is_found_only_by_the_sweep() -> None:
    body = [MOV_X9_X30, NOP, RET, *adrp_ldr(3), RET]
    assert decode_data_references(words(*body), VA).refs == ()
    swept = sweep_words(*body)
    assert swept.refs == (DataReference(at(4), TARGET, LOAD, 8, "x0"),)
    assert swept.complete


def test_adrp_before_ret_pairs_with_add_after_it() -> None:
    swept = sweep_words(adrp(1, VA, TARGET), RET, add_imm(0, 1, TARGET & 0xFFF), RET)
    assert [(r.target, r.kind, r.dest_reg) for r in swept.refs] == [(TARGET, ADDR, "x0")]


def test_brk_and_b_are_stepped_over() -> None:
    swept = sweep_words(BRK_BUG, b(at(1), VA - 0x100), *adrp_ldr(2), RET)
    assert [r.insn_va for r in swept.refs] == [at(3)]


def test_add_through_a_second_register_names_the_final_destination() -> None:
    """``adrp x2; add x2, x2, #lo; add x0, x2, #8``: the register_keyboard_notifier shape."""
    swept = sweep_words(
        RET, adrp(2, at(1), TARGET), add_imm(2, 2, TARGET & 0xFFF), add_imm(0, 2, 8), RET
    )
    assert swept.refs[-1] == DataReference(at(3), TARGET + 8, ADDR, None, "x0")


# ---------------------------------------------------------------------------
# Immediates
# ---------------------------------------------------------------------------


def test_mov_w_immediate_is_a_move_named_by_its_64_bit_register() -> None:
    swept = sweep_words(mov_w(2, 0x1C3), RET)
    assert swept.immediates == (ImmediateOperand(VA, 0x1C3, MOVE, "x2", 4),)


def test_mov_w_with_shift() -> None:
    assert sweep_words(mov_w(1, 0x10, hw=1), RET).immediates[0].value == 0x100000


def test_movn_w_is_the_32_bit_value_sign_extended() -> None:
    swept = sweep_words(movn_w(0, 0x25), RET)
    assert swept.immediates == (ImmediateOperand(VA, -38, MOVE, "x0", 4),)


def test_movz_x_small_constant_is_a_wide_move() -> None:
    assert sweep_words(movz(3, 0x40, 0), RET).immediates == (
        ImmediateOperand(VA, 0x40, MOVE, "x3", 8),
    )


def test_movn_x_is_a_signed_wide_move() -> None:
    assert sweep_words(movn_x(1, 0x25), RET).immediates[0].value == -38


def test_movz_x_extended_by_movk_is_not_a_constant() -> None:
    assert sweep_words(movz(3, 0x8448, 0), movk(3, 0x0987, 1), RET).immediates == ()


def test_compare_immediates() -> None:
    swept = sweep_words(cmp_imm(1, 0x1C3, wide=False), cmp_imm(4, 1, wide=True, shift12=True), RET)
    assert swept.immediates == (
        ImmediateOperand(VA, 0x1C3, COMPARE, "x1", 4),
        ImmediateOperand(at(1), 0x1000, COMPARE, "x4", 8),
    )


def test_default_decode_reports_no_immediates() -> None:
    assert decode_data_references(words(mov_w(2, 0x1C3), RET), VA).immediates == ()


# ---------------------------------------------------------------------------
# Where the function ends
# ---------------------------------------------------------------------------

VA16 = 0xFFFF_8000_0815_E500  # 16-byte aligned


def test_padding_then_paciasp_on_16_bytes_ends_the_function() -> None:
    swept = sweep_words(MOV_X9_X30, NOP, RET, NOP, PACIASP, *adrp_ldr(5), RET, va=VA16)
    assert swept.complete and swept.refs == ()
    assert swept.stop_reason == f"function end (padding) at {at(3, VA16):#x}"


def test_padding_then_bti_c_ends_the_function() -> None:
    swept = sweep_words(RET, NOP, NOP, NOP, BTI_C, *adrp_ldr(5), RET, va=VA16)
    assert swept.stop_reason == f"function end (padding) at {at(1, VA16):#x}"


def test_unpadded_paciasp_after_ret_is_shrink_wrapping_not_an_entry() -> None:
    swept = sweep_words(RET, PACIASP, *adrp_ldr(2), RET, va=VA16)
    assert len(swept.refs) == 1


def test_ftrace_entry_ends_the_function_without_padding() -> None:
    swept = sweep_words(RET, MOV_X9_X30, NOP, *adrp_ldr(3), RET, va=VA16 + 4)
    assert swept.stop_reason == f"function end (padding) at {at(1, VA16 + 4):#x}"
    assert swept.refs == ()


def test_own_ftrace_slot_is_not_a_next_function() -> None:
    assert len(sweep_words(MOV_X9_X30, NOP, *adrp_ldr(2), RET).refs) == 1


def test_shrink_wrapped_frame_after_ret_does_not_end_the_function() -> None:
    """Even padded and 16-aligned, ``stp x29, x30, [sp, #-16]!`` is not an entry."""
    swept = sweep_words(RET, NOP, NOP, NOP, STP_FP_LR, *adrp_ldr(5), LDP_FP_LR, RET, va=VA16)
    assert len(swept.refs) == 1
    assert swept.stop_reason == f"body end at {at(9, VA16):#x}"


def test_sweep_cap() -> None:
    swept = sweep_data_references(words(RET) + words(NOP) * (MAX_SWEEP_BYTES // 4), VA)
    assert not swept.complete
    assert swept.stop_reason == f"sweep cap of {MAX_SWEEP_BYTES} bytes"


def test_body_end_without_a_terminator_is_incomplete() -> None:
    swept = sweep_words(*adrp_ldr(0))
    assert not swept.complete and len(swept.refs) == 1


def test_trailing_partial_word_is_incomplete() -> None:
    swept = sweep_data_references(words(RET) + b"\x00\x00", VA)
    assert not swept.complete
    assert swept.stop_reason.startswith("truncated instruction")


def test_empty_input() -> None:
    assert sweep_data_references(b"", VA).stop_reason == "empty input"


# ---------------------------------------------------------------------------
# Calls and tail calls
# ---------------------------------------------------------------------------


def test_call_targets_accumulate_past_terminators() -> None:
    callee_a, callee_b = VA + 0x10000, VA - 0x20000
    swept = sweep_words(
        MOV_X9_X30,
        bl(at(1), 0xFFFF_8000_0800_0000),
        bl(at(2), callee_a),
        RET,
        bl(at(4), callee_b),
        RET,
    )
    assert swept.call_targets == (callee_a, callee_b)


def test_tail_target_is_the_last_b_leaving_the_body() -> None:
    first, last = VA + 0x10000, VA - 0x40
    swept = sweep_words(b(VA, first), b(at(1), at(3)), b(at(2), last), RET)
    assert swept.tail_target == last


def test_branch_back_into_the_body_is_not_a_tail() -> None:
    assert sweep_words(RET, b(at(1), VA)).tail_target is None


# ---------------------------------------------------------------------------
# Golden vectors (debian-12 6.1.0-44-cloud-arm64, link addresses)
# ---------------------------------------------------------------------------

#: ``register_keyboard_notifier`` at 0xffff8000087d8384, its two padding nops and
#: the next function's ``mov x9, x30; nop; paciasp``.
REGISTER_KEYBOARD_NOTIFIER = (
    0xAA1E03E9,
    0xD503201F,
    0xD503233F,
    0xB00094E2,
    0xA9BF7BFD,
    0x91178042,
    0xAA0003E1,
    0x910003FD,
    0x91002040,
    0x97E3CD3B,
    0xA8C17BFD,
    0xD50323BF,
    0xD65F03C0,
    0xD503201F,
    0xD503201F,
    0xAA1E03E9,
    0xD503201F,
    0xD503233F,
)
#: ``keyboard_notifier_list`` in the same ISF.
KEYBOARD_NOTIFIER_LIST = 0xFFFF800009A755E8

#: ``el0_svc_common.constprop.0`` at 0xffff800008029260 (body only, 244 bytes):
#: ``mov w2, #0x1c3`` is NR_syscalls (451), passed to the inlined invoke_syscall.
EL0_SVC_COMMON = (
    "aa1e03e9 d503201f d503233f a9bd7bfd aa0203e3 910003fd a90153f3 aa0003f3 d5384114 "
    "f9400005 f9400282 f9008805 b9011801 d51b423f 37280222 f278105f 54000321 52803862 "
    "97ffffae d5034fdf f9400280 92783400 926bdc00 b4000080 d51b423f aa1303e0 97ffcd9a "
    "a94153f3 a8c37bfd d50323bf d65f03c0 f9400282 92804001 12804000 720a005f 9a811000 "
    "f9000260 a94153f3 a8c37bfd d50323bf d65f03c0 3100043f 54000180 aa1303e0 f90017e3 "
    "97ffcd1f 2a0003e1 3100041f 54fffd20 f94017e3 aa1303e0 52803862 97ffff8c 17ffffe4 "
    "f9400282 128004a0 928004a1 720a005f 9a811000 f9000260 17ffffef"
)


def test_golden_register_keyboard_notifier() -> None:
    va = 0xFFFF8000087D8384
    swept = sweep_data_references(words(*REGISTER_KEYBOARD_NOTIFIER), va)
    assert swept.refs[-1] == DataReference(va + 0x20, KEYBOARD_NOTIFIER_LIST, ADDR, None, "x0")
    assert swept.stop_reason == "function end (padding) at 0xffff8000087d83b8"


def test_golden_el0_svc_common_passes_nr_syscalls() -> None:
    va = 0xFFFF800008029260
    code = b"".join(int(w, 16).to_bytes(4, "little") for w in EL0_SVC_COMMON.split())
    moves = [i for i in sweep_data_references(code, va).immediates if i.reg == "x2"]
    assert ImmediateOperand(0xFFFF8000080292A4, 0x1C3, MOVE, "x2", 4) in moves
    assert decode_data_references(code, va).immediates == ()


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------

#: Word templates that never form a next-function entry, so the sweep can only
#: end where the default decode would not stop earlier.
_VOCABULARY = st.sampled_from(["adrp", "add", "ldr", "movz", "movw", "ret", "b", "bl", "nop"])


def _word(kind: str, index: int, reg: int) -> int:
    pc = at(index)
    return {
        "adrp": adrp(reg, pc, TARGET),
        "add": add_imm(reg, (reg + 1) % 4, 0x48),
        "ldr": ldr_x(reg, (reg + 1) % 4, 8),
        "movz": movz(reg, 0x1234, 0),
        "movw": mov_w(reg, 0x1C3),
        "ret": RET,
        "b": b(pc, pc + 0x1000),
        "bl": bl(pc, pc - 0x800),
        "nop": NOP,
    }[kind]


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(_VOCABULARY, st.integers(0, 3)), max_size=100))
def test_sweep_extends_the_default_decode(body: list[tuple[str, int]]) -> None:
    code = words(*(_word(kind, i, reg) for i, (kind, reg) in enumerate(body)))
    default = decode_data_references(code, VA)
    swept = sweep_data_references(code, VA)
    assert swept.refs[: len(default.refs)] == default.refs
    assert swept.call_targets[: len(default.call_targets)] == default.call_targets
    assert decode_data_references(code, VA) == default
    assert default.immediates == ()


@settings(max_examples=200, deadline=None)
@given(code=st.binary(max_size=5000), va=st.integers(0, (1 << 64) - 8192))
def test_random_bytes_never_raise(code: bytes, va: int) -> None:
    swept = sweep_data_references(code, va)
    assert all(va <= r.insn_va < va + MAX_SWEEP_BYTES for r in swept.refs)
    assert all(va <= i.insn_va < va + MAX_SWEEP_BYTES for i in swept.immediates)


# ---------------------------------------------------------------------------
# Ordered accesses (ldar/stlr): sweep only
# ---------------------------------------------------------------------------

STORE = DataRefKind.STORE


def stlr(rt: int, rn: int, size: int = 3) -> int:
    """``stlr{b,h} rt, [rn]``; size 3 is a 64-bit ``x`` store."""
    return size << 30 | 0x089FFC00 | rn << 5 | rt


def ldar(rt: int, rn: int, size: int = 3) -> int:
    return stlr(rt, rn, size) | 0x00400000


def _materialise(rd: int) -> list[int]:
    """``adrp xRD, TARGET; add xRD, xRD, #lo12`` at the first two slots."""
    return [adrp(rd, at(0), TARGET), add_imm(rd, rd, TARGET & 0xFFF)]


def test_stlr_through_a_materialised_address_is_a_store() -> None:
    swept = sweep_words(*_materialise(1), stlr(0, 1))
    assert swept.refs[-1] == DataReference(at(2), TARGET, STORE, 8, None)


def test_ldar_is_a_load_and_forgets_its_destination() -> None:
    swept = sweep_words(*_materialise(1), ldar(1, 1, size=2), ldr_x(0, 1, 8))
    assert swept.refs[-1] == DataReference(at(2), TARGET, LOAD, 4, "w1")
    assert len(swept.refs) == 2


def test_stlrb_width_is_one_byte() -> None:
    assert sweep_words(*_materialise(3), stlr(0, 3, size=0)).refs[-1].width == 1


def test_stlr_through_an_unknown_base_reports_nothing() -> None:
    assert sweep_words(stlr(0, 1), RET).refs == ()


def test_default_decode_leaves_ordered_accesses_unreported() -> None:
    code = words(*_materialise(1), stlr(0, 1), RET)
    assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR]


#: ``__register_ftrace_function`` at runtime 0xffff8000082088e4 in the same
#: dump (link 0xffff8000081c88e4, KASLR slide 0x40000), body only.
REGISTER_FTRACE_FUNCTION_VA = 0xFFFF8000082088E4
REGISTER_FTRACE_FUNCTION = (
    "f9400801 37380801 37000741 d503233f a9be7bfd d000b222 910003fd f9000bf3 912f8053 "
    "b940ce63 35000043 37800681 9000b1c3 91000063 eb03001f 540000a3 b000c183 91080063 "
    "eb03001f 540000e3 d000c183 91000063 eb03001f 54000362 b27f0021 f9000801 f945f041 "
    "91002003 c89ffc61 912f8041 c89ffc20 f9400801 f9400002 f9001002 36680101 f9400c01 "
    "b40000c1 f94f0822 b4000262 d0ffffc1 9128d021 f9000001 97ffffa1 b940ce60 35000160 "
    "52800000 f9400bf3 a8c27bfd d50323bf d65f03c0 9000c623 913c6063 eb03001f 54fffc62 "
    "17ffffe4 97ffe1e5 17fffff5 f94f0c21 b5fffda1 17ffffef d4210000 128001e0 d65f03c0 "
    "128001e0 17ffffee 128002a0 d65f03c0"
)
#: ``arch_ftrace_ops_list_func`` at runtime 0xffff8000082026b0, body only.
ARCH_FTRACE_OPS_LIST_FUNC_VA = 0xFFFF8000082026B0
ARCH_FTRACE_OPS_LIST_FUNC = (
    "d503233f d10243ff d5384102 52800105 a9047bfd 910103fd a90553f3 aa0303f4 a9065bf5 "
    "aa0003f5 aa0103f6 a90763f7 f942a844 f9001fe4 d2800004 52800022 d5384104 f9458487 "
    "b9400886 720c0cdf 12183cc0 1a9f07e4 12106000 72101cdf 1a840484 7100001f 1a840484 "
    "4b0400a5 1ac52042 6a07005f 540008c1 2a2203f7 f90043f9 93407ef7 2a070042 d5384100 "
    "f9058402 9000b260 912f8019 91002338 f945f013 f9400a60 37280340 377005e0 a900ffff "
    "a901ffff a902ffff b4000654 f9402e60 910043e1 f9400400 c89ffc20 f9402e60 910023e1 "
    "f9400000 c89ffc20 a9408be1 aa1503e0 97fffd86 72001c1f 54000100 f9400264 b4000564 "
    "aa1403e3 aa1303e2 aa1603e1 aa1503e0 d63f0080 f9400673 f100027f fa581264 54fffc41 "
    "d5384101 f9458420 8a170000 f9058420 f94043f9 d5384100 f9401fe2 f942a801 eb010042 "
    "d2800001 54000461 a9447bfd a94553f3 a9465bf5 a94763f7 910243ff d50323bf d65f03c0 "
    "97fdea4e 72001c1f 54fffd00 a900ffff a901ffff a902ffff b5fffa14 f9400a60 3617f9c0 "
    "17ffffe1 374ffd27 92804017 52804002 f90043f9 17ffffba d4210000 f0fff343 912ef063 "
    "52800024 aa1303e2 aa1303e1 b00062c0 91380000 f9006323 29197f24 94274d5d 17ffffd4 "
    "f90043f9 94278f4a d503201f"
)
#: Runtime ``ftrace_ops_list`` (ISF 0xffff80000980ebe0 + slide 0x40000).
FTRACE_OPS_LIST_RUNTIME = 0xFFFF80000984EBE0


def golden_code(hex_words: str) -> bytes:
    return b"".join(int(w, 16).to_bytes(4, "little") for w in hex_words.split())


def test_golden_register_ftrace_function_stores_the_list_head() -> None:
    code = golden_code(REGISTER_FTRACE_FUNCTION)
    swept = sweep_data_references(code, REGISTER_FTRACE_FUNCTION_VA)
    store = DataReference(0xFFFF80000820895C, FTRACE_OPS_LIST_RUNTIME, STORE, 8, None)
    assert store in swept.refs
    default = decode_data_references(code, REGISTER_FTRACE_FUNCTION_VA)
    assert all(r.kind != STORE for r in default.refs)
