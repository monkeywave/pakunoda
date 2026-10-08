"""Tests for the AArch64 data-reference decoder.

The golden vector (``log_buf_addr_get`` on a 6.x arm64 kernel) was read off a
real image. The variant tests hand-encode the same data reference through every
addressing idiom the decoder models, wrapped in the noise real kernels emit
(``bti c``, ``paciasp``/``autiasp``, the patchable-entry ``mov x9, x30; nop``).
"""

from __future__ import annotations

import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.decode_aarch64 import MAX_FUNCTION_BYTES, decode_data_references

LOAD, STORE = DataRefKind.LOAD, DataRefKind.STORE
ADDR, IMM = DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS

VA = 0xFFFF_8000_0815_E500
TARGET = 0xFFFF_8000_0987_8448

NOP, BTI_C, PACIASP, AUTIASP = 0xD503201F, 0xD503245F, 0xD503233F, 0xD50323BF
MOV_X9_X30 = 0xAA1E03E9
RET, RETAA = 0xD65F03C0, 0xD65F0BFF


# ---------------------------------------------------------------------------
# Encoders (A64 field layouts, enough for the forms under test)
# ---------------------------------------------------------------------------


def adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target >> 12) - (pc >> 12)) & 0x1FFFFF
    return 0x90000000 | (imm & 3) << 29 | (imm >> 2) << 5 | rd


def adr(rd: int, pc: int, target: int) -> int:
    imm = (target - pc) & 0x1FFFFF
    return 0x10000000 | (imm & 3) << 29 | (imm >> 2) << 5 | rd


def add_imm(rd: int, rn: int, imm: int) -> int:
    return 0x91000000 | imm << 10 | rn << 5 | rd


def ldst(base_opcode: int, scale: int, rt: int, rn: int, offset: int) -> int:
    return base_opcode | (offset >> scale) << 10 | rn << 5 | rt


def ldr_x(rt: int, rn: int, off: int) -> int:
    return ldst(0xF9400000, 3, rt, rn, off)


def ldr_w(rt: int, rn: int, off: int) -> int:
    return ldst(0xB9400000, 2, rt, rn, off)


def ldp_x(rt: int, rt2: int, rn: int, off: int, opcode: int = 0xA9400000) -> int:
    return opcode | ((off >> 3) & 0x7F) << 15 | rt2 << 10 | rn << 5 | rt


def movz(rd: int, imm16: int, hw: int) -> int:
    return 0xD2800000 | hw << 21 | imm16 << 5 | rd


def movk(rd: int, imm16: int, hw: int) -> int:
    return 0xF2800000 | hw << 21 | imm16 << 5 | rd


def mov_chain(rd: int, value: int) -> list[int]:
    return [movz(rd, value & 0xFFFF, 0)] + [
        movk(rd, (value >> (16 * hw)) & 0xFFFF, hw) for hw in (1, 2, 3)
    ]


def ldr_literal_x(rt: int, pc: int, target: int) -> int:
    return 0x58000000 | (((target - pc) >> 2) & 0x7FFFF) << 5 | rt


def ldur_x(rt: int, rn: int, simm9: int, mode: int = 0) -> int:
    return 0xF8400000 | (simm9 & 0x1FF) << 12 | mode << 10 | rn << 5 | rt


def mov_x(rd: int, rm: int) -> int:
    return 0xAA0003E0 | rm << 16 | rd


def bl(pc: int, target: int) -> int:
    return 0x94000000 | ((target - pc) >> 2) & 0x3FFFFFF


def words(*ws: int) -> bytes:
    return struct.pack(f"<{len(ws)}I", *ws)


def decode_words(*ws: int, va: int = VA) -> DecodedFunction:
    return decode_data_references(words(*ws), va)


def shapes(result: DecodedFunction) -> list[tuple[DataRefKind, int, int | None, str | None]]:
    return [(r.kind, r.target, r.width, r.dest_reg) for r in result.refs]


# ---------------------------------------------------------------------------
# Golden vector
# ---------------------------------------------------------------------------


def test_golden_log_buf_addr_get() -> None:
    code = bytes.fromhex("e9031eaa 1f2003d5 c0b800d0 3f2303d5 bf2303d5 002442f9 c0035fd6")
    result = decode_data_references(code, 0xFFFF80000815E500)
    assert result.refs == (DataReference(0xFFFF80000815E514, 0xFFFF800009878448, LOAD, 8, "x0"),)
    assert result.complete
    assert result.stop_reason == "ret at 0xffff80000815e518"


def test_golden_adrp_page_decode() -> None:
    # The ADRP word above: immlo=2, immhi=0x5c6 -> +0x171a pages from 0x...815e000.
    assert adrp(0, 0xFFFF80000815E508, 0xFFFF800009878000) == 0xD000B8C0


# ---------------------------------------------------------------------------
# Variant encodings, under every noise prologue/epilogue
# ---------------------------------------------------------------------------

PROLOGUES: dict[str, tuple[int, ...]] = {
    "none": (),
    "bti_c": (BTI_C,),
    "paciasp": (PACIASP,),
    "patchable_entry": (MOV_X9_X30, NOP),
    "patchable_entry_paciasp": (MOV_X9_X30, NOP, PACIASP, BTI_C),
}
EPILOGUES: dict[str, tuple[tuple[int, ...], str]] = {
    "ret": ((RET,), "ret"),
    "autiasp_ret": ((AUTIASP, RET), "ret"),
    "retaa": ((RETAA,), "ret (pointer-authenticated)"),
    "b_tail": ((0x14000010,), "b (tail)"),
    "br_x16": ((0xD61F0200,), "br (tail)"),
}

Shape = tuple[DataRefKind, int, int | None, str | None]


def body_adrp_add(pc: int) -> tuple[list[int], list[Shape]]:
    return [adrp(1, pc, TARGET), add_imm(1, 1, TARGET & 0xFFF)], [(ADDR, TARGET, None, "x1")]


def body_adrp_ldr_x(pc: int) -> tuple[list[int], list[Shape]]:
    return [adrp(0, pc, TARGET), ldr_x(0, 0, TARGET & 0xFFF)], [(LOAD, TARGET, 8, "x0")]


def body_adrp_ldr_w(pc: int) -> tuple[list[int], list[Shape]]:
    target = TARGET & ~3
    return [adrp(2, pc, target), ldr_w(3, 2, target & 0xFFF)], [(LOAD, target, 4, "w3")]


def body_adrp_ldp(pc: int) -> tuple[list[int], list[Shape]]:
    target = TARGET & ~7
    return [adrp(4, pc, target), ldp_x(5, 6, 4, target & 0x1F8)], [
        (LOAD, target & ~0xFFF | (target & 0x1F8), 8, "x5"),
        (LOAD, (target & ~0xFFF | (target & 0x1F8)) + 8, 8, "x6"),
    ]


def body_mov_chain(pc: int) -> tuple[list[int], list[Shape]]:
    del pc
    return [*mov_chain(7, TARGET), ldr_x(8, 7, 0)], [
        (IMM, TARGET, 8, "x7"),
        (LOAD, TARGET, 8, "x8"),
    ]


def body_ldr_literal(pc: int) -> tuple[list[int], list[Shape]]:
    pool = pc + 0x40
    return [ldr_literal_x(0, pc, pool)], [(LOAD, pool, 8, "x0")]


def body_adr(pc: int) -> tuple[list[int], list[Shape]]:
    return [adr(3, pc, pc + 0x1234)], [(ADDR, pc + 0x1234, None, "x3")]


BODIES = {
    "adrp_add": body_adrp_add,
    "adrp_ldr_x": body_adrp_ldr_x,
    "adrp_ldr_w": body_adrp_ldr_w,
    "adrp_ldp": body_adrp_ldp,
    "mov_chain": body_mov_chain,
    "ldr_literal": body_ldr_literal,
    "adr": body_adr,
}


class TestSemanticEquivalence:
    @pytest.mark.parametrize("epilogue_name", sorted(EPILOGUES))
    @pytest.mark.parametrize("prologue_name", sorted(PROLOGUES))
    @pytest.mark.parametrize("body_name", sorted(BODIES))
    def test_body_under_noise(self, body_name: str, prologue_name: str, epilogue_name: str) -> None:
        prologue = PROLOGUES[prologue_name]
        epilogue, reason = EPILOGUES[epilogue_name]
        body, expected = BODIES[body_name](VA + 4 * len(prologue))
        result = decode_words(*prologue, *body, *epilogue)
        assert shapes(result) == expected
        assert result.complete
        assert result.stop_reason.startswith(reason + " at")

    def test_adrp_add_then_load_through_the_address(self) -> None:
        result = decode_words(
            adrp(0, VA, TARGET), add_imm(0, 0, TARGET & 0xFFF), ldr_x(1, 0, 16), RET
        )
        assert shapes(result) == [(ADDR, TARGET, None, "x0"), (LOAD, TARGET + 16, 8, "x1")]

    def test_add_with_lsl_12(self) -> None:
        result = decode_words(adrp(0, VA, TARGET), add_imm(0, 0, 1 | 1 << 12), RET)
        page = TARGET & ~0xFFF
        assert shapes(result) == [(ADDR, page + 0x1000, None, "x0")]


class TestLoadStoreForms:
    def page(self) -> int:
        return adrp(0, VA, TARGET)

    @pytest.mark.parametrize(
        ("word", "kind", "width", "dest", "offset"),
        [
            (0x39400401, LOAD, 1, "w1", 1),  # ldrb w1, [x0, #1]
            (0x79400401, LOAD, 2, "w1", 2),  # ldrh w1, [x0, #2]
            (0xB9800401, LOAD, 4, "x1", 4),  # ldrsw x1, [x0, #4]
            (0x39C00401, LOAD, 1, "w1", 1),  # ldrsb w1, [x0, #1]
            (0xF9000401, STORE, 8, None, 8),  # str x1, [x0, #8]
            (0xB9000401, STORE, 4, None, 4),  # str w1, [x0, #4]
            (0x39000401, STORE, 1, None, 1),  # strb w1, [x0, #1]
            (0xFD400401, LOAD, 8, "d1", 8),  # ldr d1, [x0, #8]
            (0x3DC00401, LOAD, 16, "q1", 16),  # ldr q1, [x0, #16]
        ],
    )
    def test_unsigned_offset(
        self, word: int, kind: DataRefKind, width: int, dest: str | None, offset: int
    ) -> None:
        result = decode_words(self.page(), word, RET)
        assert shapes(result) == [(kind, (TARGET & ~0xFFF) + offset, width, dest)]

    def test_stp(self) -> None:
        result = decode_words(self.page(), ldp_x(1, 2, 0, 16, opcode=0xA9000000), RET)
        page = TARGET & ~0xFFF
        assert shapes(result) == [(STORE, page + 16, 8, None), (STORE, page + 24, 8, None)]

    def test_ldur_negative_offset(self) -> None:
        result = decode_words(self.page(), ldur_x(1, 0, -8), RET)
        assert shapes(result) == [(LOAD, (TARGET & ~0xFFF) - 8, 8, "x1")]

    def test_pre_index_writes_back(self) -> None:
        result = decode_words(self.page(), ldur_x(1, 0, 8, mode=3), ldr_x(2, 0, 0), RET)
        page = TARGET & ~0xFFF
        assert shapes(result) == [(LOAD, page + 8, 8, "x1"), (LOAD, page + 8, 8, "x2")]

    def test_post_index_reads_base_then_writes_back(self) -> None:
        result = decode_words(self.page(), ldur_x(1, 0, 8, mode=1), ldr_x(2, 0, 0), RET)
        page = TARGET & ~0xFFF
        assert shapes(result) == [(LOAD, page, 8, "x1"), (LOAD, page + 8, 8, "x2")]

    def test_register_offset_has_no_constant_target(self) -> None:
        result = decode_words(self.page(), 0xF8616801, RET)  # ldr x1, [x0, x1]
        assert result.refs == ()

    def test_prfm_is_not_a_data_access(self) -> None:
        result = decode_words(self.page(), 0xF9800000, RET)  # prfm pldl1keep, [x0]
        assert result.refs == ()

    def test_ldr_literal_w(self) -> None:
        result = decode_words(0x18000201, RET)  # ldr w1, #0x40
        assert shapes(result) == [(LOAD, VA + 0x40, 4, "w1")]


class TestRegisterTracking:
    def test_bl_clobbers_caller_saved(self) -> None:
        result = decode_words(adrp(0, VA, TARGET), bl(VA + 4, VA + 0x100), ldr_x(1, 0, 0), RET)
        assert result.refs == ()

    def test_bl_preserves_callee_saved(self) -> None:
        result = decode_words(adrp(19, VA, TARGET), bl(VA + 4, VA + 0x100), ldr_x(1, 19, 0), RET)
        assert shapes(result) == [(LOAD, TARGET & ~0xFFF, 8, "x1")]

    def test_blr_clobbers(self) -> None:
        result = decode_words(adrp(0, VA, TARGET), 0xD63F0200, ldr_x(1, 0, 0), RET)
        assert result.refs == ()

    def test_unknown_instruction_invalidates_its_destination(self) -> None:
        madd_x0 = 0x9B020020  # madd x0, x1, x2, x0
        result = decode_words(adrp(0, VA, TARGET), madd_x0, ldr_x(1, 0, 0), RET)
        assert result.refs == ()

    def test_unknown_instruction_leaves_other_registers(self) -> None:
        madd_x3 = 0x9B020023
        result = decode_words(adrp(0, VA, TARGET), madd_x3, ldr_x(1, 0, 0), RET)
        assert len(result.refs) == 1

    def test_compare_and_branch_do_not_invalidate(self) -> None:
        cbz_x0, b_eq = 0xB4000040, 0x54000040
        result = decode_words(adrp(0, VA, TARGET), cbz_x0, b_eq, ldr_x(1, 0, 0), RET)
        assert len(result.refs) == 1

    def test_load_overwrites_its_destination(self) -> None:
        result = decode_words(adrp(0, VA, TARGET), ldr_x(0, 0, 0), ldr_x(1, 0, 0), RET)
        assert len(result.refs) == 1

    def test_mov_register_copies(self) -> None:
        result = decode_words(adrp(0, VA, TARGET), mov_x(5, 0), ldr_x(1, 5, 8), RET)
        assert shapes(result) == [(LOAD, (TARGET & ~0xFFF) + 8, 8, "x1")]

    def test_movk_on_unknown_register_does_not_track(self) -> None:
        result = decode_words(movk(0, 0xFFFF, 3), ldr_x(1, 0, 0), RET)
        assert result.refs == ()


class TestMovChains:
    def test_partial_values_are_not_reported(self) -> None:
        result = decode_words(*mov_chain(0, TARGET), RET)
        assert shapes(result) == [(IMM, TARGET, 8, "x0")]
        assert result.refs[0].insn_va == VA + 12

    def test_interleaved_chains(self) -> None:
        a, b = mov_chain(0, TARGET), mov_chain(1, TARGET + 0x100)
        interleaved = [w for pair in zip(a, b, strict=True) for w in pair]
        result = decode_words(*interleaved, RET)
        assert {(r.target, r.dest_reg) for r in result.refs} == {
            (TARGET, "x0"),
            (TARGET + 0x100, "x1"),
        }

    def test_movn_errno_is_not_an_address(self) -> None:
        movn_x0_minus_12 = 0x92800160  # mov x0, #-12
        assert decode_words(movn_x0_minus_12, RET).refs == ()

    def test_small_constant_is_not_an_address(self) -> None:
        assert decode_words(movz(0, 0x30, 0), RET).refs == ()

    def test_restarted_chain_reports_the_first(self) -> None:
        result = decode_words(*mov_chain(0, TARGET), movz(0, 1, 0), RET)
        assert shapes(result) == [(IMM, TARGET, 8, "x0")]


class TestStopsAndIncompleteInput:
    def test_brk_stops(self) -> None:
        result = decode_words(0xD4210000)  # brk #0x800 (BUG())
        assert result.complete and result.stop_reason.startswith("brk")

    def test_empty(self) -> None:
        assert decode_data_references(b"", VA) == DecodedFunction((), False, "empty input")

    def test_trailing_bytes(self) -> None:
        code = words(adrp(0, VA, TARGET), ldr_x(0, 0, 0)) + b"\xc0\x03"
        result = decode_data_references(code, VA)
        assert not result.complete
        assert "truncated" in result.stop_reason
        assert len(result.refs) == 1

    def test_unterminated(self) -> None:
        result = decode_words(NOP, NOP)
        assert result.stop_reason == "end of buffer without a terminating instruction"
        assert not result.complete

    def test_length_cap(self) -> None:
        result = decode_words(*([NOP] * (MAX_FUNCTION_BYTES // 4 + 1)), RET)
        assert result.stop_reason == f"decode limit of {MAX_FUNCTION_BYTES} bytes"

    def test_conditional_branch_does_not_stop(self) -> None:
        result = decode_words(0x54000040, adrp(0, VA + 4, TARGET), ldr_x(1, 0, 0), RET)
        assert len(result.refs) == 1 and result.complete


class TestProperties:
    @settings(max_examples=400, deadline=None)
    @given(
        code=st.binary(max_size=600),
        va=st.integers(min_value=0, max_value=(1 << 64) - 1024),
    )
    def test_random_bytes_never_raise_and_refs_stay_in_range(self, code: bytes, va: int) -> None:
        result = decode_data_references(code, va)
        for r in result.refs:
            assert va <= r.insn_va < va + len(code)
            assert 0 <= r.target < 1 << 64
        assert result.stop_reason


def test_encoders_agree_with_capstone() -> None:
    """The hand encoders above produce the instructions their names claim."""
    capstone = pytest.importorskip("capstone")
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    cases = {
        add_imm(1, 2, 0x448): "add x1, x2, #0x448",
        ldr_x(1, 0, 16): "ldr x1, [x0, #0x10]",
        ldr_w(3, 2, 8): "ldr w3, [x2, #8]",
        ldp_x(5, 6, 4, 16): "ldp x5, x6, [x4, #0x10]",
        movk(7, 0xFFFF, 3): "movk x7, #0xffff, lsl #48",
        ldur_x(1, 0, -8): "ldur x1, [x0, #-8]",
        mov_x(5, 0): "mov x5, x0",
    }
    for word, text in cases.items():
        insn = next(md.disasm(words(word), VA))
        assert f"{insn.mnemonic} {insn.op_str}" == text
