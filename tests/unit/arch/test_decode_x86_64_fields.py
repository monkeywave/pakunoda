"""Tests for the x86-64 symbolic field-access tracker (`decode_field_accesses`).

The bodies are hand-assembled from the encodings a kernel build emits for
``arg->field`` and ``current->field``; every expected displacement is read off
the encoding, not off the decoder. The regression block proves the shared
sweep loop changed nothing the plain sweep and default decode report.
"""

from __future__ import annotations

import dataclasses
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction
from pakunoda.arch.decode_x86_64 import (
    decode_data_references,
    decode_field_accesses,
    sweep_data_references,
)
from pakunoda.arch.field_access import FieldAccess, SymbolicBase
from pakunoda.arch.x86_64 import X86_64Arch
from tests.unit.arch.test_decode_x86_64 import CROSS_CHECK_CORPUS, GOLDEN
from tests.unit.arch.test_decode_x86_64_sweep import (
    DO_SYSCALL_64,
    DO_SYSCALL_64_VA,
    KBD_61,
    KBD_61_VA,
    KBD_65,
    KBD_65_VA,
    SNIPPETS,
    SYMBOL_PUT_ADDR,
    SYMBOL_PUT_ADDR_VA,
)

LOAD, STORE, ADDR = DataRefKind.LOAD, DataRefKind.STORE, DataRefKind.ADDRESS_OF
ARGS = X86_64Arch().arg_registers
VA = 0xFFFF_FFFF_8100_0000
ARG0, ARG1 = SymbolicBase.arg(0), SymbolicBase.arg(1)
CURRENT = SymbolicBase.current()
#: A per-CPU offset as kallsyms states ``current_task`` in the absolute-SIB era.
CURRENT_TASK_OFFSET = 0x0001_FBC0
#: A slid ``pcpu_hot`` VA as kallsyms states it in the ``%gs:sym(%rip)`` era.
PCPU_HOT = 0xFFFF_FFFF_8340_0000

LOAD_RAX_ARG0_AD0 = "48 8b 87 d0 0a 00 00"  # mov rax, [rdi+0xad0]
CALL = "e8 00 01 00 00"  # call rel32
RET = "c3"


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def fields(text: str, current_vas: tuple[int, ...] = ()) -> tuple[FieldAccess, ...]:
    """The field accesses of the body *text* (hex), decoded at `VA`."""
    code = h(text)
    return decode_field_accesses(
        code, VA, arg_registers=ARGS, current_task_vas=current_vas
    ).field_accesses


def shapes(text: str, current_vas: tuple[int, ...] = ()) -> list[tuple[str, int, int]]:
    """(base described, disp, offset) of each field access of *text*."""
    return [(f.base.describe(), f.disp, f.offset) for f in fields(text, current_vas)]


def gs_absolute(disp32: int) -> str:
    """``mov rax, gs:[disp32]`` (SIB, no base, no index)."""
    return "65 48 8b 04 25" + struct.pack("<I", disp32).hex()


def gs_rip(at: int, target: int) -> str:
    """``mov rax, gs:[rip + rel32]`` at offset *at* of a body at `VA`, naming *target*."""
    return "65 48 8b 05" + struct.pack("<i", target - (VA + at + 8)).hex()


# ---------------------------------------------------------------------------
# Accesses through an argument
# ---------------------------------------------------------------------------


class TestArgumentAccesses:
    def test_load_through_rdi(self) -> None:
        assert fields(LOAD_RAX_ARG0_AD0) == (FieldAccess(VA, ARG0, 0xAD0, 8, LOAD, "rax"),)

    def test_loaded_pointer_becomes_a_deref_base(self) -> None:
        accesses = fields(LOAD_RAX_ARG0_AD0 + "48 8b 40 08")
        assert accesses[1] == FieldAccess(
            VA + 7, SymbolicBase.deref(ARG0, 0xAD0), 8, 8, LOAD, "rax"
        )

    def test_deref_goes_one_level_deep_only(self) -> None:
        body = LOAD_RAX_ARG0_AD0 + "48 8b 40 08" + "48 8b 00"  # then mov rax, [rax]
        assert len(fields(body)) == 2

    def test_byte_store(self) -> None:
        assert fields("88 87 28 0b 00 00") == (FieldAccess(VA, ARG0, 0xB28, 1, STORE, None),)

    def test_rsi_is_arg1(self) -> None:
        assert shapes("48 8b 46 18") == [("arg1", 0x18, 0x18)]
        assert fields("48 8b 46 18")[0].base == ARG1

    def test_index_register_emits_nothing(self) -> None:
        assert fields("48 8b 04 c7") == ()  # mov rax, [rdi+rax*8]

    def test_rip_relative_emits_nothing_symbolic(self) -> None:
        result = decode_field_accesses(h("48 8b 05 10 00 00 00"), VA, arg_registers=ARGS)
        assert result.field_accesses == () and len(result.refs) == 1

    def test_segment_override_emits_nothing(self) -> None:
        assert fields("65 48 8b 47 08") == ()  # mov rax, gs:[rdi+8]


class TestShiftedBases:
    def test_lea_is_address_of_then_carries_the_shift(self) -> None:
        accesses = fields("48 8d 97 d0 08 00 00" + "48 8b 02")
        assert accesses[0] == FieldAccess(VA, ARG0, 0x8D0, None, ADDR, "rdx")
        assert (accesses[1].base, accesses[1].disp, accesses[1].offset) == (
            ARG0.shifted(0x8D0),
            0,
            0x8D0,
        )

    def test_sub_imm8_gives_a_negative_offset(self) -> None:
        assert shapes("48 83 ef 08" + "48 8b 07") == [("arg0-0x8", 0, -8)]

    def test_add_imm8(self) -> None:
        assert shapes("48 83 c7 10" + "48 8b 07") == [("arg0+0x10", 0, 0x10)]

    def test_add_imm32(self) -> None:
        assert shapes("48 81 c7 00 01 00 00" + "48 8b 47 08") == [("arg0+0x100", 8, 0x108)]

    def test_shifted_base_is_not_dereferenced(self) -> None:
        body = "48 83 c7 10" + "48 8b 07" + "48 8b 00"  # rax := [arg0+0x10], then [rax]
        assert len(fields(body)) == 1

    def test_32_bit_add_drops_the_base(self) -> None:
        assert fields("83 c7 10" + "48 8b 07") == ()  # add edi, 0x10 zero-extends


# ---------------------------------------------------------------------------
# Register copies, calls, the preamble and exits
# ---------------------------------------------------------------------------


class TestRegisterLifetimes:
    def test_callee_saved_copy_survives_a_call(self) -> None:
        body = "48 89 fb" + CALL + "48 8b 43 10" + "48 8b 47 10"
        assert shapes(body) == [("arg0", 0x10, 0x10)]
        assert fields(body)[0].insn_va == VA + 8

    def test_fentry_call_in_the_preamble_keeps_rdi(self) -> None:
        assert shapes("f3 0f 1e fa" + CALL + "48 8b 47 08") == [("arg0", 8, 8)]

    def test_frame_pointer_prologue_keeps_rdi(self) -> None:
        # push rbp; mov rbp, rsp; mov rax, [rdi+8]; mov rax, [rbp+8]: rbp is no base
        assert shapes("55 48 89 e5 48 8b 47 08 48 8b 45 08") == [("arg0", 8, 8)]

    def test_overwritten_argument_is_forgotten(self) -> None:
        assert fields("31 ff" + "48 8b 47 08") == ()  # xor edi, edi

    def test_xchg_clears_everything(self) -> None:
        assert fields("48 87 fe" + "48 8b 47 08" + "48 8b 46 08") == ()  # xchg rsi, rdi

    def test_a_mid_body_ret_neither_stops_the_sweep_nor_drops_bases(self) -> None:
        assert shapes(LOAD_RAX_ARG0_AD0 + RET + "48 8b 47 08" + RET) == [
            ("arg0", 0xAD0, 0xAD0),
            ("arg0", 8, 8),
        ]

    def test_unknown_arg_register_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="xmm0"):
            decode_field_accesses(h(RET), VA, arg_registers=("xmm0",))


# ---------------------------------------------------------------------------
# The current task
# ---------------------------------------------------------------------------

THEN_LOAD_COMM = "48 8b 80 d0 0a 00 00"  # mov rax, [rax+0xad0]


class TestCurrentTask:
    def test_absolute_gs_load(self) -> None:
        body = gs_absolute(CURRENT_TASK_OFFSET) + THEN_LOAD_COMM
        assert shapes(body, (CURRENT_TASK_OFFSET,)) == [("current", 0xAD0, 0xAD0)]

    def test_rip_relative_gs_load(self) -> None:
        body = gs_rip(0, PCPU_HOT) + THEN_LOAD_COMM
        assert shapes(body, (PCPU_HOT,)) == [("current", 0xAD0, 0xAD0)]

    def test_unknown_address_is_no_current(self) -> None:
        assert fields(gs_absolute(CURRENT_TASK_OFFSET) + THEN_LOAD_COMM) == ()
        assert fields(gs_rip(0, PCPU_HOT) + THEN_LOAD_COMM, (PCPU_HOT + 8,)) == ()

    def test_current_field_pointer_is_a_deref(self) -> None:
        body = gs_absolute(CURRENT_TASK_OFFSET) + THEN_LOAD_COMM + "48 8b 40 10"
        accesses = fields(body, (CURRENT_TASK_OFFSET,))
        assert accesses[1].base == SymbolicBase.deref(CURRENT, 0xAD0)

    def test_without_gs_it_is_no_current(self) -> None:
        body = "48 8b 04 25" + struct.pack("<I", CURRENT_TASK_OFFSET).hex() + THEN_LOAD_COMM
        assert fields(body, (CURRENT_TASK_OFFSET,)) == ()


class TestArchDelegation:
    def test_x86_64_arch_delegates_with_its_abi(self) -> None:
        arch, code = X86_64Arch(), h("48 8b 46 18" + RET)
        assert arch.decode_field_accesses(code, VA) == decode_field_accesses(
            code, VA, arg_registers=ARGS
        )

    def test_current_task_symbols(self) -> None:
        assert X86_64Arch().current_task_symbols == ("current_task", "pcpu_hot")


# ---------------------------------------------------------------------------
# Regression: the absolute decode and the plain sweep are unchanged
# ---------------------------------------------------------------------------

GOLDEN_BODIES = [
    *GOLDEN,
    (KBD_61_VA, KBD_61),
    (DO_SYSCALL_64_VA, DO_SYSCALL_64),
    (SYMBOL_PUT_ADDR_VA, SYMBOL_PUT_ADDR),
    (KBD_65_VA, KBD_65 + b"\xcc" * 64),
    *((VA, code) for code in CROSS_CHECK_CORPUS),
]


def _without_fields(result: DecodedFunction) -> DecodedFunction:
    return dataclasses.replace(result, field_accesses=())


@pytest.mark.parametrize(("va", "code"), GOLDEN_BODIES)
def test_golden_bodies_are_unchanged(va: int, code: bytes) -> None:
    swept = sweep_data_references(code, va)
    assert swept.field_accesses == ()
    assert decode_data_references(code, va).field_accesses == ()
    assert _without_fields(decode_field_accesses(code, va, arg_registers=ARGS)) == swept


@settings(max_examples=200, deadline=None)
@given(st.lists(st.sampled_from(SNIPPETS), max_size=120))
def test_field_decode_is_the_sweep_plus_fields(parts: list[bytes]) -> None:
    code = b"".join(parts)
    result = decode_field_accesses(code, VA, arg_registers=ARGS)
    assert _without_fields(result) == sweep_data_references(code, VA)
    assert all(VA <= f.insn_va < VA + len(code) for f in result.field_accesses)


# ---------------------------------------------------------------------------
# Cross-check against capstone (test-only oracle, skipped when absent)
# ---------------------------------------------------------------------------

CAPSTONE_BODY = (
    "f3 0f 1e fa 0f 1f 44 00 00 55 48 89 e5 48 8b 87 d0 0a 00 00 88 87 28 0b 00 00"
    " 48 8b 46 18 48 8d 97 d0 08 00 00 48 8b 04 c7 c3"
)


def _capstone_rdi_rsi_displacements(code: bytes) -> list[tuple[int, int]]:
    capstone = pytest.importorskip("capstone")
    x86 = pytest.importorskip("capstone.x86")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    names = {x86.X86_REG_RDI: 0, x86.X86_REG_RSI: 1}
    found = []
    for insn in md.disasm(code, VA):
        for op in insn.operands:
            mem = op.mem if op.type == x86.X86_OP_MEM else None
            if mem is not None and mem.base in names and mem.index == 0 and not mem.segment:
                found.append((insn.address, mem.disp))
    return found


def test_argument_displacements_match_capstone() -> None:
    expected = _capstone_rdi_rsi_displacements(h(CAPSTONE_BODY))
    assert [(f.insn_va, f.disp) for f in fields(CAPSTONE_BODY)] == expected
