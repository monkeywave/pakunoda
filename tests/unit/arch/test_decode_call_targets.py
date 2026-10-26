"""`DecodedFunction.call_targets` / `tail_target` on both decoders.

Direct calls and a terminating direct jump that leaves the decoded range
are recorded; the ftrace entry slot (x86 ``call __fentry__`` at the entry,
arm64 ``mov x9, x30; bl`` after optional ``bti``/``paciasp``) that
`entry_preamble_end` delimits is not; only decoded instructions count.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch import decode_aarch64, decode_x86_64
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import DecodedFunction
from pakunoda.arch.mips import MIPS32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from tests.unit.arch.test_decode_aarch64 import (
    BTI_C,
    MOV_X9_X30,
    NOP,
    PACIASP,
    RET,
    adrp,
    bl,
    ldr_x,
    words,
)

X86_VA = 0xFFFF_FFFF_8100_0000
A64_VA = 0xFFFF_8000_0815_E500
ENDBR64 = bytes.fromhex("f30f1efa")
NOP5 = bytes.fromhex("0f1f440000")
RET_X86 = b"\xc3"
#: ``str x30, [x18], #8``: the shadow-call-stack push.
SCS_PUSH = 0xF800865E
BLR_X8 = 0xD63F0100
#: A kCFI type-hash check (``sub r10d, imm32; je``) where the ftrace slot would be.
KCFI = bytes.fromhex("41 81 ea 78 56 34 12 74 00")


def call(at: int, target: int) -> bytes:
    """``call rel32`` placed at *at*."""
    return b"\xe8" + struct.pack("<i", target - (at + 5))


def jmp32(at: int, target: int) -> bytes:
    return b"\xe9" + struct.pack("<i", target - (at + 5))


def jmp8(at: int, target: int) -> bytes:
    return b"\xeb" + struct.pack("<b", target - (at + 2))


def x86(code: bytes) -> DecodedFunction:
    return decode_x86_64.decode_data_references(code, X86_VA)


def a64(*ws: int) -> DecodedFunction:
    return decode_aarch64.decode_data_references(words(*ws), A64_VA)


def b(pc: int, target: int) -> int:
    return 0x14000000 | ((target - pc) >> 2) & 0x3FFFFFF


def pc(index: int) -> int:
    return A64_VA + 4 * index


class TestX86CallTargets:
    def test_forward_and_backward_rel32(self) -> None:
        ahead, behind = X86_VA + 0x1234, X86_VA - 0x40_0000
        code = NOP5 + call(X86_VA + 5, ahead) + call(X86_VA + 10, behind) + RET_X86
        result = x86(code)
        assert result.call_targets == (ahead, behind)
        assert result.complete and result.tail_target is None
        assert result.refs == ()

    @pytest.mark.parametrize("prefix", [b"", ENDBR64], ids=["bare", "endbr64"])
    def test_the_fentry_slot_is_not_a_callee(self, prefix: bytes) -> None:
        fentry, callee = X86_VA + 0x9000, X86_VA + 0x5000
        at = X86_VA + len(prefix)
        code = prefix + call(at, fentry) + call(at + 5, callee) + RET_X86
        assert x86(code).call_targets == (callee,)

    def test_a_call_after_a_patched_out_fentry_is_a_callee(self) -> None:
        callee = X86_VA + 0x5000
        code = ENDBR64 + NOP5 + call(X86_VA + 9, callee) + RET_X86
        assert x86(code).call_targets == (callee,)

    def test_a_call_after_a_kcfi_prologue_is_a_callee(self) -> None:
        callee = X86_VA + 0x5000
        code = KCFI + call(X86_VA + len(KCFI), callee) + RET_X86
        assert x86(code).call_targets == (callee,)

    def test_a_terminating_rel32_jump_is_the_tail_target(self) -> None:
        tail = X86_VA - 0x100
        result = x86(call(X86_VA, X86_VA + 0x80) + NOP5 + jmp32(X86_VA + 10, tail))
        assert result.complete and result.tail_target == tail
        assert result.call_targets == ()  # the offset-0 call is the fentry slot

    def test_a_terminating_rel8_jump_is_the_tail_target(self) -> None:
        result = x86(NOP5 + jmp8(X86_VA + 5, X86_VA + 0x40))
        assert result.tail_target == X86_VA + 0x40

    def test_indirect_jump_and_ret_have_no_tail_target(self) -> None:
        assert x86(NOP5 + b"\xff\xe0").tail_target is None  # jmp rax
        assert x86(NOP5 + RET_X86).tail_target is None

    def test_an_incomplete_decode_keeps_the_calls_it_decoded(self) -> None:
        callee = X86_VA + 0x5000
        result = x86(NOP5 + call(X86_VA + 5, callee) + b"\x62\x00")  # EVEX: unsupported
        assert not result.complete
        assert result.call_targets == (callee,)
        assert result.tail_target is None

    def test_nothing_past_the_terminator_is_recorded(self) -> None:
        code = NOP5 + RET_X86 + call(X86_VA + 6, X86_VA + 0x5000)
        assert x86(code).call_targets == ()

    @pytest.mark.parametrize(
        "target", [X86_VA, X86_VA + 5, X86_VA + 10], ids=["entry", "body", "itself"]
    )
    def test_a_jump_within_the_decoded_range_is_no_tail_call(self, target: int) -> None:
        result = x86(NOP5 + NOP5 + jmp8(X86_VA + 10, target))
        assert result.complete and result.tail_target is None

    def test_a_forward_jump_past_the_decoded_range_is_a_tail_call(self) -> None:
        result = x86(NOP5 + jmp8(X86_VA + 5, X86_VA + 7))  # the byte after the jmp
        assert result.tail_target == X86_VA + 7


class TestAArch64CallTargets:
    def test_forward_and_backward_bl(self) -> None:
        ahead, behind = A64_VA + 0x10_0000, A64_VA - 0x2000
        result = a64(NOP, bl(pc(1), ahead), bl(pc(2), behind), RET)
        assert result.call_targets == (ahead, behind)
        assert result.complete and result.tail_target is None

    @pytest.mark.parametrize(
        "preamble",
        [
            (),
            (BTI_C,),
            (PACIASP,),
            (BTI_C, PACIASP),
        ],
        ids=["bare", "bti", "paciasp", "bti_paciasp"],
    )
    def test_the_patched_ftrace_slot_is_not_a_callee(self, preamble: tuple[int, ...]) -> None:
        tracer, callee = A64_VA - 0x8000, A64_VA + 0x4000
        n = len(preamble)
        result = a64(*preamble, MOV_X9_X30, bl(pc(n + 1), tracer), bl(pc(n + 2), callee), RET)
        assert result.call_targets == (callee,)

    def test_a_shadow_call_stack_push_does_not_hide_a_callee(self) -> None:
        tracer, callee = A64_VA - 0x8000, A64_VA + 0x4000
        result = a64(
            BTI_C, MOV_X9_X30, bl(pc(2), tracer), PACIASP, SCS_PUSH, bl(pc(5), callee), RET
        )
        assert result.call_targets == (callee,)

    def test_mov_x9_x30_past_the_entry_does_not_exclude_a_call(self) -> None:
        callee = A64_VA + 0x4000
        result = a64(SCS_PUSH, MOV_X9_X30, bl(pc(2), callee), RET)
        assert result.call_targets == (callee,)

    def test_a_patched_out_slot_leaves_the_real_call(self) -> None:
        callee = A64_VA + 0x4000
        assert a64(BTI_C, NOP, NOP, bl(pc(3), callee), RET).call_targets == (callee,)

    def test_blr_has_no_target(self) -> None:
        assert a64(NOP, BLR_X8, RET).call_targets == ()

    def test_a_terminating_b_is_the_tail_target(self) -> None:
        tail = A64_VA - 0x400
        result = a64(NOP, b(pc(1), tail))
        assert result.complete and result.tail_target == tail

    def test_ret_has_no_tail_target(self) -> None:
        assert a64(NOP, RET).tail_target is None

    @pytest.mark.parametrize("index", [0, 1, 2], ids=["entry", "body", "itself"])
    def test_a_branch_within_the_decoded_range_is_no_tail_call(self, index: int) -> None:
        result = a64(NOP, NOP, b(pc(2), pc(index)))
        assert result.complete and result.tail_target is None

    def test_a_forward_branch_past_the_decoded_range_is_a_tail_call(self) -> None:
        assert a64(NOP, b(pc(1), pc(2))).tail_target == pc(2)

    def test_an_incomplete_decode_keeps_the_calls_it_decoded(self) -> None:
        callee = A64_VA + 0x4000
        result = a64(NOP, bl(pc(1), callee), NOP)
        assert not result.complete
        assert result.call_targets == (callee,)

    def test_refs_are_unchanged_by_call_recording(self) -> None:
        target = A64_VA + 0x12_3008
        with_call = a64(
            adrp(1, pc(0), target), ldr_x(0, 1, target & 0xFFF), bl(pc(2), A64_VA + 0x4000), RET
        )
        without = a64(adrp(1, pc(0), target), ldr_x(0, 1, target & 0xFFF), NOP, RET)
        assert with_call.refs == without.refs
        assert without.call_targets == ()


def test_defaults_keep_old_constructors_equal() -> None:
    old = DecodedFunction((), True, "ret")
    assert old == DecodedFunction((), True, "ret", (), None)
    assert old.call_targets == () and old.tail_target is None


class TestX86EntryPreambleEnd:
    @pytest.mark.parametrize(
        ("code", "end"),
        [
            (b"", 0),
            (RET_X86, 0),
            (NOP5 + RET_X86, 5),
            (call(X86_VA, X86_VA + 0x80) + RET_X86, 5),
            (ENDBR64 + RET_X86, 4),
            (ENDBR64 + NOP5 + RET_X86, 9),
            (ENDBR64 + call(X86_VA + 4, X86_VA + 0x80), 9),
            (ENDBR64 + b"\xe8\x00", 4),  # a truncated slot is no slot
            (KCFI + call(X86_VA + 9, X86_VA + 0x80), 0),
        ],
        ids=[
            "empty",
            "ret",
            "nop5",
            "fentry",
            "endbr",
            "endbr_nop5",
            "endbr_fentry",
            "truncated",
            "kcfi",
        ],
    )
    def test_offsets(self, code: bytes, end: int) -> None:
        assert decode_x86_64.entry_preamble_end(code) == end


class TestAArch64EntryPreambleEnd:
    @pytest.mark.parametrize(
        ("ws", "end"),
        [
            ((), 0),
            ((RET,), 0),
            ((BTI_C, PACIASP, RET), 8),
            ((MOV_X9_X30, bl(A64_VA + 4, A64_VA - 0x8000), RET), 8),
            ((BTI_C, MOV_X9_X30, NOP, RET), 12),
            ((BTI_C, MOV_X9_X30, bl(pc(2), A64_VA - 0x8000), PACIASP, SCS_PUSH, RET), 20),
            ((SCS_PUSH, MOV_X9_X30, bl(pc(2), A64_VA), RET), 4),
            ((MOV_X9_X30, RET), 0),  # no slot without its second word
            ((MOV_X9_X30,), 0),
        ],
        ids=[
            "empty",
            "ret",
            "hints",
            "slot",
            "bti_slot_nop",
            "full",
            "scs_first",
            "mov_only",
            "truncated",
        ],
    )
    def test_offsets(self, ws: tuple[int, ...], end: int) -> None:
        assert decode_aarch64.entry_preamble_end(words(*ws)) == end


def test_arches_delegate_to_their_decoders() -> None:
    x86_code = ENDBR64 + NOP5 + RET_X86
    a64_code = words(BTI_C, MOV_X9_X30, NOP, RET)
    assert X86_64Arch().entry_preamble_end(x86_code) == decode_x86_64.entry_preamble_end(x86_code)
    assert AArch64Arch().entry_preamble_end(a64_code) == decode_aarch64.entry_preamble_end(a64_code)


def test_an_arch_without_a_decoder_claims_no_preamble() -> None:
    assert MIPS32Arch().entry_preamble_end(ENDBR64 + NOP5) == 0
