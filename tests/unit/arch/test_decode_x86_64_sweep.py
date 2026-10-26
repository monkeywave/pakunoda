"""`decode_x86_64.sweep_data_references`: the whole-body sweep (roadmap R242-DEC).

The default decode stops at the first exit; the sweep steps over every exit
and ends at the end of the buffer, at padding before the next function's
entry, at `MAX_SWEEP_BYTES`, or at a decode error. The golden vectors are real
bytes read out of the 6.1.128 ``kallsymsn`` vmlinux (link addresses from its
System.map) and out of the Ubuntu 6.5.0-41 ``memory.vmem`` image (runtime,
KASLR-slid addresses); the rest are hand-assembled.
"""

from __future__ import annotations

import struct

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch import decode_x86_64
from pakunoda.arch.data_refs import (
    DataRefKind,
    DecodedFunction,
    ImmediateKind,
    ImmediateOperand,
)
from pakunoda.arch.decode_x86_64 import (
    MAX_SWEEP_BYTES,
    decode_data_references,
    sweep_data_references,
)
from pakunoda.arch.x86_64 import X86_64Arch

VA = 0xFFFF_FFFF_8100_0000  # 16-byte aligned
TARGET = 0xFFFF_FFFF_8234_5678
COMPARE = ImmediateKind.COMPARE

RET = b"\xc3"
INT3 = b"\xcc"
UD2 = b"\x0f\x0b"
NOP5 = bytes.fromhex("0f1f440000")
ENDBR64 = bytes.fromhex("f30f1efa")
PFX = b"\x90" * 16
PUSH_RBP = b"\x55"
#: ``nopw cs:[rax+rax]`` (11 bytes) + ``xchg ax, ax`` (2): 13 bytes of GCC padding.
NOP_PADDING_13 = bytes.fromhex("66662e0f1f840000000000 6690".replace(" ", ""))


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def rip_load(at: int, target: int = TARGET) -> bytes:
    """``mov rax, [rip + disp32]`` placed at *at*, reading *target*."""
    return h("48 8b 05") + struct.pack("<i", target - (at + 7))


def call(at: int, target: int) -> bytes:
    return b"\xe8" + struct.pack("<i", target - (at + 5))


def jmp32(at: int, target: int) -> bytes:
    return b"\xe9" + struct.pack("<i", target - (at + 5))


def sweep(code: bytes, va: int = VA) -> DecodedFunction:
    return sweep_data_references(code, va)


def targets(result: DecodedFunction) -> list[int]:
    return [ref.target for ref in result.refs]


# ---------------------------------------------------------------------------
# Golden vectors (real bytes)
# ---------------------------------------------------------------------------

#: ``register_keyboard_notifier`` on 6.1.128 kallsymsn, 0xffffffff815ab3c0
#: (16-byte body): ``mov rsi, rdi; mov rdi, keyboard_notifier_list; jmp
#: atomic_notifier_chain_register; nop``.
KBD_61_VA = 0xFFFF_FFFF_815A_B3C0
KBD_61 = h("4889fe48c7c710516b83e951fcaeff90")
KEYBOARD_NOTIFIER_LIST_61 = 0xFFFF_FFFF_836B_5110
ATOMIC_NOTIFIER_CHAIN_REGISTER_61 = 0xFFFF_FFFF_8109_B020

#: ``do_syscall_64`` on 6.1.128 kallsymsn, 0xffffffff81d94100 (128-byte body).
DO_SYSCALL_64_VA = 0xFFFF_FFFF_81D9_4100
DO_SYSCALL_64 = h(
    "554889e5534889fb66904863f64889dfe8bb4000003dc201000077524863d04881fac301"
    "00004819d289c64889df21d6e8fbda26ff488943504889dfe8df400000488b5df8c9e9f5"
    "ef2600658b05ae18287e25ff0300004883c00f25f80700004829c4488d44240f4883e0f0"
    "eb9c83f8ff74c648c74350daffffffebbc0f1f00"
)
KSTACK_OFFSET_61 = 0x15A00  # per-CPU, %gs-relative

#: ``symbol_put_addr`` on 6.1.128 kallsymsn, 0xffffffff810f9bb0 (80-byte body):
#: an early ``jmp __x86_return_thunk``, more code, a second one, ``ud2`` (BUG).
SYMBOL_PUT_ADDR_VA = 0xFFFF_FFFF_810F_9BB0
SYMBOL_PUT_ADDR = h(
    "534889fbe837b6f9ff85c074065be97d95f00065ff05f610f27e4889dfe87effffff4889"
    "c74885c07419e821c0ffff65ff0dda10f27e75d5e86b68f0005be94d95f0000f0b90662e"
    "0f1f840000000000"
)
SYMBOL_PUT_ADDR_CALLS = (
    0xFFFF_FFFF_8109_51F0,  # core_kernel_text
    0xFFFF_FFFF_810F_9B50,  # __module_text_address
    0xFFFF_FFFF_810F_5C00,  # module_put
    0xFFFF_FFFF_8200_0458,  # __SCT__preempt_schedule
)
X86_RETURN_THUNK_61 = 0xFFFF_FFFF_8200_3140

#: ``register_keyboard_notifier`` on Ubuntu 6.5.0-41 (``memory.vmem``, runtime
#: VA 0xffffffff81a8f340), 64 bytes: ftrace nop, ``call``, ``ret; int3 x4``,
#: GCC nop padding, then the ``__pfx_unregister_keyboard_notifier`` run.
KBD_65_VA = 0xFFFF_FFFF_81A8_F340
KBD_65 = h(
    "0f1f440000554889fe48c7c7b081148d4889e5e8088f6aff5d31f631ffc3cccccccc6666"
    "2e0f1f8400000000000f1f0090909090909090909090909090909090"
)


class TestGoldenVectors:
    def test_61_wrapper_immediate_and_tail(self) -> None:
        result = sweep(KBD_61, KBD_61_VA)
        assert [(r.target, r.kind, r.dest_reg) for r in result.refs] == [
            (KEYBOARD_NOTIFIER_LIST_61, DataRefKind.IMMEDIATE_ADDRESS, "rdi")
        ]
        assert result.complete and result.stop_reason.startswith("body end")
        assert result.tail_target == ATOMIC_NOTIFIER_CHAIN_REGISTER_61

    def test_do_syscall_64_bound_check(self) -> None:
        assert decode_data_references(DO_SYSCALL_64, DO_SYSCALL_64_VA).refs == ()
        result = sweep(DO_SYSCALL_64, DO_SYSCALL_64_VA)
        assert targets(result) == [KSTACK_OFFSET_61]
        nr_syscalls = ImmediateOperand(DO_SYSCALL_64_VA + 0x1F, 0x1C3, COMPARE, "rdx", 8)
        assert nr_syscalls in result.immediates
        assert ImmediateOperand(DO_SYSCALL_64_VA + 0x6E, -1, COMPARE, "rax", 4) in (
            result.immediates
        )

    def test_symbol_put_addr_sees_past_both_exits(self) -> None:
        default = decode_data_references(SYMBOL_PUT_ADDR, SYMBOL_PUT_ADDR_VA)
        result = sweep(SYMBOL_PUT_ADDR, SYMBOL_PUT_ADDR_VA)
        assert default.refs == () and len(result.refs) == 2
        assert result.call_targets == SYMBOL_PUT_ADDR_CALLS
        assert result.tail_target == X86_RETURN_THUNK_61
        assert result.complete

    def test_65_padding_then_pfx_ends_the_function(self) -> None:
        result = sweep(KBD_65 + b"\xcc" * 64, KBD_65_VA)
        assert result.complete
        assert result.stop_reason == "function end (padding) at 0xffffffff81a8f370"
        assert result.refs == decode_data_references(KBD_65, KBD_65_VA).refs


# ---------------------------------------------------------------------------
# Stepping over exits
# ---------------------------------------------------------------------------


class TestStepsOverExits:
    def test_early_ret_then_rip_load(self) -> None:
        code = PUSH_RBP + RET + rip_load(VA + 2) + RET
        assert decode_data_references(code, VA).refs == ()
        result = sweep(code)
        assert targets(result) == [TARGET]
        assert result.complete and result.stop_reason == f"body end at {VA + len(code):#x}"

    def test_ret_int3_sls_continuation(self) -> None:
        code = PUSH_RBP + RET + INT3 + rip_load(VA + 3) + RET + INT3
        assert targets(sweep(code)) == [TARGET]

    def test_jmp_return_thunk_continuation(self) -> None:
        thunk = VA + 0x10_0000
        code = PUSH_RBP + jmp32(VA + 1, thunk) + rip_load(VA + 6) + jmp32(VA + 13, thunk)
        result = sweep(code)
        assert targets(result) == [TARGET]
        assert result.tail_target == thunk

    def test_ud2_continuation(self) -> None:
        code = PUSH_RBP + UD2 + rip_load(VA + 3) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_indirect_jmp_continuation(self) -> None:
        code = PUSH_RBP + h("ff e0") + rip_load(VA + 3) + RET  # jmp rax
        assert targets(sweep(code)) == [TARGET]

    def test_68_shape_fentry_call_ret_int3(self) -> None:
        callee = VA + 0x5000
        code = NOP5 + h("48 c7 c7 10 51 6b 83") + call(VA + 12, callee) + RET + INT3
        result = sweep(code)
        assert result.call_targets == (callee,)
        assert [(r.target, r.dest_reg) for r in result.refs] == [(0xFFFF_FFFF_836B_5110, "rdi")]
        assert result.complete

    def test_call_targets_accumulate_past_ret(self) -> None:
        first, second = VA + 0x5000, VA - 0x40_0000
        code = PUSH_RBP + call(VA + 1, first) + RET + call(VA + 7, second) + RET
        assert sweep(code).call_targets == (first, second)

    def test_fentry_slot_still_skipped(self) -> None:
        code = call(VA, VA + 0x9000) + RET + call(VA + 6, VA + 0x5000) + RET
        assert sweep(code).call_targets == (VA + 0x5000,)

    def test_tail_target_is_the_last_leaving_jump(self) -> None:
        t1, t2 = VA - 0x100, VA + 0x10_0000
        code = PUSH_RBP + jmp32(VA + 1, t1) + jmp32(VA + 6, t2) + RET
        assert sweep(code).tail_target == t2

    def test_a_jump_into_the_body_is_no_tail(self) -> None:
        code = PUSH_RBP + h("eb 01") + RET + RET  # jmp over the first ret
        assert sweep(code).tail_target is None


# ---------------------------------------------------------------------------
# Immediates
# ---------------------------------------------------------------------------


class TestCompareImmediates:
    def test_cmp_imm32_and_sbb_idiom(self) -> None:
        code = h("48 81 fa c3 01 00 00 48 19 d2") + RET  # cmp rdx, 0x1c3; sbb rdx, rdx
        assert sweep(code).immediates == (ImmediateOperand(VA, 0x1C3, COMPARE, "rdx", 8),)

    def test_cmp_imm8_is_sign_extended(self) -> None:
        code = h("83 f8 ff 41 83 f9 80") + RET  # cmp eax, -1; cmp r9d, -128
        assert sweep(code).immediates == (
            ImmediateOperand(VA, -1, COMPARE, "rax", 4),
            ImmediateOperand(VA + 3, -128, COMPARE, "r9", 4),
        )

    def test_accumulator_and_narrow_forms(self) -> None:
        code = h("3d c2 01 00 00 3c 07 66 81 f9 34 12 80 fc 05") + RET
        assert [(i.value, i.reg, i.width) for i in sweep(code).immediates] == [
            (0x1C2, "rax", 4),
            (7, "rax", 1),
            (0x1234, "rcx", 2),
            (5, "rax", 1),  # ah -> rax
        ]

    def test_memory_operand_has_no_register(self) -> None:
        code = h("83 3d 00 00 00 00 05") + RET  # cmp dword [rip+0], 5
        result = sweep(code)
        assert result.immediates == (ImmediateOperand(VA, 5, COMPARE, None, 4),)
        assert result.refs[0].kind is DataRefKind.LOAD

    def test_other_group_members_are_not_compares(self) -> None:
        assert sweep(h("48 83 c0 08 48 81 e4 00 f0 ff ff") + RET).immediates == ()

    def test_default_mode_reports_none(self) -> None:
        assert decode_data_references(h("48 81 fa c3 01 00 00") + RET, VA).immediates == ()


# ---------------------------------------------------------------------------
# Where the function ends
# ---------------------------------------------------------------------------


#: 10 bytes of GCC padding: ``nopl [rax+rax+0]`` (8) + ``xchg ax, ax`` (2).
NOP_PADDING_10 = NOP_PADDING_13[3:]


def padded(entry: bytes, padding: bytes = NOP_PADDING_10) -> bytes:
    """A signed body (ftrace nop; ``ret``) + *padding* to VA+16, then *entry* and a RIP load.

    The body's own ftrace nop selects the signature rule (`_has_own_signature`).
    """
    head = NOP5 + RET + padding
    assert len(head) == 16
    return head + entry + rip_load(VA + 16 + len(entry)) + RET


class TestFunctionEnd:
    def test_padding_then_endbr64(self) -> None:
        result = sweep(padded(ENDBR64))
        assert result.complete and result.refs == ()
        assert result.stop_reason == f"function end (padding) at {VA + 16:#x}"

    def test_padding_then_pfx_run(self) -> None:
        result = sweep(padded(PFX + PUSH_RBP, INT3 * 10))
        assert result.stop_reason == f"function end (padding) at {VA + 16:#x}"

    def test_no_padding_needed_for_endbr64(self) -> None:
        code = NOP5 + h("31 c0") * 5 + RET + ENDBR64 + RET
        assert sweep(code).stop_reason == f"function end (padding) at {VA + 16:#x}"

    def test_bare_fentry_nop_needs_nop_padding(self) -> None:
        assert sweep(padded(NOP5)).stop_reason.startswith("function end")
        # A patched return thunk (``ret; int3 x4``) is int3 only: no end.
        assert targets(sweep(padded(NOP5, INT3 * 10))) == [TARGET]

    def test_jump_label_nop_at_an_aligned_jump_target_is_no_entry(self) -> None:
        # xen_write_idt_entry on 6.5.0-41: ``... ud2 | 0f 1f 44 00 00 e9 ...``.
        code = NOP5 + h("31 c0") * 4 + h("90") + UD2 + NOP5 + rip_load(VA + 21) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_padding_without_an_entry_signature_continues(self) -> None:
        assert targets(sweep(padded(PUSH_RBP))) == [TARGET]

    def test_unaligned_entry_signature_continues(self) -> None:
        code = NOP5 + RET + b"\x90" * 4 + ENDBR64 + rip_load(VA + 14) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_padding_after_a_noreturn_call_ends_the_function(self) -> None:
        head = PUSH_RBP + call(VA + 1, VA + 0x5000) + NOP_PADDING_10
        assert len(head) == 16
        result = sweep(head + PFX + PUSH_RBP + rip_load(VA + 33) + RET)
        assert result.complete and result.refs == ()

    def test_sweep_cap(self) -> None:
        for size in (MAX_SWEEP_BYTES, MAX_SWEEP_BYTES + 100):
            result = sweep(h("31 c0") * (size // 2))
            assert not result.complete
            assert result.stop_reason == f"sweep cap of {MAX_SWEEP_BYTES} bytes"

    def test_body_end_without_a_terminator_is_incomplete(self) -> None:
        result = sweep(PUSH_RBP + rip_load(VA + 1))
        assert not result.complete and targets(result) == [TARGET]

    def test_truncation_and_decode_error(self) -> None:
        assert sweep(RET + h("48 8b")).stop_reason.startswith("truncated instruction")
        result = sweep(rip_load(VA) + RET + h("c5 f8 77"))  # vzeroupper (VEX2)
        assert not result.complete and "VEX2" in result.stop_reason
        assert targets(result) == [TARGET]

    def test_empty_input(self) -> None:
        assert sweep(b"") == DecodedFunction((), False, "empty input")

    def test_arch_delegates(self) -> None:
        assert X86_64Arch().sweep_data_references(KBD_61, KBD_61_VA) == sweep(KBD_61, KBD_61_VA)


# ---------------------------------------------------------------------------
# Property: the sweep extends the default decode, which it leaves alone
# ---------------------------------------------------------------------------

#: Whole instructions, none of which forms an entry signature (no ``endbr64``,
#: no 5-byte nop, no lone ``90`` that could line up into a ``__pfx_`` run), so
#: the sweep can only stop at the end of the buffer or at its cap.
SNIPPETS = [
    h("48 8b 05 10 00 00 00"),  # mov rax, [rip+0x10]
    h("89 05 20 00 00 00"),  # mov [rip+0x20], eax
    h("48 8d 3d 30 00 00 00"),  # lea rdi, [rip+0x30]
    h("48 c7 c7 10 51 6b 83"),  # mov rdi, kernel address
    h("48 8b 47 08"),  # mov rax, [rdi+8]
    h("48 81 fa c3 01 00 00"),  # cmp rdx, 0x1c3
    h("83 f8 ff"),  # cmp eax, -1
    h("e8 00 01 00 00"),  # call
    h("e9 00 01 00 00"),  # jmp (tail)
    h("eb 02"),  # jmp rel8
    RET,
    RET + INT3,
    UD2,
    INT3,
    h("ff e0"),
    h("0f 1f 00"),
    h("55"),
    h("5d"),
    h("31 c0"),
]


@settings(max_examples=300, deadline=None)
@given(st.lists(st.sampled_from(SNIPPETS), max_size=200))
def test_sweep_refs_extend_the_default_decode(parts: list[bytes]) -> None:
    code = b"".join(parts)
    default, swept = decode_data_references(code, VA), sweep(code)
    if swept.stop_reason.startswith("function end"):
        # The fallback may end the body after a ``noreturn`` call, before the
        # default decode's first terminator; then the sweep is the prefix.
        n = min(len(swept.refs), len(default.refs))
        assert swept.refs[:n] == default.refs[:n]
    else:
        assert swept.refs[: len(default.refs)] == default.refs
        assert swept.call_targets[: len(default.call_targets)] == default.call_targets
    assert default.immediates == ()
    assert decode_data_references(code, VA) == default  # pure: same answer twice


def test_default_decode_is_unchanged_by_the_sweep_module() -> None:
    """The refactor kept the default decode's answers (pinned golden values)."""
    result = decode_x86_64.decode_data_references(KBD_61, KBD_61_VA)
    assert result.stop_reason == "jmp (tail) at 0xffffffff815ab3ca"
    assert result.tail_target == ATOMIC_NOTIFIER_CHAIN_REGISTER_61
    capped = decode_x86_64.decode_data_references(b"\x90" * 600, VA)
    assert capped.stop_reason == "decode limit of 512 bytes" and not capped.complete


# ---------------------------------------------------------------------------
# Fallback end rule: a body with no entry signature of its own
# ---------------------------------------------------------------------------

#: ``register_keyboard_notifier`` on 6.1.128 nokallsyms -- shape of `KBD_61`:
#: ``jmp rel32; nop`` ends at a 16-aligned VA, then the neighbour
#: (``unregister_keyboard_notifier``: ``mov rsi, rdi; mov rdi, imm32; ...``).
NEIGHBOUR = h("4889fe48c7c7105f6b83 e900000000") + RET


class TestFallbackEnd:
    def test_unsigned_body_stops_at_aligned_nop_padding(self) -> None:
        result = sweep(KBD_61 + NEIGHBOUR, KBD_61_VA)
        assert result.complete
        assert result.stop_reason == f"function end (padding) at {KBD_61_VA + 16:#x}"
        assert targets(result) == [KEYBOARD_NOTIFIER_LIST_61]

    def test_multi_byte_nop_padding(self) -> None:
        code = h("31 c0") + RET + NOP_PADDING_13 + rip_load(VA + 16) + RET
        assert sweep(code).stop_reason == f"function end (padding) at {VA + 16:#x}"

    def test_sls_ret_int3_at_an_aligned_spot_does_not_stop(self) -> None:
        code = h("31 c0") * 6 + h("90 90") + RET + INT3 + rip_load(VA + 16) + RET
        assert targets(sweep(code)) == [TARGET]  # ret; int3 ends exactly at VA+16

    def test_int3_padding_alone_does_not_stop(self) -> None:
        code = h("31 c0") + RET + INT3 * 13 + rip_load(VA + 16) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_exit_on_the_boundary_without_padding_does_not_stop(self) -> None:
        code = h("31 c0") * 7 + h("90") + RET + rip_load(VA + 16) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_unaligned_padding_end_does_not_stop(self) -> None:
        code = h("31 c0") + RET + h("90 90") + rip_load(VA + 5) + RET
        assert targets(sweep(code)) == [TARGET]

    def test_signed_body_ignores_the_fallback(self) -> None:
        # The same nop-to-alignment layout, but the body opens with the ftrace
        # nop: only an entry signature may end it, and PUSH_RBP is none.
        assert targets(sweep(padded(PUSH_RBP))) == [TARGET]
        assert sweep(padded(ENDBR64)).refs == ()

    def test_padded_label_reached_by_an_earlier_jump_does_not_stop(self) -> None:
        # get_signal on 6.1.128: ``jmp ...; nopl 0(rax,rax)`` up to an aligned
        # label that an earlier ``jcc`` targets -- the function goes on.
        label = VA + 16
        jcc = h("0f 84") + struct.pack("<i", label - (VA + 6))  # je label
        head = jcc + h("31 c0") + RET + NOP5 + h("90 90")
        assert len(head) == 16
        assert targets(sweep(head + rip_load(label) + RET)) == [TARGET]

    def test_backward_jump_does_not_block_the_end(self) -> None:
        loop = h("eb fe")  # jmp to itself: reaches nothing past it
        code = loop + RET + NOP_PADDING_13 + rip_load(VA + 16) + RET
        assert sweep(code).stop_reason == f"function end (padding) at {VA + 16:#x}"

    def test_code_jumping_back_into_the_body_is_its_tail(self) -> None:
        # put_prev_task_rt on 6.1.128: a static-branch target after the last
        # exit, reached only via __jump_table, jumps back into the function.
        back = h("eb") + struct.pack("<b", 1 - 25)  # jmp to offset 1, from 23
        code = h("31 c0") + RET + NOP_PADDING_13 + rip_load(VA + 16) + back + RET
        assert targets(sweep(code)) == [TARGET]

    def test_unsigned_body_still_stops_at_a_next_entry_signature(self) -> None:
        # 6.8 do_syscall_64 is noinstr (no endbr64, no ftrace nop) between
        # signed neighbours; a static-branch nop would block the fallback.
        head = h("66 90") + h("31 c0") + RET + NOP_PADDING_13[2:]
        assert len(head) == 16
        result = sweep(head + ENDBR64 + rip_load(VA + 20) + RET)
        assert result.stop_reason == f"function end (padding) at {VA + 16:#x}"
        assert result.refs == ()

    def test_unsigned_body_ignores_a_nop_run_a_jump_skips(self) -> None:
        # __switch_to_asm on 6.1.128: ``jmp`` over sixteen aligned 90s.
        head = h("eb 1e") + h("31 c0") + RET + NOP_PADDING_13[2:]  # jmp VA+32
        assert len(head) == 16
        assert targets(sweep(head + PFX + rip_load(VA + 32) + RET)) == [TARGET]

    def test_unsigned_body_stops_at_a_bare_pfx_run(self) -> None:
        # 6.8 do_syscall_64 (noinstr): padding, then __pfx_ of a notrace function.
        head = h("66 90") + h("31 c0") + RET + NOP_PADDING_13[2:]
        result = sweep(head + PFX + PUSH_RBP + rip_load(VA + 33) + RET)
        assert result.stop_reason == f"function end (padding) at {VA + 16:#x}"
