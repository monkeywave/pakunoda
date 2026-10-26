"""Tests for `ArchDefinition.constant_return`, the stub witness of the name-free validator.

Every accepted shape below is a measured ``sys_ni_syscall`` /
``__*_sys_ni_syscall`` body (``experiments/derive_ni_slots.py``); every
rejected one is a near miss that must not read as a constant.
"""

from __future__ import annotations

import pytest

from pakunoda.arch import decode_x86_64
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from tests.unit.arch.synthetic_aarch64 import (
    AUTIASP,
    BTI_C,
    MOV_X9_X30,
    MOVN_W0_37,
    MOVN_X0_37,
    NOP,
    PACIASP,
    RET,
    RETAA,
    RETAB,
    SCS_POP,
    SCS_PUSH,
    SYS_NI_SYSCALL,
    mov_x,
    movz,
    ni_syscall_wrapper,
    words,
)

_X86 = X86_64Arch()
_ARM = AArch64Arch()

#: 5.4.0-216 ``sys_ni_syscall``: K8 nop5 ftrace slot, then a frame-pointer
#: frame around ``mov rax, -38``.
_SYS_NI_SYSCALL_54 = "66666666905548c7c0daffffff4889e55dc3"


class TestX8664:
    @pytest.mark.parametrize(
        ("hex_body", "expected"),
        [
            # 5.10 / 6.1 / 6.8: mov rax, -38; ret (plus int3 padding)
            ("48c7c0daffffffc3cccccccc", -38),
            # 6.11 (fedora, IBT): endbr64 first
            ("f30f1efa48c7c0daffffffc3cccc", -38),
            # 5.4: K8 nop5 ftrace slot and a frame-pointer frame around the mov
            (_SYS_NI_SYSCALL_54, -38),
            # endbr64 before the K8 slot
            ("f30f1efa" + _SYS_NI_SYSCALL_54, -38),
            # traced with the standard nop5
            ("0f1f44000048c7c0daffffffc3", -38),
            # CONFIG_RETHUNK: jmp __x86_return_thunk in place of ret
            ("48c7c0daffffffe912345678", -38),
            # mov eax, imm32 (B8) zero-extends
            ("b82a000000c3", 42),
            ("b8daffffffc3", 0xFFFFFFDA),
            # mov eax, imm32 spelled C7 /0 without REX.W also zero-extends
            ("c7c0daffffffc3", 0xFFFFFFDA),
            # mov eax, -38 then the return thunk
            ("b8daffffffe900000000", 0xFFFFFFDA),
            # a REX prefix without W leaves it eax
            ("40b82a000000c3", 42),
            # rep ret is a ret
            ("48c7c0dafffffff3c3", -38),
        ],
    )
    def test_accepted_shapes(self, hex_body: str, expected: int) -> None:
        assert _X86.constant_return(bytes.fromhex(hex_body)) == expected

    @pytest.mark.parametrize(
        "hex_body",
        [
            # 5.4 wrapper: a call, not a constant
            "6666666690554889e5e822f20b005dc3",
            "4889f8c3",  # mov rax, rdi; ret
            "c3",  # ret with no mov
            "48c7c0daffffff",  # mov without a terminator
            "48c7c0daffffff48c7c0eaffffffc3",  # two movs
            "b82a00000048c7c0daffffffc3",  # two movs, eax then rax
            "48b8daffffffffffffffc3",  # movabs rax, imm64: not an imm32 stub
            "41b82a000000c3",  # mov r8d, imm32: not rax
            "66b82a00c3",  # mov ax, imm16
            "48c7c0daffffffeb00",  # jmp rel8 is not the return thunk
            "48c7c0daffffffcc",  # int3 ends it without a return
            # the K8 nop is the ftrace slot, not a neutral instruction mid-body
            "48c7c0daffffff6666666690c3",
            "48c7c0daffffff0f1f440000c3",
            "48c7c0daffffff90c3",  # an unlisted instruction before ret
            "48c7c0daffffffe91234",  # truncated jmp
            "",
        ],
    )
    def test_rejected_shapes(self, hex_body: str) -> None:
        assert _X86.constant_return(bytes.fromhex(hex_body)) is None


class TestX86EntryPreamble:
    @pytest.mark.parametrize(
        ("hex_body", "end"),
        [
            ("6666666690c3", 5),
            ("f30f1efa6666666690c3", 9),
            ("66666666", 0),  # a truncated K8 slot is no slot
            ("666666665590", 0),  # four prefixes then push rbp: not the nop
        ],
    )
    def test_the_k8_nop_is_an_ftrace_slot(self, hex_body: str, end: int) -> None:
        assert decode_x86_64.entry_preamble_end(bytes.fromhex(hex_body)) == end

    def test_a_k8_slot_records_no_call(self) -> None:
        decoded = decode_x86_64.decode_data_references(
            bytes.fromhex(_SYS_NI_SYSCALL_54),
            0xFFFF_FFFF_8100_0000,
        )
        assert decoded.complete and decoded.call_targets == ()


class TestAArch64:
    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            # sys_ni_syscall with a patched-out ftrace slot
            (SYS_NI_SYSCALL, -38),
            # pointer authentication around it
            ((PACIASP, MOVN_X0_37, AUTIASP, RET), -38),
            ((MOV_X9_X30, NOP, PACIASP, MOVN_X0_37, AUTIASP, RET), -38),
            # bti c, movz, retaa / retab
            ((BTI_C, movz(0, 5, 0), RETAA), 5),
            ((movz(0, 1, 1), RETAB), 0x10000),
            # a shadow-call-stack push/pop is neutral
            ((SCS_PUSH, MOVN_X0_37, SCS_POP, RET), -38),
        ],
    )
    def test_accepted_shapes(self, body: tuple[int, ...], expected: int) -> None:
        assert _ARM.constant_return(words(*body)) == expected

    @pytest.mark.parametrize(
        "body",
        [
            (MOVN_W0_37, RET),  # 32-bit w0
            (mov_x(0, 1), RET),
            (movz(1, 5, 0), RET),  # x1, not x0
            (RET,),
            (MOVN_X0_37, movz(0, 5, 0), RET),
            (MOVN_X0_37,),
            (),
        ],
    )
    def test_rejected_shapes(self, body: tuple[int, ...]) -> None:
        assert _ARM.constant_return(words(*body)) is None

    def test_the_wrapper_is_not_itself_a_constant(self) -> None:
        # __arm64_sys_ni_syscall: a frame around a call
        assert _ARM.constant_return(ni_syscall_wrapper(0, 0x100)) is None


def test_an_architecture_without_a_decoder_declines() -> None:
    assert MIPS32Arch().constant_return(bytes.fromhex("48c7c0daffffffc3")) is None
