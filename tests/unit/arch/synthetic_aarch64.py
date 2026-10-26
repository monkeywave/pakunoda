"""Shared aarch64 encodings for the constant-return stub tests.

The not-implemented stub and its wrapper, as measured (``sys_ni_syscall`` /
``__arm64_sys_ni_syscall``, debian-12 6.1 and ubuntu-24.04 6.8), plus the
near-miss words the tests reject. The general A64 encoders (`words`, `bl`,
`movz`, `mov_x`) and hint words come from `test_decode_aarch64`, which already
checks them against Capstone; this module only adds the stub vocabulary on top.
"""

from __future__ import annotations

from tests.unit.arch.test_decode_aarch64 import (
    AUTIASP,
    BTI_C,
    MOV_X9_X30,
    NOP,
    PACIASP,
    RET,
    RETAA,
    bl,
    mov_x,
    movz,
    words,
)

__all__ = [
    "AUTIASP",
    "BTI_C",
    "LDP_FP_LR",
    "MOVN_W0_37",
    "MOVN_X0_37",
    "MOV_FP_SP",
    "MOV_X9_X30",
    "NOP",
    "PACIASP",
    "RET",
    "RETAA",
    "RETAB",
    "SCS_POP",
    "SCS_PUSH",
    "STP_FP_LR",
    "SYS_NI_SYSCALL",
    "bl",
    "mov_x",
    "movz",
    "ni_syscall_wrapper",
    "words",
]

RETAB = 0xD65F0FFF
#: ``mov x0, #-38`` (``movn x0, #0x25``).
MOVN_X0_37 = 0x928004A0
#: ``mov w0, #-38``: the 32-bit form, which is not a 64-bit ``-ENOSYS``.
MOVN_W0_37 = 0x128004A0
#: The shadow-call-stack push ``str x30, [x18], #8`` and pop ``ldr x30, [x18, #-8]!``.
SCS_PUSH, SCS_POP = 0xF800865E, 0xF85F8E5E
#: ``stp x29, x30, [sp, #-16]!``, ``mov x29, sp``, ``ldp x29, x30, [sp], #16``.
STP_FP_LR, MOV_FP_SP, LDP_FP_LR = 0xA9BF7BFD, 0x910003FD, 0xA8C17BFD

#: arm64 ``sys_ni_syscall``: ``mov x9, x30; nop; mov x0, #-38; ret``.
SYS_NI_SYSCALL = (MOV_X9_X30, NOP, MOVN_X0_37, RET)


def ni_syscall_wrapper(at: int, callee: int, *, shadow_call_stack: bool = False) -> bytes:
    """``__arm64_sys_ni_syscall`` placed at *at*: a frame around ``bl callee``.

    The debian-12 6.1 body; *shadow_call_stack* adds the ubuntu-24.04 push and
    pop around the frame.
    """
    before = [
        MOV_X9_X30,
        NOP,
        PACIASP,
        *([SCS_PUSH] if shadow_call_stack else []),
        STP_FP_LR,
        MOV_FP_SP,
    ]
    after = [*([SCS_POP] if shadow_call_stack else []), LDP_FP_LR, AUTIASP, RET]
    return words(*before, bl(at + 4 * len(before), callee), *after)
