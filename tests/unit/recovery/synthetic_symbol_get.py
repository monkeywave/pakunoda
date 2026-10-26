"""Synthetic ``__symbol_get``/``__symbol_put`` -> ``find_symbol`` machine code.

Real encodings for each architecture under test, decoded by its own decoder::

    __symbol_get / __symbol_put : ftrace entry slot (call/bl FTRACE), then a
                                  direct call to each callee, then ret
    find_symbol                 : a pointer-width load of ``modules``
    other callees               : a pointer-width load of a non-list global

The entry preambles carry the patched ftrace slot, and on arm64 ``bti c``,
``paciasp`` and the shadow-call-stack push, so excluding the tracer is tested
on the way. Addresses reuse `synthetic_proc_modules`' text and image layout.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.x86_64 import X86_64Arch
from tests.unit.arch.test_decode_aarch64 import (
    AUTIASP,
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
from tests.unit.arch.test_decode_call_targets import ENDBR64, NOP5, SCS_PUSH, call
from tests.unit.arch.test_decode_x86_64 import rip
from tests.unit.recovery import synthetic_proc_modules as syn

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

SYMBOL_GET = syn.TEXT + 0x6000
SYMBOL_PUT = syn.TEXT + 0x7000
FIND_SYMBOL = syn.TEXT + 0x8000
FTRACE = syn.TEXT + 0x9000
#: A callee that touches a global which is no list_head (a preempt counter).
PREEMPT = syn.TEXT + 0xA000
COUNTER = syn.IMAGE + 0x0205_0000


def _is_x86(arch: ArchDefinition) -> bool:
    return isinstance(arch, X86_64Arch)


def entry_body(arch: ArchDefinition, va: int, callees: tuple[int, ...]) -> bytes:
    """An exported entry point: the ftrace slot, then one direct call per callee."""
    if _is_x86(arch):
        code = ENDBR64 + call(va + 4, FTRACE)
        for callee in callees:
            code += call(va + len(code), callee)
        return code + b"\xc3"
    ws = [BTI_C, MOV_X9_X30, bl(va + 8, FTRACE), PACIASP, SCS_PUSH]
    ws += [bl(va + 4 * (len(ws) + i), callee) for i, callee in enumerate(callees)]
    return words(*ws, AUTIASP, RET)


def load_body(arch: ArchDefinition, va: int, target: int) -> bytes:
    """A whole body whose one data reference is a pointer-width load of *target*."""
    if _is_x86(arch):
        at = va + len(ENDBR64 + NOP5)
        return ENDBR64 + NOP5 + rip(b"\x48\x8b\x05", at, target) + b"\xc3"
    return words(BTI_C, NOP, NOP, adrp(1, va + 12, target), ldr_x(0, 1, target & 0xFFF), RET)


def install(
    world: syn.World,
    *,
    find_symbol_target: int = syn.MODULES,
    callees: tuple[int, ...] = (FIND_SYMBOL, PREEMPT),
) -> dict[str, tuple[bytes, int]]:
    """Add the chain's code to *world*; returns the two exported names' bodies."""
    arch = world.kit.arch
    world.code[FIND_SYMBOL] = load_body(arch, FIND_SYMBOL, find_symbol_target)
    world.code[PREEMPT] = load_body(arch, PREEMPT, COUNTER)
    world.ptrs[COUNTER] = 1
    for va in (SYMBOL_GET, SYMBOL_PUT):
        world.code[va] = entry_body(arch, va, callees)
    return {
        "__symbol_get": (world.code[SYMBOL_GET], SYMBOL_GET),
        "__symbol_put": (world.code[SYMBOL_PUT], SYMBOL_PUT),
    }
