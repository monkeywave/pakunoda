"""Data references out of a short x86-64 kernel function body.

This is a real *length decoder*, not a byte-pattern scan: every instruction is
walked prefix -> opcode -> ModRM/SIB -> displacement -> immediate, from compact
tables of the one-byte map and the ``0F`` two-byte map (the ``0F 38`` / ``0F 3A``
three-byte maps are length-decoded too). Because x86 has no resynchronisation
point, an encoding the tables do not cover stops decoding with
``complete=False`` and a reason naming the byte; the decoder never guesses.

What is reported, and how:

* any memory operand that is RIP-relative (``mod=00 rm=101``) -- the target is
  ``next_insn_va + disp32``, whatever the opcode;
* an absolute ``[disp32]`` / ``[index*s + disp32]`` operand (no base register)
  whose sign-extended displacement lies in the ``mcmodel=kernel`` image window;
* a memory operand whose base register holds an address the decoder put there
  itself (``lea rX,[rip+T]`` / ``mov rX, imm`` followed by ``mov rY,[rX+d]``);
* ``moffs`` loads and stores (``A0``-``A3``);
* immediates that form a kernel-half address (``mov r64, imm32`` sign-extended,
  ``movabs r64, imm64``).

Decoding is linear and stops at the first ``ret``, unconditional ``jmp`` (a tail
call -- ``jmp __x86_return_thunk`` is an ``E9``), ``ud2`` or ``int3``.
Conditional branches are stepped over, not followed.

Direct ``call rel32`` (``E8``) destinations are recorded as
`DecodedFunction.call_targets`, except the ftrace entry slot that
`entry_preamble_end` delimits: an ``E8`` that is the first instruction, or the
first after ``endbr64``, is ``call __fentry__`` (patched to a 5-byte nop when
tracing is off). The destination of a terminating direct ``jmp`` is
`DecodedFunction.tail_target` when it lies outside the decoded range -- a real
tail call, not a jump within the function.

`sweep_data_references` is the opt-in whole-body variant: the same
per-instruction decode, but it steps over every exit and ends at the end of
the buffer, at padding before the next function's entry (`_ENTRY_SIGNATURES`)
or at `MAX_SWEEP_BYTES`, and it also reports ``cmp r/m, imm`` immediates.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, TypeVar

from pakunoda.arch.data_refs import (
    MAX_SWEEP_BYTES as MAX_SWEEP_BYTES,
)
from pakunoda.arch.data_refs import (
    DataReference,
    DataRefKind,
    DecodedFunction,
    ImmediateKind,
    ImmediateOperand,
)
from pakunoda.arch.field_access import FieldAccess, SymbolicBase

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping, MutableMapping, Sequence

#: A tracked register's value: an absolute address, or a `SymbolicBase`.
_V = TypeVar("_V")

#: The decoder looks at most this far into a function body.
MAX_FUNCTION_BYTES = 512
_DECODE_LIMIT_REASON = f"decode limit of {MAX_FUNCTION_BYTES} bytes"
_MAX_INSN_LEN = 15
_MASK64 = (1 << 64) - 1
_MASK32 = (1 << 32) - 1

#: ``mcmodel=kernel`` places the image in the top 2 GiB, so a sign-extended
#: 32-bit absolute displacement is an address only at or above this floor.
_KERNEL_IMAGE_FLOOR = 0xFFFF_FFFF_8000_0000
#: Lowest kernel-half address under either 4- or 5-level paging.
_KERNEL_HALF_FLOOR = 0xFF00_0000_0000_0000
#: Values at or above this are small negative numbers (``-errno``, page masks,
#: ``-1``) far more often than addresses, so an immediate there is not one.
_KERNEL_CEILING = 0xFFFF_FFFF_FF00_0000

#: ``endbr64``: the only instruction allowed before the ftrace entry slot.
_ENDBR64 = bytes.fromhex("f30f1efa")
#: The 5-byte nop ``call __fentry__`` is patched to when tracing is off.
_NOP5 = bytes.fromhex("0f1f440000")
#: The K8 5-byte nop older kernels patch the same slot to. Measured on
#: 5.4.0-216, whose ``sys_ni_syscall`` opens with it.
_K8_NOP5 = bytes.fromhex("6666666690")
#: Either nop that may stand in the ftrace entry slot.
_FTRACE_NOPS = frozenset({_NOP5, _K8_NOP5})
_FTRACE_SLOT_LEN = 5
_CALL_REL32 = 0xE8
#: ``jmp rel32`` / ``jmp rel8``: they end the body, and may be a tail call.
_DIRECT_JUMPS = frozenset({0xE9, 0xEB})

_GPR64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
_GPR32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
_GPR16 = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")
_GPR8_REX = ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil")
_GPR8_LEGACY = ("al", "cl", "dl", "bl", "ah", "ch", "dh", "bh")

_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})
#: ``fs`` / ``gs``: the overrides that make a memory operand per-CPU (``gs``) or TLS.
_SEGMENT_OVERRIDES = frozenset({0x64, 0x65})
_GS = 0x65
_UNSUPPORTED_NAMES = {0x62: "EVEX", 0xC4: "VEX3", 0xC5: "VEX2", 0xD5: "REX2/APX"}


class _Imm(Enum):
    """Immediate-operand shapes, resolved to a byte count per instruction."""

    NONE = 0
    BYTE = 1
    WORD = 2
    ENTER = 3
    REL32 = 4
    Z = 5  # 2 with a 66 prefix, else 4
    V = 6  # 8 with REX.W, 2 with 66, else 4 (B8+r)
    MOFFS = 7  # 8, or 4 with a 67 prefix
    GROUP3 = 8  # F6/F7: an immediate only for /0 and /1


@dataclass(frozen=True)
class _OpSpec:
    modrm: bool
    imm: _Imm


_PLAIN = _OpSpec(False, _Imm.NONE)
_MODRM = _OpSpec(True, _Imm.NONE)


def _fill(table: list[_OpSpec | None], ops: range | tuple[int, ...], spec: _OpSpec | None) -> None:
    for op in ops:
        table[op] = spec


def _fill_alu_rows(table: list[_OpSpec | None]) -> None:
    """Rows 0x00-0x3F: four ModRM forms, ``al, imm8``, ``eax, imm32``, then two invalid."""
    for row in range(0, 0x40, 8):
        _fill(table, range(row, row + 4), _MODRM)
        table[row + 4] = _OpSpec(False, _Imm.BYTE)
        table[row + 5] = _OpSpec(False, _Imm.Z)
        _fill(table, (row + 6, row + 7), None)


def _one_byte_map() -> tuple[_OpSpec | None, ...]:
    """Length shape of each one-byte opcode in 64-bit mode (None: invalid here)."""
    table: list[_OpSpec | None] = [_PLAIN] * 256
    _fill_alu_rows(table)
    _fill(table, (0x60, 0x61, 0x62, 0x82, 0x9A, 0xC4, 0xC5, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA), None)
    _fill(table, (0x63, *range(0x84, 0x90), 0xD0, 0xD1, 0xD2, 0xD3, *range(0xD8, 0xE0)), _MODRM)
    _fill(table, (0xFE, 0xFF), _MODRM)
    imm8 = _OpSpec(False, _Imm.BYTE)
    _fill(table, (0x6A, *range(0x70, 0x80), 0xA8, *range(0xB0, 0xB8), 0xCD), imm8)
    _fill(table, (*range(0xE0, 0xE8), 0xEB), imm8)
    _fill(table, (0x68, 0xA9), _OpSpec(False, _Imm.Z))
    _fill(table, (0x69, 0x81, 0xC7), _OpSpec(True, _Imm.Z))
    _fill(table, (0x6B, 0x80, 0x83, 0xC0, 0xC1, 0xC6), _OpSpec(True, _Imm.BYTE))
    _fill(table, range(0xA0, 0xA4), _OpSpec(False, _Imm.MOFFS))
    _fill(table, range(0xB8, 0xC0), _OpSpec(False, _Imm.V))
    _fill(table, (0xC2, 0xCA), _OpSpec(False, _Imm.WORD))
    table[0xC8] = _OpSpec(False, _Imm.ENTER)
    _fill(table, (0xE8, 0xE9), _OpSpec(False, _Imm.REL32))
    _fill(table, (0xF6, 0xF7), _OpSpec(True, _Imm.GROUP3))
    return tuple(table)


def _two_byte_map() -> tuple[_OpSpec | None, ...]:
    """Length shape of each ``0F xx`` opcode (None: unsupported/undefined)."""
    table: list[_OpSpec | None] = [_MODRM] * 256
    _fill(table, (0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, *range(0x30, 0x38), 0x77), _PLAIN)
    _fill(table, (0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA, *range(0xC8, 0xD0)), _PLAIN)
    _fill(table, range(0x80, 0x90), _OpSpec(False, _Imm.REL32))
    _fill(table, (0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA), _OpSpec(True, _Imm.BYTE))
    _fill(table, (0xC2, 0xC4, 0xC5, 0xC6), _OpSpec(True, _Imm.BYTE))
    _fill(table, (0x04, 0x0A, 0x0C, 0x0E, 0x0F, *range(0x24, 0x28), 0x36), None)
    _fill(table, (0x39, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x7A, 0x7B), None)
    return tuple(table)


_ONE_BYTE = _one_byte_map()
_TWO_BYTE = _two_byte_map()
#: ``0F 20``-``0F 23`` (mov to/from CR/DR) always take a register operand,
#: whatever the ModRM ``mod`` field says.
_FORCED_REGISTER_MODRM = frozenset({0x0F20, 0x0F21, 0x0F22, 0x0F23})


class _DecodeError(Exception):
    """Decoding cannot continue; the message is the operator-facing reason."""


class _TruncatedError(_DecodeError):
    """The buffer ends inside an instruction."""


@dataclass(frozen=True)
class _Prefixes:
    length: int
    rex: int
    operand16: bool
    address32: bool
    #: The last ``fs`` (``64``) or ``gs`` (``65``) override seen, else 0.
    segment: int = 0

    @property
    def rex_w(self) -> bool:
        return bool(self.rex & 8)


@dataclass(frozen=True)
class _MemOperand:
    base: int | None
    index: int | None
    disp: int
    rip_relative: bool


@dataclass(frozen=True)
class _ModRM:
    mod: int
    reg: int
    rm: int
    mem: _MemOperand | None
    length: int


@dataclass(frozen=True)
class _Insn:
    va: int
    length: int
    #: One-byte ``xx``, two-byte ``0x0Fxx``, three-byte ``0x0F38xx``/``0x0F3Axx``.
    opcode: int
    prefixes: _Prefixes
    modrm: _ModRM | None
    imm: int
    imm_size: int

    @property
    def next_va(self) -> int:
        return (self.va + self.length) & _MASK64

    @property
    def group_reg(self) -> int:
        """The ModRM ``reg`` field as an opcode extension (``/0``..``/7``)."""
        return self.modrm.reg & 7 if self.modrm is not None else 0


# --------------------------------------------------------------------------
# Length decoding
# --------------------------------------------------------------------------


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _byte(code: bytes, pos: int) -> int:
    if pos >= len(code):
        raise _TruncatedError(f"truncated instruction at offset {pos:#x}")
    return code[pos]


def _read_le(code: bytes, pos: int, size: int, *, signed: bool = False) -> int:
    if pos + size > len(code):
        raise _TruncatedError(f"truncated instruction at offset {pos:#x}")
    return int.from_bytes(code[pos : pos + size], "little", signed=signed)


def _parse_prefixes(code: bytes, off: int) -> _Prefixes:
    pos, rex, operand16, address32, segment = off, 0, False, False, 0
    while True:
        b = _byte(code, pos)
        if b in _LEGACY_PREFIXES:
            operand16 |= b == 0x66
            address32 |= b == 0x67
            segment = b if b in _SEGMENT_OVERRIDES else segment
            rex = 0  # a REX not immediately before the opcode is ignored
        elif 0x40 <= b <= 0x4F:
            rex = b
        else:
            return _Prefixes(pos - off, rex, operand16, address32, segment)
        pos += 1
        if pos - off >= _MAX_INSN_LEN:
            raise _DecodeError(f"prefix run longer than {_MAX_INSN_LEN} bytes at offset {off:#x}")


def _read_opcode(code: bytes, pos: int) -> tuple[int, _OpSpec, int]:
    """(opcode id, its length shape, position after the opcode bytes)."""
    b = _byte(code, pos)
    if b != 0x0F:
        return b, _require(_ONE_BYTE[b], b, pos), pos + 1
    b2 = _byte(code, pos + 1)
    if b2 in (0x38, 0x3A):
        b3 = _byte(code, pos + 2)
        imm = _Imm.BYTE if b2 == 0x3A else _Imm.NONE
        return 0x0F0000 | (b2 << 8) | b3, _OpSpec(True, imm), pos + 3
    return 0x0F00 | b2, _require(_TWO_BYTE[b2], 0x0F00 | b2, pos), pos + 2


def _require(spec: _OpSpec | None, opcode: int, pos: int) -> _OpSpec:
    if spec is None:
        name = _UNSUPPORTED_NAMES.get(opcode, "unsupported opcode")
        raise _DecodeError(f"{name} byte {opcode:#04x} at offset {pos:#x}")
    return spec


def _parse_modrm(code: bytes, pos: int, rex: int, forced_register: bool) -> _ModRM:
    b = _byte(code, pos)
    mod, reg, rm = b >> 6, ((b >> 3) & 7) | ((rex & 4) << 1), b & 7
    if mod == 3 or forced_register:
        return _ModRM(3, reg, rm | ((rex & 1) << 3), None, 1)
    length, index, rip = 1, None, False
    base: int | None = rm | ((rex & 1) << 3)
    disp_size = (0, 1, 4)[mod]
    if rm == 4:
        sib = _byte(code, pos + 1)
        length = 2
        idx = ((sib >> 3) & 7) | ((rex & 2) << 2)
        index = None if idx == 4 else idx
        base = (sib & 7) | ((rex & 1) << 3)
        if sib & 7 == 5 and mod == 0:
            base, disp_size = None, 4
    elif rm == 5 and mod == 0:
        base, rip, disp_size = None, True, 4
    disp = _read_le(code, pos + length, disp_size, signed=True) if disp_size else 0
    return _ModRM(mod, reg, rm, _MemOperand(base, index, disp, rip), length + disp_size)


def _imm_size(spec: _OpSpec, opcode: int, prefixes: _Prefixes, modrm: _ModRM | None) -> int:
    z = 2 if prefixes.operand16 and not prefixes.rex_w else 4
    match spec.imm:
        case _Imm.Z:
            return z
        case _Imm.V:
            return 8 if prefixes.rex_w else z
        case _Imm.MOFFS:
            return 4 if prefixes.address32 else 8
        case _Imm.GROUP3:
            if modrm is None or modrm.reg & 7 > 1:
                return 0
            return 1 if opcode == 0xF6 else z
        case _:
            return int(spec.imm.value)


def _decode_insn(code: bytes, off: int, va: int) -> _Insn:
    prefixes = _parse_prefixes(code, off)
    opcode, spec, pos = _read_opcode(code, off + prefixes.length)
    modrm = None
    if spec.modrm:
        modrm = _parse_modrm(code, pos, prefixes.rex, opcode in _FORCED_REGISTER_MODRM)
        pos += modrm.length
    size = _imm_size(spec, opcode, prefixes, modrm)
    imm = _read_le(code, pos, size) if size else 0
    length = pos + size - off
    if length > _MAX_INSN_LEN:
        raise _DecodeError(f"instruction longer than {_MAX_INSN_LEN} bytes at offset {off:#x}")
    return _Insn(va, length, opcode, prefixes, modrm, imm, size)


# --------------------------------------------------------------------------
# Semantics: what an instruction does to memory and to registers
# --------------------------------------------------------------------------


class _Writes(Enum):
    """Which general-purpose registers an instruction may overwrite."""

    NONE = "none"
    REG = "reg"  # the ModRM reg field
    RM = "rm"  # the ModRM r/m field, when it names a register (mod=11)
    OPCODE_REG = "opcode_reg"  # the low three opcode bits (+REX.B)
    RAX = "rax"
    ALL = "all"  # unknown or several: forget everything


@dataclass(frozen=True)
class _Semantics:
    access: DataRefKind | None
    writes: _Writes


_LOAD_ALL = _Semantics(DataRefKind.LOAD, _Writes.ALL)
_LOAD_NONE = _Semantics(DataRefKind.LOAD, _Writes.NONE)
_LOAD_REG = _Semantics(DataRefKind.LOAD, _Writes.REG)
_STORE_RM = _Semantics(DataRefKind.STORE, _Writes.RM)
_STORE_NONE = _Semantics(DataRefKind.STORE, _Writes.NONE)
_STORE_ALL = _Semantics(DataRefKind.STORE, _Writes.ALL)
_NO_ACCESS = _Semantics(None, _Writes.NONE)


def _alu_semantics() -> dict[int, _Semantics]:
    """The eight ALU rows: ``op r/m,r`` / ``op r,r/m`` / ``op al|eax, imm``."""
    table: dict[int, _Semantics] = {}
    for row in range(8):
        is_cmp = row == 7
        base = row * 8
        table[base] = table[base + 1] = _LOAD_NONE if is_cmp else _STORE_RM
        table[base + 2] = table[base + 3] = _LOAD_NONE if is_cmp else _LOAD_REG
        table[base + 4] = table[base + 5] = _NO_ACCESS if is_cmp else _Semantics(None, _Writes.RAX)
    return table


def _semantics_table() -> dict[int, _Semantics]:
    table = _alu_semantics()
    table.update(dict.fromkeys((0x84, 0x85, 0x8E, 0xA8, 0xA9), _LOAD_NONE))
    table.update(dict.fromkeys((*range(0x50, 0x58), 0x68, 0x6A, *range(0x70, 0x80)), _NO_ACCESS))
    table.update(dict.fromkeys(range(0x58, 0x60), _Semantics(None, _Writes.OPCODE_REG)))
    table.update(dict.fromkeys(range(0xB0, 0xC0), _Semantics(None, _Writes.OPCODE_REG)))
    table.update(dict.fromkeys((0x63, 0x69, 0x6B, 0x8A, 0x8B), _LOAD_REG))
    table.update(dict.fromkeys((0x88, 0x89, 0x8C), _STORE_RM))
    table.update(dict.fromkeys((0x86, 0x87), _STORE_ALL))
    table[0x8D] = _Semantics(DataRefKind.ADDRESS_OF, _Writes.REG)
    table.update(dict.fromkeys((0xA0, 0xA1), _Semantics(DataRefKind.LOAD, _Writes.RAX)))
    table.update(dict.fromkeys((0xA2, 0xA3), _STORE_NONE))
    table.update(_two_byte_semantics())
    return table


def _two_byte_semantics() -> dict[int, _Semantics]:
    """``0F xx`` opcodes, keyed ``0x0F00 | xx`` alongside the one-byte entries."""
    table: dict[int, _Semantics] = {}
    two_byte_reg_loads = (*range(0x40, 0x50), 0xAF, 0xB6, 0xB7, 0xB8, 0xBC, 0xBD, 0xBE, 0xBF)
    table.update(dict.fromkeys((0x0F00 | op for op in two_byte_reg_loads), _LOAD_REG))
    table.update(dict.fromkeys((0x0F00 | op for op in range(0x90, 0xA0)), _STORE_RM))
    table.update(dict.fromkeys((0x0F00 | op for op in (0xAB, 0xB3, 0xBB)), _STORE_RM))
    table.update(dict.fromkeys((0x0F00 | op for op in (0xB0, 0xB1, 0xC0, 0xC1)), _STORE_ALL))
    xmm_stores = (0x11, 0x13, 0x17, 0x29, 0x2B, 0x7F, 0xC3, 0xD6, 0xE7)
    table.update(dict.fromkeys((0x0F00 | op for op in xmm_stores), _STORE_NONE))
    prefetch_and_jcc = (0x0D, 0x18, *range(0x80, 0x90))
    table.update(dict.fromkeys((0x0F00 | op for op in prefetch_and_jcc), _LOAD_NONE))
    table.update(dict.fromkeys((0x0F00 | op for op in range(0x19, 0x20)), _NO_ACCESS))
    table[0x0FA3] = _LOAD_NONE
    return table


_SEMANTICS = _semantics_table()

_R, _W, _X = _LOAD_NONE, _STORE_RM, _LOAD_ALL  # read-only, read-modify-write, clobber
#: Opcode-extension groups: the ModRM reg field selects the operation.
_GROUPS: dict[int, tuple[_Semantics, ...]] = {
    0x80: (_W, _W, _W, _W, _W, _W, _W, _R),
    0x81: (_W, _W, _W, _W, _W, _W, _W, _R),
    0x83: (_W, _W, _W, _W, _W, _W, _W, _R),
    0x8F: (_STORE_NONE, _X, _X, _X, _X, _X, _X, _X),
    0xC0: (_W,) * 8,
    0xC1: (_W,) * 8,
    0xC6: (_STORE_RM, _X, _X, _X, _X, _X, _X, _X),
    0xC7: (_STORE_RM, _X, _X, _X, _X, _X, _X, _X),
    0xD0: (_W,) * 8,
    0xD1: (_W,) * 8,
    0xD2: (_W,) * 8,
    0xD3: (_W,) * 8,
    0xF6: (_R, _R, _W, _W, _X, _X, _X, _X),
    0xF7: (_R, _R, _W, _W, _X, _X, _X, _X),
    0xFE: (_W, _W, _X, _X, _X, _X, _X, _X),
    0xFF: (_W, _W, _X, _X, _R, _R, _R, _X),
    0x0FBA: (_X, _X, _X, _X, _R, _W, _W, _W),
}


def _semantics(insn: _Insn) -> _Semantics:
    group = _GROUPS.get(insn.opcode)
    if group is not None:
        return group[insn.group_reg]
    if insn.opcode == 0x90:  # with REX.B it is `xchg r8, rax`, not a nop
        return _LOAD_ALL if insn.prefixes.rex & 1 else _NO_ACCESS
    if insn.opcode in (0x0F1E, 0x0F1F):  # endbr64 / hint nops
        return _NO_ACCESS
    return _SEMANTICS.get(insn.opcode, _LOAD_ALL)


_BYTE_OPERAND = frozenset(
    {op for row in range(0, 0x40, 8) for op in (row, row + 2)}
    | {0x80, 0x84, 0x86, 0x88, 0x8A, 0xA0, 0xA2, 0xC0, 0xC6, 0xD0, 0xD2, 0xF6, 0xFE}
    | {0x0FB0, 0x0FB6, 0x0FBE, 0x0FC0}
    | {0x0F00 | op for op in range(0x90, 0xA0)}
)
_WORD_SOURCE = frozenset({0x0FB7, 0x0FBF})
_OPERAND_SIZED = frozenset(
    {op for row in range(0, 0x40, 8) for op in (row + 1, row + 3)}
    | {0x69, 0x6B, 0x81, 0x83, 0x85, 0x87, 0x89, 0x8B, 0x8F, 0xA1, 0xA3}
    | {0xC1, 0xC7, 0xD1, 0xD3, 0xF7, 0xFF}
    | {0x0F00 | op for op in (*range(0x40, 0x50), 0xA3, 0xAB, 0xAF, 0xB1, 0xB3, 0xB8, 0xBA)}
    | {0x0F00 | op for op in (0xBB, 0xBC, 0xBD, 0xC1)}
)


def _operand_size(prefixes: _Prefixes) -> int:
    if prefixes.rex_w:
        return 8
    return 2 if prefixes.operand16 else 4


#: Near call/jmp/push/pop through memory default to a 64-bit operand.
_DEFAULT_64_BIT = frozenset({(0xFF, 2), (0xFF, 4), (0xFF, 6), (0x8F, 0)})


def _access_width(insn: _Insn) -> int | None:
    """Bytes the instruction reads or writes at its memory operand, if modelled."""
    if (insn.opcode, insn.group_reg) in _DEFAULT_64_BIT:
        return 2 if insn.prefixes.operand16 else 8
    if insn.opcode in _BYTE_OPERAND:
        return 1
    if insn.opcode in _WORD_SOURCE:
        return 2
    if insn.opcode == 0x63:
        return 4
    if insn.opcode in _OPERAND_SIZED:
        return _operand_size(insn.prefixes)
    return None


def _reg_name(number: int, size: int, has_rex: bool) -> str:
    if number >= 8:
        return f"r{number}" + {8: "", 4: "d", 2: "w", 1: "b"}[size]
    if size == 1:
        return (_GPR8_REX if has_rex else _GPR8_LEGACY)[number]
    return {8: _GPR64, 4: _GPR32, 2: _GPR16}[size][number]


#: movzx/movsx/movsxd: the destination is operand-sized, whatever the source.
_WIDENING = frozenset({0x63, 0x0FB6, 0x0FB7, 0x0FBE, 0x0FBF})


def _dest_size(insn: _Insn) -> int:
    narrow = insn.opcode in _BYTE_OPERAND and insn.opcode not in _WIDENING
    return 1 if narrow else _operand_size(insn.prefixes)


def _dest_reg(insn: _Insn, writes: _Writes) -> str | None:
    has_rex = insn.prefixes.rex != 0
    if writes is _Writes.REG and insn.modrm is not None:
        return _reg_name(insn.modrm.reg, _dest_size(insn), has_rex)
    if writes is _Writes.RAX:
        return _reg_name(0, _dest_size(insn), has_rex)
    return None


# --------------------------------------------------------------------------
# References and the register tracker
# --------------------------------------------------------------------------


def _is_kernel_address(value: int) -> bool:
    return _KERNEL_HALF_FLOOR <= value < _KERNEL_CEILING


def _memory_target(insn: _Insn, mem: _MemOperand, tracked: dict[int, int]) -> int | None:
    if mem.rip_relative:
        target = insn.next_va + mem.disp
        return target & (_MASK32 if insn.prefixes.address32 else _MASK64)
    if mem.base is None:
        absolute = mem.disp & _MASK64
        return absolute if _KERNEL_IMAGE_FLOOR <= absolute < _KERNEL_CEILING else None
    if mem.index is None and mem.base in tracked:
        return (tracked[mem.base] + mem.disp) & _MASK64
    return None


def _memory_ref(insn: _Insn, sem: _Semantics, tracked: dict[int, int]) -> DataReference | None:
    if sem.access is None:
        return None
    target = _operand_target(insn, tracked)
    if target is None:
        return None
    width = None if sem.access is DataRefKind.ADDRESS_OF else _access_width(insn)
    return DataReference(insn.va, target, sem.access, width, _dest_reg(insn, sem.writes))


def _operand_target(insn: _Insn, tracked: dict[int, int]) -> int | None:
    if 0xA0 <= insn.opcode <= 0xA3:
        return insn.imm
    if insn.modrm is None or insn.modrm.mem is None:
        return None
    return _memory_target(insn, insn.modrm.mem, tracked)


def _immediate_dest(insn: _Insn) -> tuple[int, int] | None:
    """(register number, value) for ``mov r, imm`` forms, else None."""
    if 0xB8 <= insn.opcode <= 0xBF:
        return (insn.opcode & 7) | ((insn.prefixes.rex & 1) << 3), insn.imm
    modrm = insn.modrm
    if insn.opcode == 0xC7 and modrm is not None and modrm.mem is None and modrm.reg & 7 == 0:
        value = insn.imm
        if insn.prefixes.rex_w and insn.imm_size == 4:
            value = _sext(value, 32) & _MASK64
        return modrm.rm, value
    return None


def _immediate_ref(insn: _Insn) -> DataReference | None:
    dest = _immediate_dest(insn)
    if dest is None or not _is_kernel_address(dest[1]):
        return None
    size = _operand_size(insn.prefixes)
    name = _reg_name(dest[0], size, insn.prefixes.rex != 0)
    return DataReference(insn.va, dest[1], DataRefKind.IMMEDIATE_ADDRESS, size, name)


def _apply_writes(
    insn: _Insn, sem: _Semantics, tracked: dict[int, int], refs: list[DataReference]
) -> None:
    """Forget what the instruction overwrites; remember addresses it materialises."""
    copied = _register_copy(insn, tracked)
    _invalidate(insn, sem.writes, tracked)
    if copied is not None:
        tracked[copied[0]] = copied[1]
    for ref in refs:
        if ref.kind in (DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS):
            _track_materialised(insn, ref, tracked)


def _invalidate(insn: _Insn, writes: _Writes, tracked: MutableMapping[int, _V]) -> None:
    """Drop from *tracked* (absolute or symbolic) every register *writes* says is overwritten."""
    modrm = insn.modrm
    match writes:
        case _Writes.ALL:
            tracked.clear()
        case _Writes.REG if modrm is not None:
            tracked.pop(modrm.reg, None)
        case _Writes.RM if modrm is not None and modrm.mem is None:
            tracked.pop(modrm.rm, None)
        case _Writes.OPCODE_REG:
            tracked.pop((insn.opcode & 7) | ((insn.prefixes.rex & 1) << 3), None)
        case _Writes.RAX:
            tracked.pop(0, None)


def _register_copy(insn: _Insn, tracked: Mapping[int, _V]) -> tuple[int, _V] | None:
    """A 64-bit ``mov r, r`` carries a tracked address to its destination."""
    modrm = insn.modrm
    if modrm is None or modrm.mem is not None or not insn.prefixes.rex_w:
        return None
    if insn.opcode == 0x89 and modrm.reg in tracked:
        return modrm.rm, tracked[modrm.reg]
    if insn.opcode == 0x8B and modrm.rm in tracked:
        return modrm.reg, tracked[modrm.rm]
    return None


def _track_materialised(insn: _Insn, ref: DataReference, tracked: dict[int, int]) -> None:
    if insn.opcode == 0x8D and insn.modrm is not None and insn.prefixes.rex_w:
        tracked[insn.modrm.reg] = ref.target
        return
    dest = _immediate_dest(insn)
    if dest is not None and insn.prefixes.rex_w:
        tracked[dest[0]] = ref.target


def _terminator(insn: _Insn) -> str | None:
    """Why this instruction ends the function body, or None if it does not."""
    if insn.opcode in _DIRECT_JUMPS:
        return "jmp (tail)"
    match insn.opcode:
        case 0xC3 | 0xC2 | 0xCB | 0xCA:
            return "ret"
        case 0xFF if insn.group_reg in (4, 5):
            return "jmp (indirect)"
        case 0x0F0B:
            return "ud2"
        case 0xCC:
            return "int3"
    return None


def _step(
    insn: _Insn, tracked: dict[int, int], sem: _Semantics | None = None
) -> list[DataReference]:
    sem = sem or _semantics(insn)
    refs = [ref for ref in (_memory_ref(insn, sem, tracked), _immediate_ref(insn)) if ref]
    _apply_writes(insn, sem, tracked, refs)
    return refs


def entry_preamble_end(code: bytes) -> int:
    """Byte offset just past the entry preamble of the function body *code*.

    The preamble is an optional ``endbr64`` followed by the ftrace slot: a
    5-byte ``call __fentry__`` or a nop it is patched to (`_FTRACE_NOPS`).
    Without a slot it ends after ``endbr64``, or at 0.
    """
    off = len(_ENDBR64) if code.startswith(_ENDBR64) else 0
    slot = code[off : off + _FTRACE_SLOT_LEN]
    if len(slot) == _FTRACE_SLOT_LEN and (slot[0] == _CALL_REL32 or slot in _FTRACE_NOPS):
        return off + _FTRACE_SLOT_LEN
    return off


def _branch_target(insn: _Insn) -> int:
    """``next_va + rel``, the relative immediate sign-extended to its size."""
    return (insn.next_va + _sext(insn.imm, insn.imm_size * 8)) & _MASK64


def _call_target(insn: _Insn, off: int, preamble_end: int) -> int | None:
    """The destination of a direct call that is not the ftrace entry slot."""
    if insn.opcode != _CALL_REL32 or off < preamble_end:
        return None
    return _branch_target(insn)


def _tail_target(insn: _Insn, va: int) -> int | None:
    """A terminating direct jump's destination, if it leaves ``[va, insn.va]``."""
    if insn.opcode not in _DIRECT_JUMPS:
        return None
    target = _branch_target(insn)
    return None if va <= target <= insn.va else target


# --------------------------------------------------------------------------
# Symbolic field-access tracker
# --------------------------------------------------------------------------

#: Register number of each 64-bit name (``rdi`` -> 7), from the same table
#: `_reg_name` spells them with, so it cannot drift from ``arg_registers``.
_GPR_NUMBERS = {_reg_name(number, 8, True): number for number in range(16)}
#: What a call may overwrite under the System V ABI: rax, rcx, rdx, rsi, rdi, r8-r11.
_CALL_CLOBBERED = (0, 1, 2, 6, 7, 8, 9, 10, 11)
#: ``add`` / ``sub`` as ``/0`` and ``/5`` of the immediate ALU groups ``81`` / ``83``.
_ADD_SUB_IMMEDIATE = frozenset({0x81, 0x83})
_ADD_EXTENSION, _SUB_EXTENSION = 0, 5
_LEA, _MOV_LOAD = 0x8D, 0x8B
_SymbolicWrite = tuple[int, SymbolicBase]


def _is_call(insn: _Insn) -> bool:
    """``call rel32``, or ``call`` through a register or memory (``FF /2``, ``FF /3``)."""
    return insn.opcode == _CALL_REL32 or (insn.opcode == 0xFF and insn.group_reg in (2, 3))


def _symbolic_operand(
    insn: _Insn, regs: Mapping[int, SymbolicBase]
) -> tuple[_MemOperand, SymbolicBase] | None:
    """``[reg + disp]`` with *reg* symbolic: no index, no segment override, not RIP-relative."""
    mem = insn.modrm.mem if insn.modrm is not None else None
    if mem is None or mem.base is None or mem.index is not None or insn.prefixes.segment:
        return None
    base = regs.get(mem.base)
    return None if base is None else (mem, base)


def _field_access(
    insn: _Insn, sem: _Semantics, regs: Mapping[int, SymbolicBase]
) -> FieldAccess | None:
    """The access *insn* makes through a symbolic base register, if it makes one."""
    operand = _symbolic_operand(insn, regs)
    if sem.access is None or operand is None:
        return None
    mem, base = operand
    width = None if sem.access is DataRefKind.ADDRESS_OF else _access_width(insn)
    return FieldAccess(insn.va, base, mem.disp, width, sem.access, _dest_reg(insn, sem.writes))


def _shifted_value(insn: _Insn, regs: Mapping[int, SymbolicBase]) -> _SymbolicWrite | None:
    """``lea r64, [base + disp]`` / ``add|sub r64, imm``: the destination's shifted base."""
    modrm = insn.modrm
    if modrm is None or not insn.prefixes.rex_w:
        return None
    operand = _symbolic_operand(insn, regs)
    if insn.opcode == _LEA and operand is not None:
        return modrm.reg, operand[1].shifted(operand[0].disp)
    sign = {_ADD_EXTENSION: 1, _SUB_EXTENSION: -1}.get(insn.group_reg)
    if insn.opcode not in _ADD_SUB_IMMEDIATE or modrm.mem is not None or sign is None:
        return None
    base = regs.get(modrm.rm)
    by = sign * _sext(insn.imm, insn.imm_size * 8)
    return None if base is None else (modrm.rm, base.shifted(by))


def _loaded_value(
    insn: _Insn, regs: Mapping[int, SymbolicBase], current_vas: frozenset[int]
) -> _SymbolicWrite | None:
    """A 64-bit ``mov r64, [m]`` that loads a pointer the tracker can name.

    ``[ARG|CURRENT + disp]`` with an unshifted base yields ``deref(base,
    disp)``; a ``gs:`` load of a `current_vas` address yields ``current``.
    """
    modrm = insn.modrm
    if insn.opcode != _MOV_LOAD or modrm is None or not insn.prefixes.rex_w:
        return None
    if _loads_current(insn, current_vas):
        return modrm.reg, SymbolicBase.current()
    operand = _symbolic_operand(insn, regs)
    if operand is None or not operand[1].can_deref:
        return None
    return modrm.reg, SymbolicBase.deref(operand[1], operand[0].disp)


def _loads_current(insn: _Insn, current_vas: frozenset[int]) -> bool:
    """Whether *insn* reads ``gs:[disp32]`` or ``gs:sym(%rip)`` naming a current-task address.

    The absolute form compares the unsigned ``disp32`` (a per-CPU offset);
    the RIP-relative form compares ``next_va + disp`` (a slid VA).
    """
    mem = insn.modrm.mem if insn.modrm is not None else None
    if mem is None or insn.prefixes.segment != _GS or mem.index is not None:
        return False
    if mem.rip_relative:
        return (insn.next_va + mem.disp) & _MASK64 in current_vas
    return mem.base is None and mem.disp & _MASK32 in current_vas


@dataclass
class _SymbolicRegs:
    """Registers holding a `SymbolicBase`, and the field accesses made through them.

    A mutable accumulator, not a value. It shadows the absolute tracker: the
    same `_semantics` decide which register an instruction overwrites, except
    that a call drops only the caller-saved registers (and nothing in the
    entry preamble, where it is ``call __fentry__``), and an exit (`_terminator`)
    drops nothing, so code after an early ``ret`` still sees the arguments.
    """

    preamble_end: int
    current_vas: frozenset[int] = frozenset()
    regs: dict[int, SymbolicBase] = field(default_factory=dict)
    fields: list[FieldAccess] = field(default_factory=list)

    def seed(self, arg_registers: Sequence[str]) -> None:
        """Give the i-th of the ABI *arg_registers* (``rdi`` first) the base ``arg(i)``."""
        for index, name in enumerate(arg_registers):
            if name not in _GPR_NUMBERS:
                raise ValueError(f"{name!r} is not a 64-bit x86-64 register")
            self.regs[_GPR_NUMBERS[name]] = SymbolicBase.arg(index)

    def step(self, insn: _Insn, off: int, sem: _Semantics | None = None) -> None:
        """Record *insn* (at byte offset *off*): its field access, then its register writes."""
        sem = sem or _semantics(insn)
        access = _field_access(insn, sem, self.regs)
        if access is not None:
            self.fields.append(access)
        written = (
            _register_copy(insn, self.regs)
            or _shifted_value(insn, self.regs)
            or _loaded_value(insn, self.regs, self.current_vas)
        )
        self._forget(insn, sem, off)
        if written is not None:
            self.regs[written[0]] = written[1]

    def _forget(self, insn: _Insn, sem: _Semantics, off: int) -> None:
        """Drop the registers *insn* overwrites (see the class docstring for calls and exits)."""
        if _is_call(insn):
            for number in _CALL_CLOBBERED if off >= self.preamble_end else ():
                self.regs.pop(number, None)
        elif _terminator(insn) is None:
            _invalidate(insn, sem.writes, self.regs)


@dataclass
class _Trace:
    """What a linear decode has accumulated so far (a mutable accumulator, not a value).

    Shared by the default decode and the sweep, so both see one instruction
    exactly the same way: its references, the registers it leaves tracked and
    the direct call it makes.
    """

    preamble_end: int
    refs: list[DataReference] = field(default_factory=list)
    calls: list[int] = field(default_factory=list)
    tracked: dict[int, int] = field(default_factory=dict)
    #: Set only by `decode_field_accesses`: the symbolic tracker riding along.
    symbolic: _SymbolicRegs | None = None

    def absorb(self, insn: _Insn, off: int) -> None:
        """Record *insn* (at byte offset *off*): its references, call target and field access."""
        sem = _semantics(insn)
        self.refs.extend(_step(insn, self.tracked, sem))
        if self.symbolic is not None:
            self.symbolic.step(insn, off, sem)
        call = _call_target(insn, off, self.preamble_end)
        if call is not None:
            self.calls.append(call)


def _decode_limit_reason(stop: _DecodeError, capped: bool, limit_reason: str) -> str:
    """Why decoding stopped: *limit_reason* when truncation is only the window's doing."""
    if isinstance(stop, _TruncatedError) and capped:
        return limit_reason
    return str(stop)


def decode_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode ``code`` (the body of a function at ``va``) for data references.

    Never raises on malformed input: every way decoding can end is reported
    through `DecodedFunction.complete` and `DecodedFunction.stop_reason`.
    """
    window = code[:MAX_FUNCTION_BYTES]
    trace = _Trace(entry_preamble_end(window))
    off = 0
    while off < len(window):
        insn_va = (va + off) & _MASK64
        try:
            insn = _decode_insn(window, off, insn_va)
        except _DecodeError as stop:
            capped = len(code) > MAX_FUNCTION_BYTES
            reason = _decode_limit_reason(stop, capped, _DECODE_LIMIT_REASON)
            return _result(trace.refs, trace.calls, False, reason)
        trace.absorb(insn, off)
        end = _terminator(insn)
        if end is not None:
            tail = _tail_target(insn, va)
            return _result(trace.refs, trace.calls, True, f"{end} at {insn_va:#x}", tail)
        off += insn.length
    return _result(trace.refs, trace.calls, False, _unterminated_reason(code))


def _result(
    refs: list[DataReference],
    calls: list[int],
    complete: bool,
    reason: str,
    tail: int | None = None,
) -> DecodedFunction:
    return DecodedFunction(tuple(refs), complete, reason, tuple(calls), tail)


def _unterminated_reason(code: bytes) -> str:
    if not code:
        return "empty input"
    if len(code) > MAX_FUNCTION_BYTES:
        return _DECODE_LIMIT_REASON
    return "end of buffer without a terminating instruction"


# --------------------------------------------------------------------------
# Whole-body sweep
# --------------------------------------------------------------------------

_SWEEP_CAP_REASON = f"sweep cap of {MAX_SWEEP_BYTES} bytes"
#: x86-64 kernels align every function entry to 16 bytes.
_FUNCTION_ALIGNMENT = 16


@dataclass(frozen=True)
class _EntrySignature:
    """Bytes that start the next function when found at an aligned VA after an exit.

    ``after_nop_padding`` marks a signature too weak to stand alone: a bare
    ftrace nop is also how a static branch (``asm goto`` jump label) is
    spelled, and one of those can sit at an aligned jump target right after a
    ``jmp``/``ud2`` (measured on Ubuntu 6.5.0-41, ``xen_write_idt_entry`` and
    ``bpf_bprintf_prepare``). It counts only after at least one ``nop`` of
    padding -- ``int3`` alone does not do, since a patched return thunk is
    ``ret; int3; int3; int3; int3``.
    """

    name: str
    prefix: bytes
    after_nop_padding: bool


#: The ``__pfx_`` run ``CONFIG_CALL_PADDING`` (6.2+) places before an entry.
#: It stands alone, whatever follows it: ``notrace`` functions open with no
#: ftrace nop, and on Ubuntu 6.5.0-41 requiring one after the run left 715 of
#: 3,000 sampled functions without an end. Sixteen ``90`` at an aligned VA
#: after an exit is never seen inside a function body.
_CALL_PADDING_PREFIX = b"\x90" * 16
#: What the next function may start with: ``endbr64`` (IBT), a ``__pfx_``
#: run, or the nops the ftrace entry slot is patched to.
_ENTRY_SIGNATURES: tuple[_EntrySignature, ...] = (
    _EntrySignature("endbr64", _ENDBR64, False),
    _EntrySignature("__pfx_", _CALL_PADDING_PREFIX, False),
    _EntrySignature("fentry nop", _NOP5, True),
    _EntrySignature("fentry K8 nop", _K8_NOP5, True),
)
#: Inter-function padding: ``int3``, ``nop`` (``90``, ``66 90``) and the
#: multi-byte ``0F 1F /0`` nops, however prefixed (``66``, ``2e``).
_PADDING_OPCODES = frozenset({0xCC, 0x90, 0x0F1F})
#: ``cmp r/m, imm`` (``/7`` of the immediate ALU groups) and ``cmp al|eax, imm``.
_COMPARE_GROUPS = frozenset({0x80, 0x81, 0x83})
_COMPARE_ACCUMULATOR = frozenset({0x3C, 0x3D})
_CMP_EXTENSION = 7
#: Without REX, byte registers 4-7 are ``ah``/``ch``/``dh``/``bh``.
_LEGACY_HIGH_BYTE = range(4, 8)


def _is_padding(insn: _Insn) -> bool:
    """``int3`` or a true nop (``90`` without REX.B is not ``xchg r8, rax``)."""
    if insn.opcode not in _PADDING_OPCODES:
        return False
    if insn.opcode == 0x90:
        return not insn.prefixes.rex & 1
    return insn.opcode == 0xCC or insn.group_reg == 0


def _entry_signature_at(code: bytes, pos: int, saw_nop: bool) -> bool:
    """Whether an `_ENTRY_SIGNATURES` member starts at *pos* (*saw_nop*: nop padding precedes)."""
    return any(
        code.startswith(sig.prefix, pos) and (saw_nop or not sig.after_nop_padding)
        for sig in _ENTRY_SIGNATURES
    )


# Fallback end rule: how a function *without* an entry signature of its own
# ends. A kernel built without IBT, ftrace and call padding gives the next
# function no signature either, so the end is read off the layout: padding
# after an exit that stops at a 16-byte-aligned VA *no branch decoded so far
# reaches* (`_Sweep.reach`). Padding alone is not enough -- despite
# ``-falign-jumps=1`` GCC still nop-pads some labels to 16 (measured on
# 6.1.128: 166 of 59,646 functions, e.g. ``get_signal``) -- but code after an
# exit is reachable only through a jump from before it (the kernel builds with
# ``-fno-jump-tables``), so an aligned spot no earlier branch reaches is where
# the function ends. Three fixed decisions (`_ends_at`, `_next_entry`,
# `_may_precede_padding`):
#
# * ``int3`` never counts as the nop the padding must contain: ``ret; int3``
#   (``CONFIG_SLS``) is how every return inside a function is spelled there;
# * an exit that ends exactly on the boundary, with no padding at all, does
#   not end the function;
# * padding after a direct ``call`` (a ``noreturn`` callee) counts.

#: Direct branches whose destination `_Sweep.reach` tracks: ``jmp``, ``jcc``
#: (rel8 and rel32), ``loop``/``jrcxz``.
_DIRECT_BRANCHES = frozenset(
    {*_DIRECT_JUMPS, *range(0x70, 0x80), *range(0x0F80, 0x0F90), *range(0xE0, 0xE4)}
)


def _has_own_signature(code: bytes) -> bool:
    """Whether the function body *code* opens with an entry signature (`entry_preamble_end`).

    The function's own entry states the kernel's convention: if it carries
    ``endbr64`` or an ftrace slot, so does the next function, and
    `_ENTRY_SIGNATURES` decide the end; if it carries neither, the fallback
    end rule does.
    """
    return entry_preamble_end(code) > 0


def _ends_at(code: bytes, pos: int, saw_nop: bool, signed: bool) -> bool:
    """Whether the next function starts at aligned *pos*, under the signed or fallback rule.

    The fallback rule needs nop padding: an exit right on the boundary does not end the body.
    """
    return _entry_signature_at(code, pos, saw_nop) if signed else saw_nop


def _next_entry(code: bytes, off: int, va: int, signed: bool) -> int | None:
    """Offset of the next function, if only padding separates *off* from its entry.

    The entry must sit at a 16-byte-aligned VA. With a *signed* body it must
    also match `_entry_signature_at` -- padding alone (a mid-function
    alignment of a jump target) is not enough; without, the fallback end rule
    does. ``int3`` is padding but never the nop either rule asks for.
    """
    return _EntryScan(code, va).next_entry(off, signed)


#: A point in an `_EntryScan`: (offset, whether a nop was seen since the exit, *signed*).
_ScanState = tuple[int, bool, bool]


@dataclass
class _EntryScan:
    """`_next_entry` over one sweep window, memoised (a mutable cache, not a value).

    A scan's outcome depends only on where it stands, whether it has seen a
    nop and which end rule it applies (*signed*), so a scan that reaches a
    state an earlier scan settled stops there.
    Without this a run of ``int3`` -- each one a terminator the sweep steps
    over and then scans for the next entry from -- is rescanned from every
    byte: after 6.8.12's ``__x86_return_thunk`` some 3,600 ``int3`` of fill
    cost 12.6 million decodes, about 25 s per sweep (R247).
    """

    code: bytes
    va: int
    settled: dict[_ScanState, int | None] = field(default_factory=dict)

    def next_entry(self, off: int, signed: bool) -> int | None:
        """`_next_entry` from *off*; every state the scan passes is settled with its outcome."""
        passed: list[_ScanState] = []
        state: _ScanState | None = (off, False, signed)
        outcome: int | None = None
        while state is not None and state not in self.settled:
            passed.append(state)
            outcome, state = self._step(*state)
        if state is not None:
            outcome = self.settled[state]
        self.settled.update(dict.fromkeys(passed, outcome))
        return outcome

    def _step(self, pos: int, saw_nop: bool, signed: bool) -> tuple[int | None, _ScanState | None]:
        """(entry, None) when the scan ends at *pos*, else (None, next state).

        The entry is None when the scan ends without finding a function.
        """
        if pos >= len(self.code):
            return None, None
        aligned = (self.va + pos) % _FUNCTION_ALIGNMENT == 0
        if aligned and _ends_at(self.code, pos, saw_nop, signed):
            return pos, None
        insn = _decode_or_none(self.code, pos)
        if insn is None or not _is_padding(insn):
            return None, None
        return None, (pos + insn.length, saw_nop or insn.opcode != 0xCC, signed)


def _register_64(number: int, width: int, has_rex: bool) -> str:
    """The 64-bit name of operand register *number* (``ah`` is part of ``rax``)."""
    if width == 1 and not has_rex and number in _LEGACY_HIGH_BYTE:
        number -= 4
    return _reg_name(number, 8, True)


def _compare_operand(insn: _Insn) -> tuple[int | None, int] | None:
    """(register number or None for memory, operand width) of a ``cmp`` with an immediate."""
    if insn.opcode in _COMPARE_ACCUMULATOR:
        return 0, 1 if insn.opcode == 0x3C else _operand_size(insn.prefixes)
    modrm = insn.modrm
    if insn.opcode not in _COMPARE_GROUPS or modrm is None or insn.group_reg != _CMP_EXTENSION:
        return None
    width = 1 if insn.opcode == 0x80 else _operand_size(insn.prefixes)
    return (modrm.rm if modrm.mem is None else None), width


def _compare_immediate(insn: _Insn) -> ImmediateOperand | None:
    """The immediate a ``cmp r/m, imm`` compares against, sign-extended as the CPU does."""
    operand = _compare_operand(insn)
    if operand is None:
        return None
    number, width = operand
    reg = None if number is None else _register_64(number, width, insn.prefixes.rex != 0)
    value = _sext(insn.imm, insn.imm_size * 8)
    return ImmediateOperand(insn.va, value, ImmediateKind.COMPARE, reg, width)


@dataclass
class _Sweep:
    """A `_Trace` plus what only a sweep keeps (a mutable accumulator, not a value).

    ``jumps`` holds the destination of every terminating direct jump that left
    the range decoded up to it (`_tail_target`); `finish` keeps the last one
    that also leaves the whole swept body.
    """

    va: int
    trace: _Trace
    immediates: list[ImmediateOperand] = field(default_factory=list)
    jumps: list[int] = field(default_factory=list)
    terminators: int = 0
    #: The furthest destination of a direct branch decoded so far.
    reach: int = 0
    #: Nops met in straight-line code (not as padding after an exit): static
    #: branch sites (``asm goto``, 2- or 5-byte nops) whose destination only
    #: ``__jump_table`` knows, so `reach` cannot be trusted past them.
    patch_sites: int = 0
    after_exit: bool = False

    def absorb(self, insn: _Insn, off: int) -> None:
        """Record *insn*, stepping over it when it is a terminator."""
        self.trace.absorb(insn, off)
        self._track_flow(insn, off)
        compare = _compare_immediate(insn)
        if compare is not None:
            self.immediates.append(compare)
        if _terminator(insn) is None:
            return
        self.terminators += 1
        jump = _tail_target(insn, self.va)
        if jump is not None:
            self.jumps.append(jump)

    def _track_flow(self, insn: _Insn, off: int) -> None:
        """Update `reach`, `patch_sites` and `after_exit` for *insn* at offset *off*."""
        if insn.opcode in _DIRECT_BRANCHES:
            self._extend_reach(_branch_target(insn))
        padding = _is_padding(insn)
        in_body = off >= self.trace.preamble_end and not self.after_exit
        if padding and insn.opcode != 0xCC and in_body:
            self.patch_sites += 1
        self.after_exit = _terminator(insn) is not None or (padding and self.after_exit)

    def fallback_may_end_at(self, entry_va: int) -> bool:
        """Whether the fallback end rule may end the body at *entry_va*."""
        return self.patch_sites == 0 and self.reach < entry_va

    def _extend_reach(self, target: int) -> None:
        """Track *target* when it lies within the sweep window of this function.

        A destination outside it -- ``jmp __x86_return_thunk``, a ``.cold``
        part in ``.text.unlikely``, a distant tail call -- says nothing about
        where this body ends.
        """
        if self.va <= target < self.va + MAX_SWEEP_BYTES:
            self.reach = max(self.reach, target)

    def finish(self, end: int, complete: bool, reason: str) -> DecodedFunction:
        """The result, for a body that spans ``[va, va + end)``."""
        end_va = self.va + end
        leaving = [t for t in self.jumps if not self.va <= t < end_va]
        tail = leaving[-1] if leaving else None
        symbolic = self.trace.symbolic
        return DecodedFunction(
            tuple(self.trace.refs),
            complete,
            reason,
            tuple(self.trace.calls),
            tail,
            tuple(self.immediates),
            tuple(symbolic.fields) if symbolic is not None else (),
        )


def _branches_back(code: bytes, entry: int) -> bool:
    """Whether code from offset *entry* on jumps into offsets ``(0, entry)``: the body's own tail.

    Code a static branch or an alternative reaches after the last exit (only
    ``__jump_table`` knows the way in) jumps back into its function; a
    neighbouring function never jumps into the middle of another (a tail call
    targets the entry, ``va``, which is excluded). Measured on 6.1.128: 3 of
    the fallback's 83 early candidates, e.g. ``put_prev_task_rt``.
    """
    pos = entry
    while pos < len(code):
        insn = _decode_or_none(code, pos)  # decoded at VA = offset
        if insn is None:
            return False
        target = _branch_target(insn) if insn.opcode in _DIRECT_BRANCHES else 0
        if 0 < target < entry:
            return True
        pos += insn.length
    return False


def _fallback_ends(sweep: _Sweep, code: bytes, entry: int) -> bool:
    """The fallback end rule's checks on an aligned candidate *entry* offset."""
    return sweep.fallback_may_end_at(sweep.va + entry) and not _branches_back(code, entry)


def _unsigned_accepts(sweep: _Sweep, code: bytes, pos: int) -> bool:
    """Whether an unsigned body accepts the signature match at *pos* as the next entry."""
    return _pfx_is_backed(code, pos) or sweep.reach < sweep.va + pos


def _pfx_is_backed(code: bytes, pos: int) -> bool:
    """Unless a ``__pfx_`` run starts at *pos*, True; else whether an entry signature follows it.

    A run of sixteen ``90`` alone is weak in a kernel without signatures:
    6.1.128 asm (``__switch_to_asm``) carries such runs as alternative padding
    that a ``jmp`` skips -- hence `_unsigned_accepts` also asks `_Sweep.reach`.
    """
    if not code.startswith(_CALL_PADDING_PREFIX, pos):
        return True
    after = pos + len(_CALL_PADDING_PREFIX)
    return any(
        code.startswith(sig.prefix, after)
        for sig in _ENTRY_SIGNATURES
        if sig.prefix != _CALL_PADDING_PREFIX
    )


def _function_end(sweep: _Sweep, scan: _EntryScan, off: int, signed: bool) -> int | None:
    """Offset of the next function after the exit ending at *off*, if one starts there.

    A next-entry signature ends the body. An unsigned body (6.8
    ``do_syscall_64`` is ``noinstr``: no ``endbr64``, no ftrace slot, yet its
    neighbours carry both) may also end by the fallback end rule; for it a bare
    ``__pfx_`` run counts only when no branch decoded so far reaches it
    (`_pfx_is_backed`, `_Sweep.reach`).
    """
    by_signature = scan.next_entry(off, True)
    if signed or (by_signature is not None and _unsigned_accepts(sweep, scan.code, by_signature)):
        return by_signature
    entry = scan.next_entry(off, False)
    return entry if entry is not None and _fallback_ends(sweep, scan.code, entry) else None


def _may_precede_padding(insn: _Insn) -> bool:
    """Whether the function may end right after *insn*: a terminator, or a direct call.

    A call is included because a call to a ``noreturn`` function
    (``__stack_chk_fail``, ``panic``) ends a function without any terminator:
    measured on Ubuntu 6.5.0-41, 495 of 3,000 sampled functions end that way.
    It counts under the signed and the fallback rule alike.
    """
    return insn.opcode == _CALL_REL32 or _terminator(insn) is not None


def _sweep_capped(code: bytes) -> bool:
    """Whether *code* fills the sweep window, so its end need not be the body's.

    ``>=`` rather than the default decode's ``>``: a caller that does not know
    the body length reads a fixed span, and a span of exactly the cap must not
    be mistaken for an exact body.
    """
    return len(code) >= MAX_SWEEP_BYTES


def _sweep_unterminated(code: bytes, end_va: int, terminators: int) -> tuple[bool, str]:
    """(complete, reason) for a sweep that ran to the end of its window."""
    if _sweep_capped(code):
        return False, _SWEEP_CAP_REASON
    if terminators:
        return True, f"body end at {end_va:#x}"
    return False, _unterminated_reason(code)


def sweep_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode the whole body ``code`` of the function at ``va``, stepping over every exit.

    Unlike `decode_data_references` it continues past ``ret``, tail jumps,
    ``ud2`` (``BUG()`` code continues after it) and ``int3``, and ends at the
    first of: the end of ``code`` (``complete`` when a terminator was seen),
    padding then a next-function entry right after a terminator
    (`_next_entry`; by entry signature when the body has one of its own, else
    by the fallback end rule), `MAX_SWEEP_BYTES`, or a decode error. Register tracking
    stays linear across the exits it steps over -- the same imprecision the
    default decode accepts for conditional branches -- so a register tracked
    before a ``ret`` is still tracked after it. ``cmp r/m, imm`` immediates are
    reported in `DecodedFunction.immediates`. Never raises on malformed input.
    """
    return _sweep(code, va, _Sweep(va, _Trace(entry_preamble_end(code[:MAX_SWEEP_BYTES]))))


def decode_field_accesses(
    code: bytes,
    va: int,
    *,
    arg_registers: Sequence[str],
    current_task_vas: Collection[int] = (),
) -> DecodedFunction:
    """`sweep_data_references`, plus the struct fields the body touches through symbolic bases.

    The i-th of *arg_registers* (the ABI names, ``rdi`` first) starts as
    ``arg(i)``; a 64-bit ``gs:`` load of one of *current_task_vas* yields
    ``current``. ``lea``, ``add|sub r64, imm`` and ``mov r64, r64`` carry a
    base along, a 64-bit load from an unshifted ARG/CURRENT field yields
    ``deref``, and every ``[base + disp]`` operand through a symbolic
    register is one `FieldAccess` in ``field_accesses``, in instruction order.
    Everything else is exactly what the sweep reports. Never raises on
    malformed input; an *arg_registers* name that is no 64-bit register is a
    `ValueError`.
    """
    preamble_end = entry_preamble_end(code[:MAX_SWEEP_BYTES])
    symbolic = _SymbolicRegs(preamble_end, frozenset(current_task_vas))
    symbolic.seed(arg_registers)
    return _sweep(code, va, _Sweep(va, _Trace(preamble_end, symbolic=symbolic)))


def _sweep(code: bytes, va: int, sweep: _Sweep) -> DecodedFunction:
    """The sweep loop of `sweep_data_references`, over a prepared *sweep* accumulator."""
    window = code[:MAX_SWEEP_BYTES]
    signed = _has_own_signature(window)
    scan = _EntryScan(window, va)
    off = 0
    while off < len(window):
        try:
            insn = _decode_insn(window, off, (va + off) & _MASK64)
        except _DecodeError as stop:
            reason = _decode_limit_reason(stop, _sweep_capped(code), _SWEEP_CAP_REASON)
            return sweep.finish(off, False, reason)
        sweep.absorb(insn, off)
        off += insn.length
        may_end = _may_precede_padding(insn)
        entry = _function_end(sweep, scan, off, signed) if may_end else None
        if entry is not None:
            return sweep.finish(off, True, f"function end (padding) at {(va + entry) & _MASK64:#x}")
    return sweep.finish(off, *_sweep_unterminated(code, (va + off) & _MASK64, sweep.terminators))


# --------------------------------------------------------------------------
# Constant-return stubs
# --------------------------------------------------------------------------

#: Instructions a constant-return stub may carry around its one ``mov``
#: without changing what it returns: the frame-pointer prologue and epilogue
#: (``push rbp``, ``mov rbp, rsp``, ``pop rbp``). Measured on 5.4.0-216:
#: ``sys_ni_syscall`` is ``66 66 66 66 90; 55; 48 c7 c0 da ff ff ff; 48 89 e5;
#: 5d; c3`` -- the K8 nop is the ftrace slot `entry_preamble_end` skips.
_STUB_NEUTRAL = frozenset({b"\x55", bytes.fromhex("4889e5"), b"\x5d"})
_RET = 0xC3
#: A stub is a handful of instructions; anything longer is not one.
_MAX_STUB_INSNS = 8


def constant_return(code: bytes) -> int | None:
    """The constant the function body *code* returns, or None if it is not such a stub.

    Accepts the entry preamble, then only `_STUB_NEUTRAL` instructions around
    exactly one ``mov rax, imm32`` / ``mov eax, imm32``, ended by ``ret`` or by
    a direct ``jmp rel32``. The ``jmp`` is accepted as the retpoline-era return
    thunk (``jmp __x86_return_thunk``), which is how a ``ret`` is spelled under
    ``CONFIG_RETHUNK``; its destination is not followed, so a ``mov`` followed
    by a genuine tail call would also be read as a constant -- the callers that
    act on the value corroborate it structurally. ``rax`` is sign-extended from
    32 bits, ``eax`` zero-extended, as the CPU does.
    """
    off = entry_preamble_end(code)
    value: int | None = None
    for _ in range(_MAX_STUB_INSNS):
        insn = _decode_or_none(code, off)
        if insn is None:
            return None
        encoding, off = code[off : off + insn.length], off + insn.length
        if encoding in _STUB_NEUTRAL:
            continue
        if _is_stub_return(insn):
            return value
        if value is not None:
            return None
        value = _rax_immediate(insn)
        if value is None:
            return None
    return None


def _decode_or_none(code: bytes, off: int) -> _Insn | None:
    """The instruction at *off* (its VA is irrelevant to a stub), or None."""
    try:
        return _decode_insn(code, off, off)
    except _DecodeError:
        return None


def _is_stub_return(insn: _Insn) -> bool:
    """``ret``, or a direct ``jmp rel32`` (the return thunk)."""
    return insn.opcode == _RET or (insn.opcode in _DIRECT_JUMPS and insn.imm_size == 4)


def _rax_immediate(insn: _Insn) -> int | None:
    """The signed value a ``mov rax|eax, imm32`` leaves in ``rax``, or None.

    `_immediate_dest` already widens as the CPU does -- ``REX.W C7 /0``
    sign-extends, ``B8``/``C7 /0`` without ``REX.W`` zero-extends -- so only the
    destination and the immediate width are checked here; ``movabs`` (imm64)
    and 16-bit forms are not stubs.
    """
    dest = _immediate_dest(insn)
    if dest is None or dest[0] != 0 or insn.imm_size != 4:
        return None
    return _sext(dest[1], 64)
