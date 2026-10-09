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
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction

#: The decoder looks at most this far into a function body.
MAX_FUNCTION_BYTES = 512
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


def _one_byte_map() -> tuple[_OpSpec | None, ...]:
    """Length shape of each one-byte opcode in 64-bit mode (None: invalid here)."""
    table: list[_OpSpec | None] = [_PLAIN] * 256
    for row in range(0, 0x40, 8):
        _fill(table, range(row, row + 4), _MODRM)
        table[row + 4] = _OpSpec(False, _Imm.BYTE)
        table[row + 5] = _OpSpec(False, _Imm.Z)
        _fill(table, (row + 6, row + 7), None)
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
    pos, rex, operand16, address32 = off, 0, False, False
    while True:
        b = _byte(code, pos)
        if b in _LEGACY_PREFIXES:
            operand16 |= b == 0x66
            address32 |= b == 0x67
            rex = 0  # a REX not immediately before the opcode is ignored
        elif 0x40 <= b <= 0x4F:
            rex = b
        else:
            return _Prefixes(pos - off, rex, operand16, address32)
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


def _invalidate(insn: _Insn, writes: _Writes, tracked: dict[int, int]) -> None:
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


def _register_copy(insn: _Insn, tracked: dict[int, int]) -> tuple[int, int] | None:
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


def _step(insn: _Insn, tracked: dict[int, int]) -> list[DataReference]:
    sem = _semantics(insn)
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


def decode_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode ``code`` (the body of a function at ``va``) for data references.

    Never raises on malformed input: every way decoding can end is reported
    through `DecodedFunction.complete` and `DecodedFunction.stop_reason`.
    """
    window = code[:MAX_FUNCTION_BYTES]
    refs: list[DataReference] = []
    calls: list[int] = []
    tracked: dict[int, int] = {}
    preamble_end = entry_preamble_end(window)
    off = 0
    while off < len(window):
        insn_va = (va + off) & _MASK64
        try:
            insn = _decode_insn(window, off, insn_va)
        except _TruncatedError as stop:
            capped = len(code) > MAX_FUNCTION_BYTES
            reason = f"decode limit of {MAX_FUNCTION_BYTES} bytes" if capped else str(stop)
            return _result(refs, calls, False, reason)
        except _DecodeError as stop:
            return _result(refs, calls, False, str(stop))
        refs.extend(_step(insn, tracked))
        call = _call_target(insn, off, preamble_end)
        if call is not None:
            calls.append(call)
        end = _terminator(insn)
        if end is not None:
            return _result(refs, calls, True, f"{end} at {insn_va:#x}", _tail_target(insn, va))
        off += insn.length
    return _result(refs, calls, False, _unterminated_reason(code))


def _result(
    refs: list[DataReference], calls: list[int], complete: bool, reason: str,
    tail: int | None = None,
) -> DecodedFunction:
    return DecodedFunction(tuple(refs), complete, reason, tuple(calls), tail)


def _unterminated_reason(code: bytes) -> str:
    if not code:
        return "empty input"
    if len(code) > MAX_FUNCTION_BYTES:
        return f"decode limit of {MAX_FUNCTION_BYTES} bytes"
    return "end of buffer without a terminating instruction"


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
