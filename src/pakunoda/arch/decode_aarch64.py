"""Data references out of a short AArch64 kernel function body.

AArch64 instructions are fixed 4-byte little-endian words, so decoding can
never lose synchronisation: a word the decoder does not understand is stepped
over, and the register in its ``Rd``/``Rt`` field (bits 0-4) is forgotten
conservatively.

A per-register value tracker carries what the decoder can know without a dump:

* ``adrp Xd`` -> the 4 KiB page; ``add Xd, Xn, #imm{, lsl 12}`` on a tracked
  ``Xn`` -> an ADDRESS_OF reference (and ``Xd`` becomes tracked);
* ``adr Xd`` -> an ADDRESS_OF reference;
* ``movz``/``movn``/``movk`` chains -> an IMMEDIATE_ADDRESS reference once the
  chain ends with a kernel-half value;
* ``mov Xd, Xm`` (the ``orr`` alias) copies a tracked value;
* loads/stores (unsigned-offset, unscaled, pre/post-index, ``ldp``/``stp``) on
  a tracked base -> LOAD/STORE at base + offset;
* ``ldr`` (literal) -> a LOAD of the literal-pool slot.

``ret``/``retaa``/``retab``, an unconditional ``b`` or ``br`` (tail call) and
``brk`` end the body. ``bl``/``blr`` clobber the caller-saved registers
``x0``-``x18`` and ``x30``. Hint-space instructions (``nop``, ``paciasp``,
``autiasp``, ``bti``) are ignored.

A ``bl`` destination (``pc + sext(imm26) << 2``) is recorded as
`DecodedFunction.call_targets`, except the patched ftrace entry slot that
`entry_preamble_end` delimits: a ``bl`` right after ``mov x9, x30`` when only
hints (``bti``, ``paciasp``) precede that ``mov``. The destination of a
terminating ``b`` is `DecodedFunction.tail_target` when it lies outside the
decoded range -- a real tail call, not a branch within the function.

`sweep_data_references` is the opt-in whole-body variant: it steps over every
exit, ends where the function does, and also reports plain immediates
(``mov wN, #imm``, ``cmp wN, #imm``) as `DecodedFunction.immediates`.

`decode_field_accesses` is that sweep with the argument registers seeded as
symbolic bases (`field_access.SymbolicBase`): a load, store or ``add`` through
a register holding one is reported as a `FieldAccess` relative to it. ``mrs
xT, sp_el0`` gives ``current``; ``add``/``sub #imm`` and pre/post-index
write-back shift a base; a 64-bit ``ldr xT`` from an unshifted argument or
``current`` gives its one-level dereference. A ``bl`` outside the entry
preamble drops the caller-saved symbolic values, the ftrace slot's ``bl``
drops none. The other entry points never seed a base, and report none.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence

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

#: The decoder looks at most this far into a function body.
MAX_FUNCTION_BYTES = 512
_WORD = 4
_MASK64 = (1 << 64) - 1
#: Lowest kernel-half address for any VA_BITS up to 52.
_KERNEL_FLOOR = 0xFFF0_0000_0000_0000
#: Values at or above this are ``-errno`` / ``-1`` far more often than addresses.
_KERNEL_CEILING = 0xFFFF_FFFF_FFFF_F000
#: ``x0``-``x18`` and the link register: what a call may leave changed.
_CALL_CLOBBERED = (*range(19), 30)
_ZR_OR_SP = 31
_FP_PREFIX = ("b", "h", "s", "d", "q")
#: ``mov x9, x30``: the first half of a patched ftrace entry (``bl`` follows).
_FTRACE_SAVE_LR = 0xAA1E03E9
#: ``nop``: the other half of a patched-out ftrace slot.
_NOP = 0xD503201F
#: ``str x30, [x18], #8``: the shadow-call-stack push.
_SCS_PUSH = 0xF800865E
_HINT_MASK, _HINT_VALUE = 0xFFFFF01F, 0xD503201F
_B_MASK, _B_VALUE = 0xFC000000, 0x14000000
_BL_MASK, _BL_VALUE = 0xFC000000, 0x94000000
#: ``mrs xT, sp_el0``: the arm64 kernel keeps ``current`` in ``sp_el0``.
_MRS_SP_EL0_MASK, _MRS_SP_EL0 = 0xFFFFFFE0, 0xD5384100
#: A base register's two possible values: (absolute address, symbolic base).
_Operand = tuple[int | None, SymbolicBase | None]


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _is_kernel_address(value: int) -> bool:
    return _KERNEL_FLOOR <= value < _KERNEL_CEILING


def _is_hint(word: int | None) -> bool:
    return word is not None and word & _HINT_MASK == _HINT_VALUE


def _is_ftrace_call(word: int | None) -> bool:
    """The second word of the ftrace slot: ``bl`` when patched in, ``nop`` when out."""
    return word is not None and (word == _NOP or word & _BL_MASK == _BL_VALUE)


def _word_at(code: bytes, off: int) -> int | None:
    if off + _WORD > len(code):
        return None
    return int.from_bytes(code[off : off + _WORD], "little")


def _past_hints(code: bytes, off: int) -> int:
    while _is_hint(_word_at(code, off)):
        off += _WORD
    return off


def entry_preamble_end(code: bytes) -> int:
    """Byte offset just past the entry preamble of the function body *code*.

    The preamble is leading hints (``bti c``, ``paciasp``), then the ftrace
    slot -- ``mov x9, x30`` and its ``bl`` (or ``nop``) -- then further hints
    and a shadow-call-stack push ``str x30, [x18], #8``. Every part is optional.
    """
    off = _past_hints(code, 0)
    if _word_at(code, off) == _FTRACE_SAVE_LR and _is_ftrace_call(_word_at(code, off + _WORD)):
        off = _past_hints(code, off + 2 * _WORD)
    if _word_at(code, off) == _SCS_PUSH:
        off += _WORD
    return off


def _branch_target(word: int, pc: int) -> int:
    """``pc + sext(imm26) << 2`` of a ``b``/``bl``."""
    return (pc + (_sext(word & 0x3FFFFFF, 26) << 2)) & _MASK64


class _Tracker:
    """Mutable decode state: known register values, open mov chains, refs.

    ``symbolic`` holds the registers whose value is a `SymbolicBase` rather
    than an absolute address, and ``fields`` the accesses made through them.
    Both stay empty unless ``tracks_fields`` is set (`decode_field_accesses`
    only), so every other entry point answers exactly as it did before them.
    """

    def __init__(self, va: int, preamble_end: int, tracks_fields: bool = False) -> None:
        self.values: dict[int, int] = {}
        self.symbolic: dict[int, SymbolicBase] = {}
        self.fields: list[FieldAccess] = []
        self.tracks_fields = tracks_fields
        #: Register -> (va of the last movz/movn/movk, value built so far).
        self.chains: dict[int, tuple[int, int]] = {}
        self.refs: list[DataReference] = []
        self.calls: list[int] = []
        self.va = va
        #: `entry_preamble_end` of the body: a ``bl`` before it is the ftrace slot.
        self.preamble_end = preamble_end

    def in_preamble(self, pc: int) -> bool:
        return (pc - self.va) & _MASK64 < self.preamble_end

    def set(self, reg: int, value: int) -> None:
        if reg != _ZR_OR_SP:
            self.values[reg] = value & _MASK64
            self.symbolic.pop(reg, None)

    def forget(self, *regs: int) -> None:
        self.forget_values(*regs)
        self.forget_symbolic(*regs)

    def forget_values(self, *regs: int) -> None:
        """Drop the absolute values of *regs*, keeping their symbolic ones."""
        for reg in regs:
            self.values.pop(reg, None)

    def forget_symbolic(self, *regs: int) -> None:
        """Drop the symbolic values of *regs*, keeping their absolute ones."""
        for reg in regs:
            self.symbolic.pop(reg, None)

    def base(self, reg: int) -> int | None:
        return None if reg == _ZR_OR_SP else self.values.get(reg)

    def symbolic_base(self, reg: int) -> SymbolicBase | None:
        """The symbolic value of *reg*; None for ``sp``/``xzr`` and untracked registers."""
        return None if reg == _ZR_OR_SP else self.symbolic.get(reg)

    def set_symbolic(self, reg: int, base: SymbolicBase) -> None:
        """Make *reg* hold *base* (and no absolute value); a no-op unless tracking fields."""
        if self.tracks_fields and reg != _ZR_OR_SP:
            self.values.pop(reg, None)
            self.symbolic[reg] = base

    def load_pointer(self, reg: int, parent: SymbolicBase, disp: int) -> None:
        """A 64-bit load of ``[parent + disp]`` into *reg*: its dereference, when nameable."""
        if parent.can_deref:
            self.set_symbolic(reg, SymbolicBase.deref(parent, disp))

    def operand(self, reg: int) -> _Operand:
        """Both values *reg* may hold; at most one is not None."""
        return self.base(reg), self.symbolic_base(reg)

    def emit_field(self, access: FieldAccess) -> None:
        self.fields.append(access)

    def access(
        self,
        pc: int,
        operand: _Operand,
        offset: int,
        width: int | None,
        kind: DataRefKind,
        dest: str | None,
    ) -> None:
        """Record ``[operand + offset]``: a reference if absolute, a field access if symbolic."""
        absolute, symbolic = operand
        if absolute is not None:
            self.emit(pc, absolute + offset, kind, width, dest)
        if symbolic is not None:
            self.emit_field(FieldAccess(pc, symbolic, offset, width, kind, dest))

    def emit(
        self, va: int, target: int, kind: DataRefKind, width: int | None, dest: str | None
    ) -> None:
        self.refs.append(DataReference(va, target & _MASK64, kind, width, dest))

    def close_chain(self, reg: int) -> None:
        """Report the mov chain on ``reg`` if it formed a kernel address."""
        chain = self.chains.pop(reg, None)
        if chain is not None and _is_kernel_address(chain[1]):
            self.emit(chain[0], chain[1], DataRefKind.IMMEDIATE_ADDRESS, 8, f"x{reg}")

    def flush_chains(self) -> None:
        """Close every open mov chain, in the order the chains ended."""
        for reg in sorted(self.chains, key=lambda reg: self.chains[reg][0]):
            self.close_chain(reg)


_Handler = Callable[[int, int, _Tracker], None]


# --------------------------------------------------------------------------
# Address materialisation
# --------------------------------------------------------------------------


def _adr(word: int, pc: int, state: _Tracker) -> None:
    imm = _sext((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21)
    rd = word & 31
    if word >> 31:  # adrp
        state.set(rd, (pc & ~0xFFF) + (imm << 12))
        return
    state.set(rd, pc + imm)
    state.emit(pc, pc + imm, DataRefKind.ADDRESS_OF, None, f"x{rd}")


def _arith_immediate(word: int) -> int:
    """The unsigned ``#imm{, lsl 12}`` of an add/sub (immediate)."""
    return ((word >> 10) & 0xFFF) << (12 if (word >> 22) & 1 else 0)


def _add_imm(word: int, pc: int, state: _Tracker) -> None:
    rd, rn = word & 31, (word >> 5) & 31
    imm = _arith_immediate(word)
    operand = state.operand(rn)
    base, symbolic = operand
    if base is None:
        state.forget(rd)
        if symbolic is not None:
            state.set_symbolic(rd, symbolic.shifted(imm))
    else:
        state.set(rd, base + imm)
    state.access(pc, operand, imm, None, DataRefKind.ADDRESS_OF, f"x{rd}")


def _sub_imm(word: int, pc: int, state: _Tracker) -> None:
    """``sub xd, xn, #imm``: shifts a symbolic base; an absolute one is forgotten.

    Forgetting keeps the absolute answer what it was before this handler
    existed, when the word fell to `_unknown`.
    """
    del pc
    rd, symbolic = word & 31, state.operand((word >> 5) & 31)[1]
    state.forget(rd)
    if symbolic is not None:
        state.set_symbolic(rd, symbolic.shifted(-_arith_immediate(word)))


def _mrs(word: int, pc: int, state: _Tracker) -> None:
    """``mrs xT, <sysreg>``: ``sp_el0`` is ``current``; any other register is unknown."""
    del pc
    rt = word & 31
    state.forget(rt)
    if word & _MRS_SP_EL0_MASK == _MRS_SP_EL0:
        state.set_symbolic(rt, SymbolicBase.current())


def _move_wide_field(word: int) -> tuple[int, int]:
    """``(shift, imm16 << shift)`` of a 64-bit ``movz``/``movn``/``movk``."""
    shift = ((word >> 21) & 3) * 16
    return shift, ((word >> 5) & 0xFFFF) << shift


def _move_wide_value(word: int) -> int | None:
    """The unsigned 64-bit value a ``movz``/``movn`` sets; None for ``movk`` and opc 1.

    ``movk`` merges into the register's previous value, so it has no value of
    its own; the unallocated opc has none at all.
    """
    opc = (word >> 29) & 3
    field = _move_wide_field(word)[1]
    if opc == 0:
        return ~field & _MASK64
    return field if opc == 2 else None


def _move_wide(word: int, pc: int, state: _Tracker) -> None:
    rd, opc = word & 31, (word >> 29) & 3
    previous = state.base(rd)
    if opc != 3:
        state.close_chain(rd)  # movz/movn start a new value
    value = _move_wide_value(word)
    if value is None and opc == 3 and previous is not None:
        shift, field = _move_wide_field(word)
        value = (previous & ~(0xFFFF << shift)) | field
    if value is None:  # movk onto an unknown value, or the unallocated opc
        state.chains.pop(rd, None)
        state.forget(rd)
        return
    state.set(rd, value)
    state.chains[rd] = (pc, value & _MASK64)


def _mov_register(word: int, pc: int, state: _Tracker) -> None:
    del pc
    rd, rm = word & 31, (word >> 16) & 31
    source, symbolic = state.operand(rm)
    if source is not None:
        state.set(rd, source)
        return
    state.forget(rd)
    if symbolic is not None:
        state.set_symbolic(rd, symbolic)


# --------------------------------------------------------------------------
# Loads and stores
# --------------------------------------------------------------------------


def _scale(size: int, vector: int, opc: int) -> int:
    """log2 of the access width of a single-register load/store."""
    if vector and opc & 2 and size == 0:
        return 4  # 128-bit q register
    return size


def _is_load(size: int, vector: int, opc: int) -> bool | None:
    """True load, False store, None for prefetch/unallocated (no data access)."""
    if vector:
        return bool(opc & 1)
    if size == 3 and opc >= 2:
        return None
    return opc != 0


def _register_name(size: int, vector: int, opc: int, rt: int) -> str:
    if vector:
        return f"{_FP_PREFIX[_scale(size, vector, opc)]}{rt}"
    wide = size == 3 or opc == 2
    if rt == _ZR_OR_SP:
        return "xzr" if wide else "wzr"
    return f"{'x' if wide else 'w'}{rt}"


def _single_access(word: int, pc: int, state: _Tracker, offset: int | None) -> None:
    """Shared tail of every single-register load/store form.

    ``offset`` is None when the address is not base + constant (register offset).
    """
    size, vector, opc = word >> 30, (word >> 26) & 1, (word >> 22) & 3
    rt, rn = word & 31, (word >> 5) & 31
    operand = state.operand(rn)
    symbolic = operand[1]
    load = _is_load(size, vector, opc)
    if load is None or offset is None:
        if load and not vector:
            state.forget(rt)
        return
    kind = DataRefKind.LOAD if load else DataRefKind.STORE
    dest = _register_name(size, vector, opc, rt) if load else None
    width = 1 << _scale(size, vector, opc)
    state.access(pc, operand, offset, width, kind, dest)
    if load and not vector:
        state.forget(rt)
        if symbolic is not None and size == 3 and opc == 1:  # ldr xT
            state.load_pointer(rt, symbolic, offset)


def _load_store_unsigned(word: int, pc: int, state: _Tracker) -> None:
    size, vector, opc = word >> 30, (word >> 26) & 1, (word >> 22) & 3
    offset = ((word >> 10) & 0xFFF) << _scale(size, vector, opc)
    _single_access(word, pc, state, offset)


def _load_store_imm9(word: int, pc: int, state: _Tracker) -> None:
    """Unscaled (``ldur``), unprivileged, pre-index and post-index forms."""
    rn, simm9, mode = (word >> 5) & 31, _sext((word >> 12) & 0x1FF, 9), (word >> 10) & 3
    base, symbolic = state.operand(rn)
    _single_access(word, pc, state, 0 if mode == 1 else simm9)
    if mode in (1, 3):
        _write_back(state, rn, base, simm9, symbolic)


def _write_back(
    state: _Tracker,
    rn: int,
    base: int | None,
    delta: int,
    symbolic: SymbolicBase | None = None,
) -> None:
    """Pre/post-index forms update the base register by the offset.

    *symbolic* is the base register's symbolic value before the access; it
    is shifted the same way.
    """
    if base is not None:
        state.set(rn, base + delta)
        return
    state.forget(rn)
    if symbolic is not None:
        state.set_symbolic(rn, symbolic.shifted(delta))


def _load_store_register(word: int, pc: int, state: _Tracker) -> None:
    _single_access(word, pc, state, None)


def _load_literal(word: int, pc: int, state: _Tracker) -> None:
    opc, vector, rt = word >> 30, (word >> 26) & 1, word & 31
    target = pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2)
    if vector:
        if opc < 3:
            state.emit(pc, target, DataRefKind.LOAD, 4 << opc, f"{_FP_PREFIX[2 + opc]}{rt}")
        return
    if opc == 3:  # prfm
        return
    width = 8 if opc == 1 else 4
    state.emit(pc, target, DataRefKind.LOAD, width, f"{'w' if opc == 0 else 'x'}{rt}")
    state.forget(rt)


def _pair_scale(opc: int, vector: int) -> int:
    return 2 + opc if vector else (3 if opc == 2 else 2)


#: ``opc`` value that is unallocated for SIMD&FP load/store pair (no 256-bit pair).
_RESERVED_VECTOR_PAIR_OPC = 3


def _load_store_pair(word: int, pc: int, state: _Tracker) -> None:
    opc, vector, load = word >> 30, (word >> 26) & 1, bool((word >> 22) & 1)
    if vector and opc == _RESERVED_VECTOR_PAIR_OPC:
        _unknown(word, pc, state)
        return
    mode, rn = (word >> 23) & 3, (word >> 5) & 31
    rt, rt2 = word & 31, (word >> 10) & 31
    scale = _pair_scale(opc, vector)
    offset = _sext((word >> 15) & 0x7F, 7) << scale
    disp = 0 if mode == 1 else offset
    operand = state.operand(rn)
    base, symbolic = operand
    for slot_offset, width, kind, dest in _pair_slots((rt, rt2), load, (scale, vector, opc)):
        state.access(pc, operand, disp + slot_offset, width, kind, dest)
    if mode in (1, 3):
        _write_back(state, rn, base, offset, symbolic)
    if load and not vector:
        state.forget(rt, rt2)


def _pair_slots(
    regs: tuple[int, int], load: bool, shape: tuple[int, int, int]
) -> Iterator[tuple[int, int, DataRefKind, str | None]]:
    """``(slot offset, width, kind, dest)`` for each register of a load/store pair."""
    scale, vector, opc = shape
    width = 1 << scale
    kind = DataRefKind.LOAD if load else DataRefKind.STORE
    prefix = _FP_PREFIX[scale] if vector else ("w" if opc == 0 else "x")
    for slot, reg in enumerate(regs):
        yield slot * width, width, kind, f"{prefix}{reg}" if load else None


# --------------------------------------------------------------------------
# Control flow and the dispatch table
# --------------------------------------------------------------------------


def _ignore(word: int, pc: int, state: _Tracker) -> None:
    del word, pc, state


def _call(word: int, pc: int, state: _Tracker) -> None:
    """A call clobbers the caller-saved registers.

    Symbolic values survive the ftrace slot's ``bl`` inside the entry
    preamble, which runs before the body and preserves the arguments.
    """
    del word
    state.forget_values(*_CALL_CLOBBERED)
    if not state.in_preamble(pc):
        state.forget_symbolic(*_CALL_CLOBBERED)


def _branch_link(word: int, pc: int, state: _Tracker) -> None:
    """``bl``: a call that clobbers, and whose destination is recorded."""
    if not state.in_preamble(pc):
        state.calls.append(_branch_target(word, pc))
    _call(word, pc, state)


def _unknown(word: int, pc: int, state: _Tracker) -> None:
    del pc
    state.forget(word & 31)


#: (mask, value, reason) for words that end the function body.
_TERMINATORS: tuple[tuple[int, int, str], ...] = (
    (0xFFFFFC1F, 0xD65F0000, "ret"),
    (0xFFFFFBFF, 0xD65F0BFF, "ret (pointer-authenticated)"),
    (0xFFFFFC1F, 0xD61F0000, "br (tail)"),
    (_B_MASK, _B_VALUE, "b (tail)"),
    (0xFFE0001F, 0xD4200000, "brk"),
)

#: (mask, value, handler), first match wins.
_HANDLERS: tuple[tuple[int, int, _Handler], ...] = (
    (_HINT_MASK, _HINT_VALUE, _ignore),  # hint space: nop, paciasp, autiasp, bti
    (0xFF000010, 0x54000000, _ignore),  # b.cond
    (0x7C000000, 0x34000000, _ignore),  # cbz/cbnz/tbz/tbnz read their register
    (_BL_MASK, _BL_VALUE, _branch_link),  # bl
    (0xFFFFFC1F, 0xD63F0000, _call),  # blr
    (0xFEFFF800, 0xD63F0800, _call),  # blraa/blrab(z)
    (0xFFF00000, 0xD5300000, _mrs),  # mrs xT, <sysreg>
    (0xFF800000, 0xD1000000, _sub_imm),  # sub x, x, #imm
    (0x1F000000, 0x10000000, _adr),  # adr/adrp
    (0xFF800000, 0x91000000, _add_imm),  # add x, x, #imm
    (0x9F800000, 0x92800000, _move_wide),  # movn/movz/movk (64-bit)
    (0xFFE0FFE0, 0xAA0003E0, _mov_register),  # mov x, x (orr alias)
    (0x3B000000, 0x18000000, _load_literal),
    (0x3B000000, 0x39000000, _load_store_unsigned),
    (0x3B200000, 0x38000000, _load_store_imm9),
    (0x3B200C00, 0x38200800, _load_store_register),
    (0x3A000000, 0x28000000, _load_store_pair),
)


def _terminator(word: int) -> str | None:
    for mask, value, reason in _TERMINATORS:
        if word & mask == value:
            return reason
    return None


def _handler(word: int) -> _Handler:
    for mask, value, handler in _HANDLERS:
        if word & mask == value:
            return handler
    return _unknown


def _step(word: int, pc: int, state: _Tracker) -> None:
    handler = _handler(word)
    if handler is not _move_wide and handler is not _ignore:
        state.flush_chains()
    handler(word, pc, state)


def _tail_target(word: int, pc: int, va: int) -> int | None:
    """A terminating ``b``'s destination, if it leaves ``[va, pc]``."""
    if word & _B_MASK != _B_VALUE:
        return None
    target = _branch_target(word, pc)
    return None if va <= target <= pc else target


def decode_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode ``code`` (the body of a function at ``va``) for data references.

    Never raises on malformed input: every way decoding can end is reported
    through `DecodedFunction.complete` and `DecodedFunction.stop_reason`.
    """
    window = code[:MAX_FUNCTION_BYTES]
    state = _Tracker(va, entry_preamble_end(window))
    for off in range(0, len(window) - _WORD + 1, _WORD):
        pc = (va + off) & _MASK64
        word = int.from_bytes(window[off : off + _WORD], "little")
        reason = _terminator(word)
        if reason is not None:
            return _result(state, True, f"{reason} at {pc:#x}", _tail_target(word, pc, va))
        _step(word, pc, state)
    return _result(state, False, _unterminated_reason(code))


def _result(
    state: _Tracker,
    complete: bool,
    reason: str,
    tail: int | None = None,
) -> DecodedFunction:
    state.flush_chains()
    return DecodedFunction(tuple(state.refs), complete, reason, tuple(state.calls), tail)


def _unterminated_reason(code: bytes) -> str:
    if not code:
        return "empty input"
    if len(code) > MAX_FUNCTION_BYTES:
        return f"decode limit of {MAX_FUNCTION_BYTES} bytes"
    if len(code) % _WORD:
        return f"truncated instruction: {len(code) % _WORD} trailing byte(s)"
    return "end of buffer without a terminating instruction"


# --------------------------------------------------------------------------
# Constant-return stubs
# --------------------------------------------------------------------------

#: ``ldr x30, [x18, #-8]!``: the shadow-call-stack pop, neutral to a return value.
_SCS_POP = 0xF85F8E5E
#: ``ret``, ``retaa``, ``retab``: the returns a stub may end on (``ret`` via x30 only).
_STUB_RETURNS = frozenset({0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF})
#: ``movz``/``movn`` of a 64-bit ``x0``: (mask, value) with ``hw``/``imm16`` free.
_MOVE_WIDE_X0_MASK = 0xFF80001F
_MOVZ_X0, _MOVN_X0 = 0xD2800000, 0x92800000
#: A stub is a handful of words; anything longer is not one.
_MAX_STUB_WORDS = 8


def constant_return(code: bytes) -> int | None:
    """The constant the function body *code* returns, or None if it is not such a stub.

    Accepts the entry preamble, then only hints (``paciasp``, ``autiasp``,
    ``bti``, ``nop``) and the shadow-call-stack pop around exactly one
    ``movz``/``movn x0`` (``mov x0, #-38`` is ``movn x0, #0x25``), ended by
    ``ret``/``retaa``/``retab``. Measured on 5.15-6.8: ``sys_ni_syscall`` is
    ``[mov x9, x30; nop;] mov x0, #-38; ret``, with ``paciasp``/``autiasp``
    where pointer authentication is built in. The value is signed.
    """
    off = entry_preamble_end(code)
    value: int | None = None
    for _ in range(_MAX_STUB_WORDS):
        word = _word_at(code, off)
        if word is None:
            return None
        off += _WORD
        if _is_hint(word) or word == _SCS_POP:
            continue
        if word in _STUB_RETURNS:
            return value
        if value is not None:
            return None
        value = _x0_immediate(word)
        if value is None:
            return None
    return None


def _x0_immediate(word: int) -> int | None:
    """The signed value a 64-bit ``movz``/``movn x0`` leaves in ``x0``, or None."""
    if word & _MOVE_WIDE_X0_MASK not in (_MOVZ_X0, _MOVN_X0):
        return None
    value = _move_wide_value(word)
    return None if value is None else _sext(value, 64)


# --------------------------------------------------------------------------
# Whole-body sweep (opt-in)
# --------------------------------------------------------------------------

#: Words a toolchain fills the gap between two functions with. Measured on
#: debian-12 6.1.0 arm64 (42,549 kallsyms text bodies): of the words after a
#: body's last terminator, 37,454 are ``nop`` and 8,928 are ``0x00000000``.
_PADDING_WORDS = frozenset({_NOP, 0x00000000})
_BTI_C, _PACIASP, _PACIBSP = 0xD503245F, 0xD503233F, 0xD503237F


def _any_word(word: int | None) -> bool:
    del word
    return True


#: (first word, test on the word after it, minimum padding words before it,
#: alignment in bytes, probed after any word rather than only right after a
#: terminator or a ``bl``) of a next function's entry. A ``bl`` counts because a
#: call to a noreturn function such as ``__stack_chk_fail`` ends ~15 % of
#: bodies. Measured on debian-12 6.1.0 (42,549 kallsyms text bodies):
#:
#: * the patchable-entry pair ``mov x9, x30; nop|bl`` starts 36,400 bodies,
#:   8,331 of them only 4-aligned with no padding, and occurs inside a body
#:   only where a symbol-less function sits (285 times: an overridden
#:   ``__weak`` definition, a ``COND_SYSCALL`` stub) -- so it needs neither
#:   padding nor alignment nor a preceding exit (bodies also end on
#:   out-of-line alternative code); CALL_OPS pre-entry nops are padding to it;
#: * ``paciasp`` starts 4,865 bodies, but also follows a terminator *inside*
#:   777 bodies (shrink-wrapping places it after an early ``ret``), all but one
#:   of them with no padding and that one 4-aligned -- so it counts only after
#:   at least one padding word and 16-aligned. ``bti c`` and ``pacibsp`` never
#:   followed a terminator inside a body and take the same conservative rule.
#:
#: ``stp x29, x30, [sp, #-N]!`` is deliberately absent: shrink-wrapping emits
#: it right after a ``ret`` inside a function.
_EntrySignature = tuple[int, Callable[[int | None], bool], int, int, bool]
_ENTRY_SIGNATURES: tuple[_EntrySignature, ...] = (
    (_FTRACE_SAVE_LR, _is_ftrace_call, 0, _WORD, True),
    (_BTI_C, _any_word, 1, 16, False),
    (_PACIASP, _any_word, 1, 16, False),
    (_PACIBSP, _any_word, 1, 16, False),
)


def _past_padding(code: bytes, off: int) -> int:
    while _word_at(code, off) in _PADDING_WORDS:
        off += _WORD
    return off


def _is_entry(code: bytes, off: int, padding: int, va: int, after_exit: bool) -> bool:
    """Whether a next function's entry starts at *off*, after *padding* words of padding."""
    word, follower = _word_at(code, off), _word_at(code, off + _WORD)
    for first, follows, min_padding, alignment, after_any in _ENTRY_SIGNATURES:
        if word == first and follows(follower) and padding >= min_padding:
            return (after_exit or after_any) and (va + off) % alignment == 0
    return False


def _next_function_at(code: bytes, off: int, va: int, after_exit: bool) -> bool:
    """Whether padding then the next function's entry start at *off*.

    *after_exit* says the word before *off* was a terminator or a ``bl``.
    """
    entry = _past_padding(code, off)
    return _is_entry(code, entry, (entry - off) // _WORD, va, after_exit)


# Immediates ------------------------------------------------------------------

_MOVE_WIDE_MASK = 0xFF800000
_MOVZ_W, _MOVN_W, _MOVZ_X, _MOVN_X = 0x52800000, 0x12800000, 0xD2800000, 0x92800000
_MOVK_X_MASK, _MOVK_X = 0xFF80001F, 0xF2800000
#: ``subs wzr|xzr, Rn, #imm{, lsl 12}``: the ``cmp`` alias; bit 31 is ``sf``.
_CMP_IMM_MASK, _CMP_IMM = 0x7F80001F, 0x7100001F
_MASK32 = (1 << 32) - 1


def _reg64(reg: int) -> str:
    return "sp" if reg == _ZR_OR_SP else f"x{reg}"


def _move_32(word: int, pc: int) -> ImmediateOperand | None:
    """``mov wN, #imm`` (32-bit ``movz``/``movn``), valued as a ``wN`` read."""
    rd, hw = word & 31, (word >> 21) & 3
    if word & _MOVE_WIDE_MASK not in (_MOVZ_W, _MOVN_W) or hw > 1 or rd == _ZR_OR_SP:
        return None
    field = ((word >> 5) & 0xFFFF) << (16 * hw)
    value = field if word & _MOVE_WIDE_MASK == _MOVZ_W else ~field & _MASK32
    return ImmediateOperand(pc, _sext(value, 32), ImmediateKind.MOVE, f"x{rd}", 4)


def _move_64(word: int, pc: int, follower: int | None) -> ImmediateOperand | None:
    """A 64-bit ``movz``/``movn`` of a non-address constant no ``movk`` extends next."""
    rd = word & 31
    if word & _MOVE_WIDE_MASK not in (_MOVZ_X, _MOVN_X) or rd == _ZR_OR_SP:
        return None
    if follower is not None and follower & _MOVK_X_MASK == _MOVK_X | rd:
        return None
    value = _move_wide_value(word)
    if value is None or _is_kernel_address(value):
        return None
    return ImmediateOperand(pc, _sext(value, 64), ImmediateKind.MOVE, f"x{rd}", 8)


def _compare(word: int, pc: int) -> ImmediateOperand | None:
    """``cmp wN|xN, #imm{, lsl 12}``."""
    if word & _CMP_IMM_MASK != _CMP_IMM:
        return None
    imm = ((word >> 10) & 0xFFF) << (12 if (word >> 22) & 1 else 0)
    width = 8 if word >> 31 else 4
    return ImmediateOperand(pc, imm, ImmediateKind.COMPARE, _reg64((word >> 5) & 31), width)


def _immediate(word: int, pc: int, follower: int | None) -> ImmediateOperand | None:
    return _move_32(word, pc) or _move_64(word, pc, follower) or _compare(word, pc)


# Ordered accesses (sweep only) -------------------------------------------------

#: ``ldar``/``stlr`` and ``ldlar``/``stllr`` (``Rs`` and ``Rt2`` all ones,
#: ``o2`` set, ``o1`` clear), every size. ``rcu_assign_pointer`` compiles to
#: ``stlr``: ``__register_ftrace_function`` publishes ``ftrace_ops_list`` with
#: ``add x1, x2, #0xbe0; stlr x0, [x1]`` (debian-12 6.1.0 arm64, measured), so
#: without this the sweep saw the head loaded but never stored.
_ORDERED_MASK, _ORDERED_VALUE = 0x3FBF7C00, 0x089F7C00
_ORDERED_LOAD_BIT = 1 << 22


def _ordered_access(word: int, pc: int, state: _Tracker) -> None:
    """``ldar``/``stlr`` family: a single access at the base register, no offset."""
    size, rt, rn = word >> 30, word & 31, (word >> 5) & 31
    base, symbolic = state.base(rn), state.symbolic_base(rn)
    load = bool(word & _ORDERED_LOAD_BIT)
    kind = DataRefKind.LOAD if load else DataRefKind.STORE
    dest = _register_name(size, 0, 1, rt) if load else None
    if base is not None:
        state.emit(pc, base, kind, 1 << size, dest)
    if symbolic is not None:
        state.emit_field(FieldAccess(pc, symbolic, 0, 1 << size, kind, dest))
    if load:
        state.forget(rt)


def _sweep_step(word: int, pc: int, state: _Tracker) -> None:
    """`_step`, plus the ordered accesses the default decode leaves unknown.

    Kept out of `_HANDLERS` so `decode_data_references` answers exactly as
    before; there the word still falls to `_unknown`.
    """
    if word & _ORDERED_MASK != _ORDERED_VALUE:
        _step(word, pc, state)
        return
    state.flush_chains()
    _ordered_access(word, pc, state)


# The sweep -------------------------------------------------------------------


class _Sweep:
    """A `_Tracker` plus what only a sweep keeps.

    ``jumps`` holds every terminating ``b`` destination that left the range
    decoded up to it (`_tail_target`); `finish` keeps the last one that also
    leaves the whole swept body. ``at_boundary`` says the last word may have
    been a function's last (a terminator or a ``bl``), so the next word is
    probed for every next-function entry, not only the unambiguous ones.

    *arg_bases* seeds symbolic register values and turns field tracking on;
    None (every caller but `decode_field_accesses`) leaves it off.
    """

    def __init__(
        self,
        va: int,
        preamble_end: int,
        arg_bases: Mapping[int, SymbolicBase] | None = None,
    ) -> None:
        self.state = _Tracker(va, preamble_end, tracks_fields=arg_bases is not None)
        for reg, base in (arg_bases or {}).items():
            self.state.set_symbolic(reg, base)
        self.immediates: list[ImmediateOperand] = []
        self.jumps: list[int] = []
        self.terminators = 0
        self.at_boundary = False

    def may_end_at(self, off: int) -> bool:
        """Whether the body may end at *off*: never inside its own entry preamble."""
        return off > 0 and off >= self.state.preamble_end

    def absorb(self, word: int, pc: int, follower: int | None) -> None:
        """Record *word*; a terminator is stepped over, not obeyed."""
        immediate = _immediate(word, pc, follower)
        if immediate is not None:
            self.immediates.append(immediate)
        is_terminator = _terminator(word) is not None
        self.at_boundary = is_terminator or word & _BL_MASK == _BL_VALUE
        if not is_terminator:
            _sweep_step(word, pc, self.state)
            return
        self.terminators += 1
        self.state.flush_chains()
        jump = _tail_target(word, pc, self.state.va)
        if jump is not None:
            self.jumps.append(jump)

    def finish(self, end: int, complete: bool, reason: str) -> DecodedFunction:
        """The result, for a body that spans ``[va, va + end)``."""
        va = self.state.va
        leaving = [t for t in self.jumps if not va <= t < va + end]
        decoded = _result(self.state, complete, reason, leaving[-1] if leaving else None)
        return DecodedFunction(
            decoded.refs,
            decoded.complete,
            decoded.stop_reason,
            decoded.call_targets,
            decoded.tail_target,
            tuple(self.immediates),
            tuple(self.state.fields),
        )


def _sweep_unterminated(code: bytes, end_va: int, terminators: int) -> tuple[bool, str]:
    """(complete, reason) for a sweep that ran to the end of its window."""
    if len(code) > MAX_SWEEP_BYTES:
        return False, f"sweep cap of {MAX_SWEEP_BYTES} bytes"
    if len(code) % _WORD:
        return False, _unterminated_reason(code)
    if terminators:
        return True, f"body end at {end_va:#x}"
    return False, _unterminated_reason(code)


def sweep_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode the whole body ``code`` of the function at ``va``, stepping over every exit.

    Unlike `decode_data_references` it continues past ``ret``/``retaa``/
    ``retab``, ``b``, ``br`` and ``brk`` (``BUG()`` code continues after it),
    and ends at the first of: padding then a next-function entry
    (`_ENTRY_SIGNATURES`), the end of ``code``
    (``complete`` when a terminator was seen), or `MAX_SWEEP_BYTES`.

    Register tracking stays linear across the exits it steps over: compilers
    hoist an ``adrp`` above a branch, so state carried across an exit is what
    lets an ``adrp`` before a ``ret`` and its ``add`` after it pair up. The
    price is that a value from one path can meet code on another; consumers
    validate the references. Never raises on malformed input.
    """
    return _run_sweep(code, va)


def decode_field_accesses(
    code: bytes,
    va: int,
    *,
    arg_registers: Sequence[str],
    current_task_vas: Collection[int] = (),
) -> DecodedFunction:
    """`sweep_data_references`, plus the struct fields touched through symbolic bases.

    ``arg_registers`` name the argument registers in order (``"x0"``...);
    position i seeds `SymbolicBase.arg` (i). ``current_task_vas`` is accepted
    for the shared signature and ignored: arm64 reads ``current`` from
    ``sp_el0``, not from a symbol. Everything but ``field_accesses`` equals
    the plain sweep's answer. Raises ValueError for a name that is not ``x<n>``.
    """
    del current_task_vas
    return _run_sweep(code, va, _arg_seeds(arg_registers))


_X_REGISTER = re.compile(r"x([0-9]|[12][0-9]|30)")


def _arg_seeds(arg_registers: Sequence[str]) -> dict[int, SymbolicBase]:
    """Register number -> `SymbolicBase.arg` for each named argument register."""
    seeds: dict[int, SymbolicBase] = {}
    for index, name in enumerate(arg_registers):
        match = _X_REGISTER.fullmatch(name)
        if match is None:
            raise ValueError(f"not an AArch64 argument register: {name!r}")
        seeds[int(match.group(1))] = SymbolicBase.arg(index)
    return seeds


def _run_sweep(
    code: bytes,
    va: int,
    arg_bases: Mapping[int, SymbolicBase] | None = None,
) -> DecodedFunction:
    """The sweep loop `sweep_data_references` and `decode_field_accesses` share."""
    window = code[:MAX_SWEEP_BYTES]
    sweep = _Sweep(va, entry_preamble_end(window), arg_bases)
    end = len(window) - len(window) % _WORD
    for off in range(0, end, _WORD):
        pc = (va + off) & _MASK64
        if sweep.may_end_at(off) and _next_function_at(window, off, va, sweep.at_boundary):
            return sweep.finish(off, True, f"function end (padding) at {pc:#x}")
        word = int.from_bytes(window[off : off + _WORD], "little")
        sweep.absorb(word, pc, _word_at(window, off + _WORD))
    end_va = (va + end) & _MASK64
    return sweep.finish(end, *_sweep_unterminated(code, end_va, sweep.terminators))
