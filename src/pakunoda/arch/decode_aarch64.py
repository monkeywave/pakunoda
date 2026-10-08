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
"""

from __future__ import annotations

from collections.abc import Callable

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction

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


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _is_kernel_address(value: int) -> bool:
    return _KERNEL_FLOOR <= value < _KERNEL_CEILING


class _Tracker:
    """Mutable decode state: known register values, open mov chains, refs."""

    def __init__(self) -> None:
        self.values: dict[int, int] = {}
        #: Register -> (va of the last movz/movn/movk, value built so far).
        self.chains: dict[int, tuple[int, int]] = {}
        self.refs: list[DataReference] = []

    def set(self, reg: int, value: int) -> None:
        if reg != _ZR_OR_SP:
            self.values[reg] = value & _MASK64

    def forget(self, *regs: int) -> None:
        for reg in regs:
            self.values.pop(reg, None)

    def base(self, reg: int) -> int | None:
        return None if reg == _ZR_OR_SP else self.values.get(reg)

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


def _add_imm(word: int, pc: int, state: _Tracker) -> None:
    rd, rn = word & 31, (word >> 5) & 31
    imm = ((word >> 10) & 0xFFF) << (12 if (word >> 22) & 1 else 0)
    base = state.base(rn)
    if base is None:
        state.forget(rd)
        return
    state.set(rd, base + imm)
    state.emit(pc, base + imm, DataRefKind.ADDRESS_OF, None, f"x{rd}")


def _move_wide(word: int, pc: int, state: _Tracker) -> None:
    rd, shift = word & 31, ((word >> 21) & 3) * 16
    field = ((word >> 5) & 0xFFFF) << shift
    opc = (word >> 29) & 3
    previous = state.base(rd)
    if opc != 3:
        state.close_chain(rd)  # movz/movn start a new value
    if opc == 0:
        value = ~field & _MASK64
    elif opc == 2:
        value = field
    elif opc == 3 and previous is not None:
        value = (previous & ~(0xFFFF << shift)) | field
    else:  # movk onto an unknown value, or the unallocated opc
        state.chains.pop(rd, None)
        state.forget(rd)
        return
    state.set(rd, value)
    state.chains[rd] = (pc, value & _MASK64)


def _mov_register(word: int, pc: int, state: _Tracker) -> None:
    del pc
    rd, source = word & 31, state.base((word >> 16) & 31)
    if source is None:
        state.forget(rd)
    else:
        state.set(rd, source)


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
    rt, base = word & 31, state.base((word >> 5) & 31)
    load = _is_load(size, vector, opc)
    if load is None:
        return
    if base is not None and offset is not None:
        kind = DataRefKind.LOAD if load else DataRefKind.STORE
        dest = _register_name(size, vector, opc, rt) if load else None
        state.emit(pc, base + offset, kind, 1 << _scale(size, vector, opc), dest)
    if load and not vector:
        state.forget(rt)


def _load_store_unsigned(word: int, pc: int, state: _Tracker) -> None:
    size, vector, opc = word >> 30, (word >> 26) & 1, (word >> 22) & 3
    offset = ((word >> 10) & 0xFFF) << _scale(size, vector, opc)
    _single_access(word, pc, state, offset)


def _load_store_imm9(word: int, pc: int, state: _Tracker) -> None:
    """Unscaled (``ldur``), unprivileged, pre-index and post-index forms."""
    rn, simm9, mode = (word >> 5) & 31, _sext((word >> 12) & 0x1FF, 9), (word >> 10) & 3
    base = state.base(rn)
    _single_access(word, pc, state, 0 if mode == 1 else simm9)
    if mode in (1, 3):
        _write_back(state, rn, base, simm9)


def _write_back(state: _Tracker, rn: int, base: int | None, delta: int) -> None:
    """Pre/post-index forms update the base register by the offset."""
    if base is None:
        state.forget(rn)
    else:
        state.set(rn, base + delta)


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


def _load_store_pair(word: int, pc: int, state: _Tracker) -> None:
    opc, vector, load = word >> 30, (word >> 26) & 1, bool((word >> 22) & 1)
    mode, rn = (word >> 23) & 3, (word >> 5) & 31
    rt, rt2 = word & 31, (word >> 10) & 31
    scale = _pair_scale(opc, vector)
    offset = _sext((word >> 15) & 0x7F, 7) << scale
    base = state.base(rn)
    if base is not None:
        address = base if mode == 1 else base + offset
        _emit_pair(pc, state, address, (rt, rt2), load, (scale, vector, opc))
    if mode in (1, 3):
        _write_back(state, rn, base, offset)
    if load and not vector:
        state.forget(rt, rt2)


def _emit_pair(
    pc: int,
    state: _Tracker,
    address: int,
    regs: tuple[int, int],
    load: bool,
    shape: tuple[int, int, int],
) -> None:
    scale, vector, opc = shape
    width = 1 << scale
    kind = DataRefKind.LOAD if load else DataRefKind.STORE
    for slot, reg in enumerate(regs):
        prefix = _FP_PREFIX[scale] if vector else ("w" if opc == 0 else "x")
        name = f"{prefix}{reg}"
        state.emit(pc, address + slot * width, kind, width, name if load else None)


# --------------------------------------------------------------------------
# Control flow and the dispatch table
# --------------------------------------------------------------------------


def _ignore(word: int, pc: int, state: _Tracker) -> None:
    del word, pc, state


def _call(word: int, pc: int, state: _Tracker) -> None:
    del word, pc
    state.forget(*_CALL_CLOBBERED)


def _unknown(word: int, pc: int, state: _Tracker) -> None:
    del pc
    state.forget(word & 31)


#: (mask, value, reason) for words that end the function body.
_TERMINATORS: tuple[tuple[int, int, str], ...] = (
    (0xFFFFFC1F, 0xD65F0000, "ret"),
    (0xFFFFFBFF, 0xD65F0BFF, "ret (pointer-authenticated)"),
    (0xFFFFFC1F, 0xD61F0000, "br (tail)"),
    (0xFC000000, 0x14000000, "b (tail)"),
    (0xFFE0001F, 0xD4200000, "brk"),
)

#: (mask, value, handler), first match wins.
_HANDLERS: tuple[tuple[int, int, _Handler], ...] = (
    (0xFFFFF01F, 0xD503201F, _ignore),  # hint space: nop, paciasp, autiasp, bti
    (0xFF000010, 0x54000000, _ignore),  # b.cond
    (0x7C000000, 0x34000000, _ignore),  # cbz/cbnz/tbz/tbnz read their register
    (0xFC000000, 0x94000000, _call),  # bl
    (0xFFFFFC1F, 0xD63F0000, _call),  # blr
    (0xFEFFF800, 0xD63F0800, _call),  # blraa/blrab(z)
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


def decode_data_references(code: bytes, va: int) -> DecodedFunction:
    """Decode ``code`` (the body of a function at ``va``) for data references.

    Never raises on malformed input: every way decoding can end is reported
    through `DecodedFunction.complete` and `DecodedFunction.stop_reason`.
    """
    window = code[:MAX_FUNCTION_BYTES]
    state = _Tracker()
    for off in range(0, len(window) - _WORD + 1, _WORD):
        pc = (va + off) & _MASK64
        word = int.from_bytes(window[off : off + _WORD], "little")
        reason = _terminator(word)
        if reason is not None:
            state.flush_chains()
            return DecodedFunction(tuple(state.refs), True, f"{reason} at {pc:#x}")
        _step(word, pc, state)
    state.flush_chains()
    return DecodedFunction(tuple(state.refs), False, _unterminated_reason(code))


def _unterminated_reason(code: bytes) -> str:
    if not code:
        return "empty input"
    if len(code) > MAX_FUNCTION_BYTES:
        return f"decode limit of {MAX_FUNCTION_BYTES} bytes"
    if len(code) % _WORD:
        return f"truncated instruction: {len(code) % _WORD} trailing byte(s)"
    return "end of buffer without a terminating instruction"
