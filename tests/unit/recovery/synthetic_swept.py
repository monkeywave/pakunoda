"""Shared fakes for the R242 swept-body recovery tests.

`FakeSweptBodies` serves hand-built decodes as `SweptBodies`; `FakeReads` is
sparse byte memory by runtime VA served as `module_symbols.WordReads`; `ref`,
`imm` and `body` build the decodes. Every recovery test that reads code or
memory builds on these rather than carrying its own copy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pakunoda.arch.data_refs import (
    DataReference,
    DataRefKind,
    DecodedFunction,
    ImmediateKind,
    ImmediateOperand,
)

#: The instruction VA the builders stamp on every reference and operand.
INSN_VA = 0xFFFF_FFFF_8100_2000

#: The x86_64 SysV integer argument registers, the fakes' default ABI.
X86_64_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")


@dataclass
class FakeSweptBodies:
    """`SweptBodies` over hand-built decodes, by name and by VA."""

    named: dict[str, DecodedFunction] = field(default_factory=dict)
    located: dict[int, DecodedFunction] = field(default_factory=dict)
    arg_registers: tuple[str, ...] = X86_64_ARGS

    def by_name(self, name: str, /) -> DecodedFunction | None:
        return self.named.get(name)

    def at(self, va: int, /) -> DecodedFunction | None:
        return self.located.get(va)


@dataclass
class FakeReads:
    """Sparse byte memory by runtime VA, served as `WordReads`.

    Only mapped (zero-filled by `map`) or written bytes are readable. `raw`
    returns the readable prefix of the range (None when it is empty); `ptr`,
    `u32` and `word` need every byte. `ptr` refuses a non-NULL value below
    *pointer_floor*, as the pipeline reader refuses a non-kernel pointer.
    """

    byteorder: Literal["little", "big"] = "little"
    word_bytes: int = 8
    pointer_floor: int = 0
    segments: dict[int, bytearray] = field(default_factory=dict)
    loose: dict[int, int] = field(default_factory=dict)

    def map(self, base: int, length: int) -> None:
        """Make ``[base, base + length)`` readable, as zeros."""
        self.segments[base] = bytearray(length)

    def put(self, va: int, value: int, size: int | None = None) -> None:
        """Write *value* as *size* bytes (default one word) in the byte order."""
        self.put_bytes(va, value.to_bytes(size or self.word_bytes, self.byteorder))

    def put_words(self, va: int, *values: int) -> None:
        """Write *values* as consecutive words from *va*."""
        for index, value in enumerate(values):
            self.put(va + index * self.word_bytes, value)

    def put_bytes(self, va: int, data: bytes) -> None:
        """Write *data* at *va*, into a mapped segment where one covers a byte."""
        for index, byte in enumerate(data):
            found = self._locate(va + index)
            if found is None:
                self.loose[va + index] = byte
            else:
                found[0][found[1]] = byte

    def forget(self, va: int, size: int | None = None) -> None:
        """Make written (not mapped) bytes unreadable again."""
        for index in range(size or self.word_bytes):
            del self.loose[va + index]

    def raw(self, va: int, length: int, /) -> bytes | None:
        out = bytearray()
        while len(out) < length:
            cursor = va + len(out)
            found = self._locate(cursor)
            if found is not None:
                buf, offset = found
                out += buf[offset : offset + length - len(out)]
            elif cursor in self.loose:
                out.append(self.loose[cursor])
            else:
                break
        return bytes(out) if out else None

    def ptr(self, va: int, /) -> int | None:
        value = self.word(va)
        if value is None or (value and value < self.pointer_floor):
            return None
        return value

    def u32(self, va: int, /) -> int | None:
        return self._unsigned(va, 4)

    def word(self, va: int, /) -> int | None:
        return self._unsigned(va, self.word_bytes)

    def _unsigned(self, va: int, size: int) -> int | None:
        data = self.raw(va, size)
        return None if data is None or len(data) < size else int.from_bytes(data, self.byteorder)

    def _locate(self, va: int) -> tuple[bytearray, int] | None:
        for base, buf in self.segments.items():
            if base <= va < base + len(buf):
                return buf, va - base
        return None


def ref(
    target: int,
    kind: DataRefKind = DataRefKind.LOAD,
    dest_reg: str | None = "rax",
    width: int | None = 8,
) -> DataReference:
    """One data reference to *target*."""
    return DataReference(insn_va=INSN_VA, target=target, kind=kind, width=width, dest_reg=dest_reg)


def imm(
    value: int,
    kind: ImmediateKind = ImmediateKind.COMPARE,
    width: int = 8,
    reg: str = "rax",
) -> ImmediateOperand:
    """One immediate operand."""
    return ImmediateOperand(insn_va=INSN_VA, value=value, kind=kind, reg=reg, width=width)


def body(
    *refs: DataReference,
    calls: tuple[int, ...] = (),
    tail: int | None = None,
    immediates: tuple[ImmediateOperand, ...] = (),
    stop_reason: str = "ret",
) -> DecodedFunction:
    """A complete decode carrying *refs*, *calls*, *tail* and *immediates*."""
    return DecodedFunction(
        refs=refs,
        complete=True,
        stop_reason=stop_reason,
        call_targets=calls,
        tail_target=tail,
        immediates=immediates,
    )
