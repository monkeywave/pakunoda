"""Value objects for data references decoded out of a kernel function body.

With ``CONFIG_KALLSYMS_ALL=n`` kallsyms names only text symbols, so a data
symbol such as ``log_buf`` has to be recovered by decoding a short accessor
(``log_buf_addr_get``) and reading off the address it touches. The decoders
that produce these objects live per architecture (`decode_x86_64`,
`decode_aarch64`); this module only states what they produce, so that a
consumer never depends on a particular instruction set.

Everything here is dump-independent: a decoder sees bytes and the virtual
address they were linked or loaded at, nothing else.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class DataRefKind(Enum):
    """How an instruction refers to a data address."""

    #: The instruction reads memory at the target (a load, or an ALU/compare
    #: operand read from memory).
    LOAD = "load"
    #: The instruction writes memory at the target (a plain store or a
    #: read-modify-write).
    STORE = "store"
    #: The instruction materialises the target as an address without touching
    #: memory (x86 ``lea``, arm64 ``adrp``+``add`` / ``adr``).
    ADDRESS_OF = "address_of"
    #: The target was built from immediates (x86 ``mov r, imm``, arm64
    #: ``movz``/``movk`` chains) and lies in the kernel half of the address space.
    IMMEDIATE_ADDRESS = "immediate_address"


@dataclass(frozen=True)
class DataReference:
    """One data address an instruction refers to.

    ``width`` is the size in bytes of the memory access when the decoder knows
    it (None for address-of and for accesses whose width it does not model).
    ``dest_reg`` names the register that receives the value or address, when
    there is one.
    """

    insn_va: int
    target: int
    kind: DataRefKind
    width: int | None
    dest_reg: str | None


@dataclass(frozen=True)
class DecodedFunction:
    """The data references of a function body, and how decoding ended.

    ``complete`` is True only when decoding reached an instruction that ends
    the function (a return, a tail jump, a trap). Anything else -- a truncated
    buffer, an unsupported encoding, the length cap -- leaves it False, and
    ``stop_reason`` says which.

    ``call_targets`` are the destinations of the direct calls (x86 ``E8``,
    arm64 ``bl``) among the instructions decoded, in instruction order; an
    entry-slot ftrace call (``call __fentry__``, arm64 ``mov x9, x30; bl``) is
    left out, since it names the tracer rather than a callee. ``tail_target``
    is the destination of the direct jump (x86 ``E9``/``EB``, arm64 ``b``)
    that ended a complete decode, if that is how it ended. Both cover only
    what was decoded -- a prefix, when ``complete`` is False -- and neither is
    a data reference, so ``refs`` is unchanged by them.
    """

    refs: tuple[DataReference, ...]
    complete: bool
    stop_reason: str
    call_targets: tuple[int, ...] = ()
    tail_target: int | None = None


def no_decoder(arch_name: str) -> DecodedFunction:
    """The answer of an architecture that has no decoder at all."""
    return DecodedFunction(refs=(), complete=False, stop_reason=f"no decoder for {arch_name}")
