"""Struct-field accesses decoded out of a kernel function body, relative to a symbolic base.

Where `data_refs` states which absolute data addresses a body touches, this
module states which *fields of a struct* it touches: ``mov rax, [rdi+0xb28]``
reads offset ``0xb28`` of whatever the first argument points to. A decoder
cannot know what type that is, but a mined model of the same function (see
the accessor model) can, so the decoder reports the base symbolically -- an
argument, the current task, a pointer loaded from one of those, a named
static symbol -- and the offset it touched, and leaves the naming to the
consumer. That is how a struct offset is recovered from code when BTF is
absent.

Everything here is dump-independent and architecture-independent: the
decoders produce these objects, `ArchDefinition.decode_field_accesses`
hands them out, and a consumer never depends on an instruction set. It is
not a type inference: a base is only ever the argument position, the current
task, one dereference of those, or a static symbol, never a guessed type.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataRefKind

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition

_ACCESS_KINDS = (DataRefKind.LOAD, DataRefKind.STORE, DataRefKind.ADDRESS_OF)


class BaseKind(Enum):
    """What a register held when a struct field was addressed through it."""

    #: The n-th integer argument of the function, as it was on entry.
    ARG = "arg"
    #: The current task (``current``): a per-CPU load on x86, ``sp_el0`` on arm64.
    CURRENT = "current"
    #: A pointer loaded from a field of an ARG or CURRENT base (one level only).
    DEREF = "deref"
    #: A named static symbol such as ``init_task``.
    STATIC = "static"


@dataclass(frozen=True)
class SymbolicBase:
    """The symbolic value of a register: a base plus a byte ``delta`` added since.

    ``index`` is the argument number of an ARG; ``name`` the symbol of a
    STATIC; a DEREF carries the ``parent`` it was loaded from (an unshifted
    ARG or CURRENT) and the ``parent_disp`` it was loaded at. Build one with
    `arg`, `current`, `deref` or `static`.
    """

    kind: BaseKind
    index: int = 0
    parent: SymbolicBase | None = None
    parent_disp: int = 0
    delta: int = 0
    name: str = ""

    @classmethod
    def arg(cls, n: int) -> SymbolicBase:
        """The n-th integer argument (0-based) as it was on entry."""
        return cls(BaseKind.ARG, index=n)

    @classmethod
    def current(cls) -> SymbolicBase:
        """The current task."""
        return cls(BaseKind.CURRENT)

    @classmethod
    def deref(cls, parent: SymbolicBase, disp: int) -> SymbolicBase:
        """The pointer loaded from ``[parent + disp]``; one level deep, unshifted parents only."""
        if not parent.can_deref:
            raise ValueError(f"cannot dereference {parent.describe()}: ARG/CURRENT only")
        return cls(BaseKind.DEREF, parent=parent, parent_disp=disp)

    @classmethod
    def static(cls, name: str) -> SymbolicBase:
        """A named static symbol."""
        return cls(BaseKind.STATIC, name=name)

    @property
    def can_deref(self) -> bool:
        """Whether a pointer loaded from this base becomes a DEREF base: unshifted ARG/CURRENT."""
        return self.delta == 0 and self.kind in (BaseKind.ARG, BaseKind.CURRENT)

    def shifted(self, by: int) -> SymbolicBase:
        """The same base after ``by`` bytes were added to the register."""
        return replace(self, delta=self.delta + by)

    @property
    def key(self) -> str:
        """The base spelled as the accessor model's ``base`` vocabulary, delta excluded."""
        if self.kind is BaseKind.ARG:
            return f"arg{self.index}"
        if self.kind is BaseKind.CURRENT:
            return "current"
        if self.kind is BaseKind.STATIC:
            return f"static({self.name})"
        assert self.parent is not None
        return f"deref({self.parent.key}+{self.parent_disp:#x})"

    def describe(self) -> str:
        """`key` followed by the signed delta, when there is one (``arg1-0x8``)."""
        return self.key if self.delta == 0 else f"{self.key}{self.delta:+#x}"


@dataclass(frozen=True)
class FieldAccess:
    """One instruction that addresses ``[base + disp]`` for a symbolic base.

    ``width`` is the access size in bytes (None for ADDRESS_OF), ``dest_reg``
    the register that receives the value or address, when there is one.
    """

    insn_va: int
    base: SymbolicBase
    disp: int
    width: int | None
    kind: DataRefKind
    dest_reg: str | None

    def __post_init__(self) -> None:
        if self.kind not in _ACCESS_KINDS:
            raise ValueError(f"a field access is a load, store or address-of, not {self.kind}")
        if self.kind is DataRefKind.ADDRESS_OF and self.width is not None:
            raise ValueError("an address-of touches no memory and has no width")

    @property
    def offset(self) -> int:
        """The struct offset actually touched: ``disp`` plus what was added to the base."""
        return self.disp + self.base.delta


def current_task_addresses(arch: ArchDefinition, symbols: Mapping[str, int]) -> frozenset[int]:
    """Addresses of the symbols that hold the current task, among those kallsyms names.

    Empty when the architecture reads the task from a register, and under
    ``CONFIG_KALLSYMS_ALL=n``, where no data symbol is named.
    """
    return frozenset(symbols[name] for name in arch.current_task_symbols if name in symbols)
