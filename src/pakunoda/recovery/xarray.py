"""Bounded, cycle-safe walk of a kernel `struct xarray` (and so of a `struct idr`).

An xarray reached from an untrusted candidate is untrusted too: a decoy that
merely has the right header shape points at arbitrary bytes. So the walk
refuses rather than guesses -- an unreadable node or slot, a node seen twice,
a node whose ``shift`` is not the one its depth implies, or more leaf entries
than the caller is prepared to believe all yield None.

The entry encoding is the kernel's (include/linux/xarray.h). An *internal*
entry has ``(v & 3) == 2``; one above 4096 is a node pointer, the node living
at ``v - 2``, while a small one is a retry, zero or sibling marker and is
skipped. A non-internal entry with ``(v & 3) == 0`` is a leaf pointer and is
reported; a value entry (bit 0 set) is not a pointer and is skipped. The index
of a leaf is the sum over its path of ``slot << node.shift``. A head that is
itself a leaf is the single entry at index 0.

Every offset, the slot count and the slot width come from BTF through
`XaNodeLayout.from_btf`; nothing here assumes a layout.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_type, btf_named_container
from pakunoda.parsers.btf.kinds import BTFKind

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads

#: The tag the low two bits of an internal entry carry.
_INTERNAL_TAG = 2

#: Internal entries at or below this are markers (retry, zero, sibling), not
#: node pointers -- the kernel's ``xa_is_node`` bound.
_NODE_MIN = 4096

#: The BTF integer whose size is the pointer width on every Linux ABI (LP64
#: and ILP32 alike), used when the slot element is a bare pointer -- BTF
#: records no size for ``BTF_KIND_PTR``.
_WORD_TYPE = "long unsigned int"

#: Every spelling a BTF producer gives that integer: GCC's DWARF (and so
#: pahole) says `_WORD_TYPE`, Clang's says ``"unsigned long"`` (Android GKI).
#: Looking up only the GCC name made `XaNodeLayout.from_btf` return None on
#: every Clang kernel, so `prog_idr` was refused as "BTF does not describe
#: struct idr" on a BTF that does describe it.
_WORD_TYPES = (_WORD_TYPE, "unsigned long")

#: A struct of exactly two pointers (``next``, ``prev``) under every compiler,
#: so half its size is the pointer width without naming any integer type.
_TWO_POINTER_STRUCT = "list_head"


@dataclass(frozen=True)
class XaNodeLayout:
    """The BTF facts about `struct xa_node` a walk needs.

    ``chunk`` is the slot count (``XA_CHUNK_SIZE``, 64 normally) and
    ``chunk_bits`` its log2, the step between the shifts of adjacent levels.
    ``array`` is offered for validation (``xa_node.array`` names the owning
    xarray); the walk itself never reads it.
    """

    shift: int
    array: int
    slots: int
    chunk: int
    stride: int

    @property
    def index_bits(self) -> int:
        """The widest index the xarray addresses, in bits: an ``unsigned long``.

        ``slots`` holds ``void *`` entries, so the stride `from_btf` derived
        from the BTF ``unsigned long`` is the word: 64 bits on LP64, 32 on ILP32.
        """
        return 8 * self.stride

    @property
    def chunk_bits(self) -> int:
        """log2 of the slot count: how much ``shift`` drops per level."""
        return self.chunk.bit_length() - 1

    @classmethod
    def from_btf(cls, btf_table: BTFTypeTable) -> XaNodeLayout | None:
        """The layout from BTF, or None when `xa_node` is not described."""
        node = btf_named_container(btf_table, "xa_node")
        if node is None:
            return None
        shift = btf_member_path_type(btf_table, node, "shift")
        array = btf_member_path_type(btf_table, node, "array")
        slots = btf_member_path_type(btf_table, node, "slots")
        if shift is None or array is None or slots is None:
            return None
        chunk, stride = _array_shape(btf_table, slots[1])
        if chunk < 2 or chunk & (chunk - 1) or stride < 1:
            return None
        return cls(shift=shift[0], array=array[0], slots=slots[0], chunk=chunk, stride=stride)


def _array_shape(btf_table: BTFTypeTable, type_id: int) -> tuple[int, int]:
    """``(nelems, element size)`` of the array *type_id*, or ``(0, 0)``."""
    array = btf_table.resolve_type(type_id)
    if array.kind != BTFKind.ARRAY:
        return 0, 0
    element = btf_table.resolve_type(array.elem_type)
    size = _word_size(btf_table) if element.kind == BTFKind.PTR else element.size
    return array.nelems, size


def _word_size(btf_table: BTFTypeTable) -> int:
    """The pointer width in bytes, from BTF; 0 if BTF cannot tell.

    The ``unsigned long`` integer under any of `_WORD_TYPES`, else half of
    `_TWO_POINTER_STRUCT` -- so the answer never hangs on one compiler's
    spelling of a base type.
    """
    for name in _WORD_TYPES:
        size = next((t.size for t in btf_table.get_by_name(name) if t.kind == BTFKind.INT), 0)
        if size:
            return size
    return _half_of_two_pointer_struct(btf_table)


#: Public name for `_word_size`.
word_size = _word_size


def _half_of_two_pointer_struct(btf_table: BTFTypeTable) -> int:
    """Half the size of `_TWO_POINTER_STRUCT`, or 0 when BTF does not describe it."""
    container = btf_named_container(btf_table, _TWO_POINTER_STRUCT)
    return 0 if container is None else container.size // 2


def is_node_entry(value: int) -> bool:
    """Whether the entry *value* is an internal node pointer."""
    return value & 3 == _INTERNAL_TAG and value > _NODE_MIN


def is_leaf_entry(value: int) -> bool:
    """Whether the entry *value* is a non-NULL leaf pointer."""
    return value != 0 and value & 3 == 0


def node_va(value: int) -> int:
    """The address of the `xa_node` the node entry *value* tags."""
    return value - _INTERNAL_TAG


class _UnwalkableError(Exception):
    """Raised inside a walk to abandon it; never escapes this module."""


@dataclass(frozen=True)
class _Walk:
    """One walk's mutable state: what was visited and what was found."""

    reads: ModuleReads
    layout: XaNodeLayout
    max_entries: int
    max_nodes: int
    seen: set[int]
    entries: list[tuple[int, int]]

    def node(self, node_va: int, base: int, shift: int | None) -> None:
        """Visit the node at *node_va*; *shift* is the one its depth requires."""
        if node_va in self.seen or len(self.seen) >= self.max_nodes:
            raise _UnwalkableError
        self.seen.add(node_va)
        actual = self._shift(node_va)
        if actual is None or (shift is not None and actual != shift):
            raise _UnwalkableError
        for slot in range(self.layout.chunk):
            self.entry(self._slot(node_va, slot), base + (slot << actual), actual)

    def entry(self, value: int, index: int, parent_shift: int) -> None:
        """Record a leaf, descend into a node, skip anything else."""
        if is_node_entry(value):
            if parent_shift == 0:
                raise _UnwalkableError  # a node below a leaf level
            self.node(node_va(value), index, parent_shift - self.layout.chunk_bits)
        elif is_leaf_entry(value):
            self.entries.append((index, value))
            if len(self.entries) > self.max_entries:
                raise _UnwalkableError

    def _shift(self, node_va: int) -> int | None:
        """The node's ``shift`` byte, or None if unreadable or not a level shift."""
        raw = self.reads.raw(node_va + self.layout.shift, 1)
        if not raw:
            return None
        shift = raw[0]
        valid = shift % self.layout.chunk_bits == 0 and shift < self.layout.index_bits
        return shift if valid else None

    def _slot(self, node_va: int, slot: int) -> int:
        """The entry in *slot* of the node at *node_va*; unreadable aborts the walk."""
        value = self.reads.ptr(node_va + self.layout.slots + slot * self.layout.stride)
        if value is None:
            raise _UnwalkableError
        return value


def walk_xarray(
    xa_head: int,
    *,
    reads: ModuleReads,
    layout: XaNodeLayout,
    max_entries: int,
) -> tuple[tuple[int, int], ...] | None:
    """``(index, entry)`` for every leaf pointer in the xarray, or None when unwalkable.

    *xa_head* is the value of ``xarray.xa_head``. NULL and a lone marker give
    an empty tuple; a leaf head gives ``((0, xa_head),)``. Entries come in
    ascending index order. None on an unreadable node or slot, a cycle, a
    shift inconsistent with its level, or more than *max_entries* leaves.
    """
    if not is_node_entry(xa_head):
        return ((0, xa_head),) if is_leaf_entry(xa_head) else ()
    levels = -(-layout.index_bits // layout.chunk_bits)
    walk = _Walk(reads, layout, max_entries, max(1, max_entries) * levels + 1, set(), [])
    try:
        walk.node(node_va(xa_head), 0, None)
    except _UnwalkableError:
        return None
    return tuple(walk.entries)
