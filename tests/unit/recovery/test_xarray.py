"""Tests for the bounded xarray walker.

The BTF fixture mirrors the 6.x `struct xa_node` (``shift`` at 0, ``parent``
at 8, ``array`` at 16, ``slots[64]`` at 40) with bare-pointer slots, so the
slot width has to come from the BTF ``long unsigned int``. Memory is a sparse
little-endian page map served through the `ModuleReads` accessors.
"""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.xarray import XaNodeLayout, walk_xarray
from tests.unit.recovery.synthetic_swept import FakeReads

_PAGE = 0x1000

#: ``xa_mk_internal(256)`` / ``xa_mk_internal(257)``: retry and zero entries.
RETRY_ENTRY = (256 << 2) | 2
ZERO_ENTRY = (257 << 2) | 2

NODE_SHIFT = 0
NODE_ARRAY = 16
NODE_SLOTS = 40
CHUNK = 64

_HEAP = 0xFFFF_8880_0010_0000


class Memory(FakeReads):
    """Sparse little-endian memory by runtime VA; a write makes its whole 4 KiB page readable."""

    def put_bytes(self, va: int, data: bytes) -> None:
        for page in range(va & ~(_PAGE - 1), va + len(data), _PAGE):
            if page not in self.segments:
                self.map(page, _PAGE)
        super().put_bytes(va, data)

    def put_ptr(self, va: int, value: int) -> None:
        self.put(va, value)

    def put_u32(self, va: int, value: int) -> None:
        self.put(va, value, 4)


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def xa_btf_types(first_id: int = 1) -> list[BTFType]:
    """`unsigned long`, `u8`, `void *`, ``void *[64]`` and `struct xa_node`, from *first_id*."""
    ulong, u8, ptr, arr, node = range(first_id, first_id + 5)
    return [
        BTFType(id=ulong, kind=BTFKind.INT, name="long unsigned int", size=8),
        BTFType(id=u8, kind=BTFKind.INT, name="unsigned char", size=1),
        BTFType(id=ptr, kind=BTFKind.PTR, name="", type_id=0),
        BTFType(id=arr, kind=BTFKind.ARRAY, name="", elem_type=ptr, index_type=ulong, nelems=CHUNK),
        BTFType(
            id=node,
            kind=BTFKind.STRUCT,
            name="xa_node",
            size=576,
            members=[
                _m("shift", u8, NODE_SHIFT),
                _m("offset", u8, 1),
                _m("count", u8, 2),
                _m("parent", ptr, 8),
                _m("array", ptr, NODE_ARRAY),
                _m("slots", arr, NODE_SLOTS),
            ],
        ),
    ]


def xa_btf() -> BTFTypeTable:
    return BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0), *xa_btf_types()])


def layout() -> XaNodeLayout:
    found = XaNodeLayout.from_btf(xa_btf())
    assert found is not None
    return found


def put_node(mem: Memory, va: int, shift: int, slots: dict[int, int], array: int = 0) -> int:
    """Write an `xa_node` at *va*; return its tagged entry value."""
    mem.put_bytes(va + NODE_SHIFT, bytes([shift]))
    mem.put_ptr(va + NODE_ARRAY, array)
    for slot in range(CHUNK):
        mem.put_ptr(va + NODE_SLOTS + 8 * slot, slots.get(slot, 0))
    return va + 2


def _leaf(n: int) -> int:
    return _HEAP + 0x10_0000 + n * 0x100


def _walk(mem: Memory, head: int, max_entries: int = 100) -> tuple[tuple[int, int], ...] | None:
    return walk_xarray(head, reads=mem, layout=layout(), max_entries=max_entries)


def test_layout_from_btf() -> None:
    assert layout() == XaNodeLayout(shift=0, array=16, slots=40, chunk=64, stride=8)
    assert layout().chunk_bits == 6


def test_layout_absent_without_xa_node() -> None:
    assert XaNodeLayout.from_btf(BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="")])) is None


def test_null_head_is_empty() -> None:
    assert _walk(Memory(), 0) == ()


def test_single_leaf_head() -> None:
    assert _walk(Memory(), _leaf(1)) == ((0, _leaf(1)),)


def test_marker_head_is_empty() -> None:
    assert _walk(Memory(), RETRY_ENTRY) == ()


def test_one_level_node_skips_retry_zero_and_value_entries() -> None:
    mem = Memory()
    head = put_node(
        mem,
        _HEAP,
        0,
        {
            0: _leaf(0),
            3: _leaf(3),
            5: RETRY_ENTRY,
            6: ZERO_ENTRY,
            7: 0x7,
        },
    )
    assert _walk(mem, head) == ((0, _leaf(0)), (3, _leaf(3)))


def test_two_level_node_index_math() -> None:
    mem = Memory()
    low = put_node(mem, _HEAP + 0x1000, 0, {5: _leaf(5)})
    high = put_node(mem, _HEAP + 0x2000, 0, {2: _leaf(66)})
    head = put_node(mem, _HEAP, 6, {0: low, 1: high})
    assert _walk(mem, head) == ((5, _leaf(5)), (66, _leaf(66)))


def test_shared_node_is_refused() -> None:
    mem = Memory()
    child = put_node(mem, _HEAP + 0x1000, 0, {0: _leaf(0)})
    head = put_node(mem, _HEAP, 6, {0: child, 1: child})
    assert _walk(mem, head) is None


def test_self_cycle_is_refused() -> None:
    mem = Memory()
    head = put_node(mem, _HEAP, 6, {})
    put_node(mem, _HEAP, 6, {0: head})
    assert _walk(mem, head) is None


def test_node_below_leaf_level_is_refused() -> None:
    mem = Memory()
    child = put_node(mem, _HEAP + 0x1000, 0, {0: _leaf(0)})
    head = put_node(mem, _HEAP, 0, {0: child})
    assert _walk(mem, head) is None


def test_inconsistent_child_shift_is_refused() -> None:
    mem = Memory()
    child = put_node(mem, _HEAP + 0x1000, 6, {0: _leaf(0)})
    head = put_node(mem, _HEAP, 12, {0: child, 1: put_node(mem, _HEAP + 0x2000, 0, {})})
    assert _walk(mem, head) is None


def test_non_level_shift_is_refused() -> None:
    mem = Memory()
    assert _walk(mem, put_node(mem, _HEAP, 5, {0: _leaf(0)})) is None
    assert _walk(mem, put_node(mem, _HEAP, 66, {0: _leaf(0)})) is None


def test_unreadable_node_is_refused() -> None:
    assert _walk(Memory(), _HEAP + 2) is None


def test_unreadable_slot_is_refused() -> None:
    mem = Memory()
    mem.put_bytes(_HEAP + _PAGE - 8, bytes(8))  # shift byte readable, slots not
    assert _walk(mem, _HEAP + _PAGE - 8 + 2) is None


def test_entry_limit() -> None:
    mem = Memory()
    head = put_node(mem, _HEAP, 0, {1: _leaf(1), 2: _leaf(2), 3: _leaf(3)})
    assert _walk(mem, head, max_entries=2) is None
    assert _walk(mem, head, max_entries=3) == ((1, _leaf(1)), (2, _leaf(2)), (3, _leaf(3)))


def test_index_bits_follow_the_btf_word() -> None:
    """LP64 gets 64 index bits; an ILP32 ``unsigned long`` gets 32."""
    assert layout().index_bits == 64
    types = [
        t
        if t.name != "long unsigned int"
        else BTFType(id=t.id, kind=BTFKind.INT, name=t.name, size=4)
        for t in xa_btf_types()
    ]
    ilp32 = XaNodeLayout.from_btf(BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name=""), *types]))
    assert ilp32 is not None and (ilp32.stride, ilp32.index_bits) == (4, 32)


def test_a_shift_beyond_a_32_bit_index_is_refused() -> None:
    """Shift 36 is a level on LP64 but addresses no ``unsigned long`` index on ILP32."""
    mem = Memory()
    head = put_node(mem, _HEAP, 36, {})
    narrow = XaNodeLayout(
        shift=NODE_SHIFT, array=NODE_ARRAY, slots=NODE_SLOTS, chunk=CHUNK, stride=4
    )
    assert walk_xarray(head, reads=mem, layout=narrow, max_entries=10) is None
    assert _walk(mem, head) == ()
