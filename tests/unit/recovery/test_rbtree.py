"""Tests for the bounded, cycle-safe rb-tree walk."""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.rbtree import RbNodeOffsets, rb_node_offsets, walk_rbtree

#: Kernel order: ``__rb_parent_color``, ``rb_right``, ``rb_left``.
_RIGHT = 8
_LEFT = 16
_BASE = 0xFF30_0000_1000_0000


def _node(i: int) -> int:
    return _BASE + i * 0x100


def _tree(memory: dict[int, int], keys: list[int]) -> int:
    """Store a balanced tree over sorted *keys*; return the root VA (0 if empty)."""
    if not keys:
        return 0
    mid = len(keys) // 2
    va = _node(keys[mid])
    memory[va + _LEFT] = _tree(memory, keys[:mid])
    memory[va + _RIGHT] = _tree(memory, keys[mid + 1 :])
    return va


def _walk(memory: dict[int, int], root: int | None, max_nodes: int = 64) -> tuple[int, ...] | None:
    return walk_rbtree(
        root,
        read_ptr_at=memory.get,
        left_off=_LEFT,
        right_off=_RIGHT,
        max_nodes=max_nodes,
    )


class TestWalk:
    def test_in_order_over_balanced_tree(self) -> None:
        memory: dict[int, int] = {}
        root = _tree(memory, list(range(7)))
        assert _walk(memory, root) == tuple(_node(i) for i in range(7))

    def test_empty_tree(self) -> None:
        assert _walk({}, 0) == ()

    def test_unreadable_root(self) -> None:
        assert _walk({}, None) is None

    def test_unreadable_child_refused(self) -> None:
        memory: dict[int, int] = {}
        root = _tree(memory, list(range(3)))
        del memory[_node(0) + _RIGHT]
        assert _walk(memory, root) is None

    def test_cycle_refused(self) -> None:
        memory: dict[int, int] = {}
        root = _tree(memory, list(range(3)))
        memory[_node(2) + _RIGHT] = root
        assert _walk(memory, root) is None

    def test_shared_child_refused(self) -> None:
        memory: dict[int, int] = {}
        root = _tree(memory, list(range(3)))
        memory[_node(2) + _LEFT] = _node(0)
        assert _walk(memory, root) is None

    def test_max_nodes_exceeded(self) -> None:
        memory: dict[int, int] = {}
        root = _tree(memory, list(range(7)))
        assert _walk(memory, root, max_nodes=6) is None
        assert _walk(memory, root, max_nodes=7) is not None


class TestOffsets:
    def _table(self, *, with_left: bool = True) -> BTFTypeTable:
        members = [
            BTFMember(name="__rb_parent_color", type_id=0, bit_offset=0),
            BTFMember(name="rb_right", type_id=0, bit_offset=_RIGHT * 8),
        ]
        if with_left:
            members.append(BTFMember(name="rb_left", type_id=0, bit_offset=_LEFT * 8))
        return BTFTypeTable(
            [
                BTFType(id=0, kind=BTFKind.VOID, name=""),
                BTFType(id=1, kind=BTFKind.STRUCT, name="rb_node", size=24, members=members),
            ]
        )

    def test_offsets_from_btf(self) -> None:
        assert rb_node_offsets(self._table()) == RbNodeOffsets(left=_LEFT, right=_RIGHT)

    def test_missing_member_gives_none(self) -> None:
        assert rb_node_offsets(self._table(with_left=False)) is None
