"""Bounded, cycle-safe in-order walk of a kernel red-black tree.

A `struct rb_root` reached through a recovered pointer is untrusted: a crash
dump can leave a half-rebalanced tree, and a wrong offset upstream turns any
pointer-shaped bytes into a "tree". So the walk refuses rather than guesses --
an unreadable child, a node seen twice (a cycle, or a DAG that is not a tree),
or more nodes than the caller is prepared to believe all yield None.

Only `rb_left` and `rb_right` are followed. They are plain pointers; the colour
bits live in `__rb_parent_color`, which an in-order walk never needs. Both
offsets come from BTF through `rb_node_offsets`, never from a constant, because
`struct rb_node` has been reordered across kernel history.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_offset

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable


@dataclass(frozen=True)
class RbNodeOffsets:
    """Byte offsets of the two child pointers inside `struct rb_node`."""

    left: int
    right: int


def rb_node_offsets(btf_table: BTFTypeTable) -> RbNodeOffsets | None:
    """`struct rb_node`'s `rb_left` / `rb_right` offsets from BTF, or None."""
    left = btf_member_offset(btf_table, "rb_node", "rb_left")
    right = btf_member_offset(btf_table, "rb_node", "rb_right")
    if left is None or right is None:
        return None
    return RbNodeOffsets(left=left, right=right)


def walk_rbtree(
    root_node_va: int | None,
    *,
    read_ptr_at: Callable[[int], int | None],
    left_off: int,
    right_off: int,
    max_nodes: int,
) -> tuple[int, ...] | None:
    """Return the tree's `rb_node` VAs in order, or None when it is not a tree.

    *root_node_va* is the value of `rb_root.rb_node`; 0 (an empty tree) gives
    an empty tuple, while None (the root could not be read) gives None.
    """
    if root_node_va is None:
        return None
    ordered: list[int] = []
    visited: set[int] = set()
    stack: list[int] = []
    node = root_node_va
    while node or stack:
        if node:
            if node in visited or len(visited) >= max_nodes:
                return None
            visited.add(node)
            stack.append(node)
            left = read_ptr_at(node + left_off)
            if left is None:
                return None
            node = left
            continue
        node = stack.pop()
        ordered.append(node)
        right = read_ptr_at(node + right_off)
        if right is None:
            return None
        node = right
    return tuple(ordered)
