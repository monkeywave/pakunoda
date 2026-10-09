"""Tests for `list_sentinels.walk_ring_tolerant`, the VA-reader ring walk.

Memory is a dict of runtime VA -> pointer; ``list_head.next`` at +0 and
``prev`` at +8. The tolerance is `recover_super_blocks`': at most
``max(2, 5 %)`` back-pointer mismatches, each naming a ring member or a
detached self-linked list_head.
"""

from __future__ import annotations

from pakunoda.recovery.list_sentinels import walk_ring_tolerant

PREV = 8
BASE = 0xFFFF_8880_0100_0000
STEP = 0x100


def _ring(count: int) -> tuple[dict[int, int], list[int]]:
    nodes = [BASE + i * STEP for i in range(count)]
    mem: dict[int, int] = {}
    for i, node in enumerate(nodes):
        mem[node] = nodes[(i + 1) % count]
        mem[node + PREV] = nodes[i - 1]
    return mem, nodes


def _walk(mem: dict[int, int], start: int, max_nodes: int = 64) -> tuple[int, ...] | None:
    return walk_ring_tolerant(start, PREV, mem.get, max_nodes=max_nodes)


def test_clean_ring_is_walked_from_start() -> None:
    mem, nodes = _ring(5)
    assert _walk(mem, nodes[0]) == tuple(nodes)
    assert _walk(mem, nodes[2]) == tuple(nodes[2:] + nodes[:2])


def test_single_self_linked_head_is_a_ring_of_one() -> None:
    mem = {BASE: BASE, BASE + PREV: BASE}
    assert _walk(mem, BASE) == (BASE,)


def test_ring_longer_than_max_nodes_is_refused() -> None:
    mem, nodes = _ring(5)
    assert _walk(mem, nodes[0], max_nodes=4) is None
    assert _walk(mem, nodes[0], max_nodes=5) == tuple(nodes)


def test_unreadable_next_is_refused() -> None:
    mem, nodes = _ring(5)
    del mem[nodes[3]]
    assert _walk(mem, nodes[0]) is None


def test_unreadable_prev_is_refused() -> None:
    mem, nodes = _ring(5)
    del mem[nodes[2] + PREV]
    assert _walk(mem, nodes[0]) is None


def test_cycle_missing_start_is_refused() -> None:
    mem, nodes = _ring(5)
    mem[nodes[4]] = nodes[1]  # 0 -> 1 -> 2 -> 3 -> 4 -> 1
    assert _walk(mem, nodes[0]) is None


def test_one_stray_prev_naming_a_member_is_tolerated() -> None:
    mem, nodes = _ring(5)
    mem[nodes[3] + PREV] = nodes[1]  # a removal seen from one side
    assert _walk(mem, nodes[0]) == tuple(nodes)


def test_stray_prev_naming_a_detached_head_is_tolerated() -> None:
    mem, nodes = _ring(5)
    detached = BASE + 0x10_0000
    mem[detached] = detached
    mem[detached + PREV] = detached
    mem[nodes[0] + PREV] = detached
    assert _walk(mem, nodes[0]) == tuple(nodes)


def test_stray_prev_naming_a_foreign_node_is_refused() -> None:
    mem, nodes = _ring(5)
    mem[nodes[3] + PREV] = BASE + 0x20_0000  # neither a member nor detached
    assert _walk(mem, nodes[0]) is None


def test_more_strays_than_the_bound_is_refused() -> None:
    mem, nodes = _ring(10)  # bound max(2, int(10 * 0.05)) == 2
    for i in (2, 4):
        mem[nodes[i] + PREV] = nodes[0]
    assert _walk(mem, nodes[0]) == tuple(nodes)
    mem[nodes[6] + PREV] = nodes[0]
    assert _walk(mem, nodes[0]) is None
