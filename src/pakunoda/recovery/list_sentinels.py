"""Recover a static list_head sentinel by walking to it from a known member of its ring.

The sentinel is not searched for: the ring is walked from a node the profile already knows and
the sentinel is identified by where it lives. Each ring needs its own argument for why exactly
one node is image-resident, so each sentinel has its own recovery rather than a shared table.

* `net_namespace_list` is walked from `init_net` (reached from `init_task`). Only `init_net`
  and the sentinel are static; every other `struct net` comes from the slab in `copy_net_ns`,
  so the sentinel is the unique image-resident node that is not `init_net`'s own.
* `super_blocks` is walked from the root filesystem's superblock,
  ``init_fs.root.mnt->mnt_sb``. Every `struct super_block` comes from `alloc_super`'s slab
  allocation, so the static `LIST_HEAD` in fs/super.c is the only image-resident node.

`walk_ring_tolerant` exposes the smear-tolerant walk to other recoveries.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.reads import read_ptr_at_va
from pakunoda.init_task import btf_member_offset, btf_member_path_offset

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: Ceiling on the network-namespace ring walk. A ring read from a crash dump may not close,
#: and following `next` forever would hang the run; sixty-four namespaces is far past a
#: typical host and far short of a plausible loop.
_MAX_RING_NODES: int = 64

#: Recorded when the ring could not be walked at all: BTF does not describe `struct net.list`,
#: or the pointers out of `init_net` do not close a doubly-linked ring, in which case the object
#: read is not a network namespace and nothing on it is published.
NET_NAMESPACE_LIST_UNREACHABLE_WARNING = (
    "'net_namespace_list' was not recovered: the network-namespace ring could "
    "not be walked from init_net. Either BTF does not describe "
    "'struct net.list', init_net itself is unknown, or the pointers out of it "
    "do not close a doubly-linked ring. Vol3 sockstat and netstat abort on the "
    "first socket they find without this symbol."
)

#: Recorded when the walk could not be attempted, for want of `init_net`. `init_net` is a hard
#: precondition, so `recover_net_namespace_list` is never called without it; the message
#: lives here with its family but is emitted by the caller, which holds the anchor. Without it
#: an unattempted recovery would read exactly like one that looked and declined.
NET_NAMESPACE_LIST_NO_ANCHOR_WARNING = (
    "'net_namespace_list' was not attempted: it is identified as the one "
    "kernel-image-resident node on init_net's namespace ring, and init_net "
    "itself could not be recovered from init_task.nsproxy->net_ns, so there "
    "was no ring to walk. Vol3 sockstat will report no sockets."
)

#: Recorded when the ring was walked but the sentinel was not singled out. The wording says
#: *withheld*: the walk succeeded and the uniqueness test refused. Publishing the first
#: image-resident node instead could name a `struct net` as the sentinel, and Volatility would
#: walk the namespace list one node out of phase.
NET_NAMESPACE_LIST_AMBIGUOUS_WARNING = (
    "'net_namespace_list' was withheld, not merely absent: the "
    "network-namespace ring walked cleanly over {} nodes, but {} of them are "
    "kernel-image resident rather than the expected one. Only the sentinel and "
    "init_net are static; every other 'struct net' comes from the slab, so a "
    "second image-resident node means the ring is not the one being looked for."
)


#: Ceiling on the superblock ring walk. Every mounted filesystem instance, pseudo-filesystems
#: included, holds a `super_block` on this ring; a systemd host with containers mounts dozens to
#: hundreds. 4096 is an order of magnitude past that and still a bounded, sub-second walk if
#: the ring never closes.
_MAX_SUPER_BLOCKS: int = 4096

#: Back-pointer mismatches tolerated on a ring, as a floor and as a fraction of the ring,
#: whichever allows more. A live capture (AVML, LiME) reads pages at different instants, so a
#: list operation running between two page reads leaves one hop whose ``next(n).prev != n``.
#: One in-flight operation is what a smear produces; two is a margin for a second, and 5%
#: scales that margin on a busy host. Anything past it is not a smear but a different ring.
_MAX_SMEARED_LINKS_FLOOR: int = 2
_MAX_SMEARED_LINKS_FRACTION: float = 0.05

#: Recorded when BTF does not describe one of the members the walk needs.
SUPER_BLOCKS_NO_BTF_WARNING = (
    "'super_blocks' was not recovered: BTF does not describe one of "
    "'fs_struct.root.mnt', 'vfsmount.mnt_sb', 'super_block.s_list' or "
    "'list_head.prev', so the superblock ring cannot be reached from init_fs."
)

#: Recorded when a pointer on the way from init_fs to the ring is unreadable.
SUPER_BLOCKS_NO_ANCHOR_WARNING = (
    "'super_blocks' was not recovered: init_fs.root.mnt->mnt_sb could not be "
    "read, so there is no superblock to start the ring walk from."
)

#: Recorded when the pointers out of the root superblock do not close a ring.
SUPER_BLOCKS_UNREACHABLE_WARNING = (
    "'super_blocks' was not recovered: the superblock ring could not be "
    "walked from the root filesystem's super_block. Either the pointers out "
    "of it do not close a doubly-linked ring, or the ring is longer than the "
    "walk's ceiling."
)

#: Recorded when the ring was walked but the sentinel was not singled out.
SUPER_BLOCKS_AMBIGUOUS_WARNING = (
    "'super_blocks' was withheld, not merely absent: the superblock ring "
    "walked cleanly over {} nodes, but {} of them are kernel-image resident "
    "rather than the expected one. Every 'struct super_block' comes from the "
    "slab, so the static LIST_HEAD in fs/super.c must be the only "
    "image-resident node."
)

#: Recorded when the `next` chain closes but too many back-pointers disagree.
SUPER_BLOCKS_SMEARED_WARNING = (
    "'super_blocks' was not recovered: the superblock ring's next chain closes "
    "over {} nodes, but {} back-pointers disagree with it (at most {} are "
    "tolerated as a live-capture smear), so the ring is not trusted."
)

#: Recorded when a disagreeing back-pointer is not explained by a smear.
SUPER_BLOCKS_STRAY_PREV_WARNING = (
    "'super_blocks' was not recovered: the superblock ring's next chain closes "
    "over {} nodes, but a back-pointer names {:#x}, which is neither on the "
    "ring nor a detached (self-linked) list_head -- the state a node is in "
    "mid-insertion or mid-removal -- so the disagreement is not a smear."
)

#: Logged, not refused, when the ring was accepted despite a smear.
SUPER_BLOCKS_SMEAR_NOTE = (
    "'super_blocks' recovered from a superblock ring with {} back-pointer "
    "mismatch(es) over {} nodes, each pointing at a ring member or a detached "
    "list_head: consistent with a list operation caught mid-update by a live "
    "capture."
)


def recover_super_blocks(
    init_fs_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    in_image: Callable[[int], bool],
) -> tuple[int | None, str]:
    """Return `super_blocks`' runtime VA, or None and the reason it was refused.

    The walk starts from ``init_fs.root.mnt->mnt_sb`` and follows ``super_block.s_list``.
    Every `super_block` comes from the slab (`alloc_super`), so the static
    `LIST_HEAD(super_blocks)` is the one image-resident node; the start node is never the
    answer. *in_image* has the same meaning as in `recover_net_namespace_list`.
    """
    start = _root_super_block_node(init_fs_va, btf_table, read_ptr, va_to_phys)
    if isinstance(start, str):
        return None, start
    start_node, prev_off = start
    walk = _ring_nodes_bridged(
        start_node,
        prev_off,
        read_ptr,
        va_to_phys,
        max_nodes=_MAX_SUPER_BLOCKS,
    )
    if walk is None:
        return None, SUPER_BLOCKS_UNREACHABLE_WARNING
    nodes, strays = walk
    smear = _smear_verdict(nodes, strays, prev_off, read_ptr, va_to_phys)
    if smear is not None:
        return None, smear
    return _sole_static_super_block(nodes, strays, start_node, in_image)


def _sole_static_super_block(
    nodes: tuple[int, ...],
    strays: tuple[int, ...],
    start_node: int,
    in_image: Callable[[int], bool],
) -> tuple[int | None, str]:
    """The ring's one image-resident node other than *start_node*, with any smear note."""
    static = [node for node in nodes if node != start_node and in_image(node)]
    if len(static) != 1:
        return None, SUPER_BLOCKS_AMBIGUOUS_WARNING.format(len(nodes), len(static))
    logger.debug(
        "super_blocks=%#x, the one static node of a %d-superblock ring",
        static[0],
        len(nodes) - 1,
    )
    note = SUPER_BLOCKS_SMEAR_NOTE.format(len(strays), len(nodes)) if strays else ""
    return static[0], note


def _smear_verdict(
    nodes: tuple[int, ...],
    strays: tuple[int, ...],
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> str | None:
    """Refuse a ring whose back-pointer mismatches a smear does not explain.

    Both conditions are needed. The count is bounded (`_smear_bound`), because a smear is one
    or two list operations in flight. And every stray ``prev`` must name a node a smear can
    produce: a ring member (a removal or insertion seen from one side) or a detached,
    self-linked list_head (``INIT_LIST_HEAD`` before `list_add_tail`, or `list_del_init`
    after); the sentinel's own ``prev`` can be the detached case, so "must be a ring member"
    alone would refuse genuine rings.
    """
    bound = _smear_bound(len(nodes))
    if len(strays) > bound:
        return SUPER_BLOCKS_SMEARED_WARNING.format(len(nodes), len(strays), bound)
    members = set(nodes)
    for stray in strays:
        if stray not in members and not _is_detached(stray, prev_off, read_ptr, va_to_phys):
            return SUPER_BLOCKS_STRAY_PREV_WARNING.format(len(nodes), stray)
    return None


def _smear_bound(ring_size: int) -> int:
    """How many back-pointer mismatches a ring of *ring_size* may carry."""
    return max(_MAX_SMEARED_LINKS_FLOOR, int(ring_size * _MAX_SMEARED_LINKS_FRACTION))


def _is_detached(
    node: int,
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> bool:
    """Whether the list_head at *node* points at itself both ways."""
    return (
        read_ptr_at_va(node, read_ptr, va_to_phys) == node
        and read_ptr_at_va(node + prev_off, read_ptr, va_to_phys) == node
    )


def _root_super_block_node(
    init_fs_va: int,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> tuple[int, int] | str:
    """Return ``(root sb's s_list VA, list_head.prev offset)`` or a refusal."""
    mnt_off = btf_member_path_offset(btf_table, "fs_struct", "root.mnt")
    sb_off = btf_member_path_offset(btf_table, "vfsmount", "mnt_sb")
    s_list_off = btf_member_path_offset(btf_table, "super_block", "s_list")
    prev_off = btf_member_path_offset(btf_table, "list_head", "prev")
    if mnt_off is None or sb_off is None or s_list_off is None or prev_off is None:
        return SUPER_BLOCKS_NO_BTF_WARNING
    mnt = read_ptr_at_va(init_fs_va + mnt_off, read_ptr, va_to_phys)
    sb = None if not mnt else read_ptr_at_va(mnt + sb_off, read_ptr, va_to_phys)
    if not sb:
        return SUPER_BLOCKS_NO_ANCHOR_WARNING
    return sb + s_list_off, prev_off


def recover_net_namespace_list(
    init_net_va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    in_image: Callable[[int], bool],
) -> tuple[int | None, str]:
    """Return the sentinel's runtime VA, or None and the reason it was refused.

    *init_net_va* and the result are runtime VAs. *in_image* answers "is this address inside
    the kernel image?" -- `core.translate.VirtualTranslator.in_image_window`, not
    ``regime(va) is MapRegime.IMAGE``: on x86-32 the linear window contains the image, so the
    regime test would classify every static node ``LINEAR``. The `next` ring must close and
    every back-pointer must agree, except for the one disagreement `_poison_verdict` admits.
    """
    list_off = btf_member_offset(btf_table, "net", "list")
    prev_off = btf_member_offset(btf_table, "list_head", "prev")
    if list_off is None or prev_off is None:
        return None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING
    start = init_net_va + list_off
    walk = _ring_nodes_tolerant(
        start,
        prev_off,
        read_ptr,
        va_to_phys,
        max_nodes=_MAX_RING_NODES,
    )
    if walk is None or not _poison_verdict(walk[1]):
        return None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING
    return _sole_static_net_node(walk[0], start, in_image)


def _sole_static_net_node(
    nodes: tuple[int, ...],
    start: int,
    in_image: Callable[[int], bool],
) -> tuple[int | None, str]:
    """The ring's one image-resident node other than *start* (init_net's own)."""
    static = [node for node in nodes if node != start and in_image(node)]
    if len(static) != 1:
        return None, NET_NAMESPACE_LIST_AMBIGUOUS_WARNING.format(
            len(nodes),
            len(static),
        )
    logger.debug(
        "net_namespace_list=%#x, the one static node of a %d-namespace ring",
        static[0],
        len(nodes) - 1,
    )
    return static[0], ""


def _poison_verdict(strays: tuple[int, ...]) -> bool:
    """Whether the namespace ring's back-pointer mismatches are forgivable.

    At most one, and only `LIST_POISON2`. `list_del_rcu` poisons the removed node's ``prev``
    but leaves ``next`` intact so RCU readers still reach the rest of the ring, so a dead
    `struct net` caught in that state is still on the `next` ring with a poisoned ``prev``.
    Anything else -- a second mismatch, or a stray naming a real address -- is not that state.
    """
    return len(strays) <= 1 and all(_is_list_poison2(stray) for stray in strays)


#: `LIST_POISON2`'s offset from `POISON_POINTER_DELTA` (include/linux/poison.h).
_LIST_POISON2_OFFSET: int = 0x122

#: The tag `CONFIG_ILLEGAL_POINTER_VALUE` places in a 64-bit delta's top 16 bits.
_POISON_DELTA_TAG: int = 0xDEAD
_POISON_DELTA_TAG_SHIFT: int = 48


def _is_list_poison2(value: int) -> bool:
    """Whether *value* is `LIST_POISON2`: ``0x122 + POISON_POINTER_DELTA``.

    The delta is `CONFIG_ILLEGAL_POINTER_VALUE`, or 0. Recognised by shape: no delta (32-bit
    ports) or ``0xdead`` in the top 16 bits over zeros (x86_64, AArch64, RISC-V); neither
    can be a genuine list_head address.
    """
    delta = value - _LIST_POISON2_OFFSET
    tag_mask = (1 << _POISON_DELTA_TAG_SHIFT) - 1
    return delta == 0 or (
        delta >> _POISON_DELTA_TAG_SHIFT == _POISON_DELTA_TAG and delta & tag_mask == 0
    )


def tolerating_list_poison2(
    read_ptr: Callable[[int], int | None],
    read_word: Callable[[int], int | None],
) -> Callable[[int], int | None]:
    """*read_ptr*, except that a word equal to `LIST_POISON2` is returned raw.

    The kernel-VA readers given to the walks drop any word that is not a kernel address, so
    without this the poisoned ``prev`` `_poison_verdict` forgives would read as unreadable.
    *read_word* reads the same word unfiltered; every other non-pointer stays None.
    """

    def read(phys: int) -> int | None:
        value = read_ptr(phys)
        if value is not None:
            return value
        raw = read_word(phys)
        return raw if raw is not None and _is_list_poison2(raw) else None

    return read


def _ring_nodes_tolerant(
    start: int,
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    *,
    max_nodes: int,
) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
    """Walk the ring by `next`, returning its nodes and the stray back-pointers.

    Tolerant of live captures: the `next` chain must close on *start* within *max_nodes*
    (the per-ring ceiling) without revisiting a node, and every `next` and `prev` must be
    readable, but a mismatched ``next(n).prev`` is collected in walk order, not refused.
    """
    walk = _walk_links(start, 0, prev_off, read_ptr, va_to_phys, max_nodes=max_nodes)
    if walk is None or not walk.closed:
        return None
    return walk.nodes, walk.strays


@dataclass(frozen=True)
class _LinkWalk:
    """One direction of a ring walk: its nodes, stray back-links, and outcome.

    *closed* is False when the walk re-entered a node other than its start;
    the last of *nodes* is then the node whose link did that, which is what
    `_ring_nodes_bridged` inspects to tell a detached node from a foreign
    cycle.
    """

    nodes: tuple[int, ...]
    strays: tuple[int, ...]
    closed: bool


def _walk_links(
    start: int,
    follow_off: int,
    back_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    *,
    max_nodes: int,
) -> _LinkWalk | None:
    """Follow the link at *follow_off*, checking the one at *back_off* each hop.

    ``(0, prev_off)`` walks by `next` and checks `prev`; ``(prev_off, 0)`` is
    the same walk mirrored. None when a link is unreadable or *max_nodes* is
    reached without closing; a re-entry that misses *start* ends the walk
    with ``closed=False``.
    """
    nodes: dict[int, None] = {}
    strays: list[int] = []
    node = start
    for _ in range(max_nodes):
        nodes[node] = None
        nxt = read_ptr_at_va(node + follow_off, read_ptr, va_to_phys)
        back = None if nxt is None else read_ptr_at_va(nxt + back_off, read_ptr, va_to_phys)
        if nxt is None or back is None:
            return None
        if back != node:
            strays.append(back)
        if nxt == start or nxt in nodes:
            return _LinkWalk(tuple(nodes), tuple(strays), closed=nxt == start)
        node = nxt
    return None


def _ring_nodes_bridged(
    start: int,
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    *,
    max_nodes: int,
) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
    """`_ring_nodes_tolerant`, bridging one detached node met on the `next` side.

    The mirror image of the detached ``prev`` `_smear_verdict` forgives: a stale ``next``
    pointing at a node `list_del_init` has since detached dead-ends the forward walk on that
    node's self-loop. The ring is then walked by `prev` instead, and accepted only when that
    walk closes, its single stray is exactly the detached node, and it covers every node the
    forward walk reached.
    """
    forward = _walk_links(start, 0, prev_off, read_ptr, va_to_phys, max_nodes=max_nodes)
    if forward is None or forward.closed:
        return None if forward is None else (forward.nodes, forward.strays)
    dead_end = forward.nodes[-1]
    if not _is_detached(dead_end, prev_off, read_ptr, va_to_phys):
        return None
    backward = _walk_links(start, prev_off, 0, read_ptr, va_to_phys, max_nodes=max_nodes)
    if backward is None or not backward.closed or backward.strays != (dead_end,):
        return None
    if not set(forward.nodes[:-1]) <= set(backward.nodes):
        return None
    return backward.nodes, backward.strays


def walk_ring_tolerant(
    start: int,
    prev_off: int,
    read_ptr_va: Callable[[int], int | None],
    *,
    max_nodes: int,
) -> tuple[int, ...] | None:
    """The ring's nodes from *start* (included), read by runtime VA, smear-tolerant.

    `_ring_nodes_tolerant` judged by `_smear_verdict`, for callers whose reader already takes
    VAs (the translation is the identity). None when the ``next`` chain does not close or the
    back-pointer mismatches are more, or stranger, than a live-capture smear explains.
    """
    walk = _ring_nodes_tolerant(start, prev_off, read_ptr_va, _same_va, max_nodes=max_nodes)
    if walk is None:
        return None
    nodes, strays = walk
    if _smear_verdict(nodes, strays, prev_off, read_ptr_va, _same_va) is not None:
        return None
    return nodes


def _same_va(va: int) -> int:
    """The identity translation, for a reader that already takes runtime VAs."""
    return va
