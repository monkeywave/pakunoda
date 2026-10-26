"""Enumerate the live `struct mount`s, for the mount-hash membership witness.

`mount_hash_scan.decide_membership` needs the hashed mounts and mountpoints
whose ``pprev`` chains name their buckets. This module finds them, by one of
two walks, every offset from BTF:

* **Superblocks** (primary). ``super_blocks`` is recovered first, and every
  `super_block` on its ring lists its mounts on ``s_mounts`` through
  ``mount.mnt_instance`` -- stable since 3.x and namespace-agnostic, so it
  sees every mount of every namespace.
* **Mount namespace** (fallback). ``init_task.nsproxy->mnt_ns`` holds the
  initial namespace's mounts: a ``list`` of ``mount.mnt_list`` up to 6.7, a
  ``mounts`` rbtree of ``mount.mnt_node`` from 6.8. Which one is chosen by BTF
  member presence, never by a version number.

Every walk is bounded. Every list goes through
`list_sentinels.walk_ring_tolerant` -- the ``next`` chain must close, and the
``next(n).prev == n`` mismatches a LiME/AVML capture smears into ``super_blocks``
are tolerated only as far as `recover_super_blocks` tolerates them -- and every
tree through `walk_rbtree`'s cycle-safe walk. A superblock whose mount list
does not close is skipped rather than trusted -- and a walk that skipped one,
or stopped at `MAX_MOUNTS`, is reported incomplete, which withholds the
reverse check exactly as the one-namespace fallback does. Reads are by
runtime VA and come pre-masked (`_reads.decode_pointer`), so a tagged arm64
pointer compares equal to its untagged form.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

from pakunoda.init_task import btf_member_offset, btf_member_path_offsets
from pakunoda.recovery.list_sentinels import walk_ring_tolerant
from pakunoda.recovery.mount_hash_scan import HashedNodes
from pakunoda.recovery.rbtree import RbNodeOffsets, rb_node_offsets, walk_rbtree

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable

#: Ceilings on each walk: superblocks, mounts per list, mounts in all.
MAX_SUPER_BLOCKS = 4096
MAX_MOUNTS_PER_LIST = 4096
MAX_MOUNTS = 16384

#: `enumerate_mounts`' source for the superblock walk, the one that sees
#: every namespace (and so the one the membership reverse check trusts).
SUPER_BLOCKS_SOURCE = "super_blocks->s_mounts"


class SuperBlockMounts(NamedTuple):
    """`super_block_mounts`' answer: the mounts and whether the walk saw them all.

    *complete* is False when a superblock's ``s_mounts`` did not close (that
    superblock's mounts are missing) or the `MAX_MOUNTS` ceiling cut the walk.
    """

    mounts: tuple[int, ...]
    complete: bool


class EnumeratedMounts(NamedTuple):
    """`enumerate_mounts`' answer: mount VAs, their source, and full coverage.

    *all_namespaces* is True only for a complete ``super_blocks`` walk, the
    one enumeration that provably saw every mount of every namespace.
    """

    mounts: tuple[int, ...]
    source: str
    all_namespaces: bool


@dataclass(frozen=True)
class HashOffsets:
    """The members the membership witness reads on every mount."""

    mnt_hash: int
    mnt_parent: int
    mnt_mp: int
    m_hash: int
    hlist_next: int
    hlist_pprev: int


@dataclass(frozen=True)
class SuperBlockRoute:
    """``super_block.s_list`` / ``s_mounts`` and ``mount.mnt_instance``."""

    s_list: int
    s_mounts: int
    mnt_instance: int


@dataclass(frozen=True)
class NamespaceRoute:
    """``nsproxy.mnt_ns`` and the namespace's list head or rbtree root.

    *tree* is None for the ``list``/``mnt_list`` layout and the rb_node
    child offsets for the ``mounts``/``mnt_node`` one.
    """

    mnt_ns: int
    head: int
    node: int
    tree: RbNodeOffsets | None


@dataclass(frozen=True)
class MountWalkLayout:
    """Every offset the enumeration needs; a missing route is None."""

    hashes: HashOffsets
    list_prev: int
    super_blocks: SuperBlockRoute | None
    namespace: NamespaceRoute | None


def mount_walk_layout(btf_table: BTFTypeTable | None) -> MountWalkLayout | None:
    """Resolve the layout from BTF, or None without the hash members or any route."""
    if btf_table is None:
        return None
    hashes = _hash_offsets(btf_table)
    list_prev = btf_member_offset(btf_table, "list_head", "prev")
    if hashes is None or list_prev is None:
        return None
    layout = MountWalkLayout(
        hashes, list_prev, _super_block_route(btf_table), _namespace_route(btf_table)
    )
    return None if layout.super_blocks is None and layout.namespace is None else layout


def _hash_offsets(btf_table: BTFTypeTable) -> HashOffsets | None:
    resolved = btf_member_path_offsets(
        btf_table,
        (
            ("mount", "mnt_hash"),
            ("mount", "mnt_parent"),
            ("mount", "mnt_mp"),
            ("mountpoint", "m_hash"),
            ("hlist_node", "next"),
            ("hlist_node", "pprev"),
        ),
    )
    return None if resolved is None else HashOffsets(*resolved)


def _super_block_route(btf_table: BTFTypeTable) -> SuperBlockRoute | None:
    resolved = btf_member_path_offsets(
        btf_table,
        (
            ("super_block", "s_list"),
            ("super_block", "s_mounts"),
            ("mount", "mnt_instance"),
        ),
    )
    return None if resolved is None else SuperBlockRoute(*resolved)


def _namespace_route(btf_table: BTFTypeTable) -> NamespaceRoute | None:
    """The ``mounts`` rbtree where BTF has it, else the ``list`` of ``mnt_list``."""
    mnt_ns = btf_member_offset(btf_table, "nsproxy", "mnt_ns")
    tree = rb_node_offsets(btf_table)
    rb = btf_member_path_offsets(btf_table, (("mnt_namespace", "mounts"), ("mount", "mnt_node")))
    if mnt_ns is not None and rb is not None and tree is not None:
        return NamespaceRoute(mnt_ns, rb[0], rb[1], tree)
    listed = btf_member_path_offsets(btf_table, (("mnt_namespace", "list"), ("mount", "mnt_list")))
    if mnt_ns is not None and listed is not None:
        return NamespaceRoute(mnt_ns, listed[0], listed[1], None)
    return None


# --------------------------------------------------------------------------
# Walks
# --------------------------------------------------------------------------


def list_members(
    head: int,
    prev_off: int,
    read_ptr: Callable[[int], int | None],
    max_nodes: int,
) -> tuple[int, ...] | None:
    """The ring's list_head VAs after *head* (at most *max_nodes*), or None.

    `list_sentinels.walk_ring_tolerant` from *head*: no node twice, the ring
    back at *head*, and back-pointer mismatches only as many and as benign as
    a live capture explains. A NULL ``next`` never closes a ring.
    """
    ring = walk_ring_tolerant(head, prev_off, read_ptr, max_nodes=max_nodes + 1)
    return None if ring is None else ring[1:]


def super_block_mounts(
    super_blocks_head: int,
    layout: MountWalkLayout,
    route: SuperBlockRoute,
    read_ptr: Callable[[int], int | None],
) -> SuperBlockMounts | None:
    """Every mount on every superblock's ``s_mounts``; None if the ring is unreadable."""
    sb_nodes = list_members(super_blocks_head, layout.list_prev, read_ptr, MAX_SUPER_BLOCKS)
    if sb_nodes is None:
        return None
    mounts: dict[int, None] = {}
    complete = True
    for sb_node in sb_nodes:
        sb = sb_node - route.s_list
        listed = list_members(sb + route.s_mounts, layout.list_prev, read_ptr, MAX_MOUNTS_PER_LIST)
        if listed is None:
            complete = False
            continue
        for instance in listed:
            mounts[instance - route.mnt_instance] = None
            if len(mounts) >= MAX_MOUNTS:
                return SuperBlockMounts(tuple(mounts), complete=False)
    return SuperBlockMounts(tuple(mounts), complete)


def namespace_mounts(
    nsproxy: int,
    route: NamespaceRoute,
    list_prev: int,
    read_ptr: Callable[[int], int | None],
) -> tuple[int, ...] | None:
    """The initial namespace's mounts, by list or by rbtree; None if unwalkable."""
    mnt_ns = read_ptr(nsproxy + route.mnt_ns)
    if not mnt_ns:
        return None
    head = mnt_ns + route.head
    if route.tree is None:
        nodes = list_members(head, list_prev, read_ptr, MAX_MOUNTS)
    else:
        nodes = walk_rbtree(
            read_ptr(head),
            read_ptr_at=read_ptr,
            left_off=route.tree.left,
            right_off=route.tree.right,
            max_nodes=MAX_MOUNTS,
        )
    return None if nodes is None else tuple(node - route.node for node in nodes)


def enumerate_mounts(
    layout: MountWalkLayout,
    read_ptr: Callable[[int], int | None],
    *,
    super_blocks_head: int | None,
    nsproxy: int | None,
) -> EnumeratedMounts | None:
    """The mounts from the superblocks, else the namespace; None if neither walks.

    An incomplete superblock walk is still preferred over the namespace (it
    sees other namespaces' mounts too), but it is labelled incomplete and
    claims no all-namespace coverage.
    """
    if super_blocks_head is not None and layout.super_blocks is not None:
        walked = super_block_mounts(super_blocks_head, layout, layout.super_blocks, read_ptr)
        if walked is not None and walked.mounts:
            source = (
                SUPER_BLOCKS_SOURCE if walked.complete else (f"{SUPER_BLOCKS_SOURCE} (incomplete)")
            )
            return EnumeratedMounts(walked.mounts, source, walked.complete)
    if nsproxy is not None and layout.namespace is not None:
        mounts = namespace_mounts(nsproxy, layout.namespace, layout.list_prev, read_ptr)
        if mounts:
            source = "mounts rbtree" if layout.namespace.tree else "mnt_namespace.list"
            return EnumeratedMounts(mounts, f"init_task.nsproxy->mnt_ns {source}", False)
    return None


# --------------------------------------------------------------------------
# Hashed nodes
# --------------------------------------------------------------------------


def hashed_nodes(
    mounts: tuple[int, ...],
    offsets: HashOffsets,
    read_ptr: Callable[[int], int | None],
    source: str,
    *,
    all_namespaces: bool = False,
) -> HashedNodes:
    """The ``mnt_hash`` and ``m_hash`` nodes of *mounts* that are on a hash chain.

    Unhashed nodes (``pprev`` NULL) and namespace roots (``mnt_parent`` is the
    mount itself) are skipped; each mountpoint is listed once however many
    mounts sit on it. *all_namespaces* is passed through: True only when
    *mounts* came from a walk that sees every namespace's mounts.
    """
    mount_nodes: dict[int, None] = {}
    mountpoint_nodes: dict[int, None] = {}
    for mount in mounts:
        if read_ptr(mount + offsets.mnt_parent) == mount:
            continue
        # Hashed: the hlist_node's ``pprev`` is readable and non-NULL.
        if read_ptr(mount + offsets.mnt_hash + offsets.hlist_pprev):
            mount_nodes[mount + offsets.mnt_hash] = None
        mountpoint = read_ptr(mount + offsets.mnt_mp)
        if mountpoint and read_ptr(mountpoint + offsets.m_hash + offsets.hlist_pprev):
            mountpoint_nodes[mountpoint + offsets.m_hash] = None
    return HashedNodes(
        tuple(mount_nodes),
        tuple(mountpoint_nodes),
        offsets.hlist_next,
        offsets.hlist_pprev,
        source,
        all_namespaces=all_namespaces,
    )


def mount_hash_nodes(
    btf_table: BTFTypeTable | None,
    read_ptr: Callable[[int], int | None],
    *,
    super_blocks_head: int | None,
    nsproxy: int | None,
) -> HashedNodes | None:
    """The membership witness's input, end to end; None when no walk succeeds."""
    layout = mount_walk_layout(btf_table)
    if layout is None:
        return None
    found = enumerate_mounts(layout, read_ptr, super_blocks_head=super_blocks_head, nsproxy=nsproxy)
    if found is None:
        return None
    return hashed_nodes(
        found.mounts,
        layout.hashes,
        read_ptr,
        f"{len(found.mounts)} mounts via {found.source}",
        all_namespaces=found.all_namespaces,
    )
