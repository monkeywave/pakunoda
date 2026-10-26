"""A synthetic mount world for the mount-hash membership witness tests.

Byte-level memory in one architecture's encoding, read back through the real
`_reads.decode_pointer`, so an arm64 world exercises the real tag strip: slab
pointers are stored with a KASAN/MTE tag in the top byte when ``tagged``.

The world holds, every offset deliberately *not* the 6.1 one so a hard-coded
offset would fail:

* a mount hash table and a mountpoint hash table (memblock, linear map) with
  multi-node chains, plus two decoy tables (inode, dentry) whose buckets hold
  valid-looking hlist chains of their own;
* the six fs/namespace.c variables and two decoy table pointers, laid out in
  the image the way 6.1 places them, with valid (shift, mask) pairs;
* a `super_blocks` ring whose superblocks list their mounts on ``s_mounts``;
* ``init_task.nsproxy->mnt_ns`` holding the namespace's mounts either as a
  ``list`` (<= 6.7) or as a ``mounts`` rbtree (>= 6.8);
* a namespace root (``mnt_parent == self``) and unhashed mounts.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery._reads import decode_pointer

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

# Offsets -- none of them 6.1's, so only BTF can supply them.
HLIST_NEXT, HLIST_PPREV = 0, 8
LIST_NEXT, LIST_PREV = 0, 8
RB_RIGHT, RB_LEFT = 8, 16
MNT_HASH = 0x10
MNT_PARENT = 0x28
MNT_MP = 0x48
MNT_INSTANCE = 0x60
MNT_LIST = 0x80
MNT_NODE = 0x98
M_HASH = 0x08
S_LIST = 0x20
S_MOUNTS = 0x70
NS_HEAD = 0x18
NSPROXY_MNT_NS = 0x18

M_SHIFT, MP_SHIFT, I_SHIFT, D_SHIFT = 4, 3, 5, 10


@dataclass(frozen=True)
class Space:
    """Base addresses of one architecture's image, heap and hash tables."""

    image: int
    heap: int

    @property
    def mount_table(self) -> int:
        return self.heap + 0x10_0000

    @property
    def mountpoint_table(self) -> int:
        return self.heap + 0x20_0000

    @property
    def inode_table(self) -> int:
        """Just below the mount table, so a borrowed dentry mask would span it."""
        return self.mount_table - 0x1000

    @property
    def dentry_table(self) -> int:
        return self.heap + 0x40_0000

    @property
    def vars(self) -> int:
        return self.image + 0x2900

    @property
    def super_blocks(self) -> int:
        return self.image + 0x6000

    @property
    def nsproxy(self) -> int:
        return self.image + 0x7000


X86 = Space(image=0xFFFF_FFFF_8200_0000, heap=0xFFFF_8880_1000_0000)
ARM64 = Space(image=0xFFFF_8000_8200_0000, heap=0xFFFF_0000_1000_0000)

#: Measured 6.1 order: dentry var, inode var + pair, mountpoint/mount vars, pairs.
VAR = {
    "dentry_hashtable": 0x08,
    "d_hash_shift": 0x10,
    "d_hash_mask": 0x14,
    "inode_hashtable": 0x30,
    "i_hash_shift": 0x38,
    "i_hash_mask": 0x3C,
    "mountpoint_hashtable": 0x50,
    "mount_hashtable": 0x58,
    "mp_hash_shift": 0x60,
    "mp_hash_mask": 0x64,
    "m_hash_shift": 0x68,
    "m_hash_mask": 0x6C,
}

#: Measured arm64 6.8 order (fedora-40 aarch64, ``d6a8``..``d6d8``): each table
#: variable sits *between* its shift and its mask, so no pair is adjacent.
#: The decoy families are interleaved too, so `find_clusters` sees no pair at all.
INTERLEAVED_VAR = {
    "d_hash_shift": 0x00,
    "dentry_hashtable": 0x08,
    "d_hash_mask": 0x10,
    "i_hash_shift": 0x20,
    "inode_hashtable": 0x28,
    "i_hash_mask": 0x30,
    "mp_hash_shift": 0x58,
    "mountpoint_hashtable": 0x60,
    "mp_hash_mask": 0x68,
    "m_hash_shift": 0x78,
    "mount_hashtable": 0x80,
    "m_hash_mask": 0x88,
}

#: The same interleave with every mask *below* its shift.
REVERSED_VAR = {
    **INTERLEAVED_VAR,
    "mp_hash_mask": 0x58,
    "mp_hash_shift": 0x68,
    "m_hash_mask": 0x78,
    "m_hash_shift": 0x88,
}


def _m(name: str, type_id: int, offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=offset * 8)


def btf(*, rbtree: bool, with_super_blocks: bool = True) -> BTFTypeTable:
    """BTF for the world; *rbtree* picks the 6.8+ ``mounts``/``mnt_node`` layout."""
    ns_member = _m("mounts", 6, NS_HEAD) if rbtree else _m("list", 3, NS_HEAD)
    mount_members = [
        _m("mnt_hash", 2, MNT_HASH),
        _m("mnt_parent", 0, MNT_PARENT),
        _m("mnt_mp", 0, MNT_MP),
        _m("mnt_instance", 3, MNT_INSTANCE),
        _m("mnt_list", 3, MNT_LIST),
    ]
    if rbtree:
        mount_members.append(_m("mnt_node", 5, MNT_NODE))
    sb_members = [_m("s_list", 3, S_LIST), _m("s_mounts", 3, S_MOUNTS)]
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        BTFType(id=1, kind=BTFKind.INT, name="int", size=4),
        BTFType(
            id=2,
            kind=BTFKind.STRUCT,
            name="hlist_node",
            size=16,
            members=[_m("next", 0, HLIST_NEXT), _m("pprev", 0, HLIST_PPREV)],
        ),
        BTFType(
            id=3,
            kind=BTFKind.STRUCT,
            name="list_head",
            size=16,
            members=[_m("next", 0, LIST_NEXT), _m("prev", 0, LIST_PREV)],
        ),
        BTFType(id=4, kind=BTFKind.STRUCT, name="mount", size=0x100, members=mount_members),
        BTFType(
            id=5,
            kind=BTFKind.STRUCT,
            name="rb_node",
            size=24,
            members=[
                _m("__rb_parent_color", 0, 0),
                _m("rb_right", 0, RB_RIGHT),
                _m("rb_left", 0, RB_LEFT),
            ],
        ),
        BTFType(id=6, kind=BTFKind.STRUCT, name="rb_root", size=8, members=[_m("rb_node", 0, 0)]),
        BTFType(
            id=7,
            kind=BTFKind.STRUCT,
            name="mountpoint",
            size=0x30,
            members=[_m("m_hash", 2, M_HASH), _m("m_count", 1, 0x28)],
        ),
        BTFType(id=8, kind=BTFKind.STRUCT, name="mnt_namespace", size=0x80, members=[ns_member]),
        BTFType(
            id=9,
            kind=BTFKind.STRUCT,
            name="nsproxy",
            size=0x40,
            members=[_m("mnt_ns", 0, NSPROXY_MNT_NS)],
        ),
    ]
    if with_super_blocks:
        types.append(
            BTFType(id=10, kind=BTFKind.STRUCT, name="super_block", size=0x100, members=sb_members)
        )
    return BTFTypeTable(types)


@dataclass
class World:
    """Sparse memory plus the facts a test asserts against."""

    arch: ArchDefinition
    space: Space
    tagged: bool
    memory: dict[int, int] = field(default_factory=dict)
    mounts: list[int] = field(default_factory=list)
    hashed_mounts: list[int] = field(default_factory=list)
    hashed_mountpoints: list[int] = field(default_factory=list)
    root: int = 0
    layout: dict[str, int] = field(default_factory=lambda: dict(VAR))

    # -- raw memory -------------------------------------------------------

    def write(self, va: int, data: bytes) -> None:
        for i, byte in enumerate(data):
            self.memory[va + i] = byte

    def read(self, va: int, length: int) -> bytes | None:
        if any(va + i not in self.memory for i in range(length)):
            return None
        return bytes(self.memory[va + i] for i in range(length))

    def put_ptr(self, va: int, value: int, *, slab: bool = True) -> None:
        stored = self._tag(value) if slab else value
        self.write(va, struct.pack(self.arch.pointer_format, stored))

    def put_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack(self.arch.endianness.value + "I", value))

    def _tag(self, value: int) -> int:
        """An MTE/KASAN tag in the top byte, on arm64 worlds that ask for it."""
        if not self.tagged or value == 0:
            return value
        return (value & 0x00FF_FFFF_FFFF_FFFF) | (0xF3 << 56)

    def read_ptr(self, va: int) -> int | None:
        """`_VaReader.ptr`'s contract: 0 for NULL, masked, None if unreadable."""
        return decode_pointer(self.read(va, self.arch.pointer_size), self.arch)

    def read_window(self, va: int, length: int) -> bytes | None:
        """Window bytes; unset memory reads as zero."""
        return bytes(self.memory.get(va + i, 0) for i in range(length))

    # -- the facts ----------------------------------------------------------

    def window(self) -> tuple[int, int]:
        return self.space.vars - 0x100, self.space.vars + 0x100

    def var(self, name: str) -> int:
        return self.space.vars + self.layout[name]


def _mount_va(space: Space, i: int) -> int:
    return space.heap + 0x50_0000 + i * 0x400


def _mountpoint_va(space: Space, i: int) -> int:
    return space.heap + 0x60_0000 + i * 0x100


def _hash_chains(
    world: World, table: int, buckets: int, nodes: list[int], slot_of: dict[int, int]
) -> None:
    """Thread *nodes* into hlist chains of the table at *table*."""
    size = world.arch.pointer_size
    for bucket in range(buckets):
        world.put_ptr(table + bucket * size, 0, slab=False)
    chains: dict[int, list[int]] = {}
    for node in nodes:
        chains.setdefault(slot_of[node], []).append(node)
    for bucket, chain in chains.items():
        head = table + bucket * size
        world.put_ptr(head, chain[0])
        pprev = head
        for index, node in enumerate(chain):
            following = chain[index + 1] if index + 1 < len(chain) else 0
            world.put_ptr(node + HLIST_NEXT, following)
            world.put_ptr(node + HLIST_PPREV, pprev)
            pprev = node + HLIST_NEXT


def _decoy_table(world: World, table: int, shift: int, base: int) -> None:
    """A real-looking hash table of foreign nodes (inodes, dentries)."""
    nodes = [base + i * 0x200 for i in range(6)]
    _hash_chains(
        world, table, 1 << shift, nodes, {n: (i * 3) % (1 << shift) for i, n in enumerate(nodes)}
    )


def _variables(world: World) -> None:
    space = world.space
    for name, table in (
        ("mount_hashtable", space.mount_table),
        ("mountpoint_hashtable", space.mountpoint_table),
        ("inode_hashtable", space.inode_table),
        ("dentry_hashtable", space.dentry_table),
    ):
        world.put_ptr(world.var(name), table, slab=False)
    for prefix, shift in (("d", D_SHIFT), ("i", I_SHIFT), ("mp", MP_SHIFT), ("m", M_SHIFT)):
        world.put_u32(world.var(f"{prefix}_hash_shift"), shift)
        world.put_u32(world.var(f"{prefix}_hash_mask"), (1 << shift) - 1)


def _link_list(world: World, head: int, nodes: list[int]) -> None:
    """A closed doubly-linked ring through *head* and *nodes*."""
    ring = [head, *nodes]
    for index, node in enumerate(ring):
        world.put_ptr(node + LIST_NEXT, ring[(index + 1) % len(ring)])
        world.put_ptr(node + LIST_PREV, ring[index - 1])


def _rbtree(world: World, nodes: list[int]) -> int:
    """A balanced tree over *nodes* (already in order); the root, or 0."""
    if not nodes:
        return 0
    mid = len(nodes) // 2
    world.put_ptr(nodes[mid] + RB_LEFT, _rbtree(world, nodes[:mid]))
    world.put_ptr(nodes[mid] + RB_RIGHT, _rbtree(world, nodes[mid + 1 :]))
    return nodes[mid]


def build_world(
    arch: ArchDefinition | None = None,
    *,
    hashed: int = 12,
    unhashed: int = 2,
    rbtree: bool = False,
    tagged: bool = False,
    layout: dict[str, int] | None = None,
) -> World:
    """A world of *hashed* hashed mounts (plus a root and *unhashed* lazy ones)."""
    arch = arch or X86_64Arch()
    space = ARM64 if isinstance(arch, AArch64Arch) else X86
    world = World(arch, space, tagged, layout=dict(layout or VAR))
    _variables(world)
    _decoy_table(world, space.inode_table, I_SHIFT, space.heap + 0x70_0000)
    _decoy_table(world, space.dentry_table, D_SHIFT, space.heap + 0x78_0000)
    world.root = _mount_va(space, 0)
    world.put_ptr(world.root + MNT_PARENT, world.root)
    world.put_ptr(world.root + MNT_HASH + HLIST_PPREV, 0, slab=False)
    world.put_ptr(world.root + MNT_MP, 0, slab=False)
    world.mounts.append(world.root)
    mountpoints = [_mountpoint_va(space, i) for i in range(max(1, hashed // 2))]
    for i in range(1, hashed + 1):
        mount = _mount_va(space, i)
        world.put_ptr(mount + MNT_PARENT, world.root)
        world.put_ptr(mount + MNT_MP, mountpoints[i % len(mountpoints)])
        world.mounts.append(mount)
        world.hashed_mounts.append(mount + MNT_HASH)
    for i in range(hashed + 1, hashed + 1 + unhashed):
        mount = _mount_va(space, i)
        world.put_ptr(mount + MNT_PARENT, mount - 0x400)
        world.put_ptr(mount + MNT_HASH + HLIST_PPREV, 0, slab=False)
        world.put_ptr(mount + MNT_MP, 0, slab=False)
        world.mounts.append(mount)
    m_slots = {n: (i * 5) % 7 for i, n in enumerate(world.hashed_mounts)}
    _hash_chains(world, space.mount_table, 1 << M_SHIFT, world.hashed_mounts, m_slots)
    world.hashed_mountpoints = [mp + M_HASH for mp in mountpoints]
    mp_slots = {n: i % 3 for i, n in enumerate(world.hashed_mountpoints)}
    _hash_chains(world, space.mountpoint_table, 1 << MP_SHIFT, world.hashed_mountpoints, mp_slots)
    _super_block_ring(world)
    _namespace(world, rbtree=rbtree)
    return world


def _super_block_ring(world: World) -> None:
    """Two superblocks splitting the mounts between their ``s_mounts`` lists."""
    space = world.space
    sbs = [space.heap + 0x80_0000 + k * 0x1000 for k in range(2)]
    _link_list(world, space.super_blocks, [sb + S_LIST for sb in sbs])
    for k, sb in enumerate(sbs):
        members = [m + MNT_INSTANCE for i, m in enumerate(world.mounts) if i % 2 == k]
        _link_list(world, sb + S_MOUNTS, members)


def _namespace(world: World, *, rbtree: bool) -> None:
    """``init_task.nsproxy->mnt_ns`` and its mount list or tree."""
    mnt_ns = world.space.heap + 0x90_0000
    world.put_ptr(world.space.nsproxy + NSPROXY_MNT_NS, mnt_ns)
    head = mnt_ns + NS_HEAD
    if rbtree:
        world.put_ptr(head, _rbtree(world, [m + MNT_NODE for m in world.mounts]))
    else:
        _link_list(world, head, [m + MNT_LIST for m in world.mounts])
