"""Tests for recovering ``net_namespace_list`` by walking init_net's own ring.

The property under test is the one that makes the answer provable rather than
nearest: of every node on the network-namespace ring, exactly two are part of
the kernel image -- ``init_net``, which is statically allocated, and the
sentinel. Every other ``struct net`` came from the slab at runtime. So the
sentinel is the unique image-resident node that is not the one walked from, and
anything else is a refusal.

No dump is needed. The recovery reads through caller-supplied translation and
pointer-read callables, so a dict of the memory that matters is a complete and
honest stand-in, and it lets a broken back-pointer be expressed directly.
"""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.list_sentinels import (
    _MAX_RING_NODES,
    SUPER_BLOCKS_AMBIGUOUS_WARNING,
    SUPER_BLOCKS_NO_ANCHOR_WARNING,
    SUPER_BLOCKS_NO_BTF_WARNING,
    SUPER_BLOCKS_SMEAR_NOTE,
    SUPER_BLOCKS_SMEARED_WARNING,
    SUPER_BLOCKS_STRAY_PREV_WARNING,
    SUPER_BLOCKS_UNREACHABLE_WARNING,
    _ring_nodes,
    _ring_nodes_tolerant,
    _smear_bound,
    recover_net_namespace_list,
    recover_super_blocks,
)

_PTR = 8

#: ``struct net.list`` sits some way into the struct; a non-zero offset is what
#: catches a walk that forgot to add it.
_NET_LIST_OFF = 32

#: Kernel-image addresses. The sentinel is below init_net here, as it is on the
#: dump this was measured against, so "closest" would be a different answer
#: from "static" if anyone were tempted to reintroduce a nearest-neighbour rule.
_INIT_NET = 0xFFFF_8000_0980_0000
_SENTINEL = 0xFFFF_8000_0970_0000
_OTHER_STATIC = 0xFFFF_8000_0990_0000

#: Slab addresses -- where a namespace created by ``copy_net_ns`` lands.
_SLAB_NET_A = 0xFFFF_0000_C100_0000
_SLAB_NET_B = 0xFFFF_0000_C200_0000

_INIT_NET_NODE = _INIT_NET + _NET_LIST_OFF


def _btf_table(*, with_net: bool = True, with_list_head: bool = True) -> BTFTypeTable:
    """Build a BTF table describing ``struct net`` and ``struct list_head``."""
    types = [BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])]
    if with_net:
        types.append(
            BTFType(
                id=len(types),
                kind=BTFKind.STRUCT,
                name="net",
                size=4224,
                members=[BTFMember(name="list", type_id=0, bit_offset=_NET_LIST_OFF * 8)],
            )
        )
    if with_list_head:
        types.append(
            BTFType(
                id=len(types),
                kind=BTFKind.STRUCT,
                name="list_head",
                size=16,
                members=[
                    BTFMember(name="next", type_id=0, bit_offset=0),
                    BTFMember(name="prev", type_id=0, bit_offset=_PTR * 8),
                ],
            )
        )
    return BTFTypeTable(types)


def _ring(*nodes: int) -> dict[int, int]:
    """Return the memory a closed doubly-linked ring over *nodes* would hold."""
    memory: dict[int, int] = {}
    for index, node in enumerate(nodes):
        memory[node] = nodes[(index + 1) % len(nodes)]
        memory[node + _PTR] = nodes[(index - 1) % len(nodes)]
    return memory


def _in_image(va: int) -> bool:
    """Place a VA by the two ranges AArch64 actually uses for these objects."""
    return va >= 0xFFFF_8000_0000_0000


def _recover(
    memory: dict[int, int],
    *,
    btf_table: BTFTypeTable | None = None,
    init_net: int = _INIT_NET,
) -> tuple[int | None, str]:
    """Run the recovery against a dict standing in for physical memory."""
    return recover_net_namespace_list(
        init_net,
        btf_table=btf_table if btf_table is not None else _btf_table(),
        read_ptr=memory.get,
        va_to_phys=lambda va: va,
        in_image=_in_image,
    )


class TestRecovery:
    def test_two_node_ring_yields_the_sentinel(self) -> None:
        """One namespace: init_net's node and the sentinel, pointing at each other."""
        found, refusal = _recover(_ring(_INIT_NET_NODE, _SENTINEL))
        assert found == _SENTINEL
        assert refusal == ""

    def test_slab_namespaces_do_not_confuse_the_walk(self) -> None:
        """Three namespaces: only the static node among four is the sentinel."""
        memory = _ring(_INIT_NET_NODE, _SLAB_NET_A, _SENTINEL, _SLAB_NET_B)
        found, refusal = _recover(memory)
        assert found == _SENTINEL
        assert refusal == ""

    def test_list_offset_is_read_from_btf(self) -> None:
        """A walk that ignored ``struct net.list`` would start 32 bytes early."""
        memory = _ring(_INIT_NET, _SENTINEL)  # ring built at the WRONG node
        found, _ = _recover(memory)
        assert found is None


class TestAbstention:
    def test_open_chain_is_not_a_ring(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        memory[_SENTINEL] = _SLAB_NET_A  # next leads away and never returns
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_broken_back_pointer_is_rejected(self) -> None:
        """``next(n).prev == n`` is the kernel's own redundancy; use it."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        memory[_SENTINEL + _PTR] = _SLAB_NET_B
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_unreadable_node_is_rejected(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        del memory[_SENTINEL]
        found, refusal = _recover(memory)
        assert found is None
        assert "could not be walked" in refusal

    def test_two_static_nodes_are_ambiguous(self) -> None:
        """A second image-resident node means this is not the ring being sought."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL, _OTHER_STATIC)
        found, refusal = _recover(memory)
        assert found is None
        assert "2 of them are" in refusal

    def test_ring_of_only_init_net_has_no_sentinel(self) -> None:
        memory = _ring(_INIT_NET_NODE)
        found, refusal = _recover(memory)
        assert found is None
        assert "0 of them are" in refusal

    def test_missing_btf_net_offset_declines(self) -> None:
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        found, refusal = _recover(memory, btf_table=_btf_table(with_net=False))
        assert found is None
        assert "could not be walked" in refusal

    def test_missing_btf_list_head_offset_declines(self) -> None:
        """``prev`` comes from BTF too, so its absence is a refusal, not an 8."""
        memory = _ring(_INIT_NET_NODE, _SENTINEL)
        found, refusal = _recover(memory, btf_table=_btf_table(with_list_head=False))
        assert found is None
        assert "could not be walked" in refusal

    def test_walk_is_bounded(self) -> None:
        """A ring longer than the cap is refused rather than followed forever."""
        nodes = [_INIT_NET_NODE, _SENTINEL]
        nodes += [_SLAB_NET_A + index * 0x1000 for index in range(_MAX_RING_NODES)]
        found, refusal = _recover(_ring(*nodes))
        assert found is None
        assert "could not be walked" in refusal


def test_non_image_sentinel_is_never_selected() -> None:
    """The discriminator is image residency, so an outside node cannot win.

    Previously parametrized over ``MapRegime.LINEAR`` and
    ``MapRegime.VMALLOC``. The recovery now asks a boolean predicate --
    `VirtualTranslator.in_image_window` -- which has one "outside" answer
    rather than two, so the two cases collapsed into this one. The collapse is
    the point of the change and not a loss of coverage: on x86-32 the image
    *is* inside the linear window, so "LINEAR" never meant "outside the image"
    in the first place.
    """
    memory = _ring(_INIT_NET_NODE, _SLAB_NET_A)
    found, refusal = recover_net_namespace_list(
        _INIT_NET,
        btf_table=_btf_table(),
        read_ptr=memory.get,
        va_to_phys=lambda va: va,
        in_image=lambda va: va == _INIT_NET_NODE,
    )
    assert found is None
    assert "0 of them are" in refusal


# --------------------------------------------------------------------------
# super_blocks: walked from init_fs.root.mnt->mnt_sb along super_block.s_list
# --------------------------------------------------------------------------

#: ``root`` at 16 plus ``path.mnt`` at 8 puts ``root.mnt`` at 24, as measured
#: on a 6.1 x86_64 dump, but only if the walk composes the two through BTF.
#: ``s_list`` is 0 there too; the non-zero ``mnt_sb`` offset is synthetic.
_FS_ROOT_OFF = 16
_PATH_MNT_OFF = 8
_MNT_SB_OFF = 8
_S_LIST_OFF = 0

_INIT_FS = 0xFFFF_FFFF_8300_0000
_SUPER_BLOCKS = 0xFFFF_FFFF_8310_0000
_OTHER_STATIC_SB = 0xFFFF_FFFF_8320_0000
_ROOT_MNT = 0xFFFF_8880_0400_0000
_ROOT_SB = 0xFFFF_8880_0500_0000
_SLAB_SB_A = 0xFFFF_8880_0600_0000
_SLAB_SB_B = 0xFFFF_8880_0700_0000


def _struct(type_id: int, name: str, size: int, members: list[BTFMember]) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.STRUCT, name=name, size=size, members=members)


def _sb_btf_table(*, drop: str = "") -> BTFTypeTable:
    """BTF for fs_struct{root: path{mnt}}, vfsmount, super_block, list_head.

    ``root`` refers to ``struct path`` by type id, so ``root.mnt`` resolves
    only through `btf_member_path_offset`'s descent into the member's type.
    *drop* names a struct to omit.
    """
    path_members = [
        BTFMember(name="dentry", type_id=0, bit_offset=0),
        BTFMember(name="mnt", type_id=0, bit_offset=_PATH_MNT_OFF * 8),
    ]
    path_members.reverse()  # declaration order must not matter
    candidates = [
        ("path", 16, path_members),
        ("fs_struct", 56, [BTFMember(name="root", type_id=2, bit_offset=_FS_ROOT_OFF * 8)]),
        ("vfsmount", 32, [BTFMember(name="mnt_sb", type_id=0, bit_offset=_MNT_SB_OFF * 8)]),
        ("super_block", 1536, [BTFMember(name="s_list", type_id=0, bit_offset=_S_LIST_OFF * 8)]),
        (
            "list_head",
            16,
            [
                BTFMember(name="next", type_id=0, bit_offset=0),
                BTFMember(name="prev", type_id=0, bit_offset=_PTR * 8),
            ],
        ),
    ]
    types = [BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])]
    # ``path`` must keep id 2 for fs_struct.root to refer to it; a dropped
    # struct is replaced by a nameless placeholder to keep ids stable.
    types.append(BTFType(id=1, kind=BTFKind.VOID, name="", size=0, members=[]))
    for name, size, members in candidates:
        kept = name != drop
        types.append(_struct(len(types), name if kept else "", size, members if kept else []))
    return BTFTypeTable(types)


def _sb_memory(*ring: int) -> dict[int, int]:
    """init_fs -> root mnt -> root sb, and a closed s_list ring over *ring*."""
    memory = _ring(*(node + _S_LIST_OFF for node in ring))
    memory[_INIT_FS + _FS_ROOT_OFF + _PATH_MNT_OFF] = _ROOT_MNT
    memory[_ROOT_MNT + _MNT_SB_OFF] = _ROOT_SB
    return memory


def _in_kernel_image(va: int) -> bool:
    return va >= 0xFFFF_FFFF_8000_0000


def _recover_sb(
    memory: dict[int, int],
    *,
    btf_table: BTFTypeTable | None = None,
) -> tuple[int | None, str]:
    return recover_super_blocks(
        _INIT_FS,
        btf_table=btf_table if btf_table is not None else _sb_btf_table(),
        read_ptr=memory.get,
        va_to_phys=lambda va: va,
        in_image=_in_kernel_image,
    )


class TestSuperBlocks:
    def test_three_slab_superblocks_and_the_sentinel(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, "")

    def test_zero_image_nodes_is_ambiguous(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SLAB_SB_B)
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_AMBIGUOUS_WARNING.format(3, 0))

    def test_two_image_nodes_is_ambiguous(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS, _SLAB_SB_A, _OTHER_STATIC_SB)
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_AMBIGUOUS_WARNING.format(4, 2))

    def test_start_node_is_never_the_answer(self) -> None:
        """Even an image-resident start node is excluded; it is the anchor."""
        memory = _sb_memory(_OTHER_STATIC_SB, _SUPER_BLOCKS)
        memory[_ROOT_MNT + _MNT_SB_OFF] = _OTHER_STATIC_SB
        assert _recover_sb(memory) == (_SUPER_BLOCKS, "")

    def test_open_ring_is_unreachable(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS, _SLAB_SB_A)
        memory[_SLAB_SB_A] = _SLAB_SB_B  # next leads away
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_ring_past_the_cap_is_unreachable(self) -> None:
        slab = [_SLAB_SB_A + index * 0x1000 for index in range(4096)]
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS, *slab)
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_ring_beyond_the_default_cap_is_walked(self) -> None:
        """The superblock cap is its own; 64 would refuse a busy host."""
        slab = [_SLAB_SB_A + index * 0x1000 for index in range(_MAX_RING_NODES * 2)]
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS, *slab)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, "")

    def test_unreadable_root_mount_has_no_anchor(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS)
        del memory[_INIT_FS + _FS_ROOT_OFF + _PATH_MNT_OFF]
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_NO_ANCHOR_WARNING)

    def test_unreadable_mnt_sb_has_no_anchor(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS)
        del memory[_ROOT_MNT + _MNT_SB_OFF]
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_NO_ANCHOR_WARNING)

    def test_missing_btf_member_declines(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SUPER_BLOCKS)
        for drop in ("path", "fs_struct", "vfsmount", "super_block", "list_head"):
            found = _recover_sb(memory, btf_table=_sb_btf_table(drop=drop))
            assert found == (None, SUPER_BLOCKS_NO_BTF_WARNING), drop


class TestRingNodesCap:
    def test_default_cap_is_unchanged(self) -> None:
        nodes = [_SLAB_NET_A + index * 0x1000 for index in range(_MAX_RING_NODES)]
        memory = _ring(*nodes)
        walk = _ring_nodes(nodes[0], _PTR, memory.get, lambda va: va)
        assert walk == tuple(nodes)
        longer = _ring(*nodes, _SLAB_NET_B)
        assert _ring_nodes(nodes[0], _PTR, longer.get, lambda va: va) is None

    def test_explicit_cap_is_honoured(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        walk = _ring_nodes(_SLAB_NET_A, _PTR, memory.get, lambda va: va, max_nodes=2)
        assert walk is None


# --------------------------------------------------------------------------
# super_blocks on a smeared live capture
# --------------------------------------------------------------------------

#: A superblock caught mid-``list_add_tail``: the sentinel's ``prev`` already
#: names it, but its own list_head is still self-linked, as measured at the
#: sentinel of the 6.1.128 AVML capture.
_DETACHED_SB = 0xFFFF_8880_0800_0000


def _smear_sentinel_prev(memory: dict[int, int], target: int) -> None:
    """Point the sentinel's back-pointer at *target*, as a torn write would."""
    memory[_SUPER_BLOCKS + _S_LIST_OFF + _PTR] = target


def _detach(memory: dict[int, int], node: int) -> None:
    memory[node] = node
    memory[node + _PTR] = node


class TestSuperBlocksSmear:
    def test_one_detached_stray_is_accepted_with_a_note(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        _detach(memory, _DETACHED_SB)
        _smear_sentinel_prev(memory, _DETACHED_SB)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, SUPER_BLOCKS_SMEAR_NOTE.format(1, 4))

    def test_one_stray_naming_a_ring_member_is_accepted(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        _smear_sentinel_prev(memory, _ROOT_SB)
        assert _recover_sb(memory) == (_SUPER_BLOCKS, SUPER_BLOCKS_SMEAR_NOTE.format(1, 4))

    def test_mismatches_over_the_bound_are_refused(self) -> None:
        ring = (_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        memory = _sb_memory(*ring)
        _detach(memory, _DETACHED_SB)
        for node in ring:  # each stray alone would be explained; four are not
            memory[node + _S_LIST_OFF + _PTR] = _DETACHED_SB
        refusal = SUPER_BLOCKS_SMEARED_WARNING.format(4, 4, _smear_bound(4))
        assert _recover_sb(memory) == (None, refusal)

    def test_stray_outside_the_ring_and_not_detached_is_refused(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        memory[_DETACHED_SB] = _SLAB_SB_A  # a linked node of some other list
        memory[_DETACHED_SB + _PTR] = _SLAB_SB_B
        _smear_sentinel_prev(memory, _DETACHED_SB)
        refusal = SUPER_BLOCKS_STRAY_PREV_WARNING.format(4, _DETACHED_SB)
        assert _recover_sb(memory) == (None, refusal)

    def test_unreadable_stray_is_refused(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        _smear_sentinel_prev(memory, _DETACHED_SB)
        refusal = SUPER_BLOCKS_STRAY_PREV_WARNING.format(4, _DETACHED_SB)
        assert _recover_sb(memory) == (None, refusal)

    def test_cycle_not_through_start_is_unreachable(self) -> None:
        memory = _sb_memory(_ROOT_SB, _SLAB_SB_A, _SUPER_BLOCKS, _SLAB_SB_B)
        memory[_SLAB_SB_B] = _SLAB_SB_A  # B loops back to A, never to the root
        assert _recover_sb(memory) == (None, SUPER_BLOCKS_UNREACHABLE_WARNING)

    def test_bound_has_a_floor_and_scales(self) -> None:
        assert _smear_bound(4) == 2
        assert _smear_bound(38) == 2
        assert _smear_bound(200) == 10


class TestRingNodesTolerant:
    def test_clean_ring_has_no_strays(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        walk = _ring_nodes_tolerant(_SLAB_NET_A, _PTR, memory.get, lambda va: va, max_nodes=8)
        assert walk == ((_SLAB_NET_A, _SLAB_NET_B, _SENTINEL), ())

    def test_strays_are_collected_not_fatal(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        memory[_SENTINEL + _PTR] = _SLAB_SB_A
        walk = _ring_nodes_tolerant(_SLAB_NET_A, _PTR, memory.get, lambda va: va, max_nodes=8)
        assert walk == ((_SLAB_NET_A, _SLAB_NET_B, _SENTINEL), (_SLAB_SB_A,))

    def test_unreadable_back_pointer_is_fatal(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        del memory[_SENTINEL + _PTR]
        walk = _ring_nodes_tolerant(_SLAB_NET_A, _PTR, memory.get, lambda va: va, max_nodes=8)
        assert walk is None

    def test_cap_is_honoured(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        walk = _ring_nodes_tolerant(_SLAB_NET_A, _PTR, memory.get, lambda va: va, max_nodes=2)
        assert walk is None

    def test_strict_walk_still_refuses_the_same_smear(self) -> None:
        memory = _ring(_SLAB_NET_A, _SLAB_NET_B, _SENTINEL)
        memory[_SENTINEL + _PTR] = _SLAB_SB_A
        assert _ring_nodes(_SLAB_NET_A, _PTR, memory.get, lambda va: va) is None
