"""Tests for enumerating mounts (`recovery.mount_namespace`).

Both enumeration routes on both pointer layouts (the <= 6.7 ``list`` and the
>= 6.8 ``mounts`` rbtree), both architectures (arm64 with tagged slab
pointers), and the hashed-node filter (namespace root, unhashed mounts,
shared mountpoints).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable
from pakunoda.recovery.mount_namespace import (
    MAX_MOUNTS,
    enumerate_mounts,
    hashed_nodes,
    list_members,
    mount_hash_nodes,
    mount_walk_layout,
    namespace_mounts,
    super_block_mounts,
)
from tests.unit.recovery.synthetic_mounts import (
    HLIST_NEXT,
    HLIST_PPREV,
    LIST_PREV,
    MNT_HASH,
    MNT_INSTANCE,
    MNT_LIST,
    MNT_NODE,
    NS_HEAD,
    NSPROXY_MNT_NS,
    RB_LEFT,
    RB_RIGHT,
    S_LIST,
    S_MOUNTS,
    World,
    btf,
    build_world,
)

if TYPE_CHECKING:
    from pakunoda.recovery.mount_hash_scan import HashedNodes

_ARCHES = [
    pytest.param(X86_64Arch(), False, id="x86_64"),
    pytest.param(AArch64Arch(), True, id="arm64-tagged"),
]


def _hash_nodes(
    world: World, *, rbtree: bool, super_blocks: bool = True, nsproxy: bool = True
) -> HashedNodes | None:
    return mount_hash_nodes(
        btf(rbtree=rbtree),
        world.read_ptr,
        super_blocks_head=world.space.super_blocks if super_blocks else None,
        nsproxy=world.space.nsproxy if nsproxy else None,
    )


class TestLayout:
    def test_list_layout_from_btf(self) -> None:
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        assert layout.hashes.mnt_hash == MNT_HASH
        assert (layout.hashes.hlist_next, layout.hashes.hlist_pprev) == (HLIST_NEXT, HLIST_PPREV)
        assert layout.list_prev == LIST_PREV
        assert layout.super_blocks is not None
        assert (
            layout.super_blocks.s_list,
            layout.super_blocks.s_mounts,
            layout.super_blocks.mnt_instance,
        ) == (S_LIST, S_MOUNTS, MNT_INSTANCE)
        assert layout.namespace is not None
        assert (
            layout.namespace.mnt_ns,
            layout.namespace.head,
            layout.namespace.node,
            layout.namespace.tree,
        ) == (NSPROXY_MNT_NS, NS_HEAD, MNT_LIST, None)

    def test_rbtree_layout_chosen_by_member_presence(self) -> None:
        layout = mount_walk_layout(btf(rbtree=True))
        assert layout is not None and layout.namespace is not None
        assert layout.namespace.node == MNT_NODE
        assert layout.namespace.tree is not None
        assert (layout.namespace.tree.left, layout.namespace.tree.right) == (RB_LEFT, RB_RIGHT)

    def test_missing_super_block_keeps_the_namespace_route(self) -> None:
        layout = mount_walk_layout(btf(rbtree=False, with_super_blocks=False))
        assert layout is not None
        assert layout.super_blocks is None and layout.namespace is not None

    def test_no_btf_or_no_hash_members(self) -> None:
        assert mount_walk_layout(None) is None
        bare = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
        assert mount_walk_layout(bare) is None


class TestListMembers:
    def test_closed_ring_excludes_head(self) -> None:
        world = build_world()
        sbs = list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16)
        assert sbs is not None and len(sbs) == 2

    def test_smeared_back_link_to_a_member_is_tolerated(self) -> None:
        world = build_world()
        sbs = list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16)
        assert sbs is not None
        world.put_ptr(sbs[1] + LIST_PREV, sbs[1])  # a live capture mid list_add
        assert list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16) == sbs

    def test_stray_back_link_refuses(self) -> None:
        world = build_world()
        sbs = list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16)
        assert sbs is not None
        world.put_ptr(sbs[1] + LIST_PREV, world.space.heap + 0xC0_0000)  # nothing a smear makes
        assert list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16) is None

    def test_next_chain_that_misses_the_head_refuses(self) -> None:
        world = build_world()
        sbs = list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16)
        assert sbs is not None
        world.put_ptr(sbs[1], sbs[0])  # a cycle that never returns to the head
        assert list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16) is None

    def test_bound_refuses_a_long_ring(self) -> None:
        world = build_world()
        assert list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 1) is None

    def test_null_next_refuses(self) -> None:
        world = build_world()
        world.put_ptr(world.space.super_blocks, 0, slab=False)
        assert list_members(world.space.super_blocks, LIST_PREV, world.read_ptr, 16) is None


class TestEnumerate:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_super_blocks_route_finds_every_mount(self, arch: object, tagged: bool) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None and layout.super_blocks is not None
        walked = super_block_mounts(
            world.space.super_blocks, layout, layout.super_blocks, world.read_ptr
        )
        assert walked is not None and sorted(walked.mounts) == sorted(world.mounts)
        assert walked.complete

    def test_unclosed_s_mounts_list_is_skipped(self) -> None:
        world = build_world()
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None and layout.super_blocks is not None
        first_sb = world.read_ptr(world.space.super_blocks)
        assert first_sb is not None
        s_mounts = first_sb - S_LIST + S_MOUNTS
        first_mount = world.read_ptr(s_mounts)
        assert first_mount is not None
        world.put_ptr(first_mount + LIST_PREV, 0, slab=False)  # next(head).prev != head
        walked = super_block_mounts(
            world.space.super_blocks, layout, layout.super_blocks, world.read_ptr
        )
        assert walked is not None
        assert sorted(walked.mounts) == sorted(m for i, m in enumerate(world.mounts) if i % 2 == 1)
        assert not walked.complete

    @pytest.mark.parametrize("rbtree", [False, True], ids=["list", "rbtree"])
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_namespace_route(self, arch: object, tagged: bool, rbtree: bool) -> None:
        world = build_world(arch, rbtree=rbtree, tagged=tagged)  # type: ignore[arg-type]
        layout = mount_walk_layout(btf(rbtree=rbtree))
        assert layout is not None and layout.namespace is not None
        mounts = namespace_mounts(
            world.space.nsproxy, layout.namespace, layout.list_prev, world.read_ptr
        )
        assert mounts is not None and sorted(mounts) == sorted(world.mounts)

    def test_namespace_without_mnt_ns(self) -> None:
        world = build_world()
        world.put_ptr(world.space.nsproxy + NSPROXY_MNT_NS, 0, slab=False)
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None and layout.namespace is not None
        assert (
            namespace_mounts(
                world.space.nsproxy, layout.namespace, layout.list_prev, world.read_ptr
            )
            is None
        )

    def test_super_blocks_preferred_namespace_as_fallback(self) -> None:
        world = build_world(rbtree=True)
        layout = mount_walk_layout(btf(rbtree=True))
        assert layout is not None
        primary = enumerate_mounts(
            layout,
            world.read_ptr,
            super_blocks_head=world.space.super_blocks,
            nsproxy=world.space.nsproxy,
        )
        assert primary is not None and primary[1] == "super_blocks->s_mounts"
        fallback = enumerate_mounts(
            layout, world.read_ptr, super_blocks_head=None, nsproxy=world.space.nsproxy
        )
        assert fallback is not None and fallback[1] == "init_task.nsproxy->mnt_ns mounts rbtree"
        assert sorted(fallback[0]) == sorted(primary[0])

    def test_unreadable_super_blocks_falls_back(self) -> None:
        world = build_world()
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        found = enumerate_mounts(
            layout, world.read_ptr, super_blocks_head=0x1234, nsproxy=world.space.nsproxy
        )
        assert found is not None and found[1] == "init_task.nsproxy->mnt_ns mnt_namespace.list"

    def test_nothing_to_walk(self) -> None:
        world = build_world()
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        assert (
            enumerate_mounts(layout, world.read_ptr, super_blocks_head=None, nsproxy=None) is None
        )

    def test_mount_ceiling_is_a_constant_bound(self) -> None:
        assert MAX_MOUNTS >= 4096


class TestHashedNodes:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_filters_root_unhashed_and_dedupes_mountpoints(
        self,
        arch: object,
        tagged: bool,
    ) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        nodes = hashed_nodes(tuple(world.mounts), layout.hashes, world.read_ptr, "x")
        assert sorted(nodes.mounts) == sorted(world.hashed_mounts)
        assert sorted(nodes.mountpoints) == sorted(world.hashed_mountpoints)
        assert (nodes.next_off, nodes.pprev_off, nodes.source) == (HLIST_NEXT, HLIST_PPREV, "x")
        assert not nodes.all_namespaces

    @pytest.mark.parametrize("rbtree", [False, True], ids=["list", "rbtree"])
    def test_end_to_end(self, rbtree: bool) -> None:
        world = build_world(rbtree=rbtree)
        nodes = _hash_nodes(world, rbtree=rbtree, super_blocks=False)
        assert nodes is not None
        assert sorted(nodes.mounts) == sorted(world.hashed_mounts)
        assert nodes.source.startswith(f"{len(world.mounts)} mounts via ")
        assert not nodes.all_namespaces  # the nsproxy walk sees one namespace

    def test_super_blocks_walk_sees_every_namespace(self) -> None:
        nodes = _hash_nodes(build_world(), rbtree=False, nsproxy=False)
        assert nodes is not None and nodes.all_namespaces

    def test_end_to_end_without_btf_or_anchor(self) -> None:
        world = build_world()
        assert mount_hash_nodes(None, world.read_ptr, super_blocks_head=None, nsproxy=None) is None
        assert _hash_nodes(world, rbtree=False, super_blocks=False, nsproxy=False) is None


def _break_first_s_mounts(world: World) -> None:
    """Make the first superblock's ``s_mounts`` fail to close (next(head).prev != head)."""
    first_sb = world.read_ptr(world.space.super_blocks)
    assert first_sb is not None
    first_mount = world.read_ptr(first_sb - S_LIST + S_MOUNTS)
    assert first_mount is not None
    world.put_ptr(first_mount + LIST_PREV, 0, slab=False)


class TestSuperBlockCompleteness:
    """The reverse check's precondition: only a complete super_blocks walk sees everything."""

    def test_complete_walk_claims_every_namespace(self) -> None:
        world = build_world()
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        found = enumerate_mounts(
            layout, world.read_ptr, super_blocks_head=world.space.super_blocks, nsproxy=None
        )
        assert found is not None
        assert found.all_namespaces and found.source == "super_blocks->s_mounts"

    def test_skipped_s_mounts_list_is_incomplete(self) -> None:
        world = build_world()
        _break_first_s_mounts(world)
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None
        found = enumerate_mounts(
            layout,
            world.read_ptr,
            super_blocks_head=world.space.super_blocks,
            nsproxy=world.space.nsproxy,
        )
        assert found is not None
        assert not found.all_namespaces
        assert found.source == "super_blocks->s_mounts (incomplete)"

    def test_skipped_list_withholds_all_namespaces_end_to_end(self) -> None:
        world = build_world()
        _break_first_s_mounts(world)
        nodes = _hash_nodes(world, rbtree=False, nsproxy=False)
        assert nodes is not None
        assert not nodes.all_namespaces
        assert "(incomplete)" in nodes.source

    def test_mount_ceiling_truncation_is_incomplete(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import pakunoda.recovery.mount_namespace as module

        world = build_world()
        layout = mount_walk_layout(btf(rbtree=False))
        assert layout is not None and layout.super_blocks is not None
        monkeypatch.setattr(module, "MAX_MOUNTS", 1)
        walked = super_block_mounts(
            world.space.super_blocks, layout, layout.super_blocks, world.read_ptr
        )
        assert walked is not None
        assert len(walked.mounts) == 1 and not walked.complete
        nodes = _hash_nodes(world, rbtree=False, nsproxy=False)
        assert nodes is not None and not nodes.all_namespaces
