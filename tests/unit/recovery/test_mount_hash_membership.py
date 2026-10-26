"""Tests for the mount-hash membership witness (`mount_hash_scan.decide_membership`).

The world (`synthetic_mounts`) has multi-node chains, a namespace root,
unhashed mounts, and two decoy tables -- inode and dentry -- whose own buckets
hold valid hlist chains and whose variables sit in the same neighbourhoods
with valid (shift, mask) pairs. The inode table sits 0x1000 below the mount
table, so the dentry pair's mask (1023) borrowed onto it would span the mount
table.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.mount_hash_scan import (
    MAX_NODES,
    MAX_REVERSE_SLOTS,
    HashedNodes,
    KindVerdict,
    MembershipReads,
    MembershipVerdict,
    TableKind,
    _nearest_base,
    _required,
    _reverse_holds,
    bucket_in_table,
    chain_head,
    decide_membership,
    find_loose_groups,
    kind_chains,
)
from tests.unit.recovery.synthetic_mounts import (
    D_SHIFT,
    HLIST_NEXT,
    HLIST_PPREV,
    M_SHIFT,
    World,
    build_world,
)

_ARCHES = [
    pytest.param(X86_64Arch(), False, id="x86_64"),
    pytest.param(AArch64Arch(), True, id="arm64-tagged"),
]


def _nodes(world: World, *, all_namespaces: bool = True) -> HashedNodes:
    return HashedNodes(
        tuple(world.hashed_mounts),
        tuple(world.hashed_mountpoints),
        HLIST_NEXT,
        HLIST_PPREV,
        "synthetic",
        all_namespaces=all_namespaces,
    )


def _reads(world: World) -> MembershipReads:
    return MembershipReads(
        world.read_ptr, world.read_window, world.arch.mask_pointer, 8, world.arch.endianness.value
    )


def _decide(world: World, nodes: HashedNodes | None = None) -> MembershipVerdict:
    heap = world.space.heap
    groups = find_loose_groups(
        world.window(),
        world.read_window,
        lambda va: heap <= va < heap + 0x1000_0000,
        8,
        world.arch.endianness.value,
    )
    return decide_membership(groups, nodes or _nodes(world), _reads(world))


def _buckets(world: World) -> tuple[int | None, ...]:
    return kind_chains(tuple(world.hashed_mounts), world.read_ptr, _nodes(world)).buckets


class TestChainHead:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_every_node_lands_in_the_mount_table(self, arch: object, tagged: bool) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        table, size = world.space.mount_table, 8 << M_SHIFT
        assert all(b is not None and table <= b < table + size for b in _buckets(world))

    def test_heads_are_what_each_bucket_holds(self) -> None:
        world = build_world()
        chains = kind_chains(tuple(world.hashed_mounts), world.read_ptr, _nodes(world))
        assert chains.heads
        assert all(world.read_ptr(bucket) == first for bucket, first in chains.heads.items())
        assert set(chains.heads) == {b for b in chains.buckets if b is not None}

    def test_multi_node_chain_shares_one_bucket(self) -> None:
        buckets = _buckets(build_world())
        assert len(set(buckets)) < len(buckets)  # (i * 5) % 7 collides

    def test_unwalked_predecessor_stops_on_its_next_field(self) -> None:
        world = build_world()
        nodes = _nodes(world)
        hashed = tuple(world.hashed_mounts)
        full = dict(zip(hashed, _buckets(world), strict=True))
        second = next(n for n in hashed if world.read_ptr(n + HLIST_PPREV) - HLIST_NEXT in hashed)
        partial = chain_head(second, frozenset({second}), world.read_ptr, nodes)
        assert partial == (world.read_ptr(second + HLIST_PPREV), second)
        assert partial[0] != full[second]

    def test_null_pprev_gives_none(self) -> None:
        world = build_world()
        assert chain_head(world.root + 0x10, frozenset(), world.read_ptr, _nodes(world)) is None

    def test_broken_back_link_gives_none(self) -> None:
        world = build_world()
        node = world.hashed_mounts[0]
        members = frozenset(world.hashed_mounts)
        head = chain_head(node, members, world.read_ptr, _nodes(world))
        assert head is not None
        world.put_ptr(head[0], 0, slab=False)
        assert chain_head(node, members, world.read_ptr, _nodes(world)) is None

    def test_cycle_is_bounded(self) -> None:
        world = build_world()
        a, b = world.hashed_mounts[:2]
        world.put_ptr(a + HLIST_PPREV, b + HLIST_NEXT)
        world.put_ptr(b + HLIST_PPREV, a + HLIST_NEXT)
        calls = 0

        def counting(va: int) -> int | None:
            nonlocal calls
            calls += 1
            return world.read_ptr(va)

        assert chain_head(a, frozenset({a, b}), counting, _nodes(world)) is None
        assert calls <= MAX_NODES + 1


class TestCoverage:
    def test_bucket_in_table_bounds_and_alignment(self) -> None:
        assert bucket_in_table(0x1000, 0x1000, 3, 8)
        assert bucket_in_table(0x1018, 0x1000, 3, 8)
        assert not bucket_in_table(0x1020, 0x1000, 3, 8)
        assert not bucket_in_table(0xFF8, 0x1000, 3, 8)
        assert not bucket_in_table(0x1004, 0x1000, 3, 8)
        assert bucket_in_table(0x1004, 0x1000, 3, 4)

    def test_required_is_ninety_percent_with_a_floor(self) -> None:
        assert _required(1) == 3
        assert _required(3) == 3
        assert _required(10) == 9
        assert _required(11) == 10
        assert _required(324) == 292

    def test_nearest_base(self) -> None:
        assert _nearest_base(0x150, [0x100, 0x200]) == 0x100
        assert _nearest_base(0x200, [0x100, 0x200]) == 0x200
        assert _nearest_base(0x50, [0x100]) is None


class TestDecideMembership:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_names_both_tables_past_the_decoys(self, arch: object, tagged: bool) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        verdict = _decide(world)
        assert verdict.named() == {
            TableKind.MOUNT: world.var("mount_hashtable"),
            TableKind.MOUNTPOINT: world.var("mountpoint_hashtable"),
        }
        assert verdict.mount == KindVerdict(world.var("mount_hashtable"), 1, 12, 12)
        assert verdict.cluster is not None
        assert {world.var("mount_hashtable"), world.var("mountpoint_hashtable")} <= set(
            verdict.cluster.tables
        )

    def test_borrowed_oversized_mask_does_not_qualify_the_lower_decoy(self) -> None:
        world = build_world()
        borrowed = [
            b
            for b in _buckets(world)
            if b is not None and bucket_in_table(b, world.space.inode_table, (1 << D_SHIFT) - 1, 8)
        ]
        assert len(borrowed) == len(world.hashed_mounts)  # by bounds alone it would qualify
        verdict = _decide(world)
        assert verdict.mount.qualified == 1
        assert verdict.mount.variable == world.var("mount_hashtable")

    def test_floor_refuses_too_few_mountpoints(self) -> None:
        world = build_world(hashed=4)
        verdict = _decide(world)
        assert verdict.mountpoint.variable is None
        assert verdict.mountpoint.total == 2
        assert verdict.named() == {TableKind.MOUNT: world.var("mount_hashtable")}

    def test_below_ninety_percent_refuses(self) -> None:
        world = build_world()
        nodes = _nodes(world)
        strangers = tuple(world.space.heap + 0xA0_0000 + i * 0x40 for i in range(3))
        for stranger in strangers:
            world.put_ptr(stranger + HLIST_PPREV, stranger + 0x8000)
        verdict = _decide(world, replace(nodes, mounts=nodes.mounts + strangers))
        assert verdict.mount.variable is None
        assert (verdict.mount.best, verdict.mount.total) == (12, 15)

    def test_two_variables_naming_one_table_refuse(self) -> None:
        world = build_world()
        world.put_ptr(world.var("inode_hashtable"), world.space.mount_table, slab=False)
        verdict = _decide(world)
        assert verdict.mount.variable is None
        assert verdict.mount.qualified == 2

    def test_one_variable_for_both_kinds_names_neither(self) -> None:
        verdict = MembershipVerdict(KindVerdict(0x10, 1, 5, 5), KindVerdict(0x10, 1, 5, 5), None)
        assert verdict.named() == {}

    def test_no_groups_names_nothing(self) -> None:
        world = build_world()
        verdict = decide_membership([], _nodes(world), _reads(world))
        assert verdict.named() == {}
        assert verdict.cluster is None
        assert "0 variable(s) qualify" in verdict.describe()


class TestReverseCheck:
    """The real table is withheld from the candidates, so only the reverse check
    stands between the borrowed-mask decoy below it and a wrong answer."""

    def _without_real_mount_table(self) -> World:
        world = build_world()
        world.put_ptr(world.var("mount_hashtable"), 0, slab=False)
        return world

    def test_decoy_with_borrowed_mask_is_refused(self) -> None:
        verdict = _decide(self._without_real_mount_table())
        assert verdict.mount.variable is None
        assert verdict.mount.qualified == 0
        assert verdict.mount.reverse_refused >= 1
        assert "failed the reverse check" in verdict.describe()

    def test_nsproxy_walk_skips_it(self) -> None:
        world = self._without_real_mount_table()
        verdict = _decide(world, _nodes(world, all_namespaces=False))
        # Forward coverage alone accepts the decoy: the documented weakness of
        # the one-namespace fallback, which is why the note says it was skipped.
        assert verdict.mount.variable == world.var("inode_hashtable")
        assert verdict.mount.reverse_refused == 0

    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_real_tables_pass(self, arch: object, tagged: bool) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        heads = kind_chains(tuple(world.hashed_mounts), world.read_ptr, _nodes(world)).heads
        assert _reverse_holds(world.space.mount_table, (1 << M_SHIFT) - 1, heads, _reads(world))

    def test_a_foreign_slot_fails(self) -> None:
        world = build_world()
        heads = kind_chains(tuple(world.hashed_mounts), world.read_ptr, _nodes(world)).heads
        empty = next(
            world.space.mount_table + i * 8
            for i in range(1 << M_SHIFT)
            if world.space.mount_table + i * 8 not in heads
        )
        world.put_ptr(empty, world.space.heap + 0xB0_0000)
        assert not _reverse_holds(world.space.mount_table, (1 << M_SHIFT) - 1, heads, _reads(world))

    def test_oversized_table_is_refused_unread(self) -> None:
        world = build_world()
        reads: list[int] = []

        def read(va: int, length: int) -> bytes | None:
            reads.append(length)
            return world.read_window(va, length)

        bulk = replace(_reads(world), read_bytes=read)
        assert not _reverse_holds(world.space.mount_table, MAX_REVERSE_SLOTS, {}, bulk)
        assert reads == []

    def test_unreadable_table_fails(self) -> None:
        world = build_world()
        bulk = replace(_reads(world), read_bytes=lambda va, length: None)
        assert not _reverse_holds(world.space.mount_table, 15, {}, bulk)
