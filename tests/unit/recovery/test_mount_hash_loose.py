"""Tests for the membership witness's non-adjacent pair generator.

arm64 6.8 links each table variable *between* its shift and its mask
(fedora-40 aarch64: ``mp_hash_shift d6a8, mountpoint_hashtable d6b0,
mp_hash_mask d6b8, m_hash_shift d6c8, mount_hashtable d6d0, m_hash_mask
d6d8``), so `find_clusters` -- adjacent pairs only -- reports nothing.
`find_loose_groups` relaxes adjacency to one neighbourhood and is the
membership witness's one candidate generator, run once over the union of the
init_task window and the window past the kernel text.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.fingerprints import TABLE_SEARCH_SPAN
from pakunoda.recovery.mount_hash import (
    MEMBERSHIP_LABEL,
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    SCAN_NOTE,
    MembershipInputs,
    MountHashMemory,
    recover_mount_hashtables,
    scan_windows,
)
from pakunoda.recovery.mount_hash_scan import (
    NEIGHBOURHOOD,
    HashedNodes,
    LooseGroup,
    MembershipReads,
    MembershipVerdict,
    ShiftMaskPair,
    _loose_pairs,
    decide_membership,
    find_clusters,
    find_loose_groups,
    hash_shift_floor,
)
from pakunoda.recovery.mount_namespace import mount_hash_nodes
from tests.unit.recovery.synthetic_mounts import (
    HLIST_NEXT,
    HLIST_PPREV,
    INTERLEAVED_VAR,
    LIST_PREV,
    M_SHIFT,
    MP_SHIFT,
    REVERSED_VAR,
    S_LIST,
    S_MOUNTS,
    World,
    btf,
    build_world,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_ARCHES = [
    pytest.param(X86_64Arch(), False, id="x86_64"),
    pytest.param(AArch64Arch(), True, id="arm64-tagged"),
]
_LAYOUTS = [
    pytest.param(INTERLEAVED_VAR, id="fedora-order"),
    pytest.param(REVERSED_VAR, id="reversed"),
]


def _is_heap(world: World) -> Callable[[int], bool]:
    heap = world.space.heap
    return lambda va: heap <= va < heap + 0x1000_0000


def _order(world: World) -> str:
    return world.arch.endianness.value


def _groups(world: World) -> list[LooseGroup]:
    return find_loose_groups(world.window(), world.read_window, _is_heap(world), 8, _order(world))


def _nodes(world: World) -> HashedNodes:
    return HashedNodes(
        tuple(world.hashed_mounts),
        tuple(world.hashed_mountpoints),
        HLIST_NEXT,
        HLIST_PPREV,
        "synthetic",
    )


def _reads(world: World) -> MembershipReads:
    return MembershipReads(
        world.read_ptr, world.read_window, world.arch.mask_pointer, 8, _order(world)
    )


def _decide(world: World, groups: list[LooseGroup] | None = None) -> MembershipVerdict:
    return decide_membership(
        _groups(world) if groups is None else groups, _nodes(world), _reads(world)
    )


def _recover(
    world: World,
    *,
    text_window: tuple[int, int] | None = None,
    window: tuple[int, int] | None = None,
    page_size: int | None = None,
    via_nsproxy: bool = False,
) -> tuple[dict[str, int], dict[str, str]]:
    def nodes() -> HashedNodes | None:
        return mount_hash_nodes(
            btf(rbtree=False),
            world.read_ptr,
            super_blocks_head=None if via_nsproxy else world.space.super_blocks,
            nsproxy=world.space.nsproxy if via_nsproxy else None,
        )

    return recover_mount_hashtables(
        btf_table=btf(rbtree=False),
        read_function=lambda name: None,
        decode=lambda code, va: cast("Any", SimpleNamespace(refs=())),
        memory=MountHashMemory(
            read_ptr_at_va=world.read_ptr,
            read_u32_at_va=lambda va: int.from_bytes(world.read_window(va, 4) or b"", "little"),
            is_table_pointer=_is_heap(world),
            read_window_bytes=world.read_window,
            pointer_size=8,
            byte_order=_order(world),
        ),
        scan_window=window or world.window(),
        membership=MembershipInputs(nodes, lambda: text_window, world.arch.mask_pointer, page_size),
    )


def _expected(world: World) -> dict[str, int]:
    return {
        MOUNT_HASHTABLE: world.var("mount_hashtable"),
        MOUNTPOINT_HASHTABLE: world.var("mountpoint_hashtable"),
    }


def _words(values: list[int], order: str = "<") -> bytes:
    return struct.pack(f"{order}{len(values)}I", *values)


class TestLoosePairs:
    def test_non_adjacent_either_order(self) -> None:
        buf = _words([4, 0, 0, 15, 0, 7, 0, 3])
        pairs = set(_loose_pairs(buf, 0x1000, "<"))
        assert ShiftMaskPair(0x1000, 0x100C, 4) in pairs
        assert ShiftMaskPair(0x101C, 0x1014, 3) in pairs

    def test_one_word_never_pairs_with_itself(self) -> None:
        assert list(_loose_pairs(_words([0, 1, 0]), 0, "<")) == []
        assert {p.shift_va for p in _loose_pairs(_words([1, 1]), 0, "<")} == {0, 4}

    def test_pair_must_fit_one_neighbourhood(self) -> None:
        reach = NEIGHBOURHOOD // 4
        inside = _words([4] + [0] * (reach - 2) + [15])
        outside = _words([4] + [0] * (reach - 1) + [15])
        assert list(_loose_pairs(inside, 0, "<"))
        assert not list(_loose_pairs(outside, 0, "<"))

    def test_unaligned_base_reads_aligned_words(self) -> None:
        buf = b"\xff\xff" + _words([4, 0, 15])
        assert list(_loose_pairs(buf, 0x0FFE, "<")) == [ShiftMaskPair(0x1000, 0x1008, 4)]

    def test_big_endian(self) -> None:
        assert list(_loose_pairs(_words([5, 0, 31], ">"), 0, ">")) == [ShiftMaskPair(0, 8, 5)]

    def test_unaligned_mask_hit_is_skipped(self) -> None:
        buf = b"\x00\x00" + struct.pack("<I", 15) + b"\x00\x00" + _words([4])
        assert list(_loose_pairs(buf, 0, "<")) == []

    def test_shift_floor_drops_small_pairs(self) -> None:
        buf = _words([4, 0, 15, 0, 9, 0, 511])
        assert {p.shift for p in _loose_pairs(buf, 0, "<")} == {4, 9}
        assert {p.shift for p in _loose_pairs(buf, 0, "<", min_shift=9)} == {9}


class TestShiftFloor:
    def test_one_page_of_buckets(self) -> None:
        assert hash_shift_floor(4096, 8) == 9
        assert hash_shift_floor(4096, 4) == 10
        assert hash_shift_floor(16384, 8) == 11

    def test_unknown_page_size_has_no_floor(self) -> None:
        assert hash_shift_floor(None, 8) == 1
        assert hash_shift_floor(8, 8) == 1


class TestFindLooseGroups:
    @pytest.mark.parametrize("layout", _LAYOUTS)
    def test_adjacent_scan_sees_nothing(self, layout: dict[str, int]) -> None:
        world = build_world(layout=layout)
        assert (
            find_clusters(world.window(), world.read_window, _is_heap(world), 8, _order(world))
            == []
        )

    @pytest.mark.parametrize("layout", _LAYOUTS)
    def test_every_family_pair_and_its_table(self, layout: dict[str, int]) -> None:
        world = build_world(layout=layout)
        groups = {g.pair: g for g in _groups(world)}
        for prefix, shift, table in (
            ("m", M_SHIFT, "mount_hashtable"),
            ("mp", MP_SHIFT, "mountpoint_hashtable"),
        ):
            pair = ShiftMaskPair(
                world.var(f"{prefix}_hash_shift"), world.var(f"{prefix}_hash_mask"), shift
            )
            assert world.var(table) in groups[pair].variables

    def test_tables_carry_the_stored_pointer(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        stored = {va: table for g in _groups(world) for va, table in g.tables}
        assert stored[world.var("mount_hashtable")] == world.space.mount_table

    def test_floor_is_passed_through(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        groups = find_loose_groups(
            world.window(), world.read_window, _is_heap(world), 8, _order(world), min_shift=M_SHIFT
        )
        assert groups and all(g.pair.shift >= M_SHIFT for g in groups)


class TestScanWindows:
    def test_overlapping_windows_merge(self) -> None:
        assert scan_windows((0x1000, 0x5000), (0x3000, 0x9000)) == [
            ((0x1000, 0x9000), "init_task window + past kernel text")
        ]

    def test_disjoint_windows_stay_apart_in_address_order(self) -> None:
        assert scan_windows((0x9000, 0xA000), (0x1000, 0x2000)) == [
            ((0x1000, 0x2000), "past kernel text"),
            ((0x9000, 0xA000), "init_task window"),
        ]

    def test_each_window_is_cut_at_the_search_span(self) -> None:
        assert scan_windows(None, (0, 3 * TABLE_SEARCH_SPAN)) == [
            ((0, TABLE_SEARCH_SPAN), "past kernel text")
        ]

    def test_no_window(self) -> None:
        assert scan_windows(None, None) == []


class TestDecideLoose:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    @pytest.mark.parametrize("layout", _LAYOUTS)
    def test_names_both_tables_past_the_decoys(
        self,
        arch: object,
        tagged: bool,
        layout: dict[str, int],
    ) -> None:
        world = build_world(arch, tagged=tagged, layout=layout)  # type: ignore[arg-type]
        verdict = _decide(world)
        assert verdict.mount.variable == world.var("mount_hashtable")
        assert verdict.mountpoint.variable == world.var("mountpoint_hashtable")
        assert verdict.cluster is not None

    def test_random_shift_mask_lookalikes_change_nothing(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        heap = world.space.heap
        for offset, value in ((0x90, 1), (0x94, 1), (0x98, 2), (0x9C, 3), (0xA0, 31)):
            world.put_u32(world.var("d_hash_shift") + offset, value)
        world.put_ptr(world.space.vars + 0xA8, heap + 0x0123_4560, slab=False)
        world.put_ptr(world.space.vars + 0xB0, heap + 0x0234_5670, slab=False)
        verdict = _decide(world)
        assert verdict.mount.variable == world.var("mount_hashtable")
        assert verdict.mountpoint.variable == world.var("mountpoint_hashtable")

    def test_two_qualifying_variables_refuse(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        world.put_ptr(world.space.vars + 0x90, world.space.mount_table, slab=False)
        verdict = _decide(world)
        assert verdict.mount.variable is None
        assert verdict.mount.qualified == 2
        assert verdict.mountpoint.variable == world.var("mountpoint_hashtable")

    def test_lone_pair_has_no_cluster(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        groups = [g for g in _groups(world) if g.pair.shift == M_SHIFT]
        verdict = _decide(world, groups)
        assert verdict.mount.variable == world.var("mount_hashtable")
        assert verdict.cluster is None

    def test_no_groups(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        verdict = _decide(world, [])
        assert verdict.named() == {} and verdict.cluster is None


class TestRecover:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    @pytest.mark.parametrize("layout", _LAYOUTS)
    def test_interleaved_window(self, arch: object, tagged: bool, layout: dict[str, int]) -> None:
        world = build_world(arch, tagged=tagged, layout=layout)  # type: ignore[arg-type]
        found, notes = _recover(world)
        assert found == _expected(world)
        assert "candidates init_task window [" in notes[SCAN_NOTE]
        assert "reverse check applied" in notes[SCAN_NOTE]
        assert notes[MOUNT_HASHTABLE] == notes[MOUNTPOINT_HASHTABLE] == MEMBERSHIP_LABEL

    def test_interleaved_past_the_kernel_text(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        empty = (world.space.image + 0x10_0000, world.space.image + 0x10_1000)
        found, notes = _recover(world, window=empty, text_window=world.window())
        assert found == _expected(world)
        assert "past kernel text [" in notes[SCAN_NOTE]
        assert "init_task window [" in notes[SCAN_NOTE]  # disjoint: listed apart

    def test_adjacent_layout_is_found_by_the_same_generator(self) -> None:
        world = build_world()
        found, notes = _recover(world)
        assert found == _expected(world)
        assert "candidates init_task window [" in notes[SCAN_NOTE]

    def test_nsproxy_walk_skips_the_reverse_check(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        found, notes = _recover(world, via_nsproxy=True)
        assert found == _expected(world)
        assert "reverse check skipped" in notes[SCAN_NOTE]

    def test_incomplete_super_blocks_walk_skips_the_reverse_check(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        first_sb = world.read_ptr(world.space.super_blocks)
        assert first_sb is not None
        first_mount = world.read_ptr(first_sb - S_LIST + S_MOUNTS)
        assert first_mount is not None
        world.put_ptr(first_mount + LIST_PREV, 0, slab=False)  # that s_mounts no longer closes
        _, notes = _recover(world)
        assert "(incomplete)" in notes[SCAN_NOTE]
        assert "reverse check skipped" in notes[SCAN_NOTE]
        assert "reverse check applied" not in notes[SCAN_NOTE]

    def test_shift_floor_refuses_tables_below_one_page(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)  # shifts 3..10: only dentry's survives
        found, notes = _recover(world, page_size=4096)
        assert found == {}
        # The one surviving group lends its 1023 mask to the inode table just
        # below the (withheld) mount table; the reverse check refuses it.
        assert "): 1 group(s)" in notes[SCAN_NOTE]
        assert "1 candidate(s) failed the reverse check" in notes[SCAN_NOTE]

    def test_refusal_reports_the_last_attempt(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        world.put_ptr(world.space.vars + 0x90, world.space.mount_table, slab=False)
        found, notes = _recover(world)
        assert MOUNT_HASHTABLE not in found
        assert "): mount: 2 variable(s) qualify" in notes[SCAN_NOTE]

    def test_text_window_measured_once(self) -> None:
        world = build_world(layout=INTERLEAVED_VAR)
        calls: list[int] = []

        def text_window() -> tuple[int, int] | None:
            calls.append(1)
            return None

        def nodes() -> HashedNodes | None:
            return _nodes(world)

        recover_mount_hashtables(
            btf_table=btf(rbtree=False),
            read_function=lambda name: None,
            decode=None,
            memory=MountHashMemory(
                read_ptr_at_va=world.read_ptr,
                read_u32_at_va=lambda va: None,
                is_table_pointer=_is_heap(world),
                read_window_bytes=world.read_window,
                pointer_size=8,
                byte_order="<",
            ),
            scan_window=(0, 0),
            membership=MembershipInputs(nodes, text_window),
        )
        assert calls == [1]
