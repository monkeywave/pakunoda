"""Tests for wiring the membership witness into `recover_mount_hashtables`.

The witness runs only behind its gate -- the xref route had no family function
to decode at all, and the window scan did not find exactly one cluster -- and
its answer flows out through the existing `_conflict` / `_publish` path. The
window is the synthetic world's real variable layout, so `find_clusters`
reports several overlapping clusters, exactly the nokallsyms situation.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.fingerprints import TABLE_SEARCH_SPAN
from pakunoda.recovery.mount_hash import (
    FAMILY_FUNCTIONS,
    MEMBERSHIP_LABEL,
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    SCAN_LABEL,
    SCAN_NOTE,
    MembershipInputs,
    MountHashMemory,
    _Found,
    membership_gated,
    recover_mount_hashtables,
)
from pakunoda.recovery.mount_hash_scan import Cluster, HashedNodes, find_clusters
from pakunoda.recovery.mount_namespace import mount_hash_nodes
from pakunoda.recovery.text_extent import TextExtent
from pakunoda.symbol_synthesis.mount_hash import _mount_membership_inputs
from tests.unit.recovery.synthetic_mounts import World, btf, build_world

if TYPE_CHECKING:
    from collections.abc import Callable

_ARCHES = [
    pytest.param(X86_64Arch(), False, id="x86_64"),
    pytest.param(AArch64Arch(), True, id="arm64-tagged"),
]


def _is_heap(world: World) -> Callable[[int], bool]:
    heap = world.space.heap
    return lambda va: heap <= va < heap + 0x1000_0000


def _nodes_thunk(world: World, calls: list[int] | None = None) -> Callable[[], HashedNodes | None]:
    def thunk() -> HashedNodes | None:
        if calls is not None:
            calls.append(1)
        return mount_hash_nodes(
            btf(rbtree=False),
            world.read_ptr,
            super_blocks_head=world.space.super_blocks,
            nsproxy=None,
        )

    return thunk


def _inputs(
    world: World, *, text_window: tuple[int, int] | None = None, calls: list[int] | None = None
) -> MembershipInputs:
    return MembershipInputs(
        _nodes_thunk(world, calls), lambda: text_window, world.arch.mask_pointer
    )


def _recover(
    world: World,
    *,
    membership: MembershipInputs | None,
    window: tuple[int, int] | None = None,
    functions: Callable[[str], tuple[bytes, int] | None] = lambda name: None,
) -> tuple[dict[str, int], dict[str, str]]:
    return recover_mount_hashtables(
        btf_table=btf(rbtree=False),
        read_function=functions,
        decode=lambda code, va: cast("Any", SimpleNamespace(refs=())),
        memory=MountHashMemory(
            read_ptr_at_va=world.read_ptr,
            read_u32_at_va=lambda va: int.from_bytes(world.read_window(va, 4) or b"", "little"),
            is_table_pointer=_is_heap(world),
            read_window_bytes=world.read_window,
            pointer_size=8,
            byte_order=world.arch.endianness.value,
        ),
        scan_window=window or world.window(),
        membership=membership,
    )


class TestGate:
    _ONE = [cast("Cluster", object())]

    def test_open_when_nothing_decodes_and_clusters_are_not_unique(self) -> None:
        assert membership_gated({}, lambda name: None, self._ONE * 3)
        assert membership_gated({}, lambda name: None, [])
        assert membership_gated({}, lambda name: None, None)
        assert membership_gated({}, None, self._ONE * 2)

    def test_closed_on_a_unique_cluster(self) -> None:
        assert not membership_gated({}, lambda name: None, self._ONE)

    def test_closed_when_xref_answered(self) -> None:
        found = {MOUNT_HASHTABLE: _Found(1, 2, 3, "xref")}
        assert not membership_gated(found, lambda name: None, [])

    @pytest.mark.parametrize("present", FAMILY_FUNCTIONS)
    def test_closed_when_any_family_function_has_text(self, present: str) -> None:
        def reader(name: str) -> tuple[bytes, int] | None:
            return (b"\xc3", 0x1000) if name == present else None

        assert not membership_gated({}, reader, [])


class TestRecover:
    @pytest.mark.parametrize(("arch", "tagged"), _ARCHES)
    def test_membership_names_both_tables(self, arch: object, tagged: bool) -> None:
        world = build_world(arch, tagged=tagged)  # type: ignore[arg-type]
        assert (
            len(
                find_clusters(
                    world.window(),
                    world.read_window,
                    _is_heap(world),
                    8,
                    world.arch.endianness.value,
                )
            )
            > 1
        )
        found, notes = _recover(world, membership=_inputs(world))
        assert found == {
            MOUNT_HASHTABLE: world.var("mount_hashtable"),
            MOUNTPOINT_HASHTABLE: world.var("mountpoint_hashtable"),
        }
        assert "membership (" in notes[SCAN_NOTE]
        assert "best covers 12/12" in notes[SCAN_NOTE]
        assert notes[MOUNT_HASHTABLE] == MEMBERSHIP_LABEL != SCAN_LABEL

    def test_without_membership_the_old_refusal_stands(self) -> None:
        world = build_world()
        found, notes = _recover(world, membership=None)
        assert found == {}
        assert "clusters in the window" in notes[SCAN_NOTE]
        assert "membership" not in notes[SCAN_NOTE]

    def test_gate_closed_reads_no_mount(self) -> None:
        world = build_world()
        calls: list[int] = []

        def text(name: str) -> tuple[bytes, int] | None:
            return (b"\xc3", 0x1000) if name == "__lookup_mnt" else None

        found, notes = _recover(world, membership=_inputs(world, calls=calls), functions=text)
        assert calls == []
        assert found == {}
        assert "membership" not in notes[SCAN_NOTE]

    def test_retries_past_the_kernel_text(self) -> None:
        world = build_world()
        empty = (world.space.image + 0x10_0000, world.space.image + 0x10_1000)
        found, notes = _recover(
            world, membership=_inputs(world, text_window=world.window()), window=empty
        )
        assert found[MOUNT_HASHTABLE] == world.var("mount_hashtable")
        assert "candidates past kernel text [" in notes[SCAN_NOTE]  # lower, so first
        assert "init_task window [" in notes[SCAN_NOTE]

    def test_refusal_carries_the_counts(self) -> None:
        world = build_world(hashed=2)
        found, notes = _recover(world, membership=_inputs(world))
        assert MOUNTPOINT_HASHTABLE not in found
        assert "mountpoint: 0 variable(s) qualify, best covers 1/1" in notes[SCAN_NOTE]

    def test_no_mounts_enumerated(self) -> None:
        world = build_world()
        found, notes = _recover(world, membership=MembershipInputs(lambda: None, lambda: None))
        assert found == {}
        assert notes == _recover(world, membership=None)[1]


class TestDataSymbolsInputs:
    def _reader(self, world: World) -> Any:
        return SimpleNamespace(
            ptr=world.read_ptr, arch=world.arch, translate=lambda va: va - world.space.image
        )

    def test_text_window_absent_without_an_extent(self) -> None:
        world = build_world()
        inputs = _mount_membership_inputs(
            btf(rbtree=False),
            self._reader(world),
            lambda: None,
            super_blocks_head=None,
            nsproxy=None,
        )
        assert inputs.text_window() is None

    def test_text_window_starts_at_the_extent_end(self) -> None:
        world = build_world()
        end = world.space.image + 0x20_0000
        extent = TextExtent(world.space.image, end)
        inputs = _mount_membership_inputs(
            btf(rbtree=False),
            self._reader(world),
            lambda: extent,
            super_blocks_head=None,
            nsproxy=None,
        )
        assert inputs.text_window() == (end, end + TABLE_SEARCH_SPAN)

    def test_arch_supplies_the_mask_and_the_page_size(self) -> None:
        world = build_world(AArch64Arch(), tagged=True)
        inputs = _mount_membership_inputs(
            btf(rbtree=False),
            self._reader(world),
            lambda: None,
            super_blocks_head=None,
            nsproxy=None,
        )
        assert inputs.page_size == world.arch.page_size
        assert inputs.mask_pointer(0xF3FF_0000_1000_0000) == world.arch.mask_pointer(
            0xF3FF_0000_1000_0000
        )

    def test_hashed_nodes_walks_the_super_blocks(self) -> None:
        world = build_world()
        inputs = _mount_membership_inputs(
            btf(rbtree=False),
            self._reader(world),
            lambda: None,
            super_blocks_head=world.space.super_blocks,
            nsproxy=None,
        )
        nodes = inputs.hashed_nodes()
        assert nodes is not None
        assert sorted(nodes.mounts) == sorted(world.hashed_mounts)
        assert nodes.all_namespaces
