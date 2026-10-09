"""`data_symbols`' mount-membership wiring: the page size and the super_blocks head.

The page size follows `_build_verified_walker`'s rule (VMCOREINFO ``PAGESIZE``
when the note carried one, else the architecture's); the ``super_blocks`` head
comes from what the synthesis already published, moved back into the runtime
frame.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.data_symbols import _mount_membership_for, _mount_membership_inputs
from tests.unit.recovery.synthetic_mounts import World, btf, build_world


def _reader(world: World) -> Any:
    return SimpleNamespace(ptr=world.read_ptr, arch=world.arch,
                           translate=lambda va: va - world.space.image)


def test_page_size_defaults_to_the_architecture() -> None:
    world = build_world(AArch64Arch(), tagged=True)
    inputs = _mount_membership_inputs(btf(rbtree=False), _reader(world), lambda: None,
                                      super_blocks_head=None, nsproxy=None)
    assert inputs.page_size == world.arch.page_size


def test_vmcoreinfo_page_size_wins_when_known() -> None:
    world = build_world(AArch64Arch(), tagged=True)
    inputs = _mount_membership_inputs(btf(rbtree=False), _reader(world), lambda: None,
                                      super_blocks_head=None, nsproxy=None, page_size=65536)
    assert inputs.page_size == 65536


def test_membership_for_reshifts_the_published_super_blocks() -> None:
    world = build_world()
    shift = 0x1000_0000
    published = {"super_blocks": world.space.super_blocks - shift}
    inputs = _mount_membership_for(btf(rbtree=False), _reader(world), lambda: None,
                                   published, lambda va: va + shift,
                                   nsproxy=None, page_size=None)
    nodes = inputs.hashed_nodes()
    assert nodes is not None and nodes.all_namespaces
    assert sorted(nodes.mounts) == sorted(world.hashed_mounts)
    assert inputs.page_size == world.arch.page_size


def test_membership_for_without_super_blocks_uses_nsproxy() -> None:
    world = build_world()
    inputs = _mount_membership_for(btf(rbtree=False), _reader(world), lambda: None,
                                   {}, lambda va: va,
                                   nsproxy=world.space.nsproxy, page_size=16384)
    nodes = inputs.hashed_nodes()
    assert nodes is not None and not nodes.all_namespaces
    assert inputs.page_size == 16384
