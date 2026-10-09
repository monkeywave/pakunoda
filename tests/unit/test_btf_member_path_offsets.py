"""Tests for `init_task.btf_member_path_offsets`: ordered, all or nothing."""

from __future__ import annotations

from pakunoda.init_task import btf_member_path_offset, btf_member_path_offsets
from tests.unit.recovery.synthetic_mounts import (
    HLIST_PPREV,
    LIST_PREV,
    MNT_HASH,
    MNT_INSTANCE,
    S_LIST,
    S_MOUNTS,
    btf,
)


def test_offsets_come_back_in_the_requested_order() -> None:
    table = btf(rbtree=False)
    wanted = (("super_block", "s_mounts"), ("mount", "mnt_instance"), ("super_block", "s_list"))
    assert btf_member_path_offsets(table, wanted) == [S_MOUNTS, MNT_INSTANCE, S_LIST]


def test_dotted_paths_are_resolved_like_the_single_form() -> None:
    table = btf(rbtree=False)
    wanted = (("mount", "mnt_hash.pprev"), ("list_head", "prev"))
    assert btf_member_path_offsets(table, wanted) == [MNT_HASH + HLIST_PPREV, LIST_PREV]
    assert btf_member_path_offset(table, "mount", "mnt_hash.pprev") == MNT_HASH + HLIST_PPREV


def test_one_missing_member_refuses_the_whole_layout() -> None:
    table = btf(rbtree=False)  # the list layout: no mount.mnt_node
    wanted = (("mount", "mnt_hash"), ("mount", "mnt_node"))
    assert btf_member_path_offsets(table, wanted) is None


def test_a_missing_struct_refuses_the_whole_layout() -> None:
    table = btf(rbtree=False, with_super_blocks=False)
    wanted = (("mount", "mnt_hash"), ("super_block", "s_list"))
    assert btf_member_path_offsets(table, wanted) is None


def test_nothing_wanted_is_an_empty_layout() -> None:
    assert btf_member_path_offsets(btf(rbtree=False), ()) == []
