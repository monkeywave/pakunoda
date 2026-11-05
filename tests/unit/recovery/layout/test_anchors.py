"""`recover_static_anchors` against the synthetic kernel of `synthetic_anchors`.

Every assertion compares a claim with the offset the builder laid out, so the
tests hold for any pointer size, byte order or address frame the builder
takes. The variants exercise each rule kind, the alias sets, the ordinal
conventions, the ``kthreadd`` hop, refusals on wrong hit counts, PAC-tagged
words, big-endian words, per-CPU addresses and a torn ring.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier, RecoveredLayout
from pakunoda.recovery.layout.anchors import (
    CHILDREN_REFUSAL,
    FILES_REFUSAL,
    HOP_REFUSAL,
    PTRACE_LISTS_REFUSAL,
    TASKS_REFUSAL,
    TASKS_RING_REFUSAL,
    AnchorArch,
    instance_window,
    recover_static_anchors,
    rule_targets,
)
from pakunoda.recovery.layout.rules import ANCHOR_RULES, INSTANCE_STRUCTS, AnchorRule
from pakunoda.recovery.layout.sizes import KallsymsIndex
from tests.unit.recovery.layout.synthetic_anchors import (
    AARCH64_FRAME,
    X86_32_FRAME,
    X86_64_FRAME,
    Frame,
    World,
    build_world,
)
from tests.unit.recovery.synthetic_swept import FakeReads

if TYPE_CHECKING:
    from collections.abc import Mapping

_X86 = X86_64Arch()
_VERSION = "5.10.0-39-cloud-amd64"

Claims = dict[tuple[str, str], LayoutClaim]


def _solve(
    world: World,
    arch: AnchorArch = _X86,
    version: str | None = _VERSION,
    symbols: Mapping[str, int] | None = None,
    instances: Mapping[str, int] | None = None,
) -> tuple[Claims, tuple[str, ...]]:
    claims, refusals = recover_static_anchors(
        reads=world.reads,
        arch=arch,
        symbols=world.symbols if symbols is None else symbols,
        kernel_version=version,
        instances=instances,
    )
    RecoveredLayout(claims)  # no conflicting duplicates
    members = {(c.struct, c.member): c for c in claims if c.member is not None}
    return members, refusals


def _assert_all_expected(
    world: World, claims: Claims, *, skip: frozenset[str] = frozenset()
) -> None:
    """Every member the builder laid out is claimed at that offset; nothing is claimed elsewhere."""
    for struct, members in world.expected.items():
        for member, offset in members.items():
            if member in skip or member in (
                "flags",
                "se_group_node",
                "pid",
                "mm",
                "active_mm",
                "wait_list",
                "resize_wait",
                "thread_group",
                "owner",  # its rule stops at v3.16; the v3.15/v3.16 tests below cover it
            ):
                continue
            claim = claims.get((struct, member))
            assert claim is not None, f"{struct}.{member} not pinned"
            assert claim.offset == offset, f"{struct}.{member}: {claim.offset} != {offset}"
    for (struct, member), claim in claims.items():
        expected = world.expected.get(struct, {}).get(member)
        if struct == "fdtable":
            expected = world.pointer_size
        assert expected == claim.offset, f"false pin {struct}.{member} at {claim.offset}"


# -- the full world ------------------------------------------------------------------


def test_every_laid_out_member_is_pinned_and_nothing_else() -> None:
    world = build_world()
    claims, refusals = _solve(world)
    _assert_all_expected(world, claims)
    assert refusals == ()


def test_tiers_follow_the_rule_kinds() -> None:
    claims, _ = _solve(build_world())
    exact = {
        "comm",
        "fs",
        "files",
        "nsproxy",
        "signal",
        "sighand",
        "stack",
        "sched_class",
        "sched_task_group",
        "cgroups",
        "thread_pid",
        "children",
        "sibling",
        "tasks",
        "group_leader",
    }
    for member in exact:
        assert claims[("task_struct", member)].tier is LayoutTier.EXACT, member
    for member in ("real_cred", "cred", "real_parent", "parent", "ptraced", "ptrace_entry"):
        assert claims[("task_struct", member)].tier is LayoutTier.ORDINAL, member
    assert all(c.source == "anchor" for c in claims.values())


def test_every_claim_carries_replayable_evidence() -> None:
    claims, _ = _solve(build_world())
    assert claims[("task_struct", "fs")].evidence == ("init_task+0x140 == &init_fs",)
    assert claims[("task_struct", "comm")].evidence == ('init_task+0x130 == "swapper/0"',)
    assert claims[("task_struct", "comm")].width == 16
    real_parent = claims[("task_struct", "real_parent")].evidence
    assert real_parent == (
        "init_task+0x68 == &init_task, children-0x10; *kthreadd_task+0x68 == &init_task; "
        "pid1+0x68 == &init_task",
        "init_task+0x70 == &init_task, children-0x8; *kthreadd_task+0x70 == &init_task; "
        "pid1+0x70 == &init_task",
    )
    children = claims[("task_struct", "children")]
    assert children.evidence == ("init_task+0x80 == *kthreadd_task+0x88",)
    assert claims[("mm_struct", "pgd")].width == 8
    assert claims[("task_struct", "tasks")].width == 16


def test_size_bounds_from_kallsyms_adjacency() -> None:
    world = build_world()
    claims, _ = recover_static_anchors(
        reads=world.reads, arch=_X86, symbols=world.symbols, kernel_version=_VERSION
    )
    bounds = {c.struct: c for c in claims if c.is_bound}
    assert set(bounds) == {"task_struct", "mm_struct", "nsproxy", "cred", "pid", "files_struct"}
    assert bounds["task_struct"].width == 64 * 8
    assert "next kallsyms symbol" in bounds["task_struct"].evidence[0]
    assert RecoveredLayout(claims).struct_size("task_struct") is None


# -- alias sets and ordinal conventions ------------------------------------------------


def test_alias_sets_match_by_address_and_name_every_alias() -> None:
    claims, _ = _solve(build_world())
    assert claims[("task_struct", "stack")].evidence[0].endswith("== &init_stack/init_thread_union")
    assert claims[("mm_struct", "pgd")].evidence[0].endswith("== &init_top_pgt/swapper_pg_dir")
    assert claims[("mm_struct", "start_code")].evidence[0].endswith("== &_stext/_text/startup_64")
    assert claims[("mm_struct", "brk")].evidence[0].endswith("== &__brk_base/__bss_stop")


def test_ordinal_pairs_follow_declaration_order() -> None:
    claims, _ = _solve(build_world())
    assert claims[("task_struct", "real_cred")].offset < claims[("task_struct", "cred")].offset
    assert claims[("task_struct", "real_parent")].offset < claims[("task_struct", "parent")].offset
    time_ns = claims[("nsproxy", "time_ns")]
    assert time_ns.offset < claims[("nsproxy", "time_ns_for_children")].offset
    assert claims[("mm_struct", "mmlist")].offset == 19 * 8
    assert ("mm_struct", None) not in claims


def test_pre_4_19_pids_array_is_ordinal_from_its_first_hit() -> None:
    world = build_world(pids_array=True)
    claims, refusals = _solve(world, version="3.10.0-1062.el7.x86_64")
    pids = claims[("task_struct", "pids")]
    assert pids.offset == world.expected["task_struct"]["pids"]
    assert pids.tier is LayoutTier.ORDINAL and pids.width is None
    assert ("task_struct", "thread_pid") not in claims
    assert ("nsproxy", "pid_ns") in claims and ("nsproxy", "pid_ns_for_children") not in claims
    assert ("nsproxy", "cgroup_ns") not in claims
    assert refusals == ()


@pytest.mark.parametrize(
    ("world_kwargs", "arch"),
    [
        ({}, _X86),
        ({"byteorder": "big"}, _X86),
        ({"pointer_size": 4, "frame": X86_32_FRAME}, X86_32Arch()),
        ({"frame": AARCH64_FRAME}, AArch64Arch()),
    ],
    ids=["x86_64", "big-endian", "x86_32", "aarch64"],
)
def test_mm_owner_is_pinned_only_before_3_16(
    world_kwargs: dict[str, Any], arch: AnchorArch
) -> None:
    """``start_kernel`` set ``init_mm.owner = &init_task`` up to v3.15 and stopped in v3.16."""
    world = build_world(**world_kwargs)
    claims, _ = _solve(world, arch=arch, version="3.15.0")
    owner = claims[("mm_struct", "owner")]
    assert owner.offset == world.expected["mm_struct"]["owner"]
    assert owner.tier is LayoutTier.EXACT and owner.width == world.pointer_size
    assert owner.evidence == (f"init_mm+{owner.offset:#x} == &init_task",)
    claims, refusals = _solve(world, arch=arch, version="3.16.0")
    assert ("mm_struct", "owner") not in claims
    assert not any(r.startswith("mm_struct.owner") for r in refusals)


def test_mm_owner_is_withheld_without_a_kernel_version() -> None:
    claims, refusals = _solve(build_world(), version=None)
    assert ("mm_struct", "owner") not in claims
    assert "mm_struct.owner: kernel version unknown" in refusals


def test_pid_numbers_is_one_word_before_its_namespace_pointer() -> None:
    world = build_world()
    claims, _ = _solve(world)
    assert claims[("pid", "numbers")].offset == world.expected["pid"]["numbers"]
    assert claims[("pid", "numbers")].tier is LayoutTier.EXACT


# -- refusals ----------------------------------------------------------------------------


def test_wrong_hit_count_refuses_the_whole_set_naming_candidates() -> None:
    world = build_world()
    stray = world.init_task + 0x1F0
    world.reads.put(stray, world.symbols["init_cred"])
    claims, refusals = _solve(world)
    assert ("task_struct", "cred") not in claims and ("task_struct", "real_cred") not in claims
    assert any(
        r.startswith("task_struct.{real_cred,cred}: expected 2 symbol hit(s)") and "+0x1f0" in r
        for r in refusals
    )


def test_missing_target_refuses_rather_than_pins() -> None:
    """A target kallsyms does not name is refused as unnamed, not as a count mismatch."""
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "idle_sched_class"}
    claims, refusals = _solve(world, symbols=symbols)
    assert ("task_struct", "sched_class") not in claims
    assert "task_struct.sched_class: target(s) idle_sched_class not in kallsyms" in refusals
    assert not any(r.startswith("task_struct.sched_class: expected") for r in refusals)


def test_an_alias_set_is_unnamed_only_when_kallsyms_carries_no_alias() -> None:
    world = build_world()
    one_alias = {k: v for k, v in world.symbols.items() if k != "init_stack"}
    claims, refusals = _solve(world, symbols=one_alias)
    assert claims[("task_struct", "stack")].offset == world.expected["task_struct"]["stack"]
    none = {k: v for k, v in one_alias.items() if k != "init_thread_union"}
    claims, refusals = _solve(world, symbols=none)
    assert ("task_struct", "stack") not in claims
    assert "task_struct.stack: target(s) init_stack/init_thread_union not in kallsyms" in refusals


def test_a_named_target_the_window_lacks_keeps_the_count_refusal() -> None:
    world = build_world()
    world.reads.put(world.init_task + world.expected["task_struct"]["sched_class"], 0)
    claims, refusals = _solve(world)
    assert ("task_struct", "sched_class") not in claims
    expected = "task_struct.sched_class: expected 1 symbol hit(s) in init_task, found 0 (none)"
    assert expected in refusals


# -- init_task.comm: "swapper/0" or the bare pre-per-CPU "swapper" --------------------


def _write_comm(world: World, text: bytes, offset: int | None = None) -> int:
    offset = world.expected["task_struct"]["comm"] if offset is None else offset
    world.reads.put_bytes(world.init_task + offset, text.ljust(16, b"\x00"))
    return offset


def test_bare_swapper_comm_pins_comm_on_a_pre_per_cpu_kernel() -> None:
    world = build_world()
    offset = _write_comm(world, b"swapper\x00")
    claims, refusals = _solve(world, version="2.6.26-2-686")
    comm = claims[("task_struct", "comm")]
    assert comm.offset == offset and comm.tier is LayoutTier.EXACT and comm.width == 16
    assert comm.evidence == (f'init_task+{offset:#x} == "swapper"',)
    assert not any(r.startswith("task_struct.comm") for r in refusals)


def test_swapper_slash_0_comm_yields_exactly_one_hit() -> None:
    """The bare needle must not match the prefix of ``"swapper/0"``."""
    world = build_world()
    offset = _write_comm(world, b"swapper/0\x00")
    claims, refusals = _solve(world)
    assert claims[("task_struct", "comm")].evidence == (f'init_task+{offset:#x} == "swapper/0"',)
    assert not any(r.startswith("task_struct.comm") for r in refusals)


def test_both_comm_spellings_in_one_window_refuse_with_two_hits() -> None:
    world = build_world()
    first = world.expected["task_struct"]["comm"]
    stray = _write_comm(world, b"swapper\x00", offset=0x1F0)
    claims, refusals = _solve(world)
    assert ("task_struct", "comm") not in claims
    expected = (
        f"task_struct.comm: expected 1 string hit(s) in init_task, found 2 "
        f"(+{first:#x}, +{stray:#x})"
    )
    assert expected in refusals


def test_unknown_kernel_version_withholds_bounded_rules_only() -> None:
    world = build_world()
    claims, refusals = _solve(world, version=None)
    assert ("task_struct", "fs") in claims
    assert ("task_struct", "thread_pid") not in claims
    assert "task_struct.thread_pid: kernel version unknown" in refusals
    assert "task_struct.pids: kernel version unknown" in refusals


def test_missing_instance_is_a_named_refusal() -> None:
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "init_cred"}
    claims, refusals = _solve(world, symbols=symbols)
    assert "init_cred: not in kallsyms" in refusals
    assert not any(struct == "cred" for struct, _ in claims)


def test_instances_override_places_an_instance_kallsyms_lacks() -> None:
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "init_task"}
    claims, _ = _solve(world, symbols=symbols, instances={"init_task": world.init_task})
    assert claims[("task_struct", "fs")].offset == world.expected["task_struct"]["fs"]


# -- the kthreadd hop ----------------------------------------------------------------


def test_hop_fixes_children_sibling_tasks_and_the_parent_triple() -> None:
    world = build_world()
    claims, _ = _solve(world)
    expected = world.expected["task_struct"]
    for member in ("children", "sibling", "tasks", "group_leader"):
        assert claims[("task_struct", member)].offset == expected[member]
        assert claims[("task_struct", member)].tier is LayoutTier.EXACT
    assert claims[("task_struct", "tasks")].witnesses == 3
    assert "next->prev" in claims[("task_struct", "tasks")].evidence[0]
    leader = claims[("task_struct", "group_leader")]
    assert "*kthreadd_task+0x98 == *kthreadd_task" in leader.evidence[0]


def test_torn_tasks_ring_is_accepted_with_one_witness() -> None:
    world = build_world(torn_tasks=True)
    claims, refusals = _solve(world)
    tasks = claims[("task_struct", "tasks")]
    assert tasks.offset == world.expected["task_struct"]["tasks"]
    assert tasks.witnesses == 1
    assert tasks.evidence == ("init_task+0x40 list_head: prev->next == &init_task+0x40",)
    assert refusals == ()


def test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal() -> None:
    world = build_world()
    world.reads.put(world.symbols["kthreadd_task"], 0)
    claims, refusals = _solve(world)
    for member in ("children", "sibling", "tasks", "ptraced", "ptrace_entry"):
        assert ("task_struct", member) not in claims, member
    hop = "task_struct.{children,sibling,tasks,ptraced,ptrace_entry}"
    assert any(r.startswith(hop) for r in refusals)
    for member in ("real_parent", "parent", "group_leader"):
        claim = claims[("task_struct", member)]
        assert claim.tier is LayoutTier.ORDINAL
        assert claim.offset == world.expected["task_struct"][member]


def test_ptrace_pair_refuses_when_group_leader_does_not_follow_sibling() -> None:
    world = build_world()
    world.reads.put(world.init_task + world.expected["task_struct"]["group_leader"], 0)
    claims, refusals = _solve(world)
    assert ("task_struct", "children") in claims and ("task_struct", "sibling") in claims
    assert ("task_struct", "ptraced") not in claims
    assert any(r.startswith("task_struct.{ptraced,ptrace_entry}") for r in refusals)


_DECOY = 0x1F0  # a second live list_head in init_task, past every laid-out member


def _plant_live_list(world: World, *, kthreadd_on_it: bool = False) -> None:
    """An off-image node linked both ways at ``init_task+_DECOY``; optionally on kthreadd's ring."""
    other = X86_64_FRAME.slab + 0xA_0000
    world.reads.map(other, 16)
    slot = world.init_task + _DECOY
    world.reads.put_words(slot, other, other)
    world.reads.put_words(other, slot, slot)
    if kthreadd_on_it:
        kthreadd, _ = _children(world)
        world.reads.put(kthreadd + _DECOY + 8, other)


def _ring_probe(world: World) -> tuple[object, object, int, int]:
    from pakunoda.recovery.layout import anchors

    context = anchors._Context(
        world.reads, _X86, KallsymsIndex.build(world.symbols, _X86), world.symbols
    )
    window = anchors._scan_window(context, "init_task", "task_struct", world.init_task)
    kthreadd, _ = _children(world)
    return context, window, kthreadd, world.expected["task_struct"]["tasks"]


def test_kthreadd_on_ring_is_true_when_its_prev_equals_init_tasks_next() -> None:
    from pakunoda.recovery.layout import anchors

    world = build_world()
    context, window, kthreadd, tasks = _ring_probe(world)
    assert anchors._kthreadd_on_ring(context, window, kthreadd, tasks) is True  # type: ignore[arg-type]


def test_kthreadd_on_ring_is_false_when_the_back_link_differs() -> None:
    from pakunoda.recovery.layout import anchors

    world = build_world(torn_tasks=True)
    context, window, kthreadd, tasks = _ring_probe(world)
    assert anchors._kthreadd_on_ring(context, window, kthreadd, tasks) is False  # type: ignore[arg-type]


def test_a_second_live_list_off_kthreadds_ring_is_rejected() -> None:
    world = build_world()
    _plant_live_list(world)
    claims, refusals = _solve(world)
    tasks = claims[("task_struct", "tasks")]
    assert tasks.offset == world.expected["task_struct"]["tasks"]
    assert tasks.tier is LayoutTier.EXACT
    assert tasks.witnesses == 3
    assert tasks.evidence[0].endswith(
        "; kthreadd on the ring, 1 other live list(s) rejected (+0x1f0)"
    )
    assert not any(r.startswith("task_struct.tasks") for r in refusals)


def test_two_live_lists_with_kthreadd_on_neither_refuse_tasks() -> None:
    world = build_world(torn_tasks=True)  # the real ring lacks kthreadd's back-link
    _plant_live_list(world)
    claims, refusals = _solve(world)
    assert ("task_struct", "tasks") not in claims
    expected = TASKS_RING_REFUSAL.format(
        instance="init_task", found=0, where="none", live=2, candidates="+0x40, +0x1f0"
    )
    assert expected in refusals


def test_two_live_lists_both_on_kthreadds_ring_refuse_tasks() -> None:
    world = build_world()
    _plant_live_list(world, kthreadd_on_it=True)
    claims, refusals = _solve(world)
    assert ("task_struct", "tasks") not in claims
    expected = TASKS_RING_REFUSAL.format(
        instance="init_task", found=2, where="+0x40, +0x1f0", live=2, candidates="+0x40, +0x1f0"
    )
    assert expected in refusals
    assert expected.startswith("task_struct.tasks: expected 1 live list_head")


def test_two_live_lists_without_kthreadd_refuse_the_hop_before_tasks() -> None:
    world = build_world()
    _plant_live_list(world)
    symbols = {k: v for k, v in world.symbols.items() if k != "kthreadd_task"}
    claims, refusals = _solve(world, symbols=symbols)
    assert ("task_struct", "tasks") not in claims
    assert HOP_REFUSAL in refusals
    assert not any(r.startswith("task_struct.tasks:") for r in refusals)


# -- a fourth self-pointer in init_task ------------------------------------------------


def _children(world: World) -> tuple[int, int]:
    """``*kthreadd_task`` and the task ``init_task.tasks.next`` names (PID 1)."""
    kthreadd = world.reads.word(world.symbols["kthreadd_task"])
    tasks = world.expected["task_struct"]["tasks"]
    link = world.reads.word(world.init_task + tasks)
    assert kthreadd is not None and link is not None
    return kthreadd, link - tasks


@pytest.mark.parametrize("in_children", ["self", "init_task", "null"])
def test_a_self_pointer_away_from_children_and_sibling_is_excluded(in_children: str) -> None:
    """arm64 keeps a saved ``current`` in ``thread.cpu_context``: a fourth self-pointer in
    init_task that reads *self* in kthreadd and PID 1 exactly as group_leader does."""
    world = build_world()
    stray = 0x1F0
    world.reads.put(world.init_task + stray, world.init_task)
    for child in _children(world):
        value = {"self": child, "init_task": world.init_task, "null": 0}[in_children]
        world.reads.put(child + stray, value)
    claims, refusals = _solve(world)
    assert refusals == ()
    expected = world.expected["task_struct"]
    for member in ("real_parent", "parent", "group_leader"):
        assert claims[("task_struct", member)].offset == expected[member], member
    leader = claims[("task_struct", "group_leader")]
    assert leader.tier is LayoutTier.EXACT and leader.witnesses == 3
    assert "pid1+0x98 == pid1" in leader.evidence[0]
    assert leader.evidence[1] == "self-pointers not adjacent to children/sibling, excluded: +0x1f0"
    assert claims[("task_struct", "real_parent")].tier is LayoutTier.ORDINAL


def test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback() -> None:
    world = build_world()
    kthreadd, _ = _children(world)
    world.reads.put(kthreadd + world.expected["task_struct"]["parent"], kthreadd)
    claims, refusals = _solve(world)
    for member in ("real_parent", "parent", "group_leader"):
        assert ("task_struct", member) not in claims, member
    triple = [r for r in refusals if r.startswith("task_struct.{real_parent,parent,group_leader}:")]
    assert len(triple) == 1, refusals
    assert "*kthreadd_task+0x70 != &init_task" in triple[0]
    assert "self-pointers in init_task at +0x68, +0x70, +0x98" in triple[0]


def test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple() -> None:
    world = build_world()
    world.reads.put(world.init_task + 0x1F0, world.init_task)
    world.reads.put(world.symbols["kthreadd_task"], 0)
    claims, refusals = _solve(world)
    assert not any(m in ("real_parent", "parent", "group_leader") for _, m in claims)
    assert any(
        r.startswith("task_struct.{real_parent,parent,group_leader}: expected 3 self hit(s)")
        and "+0x1f0" in r
        for r in refusals
    )


# -- init_files interiors ------------------------------------------------------------


def test_init_files_interior_chain() -> None:
    world = build_world()
    claims, _ = _solve(world)
    files = world.expected["files_struct"]
    assert claims[("files_struct", "fdt")].offset == files["fdt"]
    assert claims[("files_struct", "fdt")].tier is LayoutTier.EXACT
    assert claims[("files_struct", "fdtab")].offset == files["fdtab"]
    assert claims[("fdtable", "fd")].offset == 8
    assert claims[("fdtable", "fd")].tier is LayoutTier.ORDINAL
    assert claims[("files_struct", "fd_array")].offset == files["fd_array"]


# -- architecture variations ---------------------------------------------------------


def _pac(value: int) -> int:
    """A top-byte tag, as PAC/MTE leave on every stored kernel pointer."""
    return (value & 0x00FF_FFFF_FFFF_FFFF) | (0x3F << 56)


def test_pac_tagged_words_on_aarch64_are_masked_before_matching() -> None:
    world = build_world(frame=AARCH64_FRAME, tag=_pac)
    claims, refusals = _solve(world, arch=AArch64Arch())
    _assert_all_expected(world, claims)
    assert refusals == ()
    assert claims[("task_struct", "tasks")].witnesses == 3


def test_big_endian_words_resolve_identically() -> None:
    world = build_world(byteorder="big")
    claims, refusals = _solve(world)
    _assert_all_expected(world, claims)
    assert refusals == ()


def test_32_bit_pointers_scale_every_rule() -> None:
    world = build_world(pointer_size=4, frame=X86_32_FRAME, pids_array=True)
    claims, refusals = _solve(world, arch=X86_32Arch(), version="4.18.0-1-686")
    _assert_all_expected(world, claims, skip=frozenset({"time_ns", "time_ns_for_children"}))
    assert claims[("task_struct", "pids")].offset == world.expected["task_struct"]["pids"]
    assert claims[("task_struct", "tasks")].width == 8
    assert claims[("fdtable", "fd")].offset == 4
    assert refusals == ()


def test_tiny_per_cpu_addresses_never_match() -> None:
    world = build_world()
    world.symbols["flags_decoy"] = 0x4000  # a per-CPU symbol at the value of init_task.flags
    claims, refusals = _solve(world)
    evidence = [e for c in claims.values() for e in c.evidence]
    assert not any("flags_decoy" in e or "cpu_number" in e for e in evidence)
    assert refusals == ()


def test_live_mmlist_is_pinned_with_both_back_links() -> None:
    world = build_world(live_mmlist=True)
    claims, _ = _solve(world)
    mmlist = claims[("mm_struct", "mmlist")]
    assert mmlist.offset == world.expected["mm_struct"]["mmlist"]
    assert mmlist.witnesses == 2 and "prev->next" in mmlist.evidence[0]


@pytest.mark.parametrize("member", ["fs", "files", "nsproxy", "signal", "sighand"])
def test_symbol_rules_are_exact_pointer_width(member: str) -> None:
    claims, _ = _solve(build_world())
    claim = claims[("task_struct", member)]
    assert claim.tier is LayoutTier.EXACT and claim.width == 8 and claim.witnesses == 1


# -- alias sets resolved from the architecture ----------------------------------------

#: What the rule table spelled for the three ``init_mm`` members before the
#: port-specific names moved into the architecture; the resolved sets must not move.
_LEGACY_MM_ALIASES = {
    "pgd": ("swapper_pg_dir", "init_top_pgt", "init_level4_pgt"),
    "start_code": ("_text", "_stext", "startup_64"),
    "brk": ("_end", "__brk_base"),
}


def _rule(member: str, instance: str = "init_task") -> AnchorRule:
    found = [r for r in ANCHOR_RULES if r.member == member and r.instance == instance]
    assert len(found) == 1, (member, found)
    return found[0]


def test_x86_64_resolves_the_alias_sets_the_table_used_to_spell() -> None:
    for member, legacy in _LEGACY_MM_ALIASES.items():
        assert rule_targets(_rule(member, "init_mm"), _X86) == frozenset(legacy), member


def test_aarch64_resolves_only_the_generic_names() -> None:
    arm = AArch64Arch()
    assert rule_targets(_rule("pgd", "init_mm"), arm) == {"swapper_pg_dir"}
    assert rule_targets(_rule("start_code", "init_mm"), arm) == {"_text", "_stext"}
    assert rule_targets(_rule("brk", "init_mm"), arm) == {"_end"}


@pytest.mark.parametrize(("arch", "frame"), [(_X86, X86_64_FRAME), (AArch64Arch(), AARCH64_FRAME)])
def test_resolved_addresses_equal_the_legacy_literals_on_both_ports(
    arch: AnchorArch, frame: Frame
) -> None:
    index = KallsymsIndex.build(build_world(frame=frame).symbols, arch)
    for member, legacy in _LEGACY_MM_ALIASES.items():
        resolved = index.addresses_of(rule_targets(_rule(member, "init_mm"), arch))
        assert resolved == index.addresses_of(legacy) != frozenset(), member


def test_a_symbol_rule_without_an_alias_keeps_its_own_targets() -> None:
    assert rule_targets(_rule("fs"), _X86) == {"init_fs"}
    assert rule_targets(_rule("stack"), AArch64Arch()) == {"init_stack", "init_thread_union"}


def test_a_boundary_rule_without_a_role_resolves_nothing() -> None:
    rule = AnchorRule("mm_struct", "brk", "init_mm", "boundary")
    assert rule_targets(rule, _X86) == frozenset()


# -- the window is read once, as a readable prefix -----------------------------------


@dataclass
class _CountingReads(FakeReads):
    """`FakeReads` counting the `raw` calls wider than a word (`word` reads go through `raw`)."""

    window_reads: int = 0

    def raw(self, va: int, length: int, /) -> bytes | None:
        self.window_reads += int(length > self.word_bytes)
        return super().raw(va, length)


def test_each_instance_window_is_read_raw_once() -> None:
    world = build_world()
    counting = _CountingReads(segments=world.reads.segments, loose=world.reads.loose)
    world.reads = counting
    claims, refusals = _solve(world)
    assert refusals == () and ("task_struct", "comm") in claims
    assert counting.window_reads == len(INSTANCE_STRUCTS)


def test_a_word_past_an_unreadable_gap_is_outside_the_window() -> None:
    """``init_cred`` maps 21 of its 64 words; a readable word beyond the gap is never reached."""
    world = build_world()
    world.reads.put(world.symbols["init_cred"] + 30 * 8, world.symbols["root_user"])
    claims, refusals = _solve(world)
    assert claims[("cred", "user")].offset == world.expected["cred"]["user"]
    assert refusals == ()


def test_an_unreadable_instance_refuses_every_rule_quietly() -> None:
    world = build_world()
    claims, refusals = _solve(world, instances={"init_cred": X86_64_FRAME.image + 0x150_0000})
    assert not any(struct == "cred" for struct, _ in claims)
    assert "cred.user: expected 1 symbol hit(s) in init_cred, found 0 (none)" in refusals


# -- the remaining refusal branches ----------------------------------------------------


def test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling() -> None:
    world = build_world()
    kthreadd, _ = _children(world)
    world.reads.put(world.init_task + 0x1F0, kthreadd + world.expected["task_struct"]["sibling"])
    claims, refusals = _solve(world)
    for member in ("children", "sibling", "ptraced", "ptrace_entry"):
        assert ("task_struct", member) not in claims, member
    assert CHILDREN_REFUSAL.format(found=2, where="+0x78, +0x1e8") in refusals
    # children unpinned leaves its live list (+0x78) a tasks candidate; kthreadd's ring rejects it
    tasks = claims[("task_struct", "tasks")]
    assert tasks.offset == world.expected["task_struct"]["tasks"]
    assert tasks.evidence[0].endswith("1 other live list(s) rejected (+0x78)")
    # without the hop the counted self rule still places the triple, as ORDINAL
    for member in ("real_parent", "parent", "group_leader"):
        claim = claims[("task_struct", member)]
        assert claim.tier is LayoutTier.ORDINAL
        assert claim.offset == world.expected["task_struct"][member]


def test_ptrace_pair_refuses_when_the_lists_after_group_leader_are_not_self_lists() -> None:
    world = build_world()
    ptraced, entry = (world.expected["task_struct"][m] for m in ("ptraced", "ptrace_entry"))
    world.reads.put(world.init_task + ptraced, 0)
    claims, refusals = _solve(world)
    assert ("task_struct", "children") in claims and ("task_struct", "sibling") in claims
    assert ("task_struct", "ptraced") not in claims
    assert ("task_struct", "ptrace_entry") not in claims
    expected = PTRACE_LISTS_REFUSAL.format(instance="init_task", ptraced=ptraced, entry=entry)
    assert expected in refusals


def test_kthreadd_task_absent_from_kallsyms_refuses_the_hop() -> None:
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "kthreadd_task"}
    claims, refusals = _solve(world, symbols=symbols)
    assert HOP_REFUSAL in refusals
    assert ("task_struct", "children") not in claims


def test_a_list_head_with_no_back_link_is_not_live() -> None:
    world = build_world(torn_tasks=True)
    tasks = world.init_task + world.expected["task_struct"]["tasks"]
    last_node = world.reads.word(tasks + 8)
    assert last_node is not None
    world.reads.put(last_node, 0)  # the one remaining back-link is gone
    claims, refusals = _solve(world)
    assert ("task_struct", "tasks") not in claims
    assert TASKS_REFUSAL.format(instance="init_task", found=0, where="none") in refusals


def test_files_refuses_without_an_interior_chain() -> None:
    world = build_world()
    world.reads.put(world.symbols["init_files"] + world.expected["files_struct"]["fdt"], 0)
    claims, refusals = _solve(world)
    assert not any(struct in ("files_struct", "fdtable") for struct, _ in claims)
    assert FILES_REFUSAL.format(found=0, where="none") in refusals


def test_files_refuses_two_interior_chains() -> None:
    world = build_world()
    base, files = world.symbols["init_files"], world.expected["files_struct"]
    world.reads.put(base + 0xF0, base + files["fdtab"])
    claims, refusals = _solve(world)
    assert ("files_struct", "fdt") not in claims
    assert FILES_REFUSAL.format(found=2, where=f"+{files['fdt']:#x}, +0xf0") in refusals


def test_the_counted_finder_resolves_a_named_symbol_rule_to_its_one_hit() -> None:
    """`_find_hits` on a ``symbol`` rule kallsyms names: the window word equal to the target."""
    from pakunoda.recovery.layout import anchors

    world = build_world()
    context = anchors._Context(
        world.reads, _X86, KallsymsIndex.build(world.symbols, _X86), world.symbols
    )
    window = anchors._scan_window(context, "init_task", "task_struct", world.init_task)
    rule = AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",))

    hits = anchors._find_hits(context, rule, window)

    offset = world.expected["task_struct"]["sched_class"]
    assert [hit.offset for hit in hits] == [offset]
    assert hits[0].evidence == f"init_task+{offset:#x} == &idle_sched_class"


def test_a_rule_kind_without_a_counted_finder_is_a_programming_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pakunoda.recovery.layout import anchors

    bogus = AnchorRule("task_struct", "x", "init_task", "bogus")  # type: ignore[arg-type]
    monkeypatch.setattr(anchors, "rules_for", lambda instance, release: (bogus,))
    with pytest.raises(ValueError, match="task_struct.x: kind 'bogus' has no counted finder"):
        _solve(build_world())


# -- derived instances and the explicit kthreadd -------------------------------------


def _solve_derived(
    world: World, drop: tuple[str, ...], **kwargs: object
) -> tuple[Claims, tuple[str, ...]]:
    symbols = {k: v for k, v in world.symbols.items() if k not in drop}
    claims, refusals = recover_static_anchors(
        reads=world.reads,
        arch=_X86,
        symbols=symbols,
        kernel_version=_VERSION,
        **kwargs,  # type: ignore[arg-type]
    )
    return {(c.struct, c.member): c for c in claims if c.member is not None}, refusals


def test_a_derived_name_is_marked_in_the_evidence() -> None:
    world = build_world()
    claims, refusals = _solve_derived(world, (), derived_names=frozenset({"init_user_ns"}))
    user_ns = claims[("cred", "user_ns")]
    assert user_ns.offset == world.expected["cred"]["user_ns"]
    assert user_ns.evidence[0].endswith("== &init_user_ns (derived)")
    assert not any("init_user_ns" in r for r in refusals)


def test_without_derived_names_the_evidence_is_unmarked() -> None:
    world = build_world()
    claims, _ = _solve_derived(world, ())
    assert "(derived)" not in claims[("cred", "user_ns")].evidence[0]


def test_without_derived_the_missing_name_stays_a_refusal() -> None:
    world = build_world()
    claims, refusals = _solve_derived(world, ("init_user_ns",))
    assert ("cred", "user_ns") not in claims
    assert any(r.startswith("cred.user_ns") and "not in kallsyms" in r for r in refusals)


def test_instance_window_equals_the_window_the_solver_reads() -> None:
    world = build_world()
    window = instance_window(
        world.reads, _X86, world.symbols, "init_task", "task_struct", world.init_task
    )
    length = KallsymsIndex.build(world.symbols, _X86).window_length(world.init_task)
    assert (window.base, window.length) == (world.init_task, length)
    assert window.words and all(
        world.reads.word(world.init_task + off) == word for off, word in window.words.items()
    )
    assert window.data == world.reads.raw(world.init_task, length)


def test_an_explicit_kthreadd_drives_the_hop_without_kthreadd_task() -> None:
    world = build_world()
    kthreadd, _ = _children(world)
    claims, refusals = _solve_derived(world, ("kthreadd_task",), kthreadd=kthreadd)
    assert HOP_REFUSAL not in refusals
    assert claims[("task_struct", "children")].offset == world.expected["task_struct"]["children"]
    assert claims[("task_struct", "parent")].offset == world.expected["task_struct"]["parent"]


def test_an_explicit_kthreadd_that_is_not_a_kernel_va_refuses_the_hop() -> None:
    world = build_world()
    _, refusals = _solve_derived(world, ("kthreadd_task",), kthreadd=0x10)
    assert HOP_REFUSAL in refusals
