"""The anchor rule table is internally consistent and version-gated as documented."""

from __future__ import annotations

import pytest

from pakunoda.core.layout_claims import IDLE_TASK_COMMS
from pakunoda.recovery.layout.rules import (
    ANCHOR_RULES,
    CRED_PAIR,
    IDLE_COMM_SPELLINGS,
    INSTANCE_STRUCTS,
    PARENT_TRIPLE,
    AnchorRule,
    rules_for,
    unapplied_bounded_rules,
)


def _rule(member: str, instance: str = "init_task") -> AnchorRule:
    found = [r for r in ANCHOR_RULES if r.member == member and r.instance == instance]
    assert len(found) == 1, (member, found)
    return found[0]


def test_every_rule_scans_a_known_instance() -> None:
    for rule in ANCHOR_RULES:
        assert rule.instance in INSTANCE_STRUCTS, rule


def test_ordinal_rules_name_exactly_expect_positions() -> None:
    for rule in ANCHOR_RULES:
        if rule.ordinal is None:
            assert rule.expect == 1, rule
        else:
            assert len(rule.ordinal) == rule.expect, rule
            assert rule.member in rule.ordinal, rule


def test_counted_kinds_carry_targets_where_matching_needs_them() -> None:
    for rule in ANCHOR_RULES:
        if rule.kind in ("symbol", "string", "interior"):
            assert rule.targets, rule
        if rule.kind in ("self", "self_list"):
            assert rule.targets is None, rule


def test_ordinal_conventions_are_declaration_order() -> None:
    assert _rule("cred").ordinal == CRED_PAIR == ("real_cred", "cred")
    assert _rule("group_leader").ordinal == PARENT_TRIPLE
    assert PARENT_TRIPLE == ("real_parent", "parent", "group_leader")
    assert _rule("mmlist", "init_mm").ordinal == (None, "mmlist")
    assert _rule("pids").ordinal == ("pids", None, None)
    assert _rule("pids").inner_words == 2


def test_pid_rules_split_at_4_19() -> None:
    assert _rule("thread_pid").since == (4, 19)
    assert _rule("pids").until == (4, 19)
    applied = {r.member for r in rules_for("init_task", (4, 19))}
    assert "thread_pid" in applied and "pids" not in applied
    applied = {r.member for r in rules_for("init_task", (3, 10))}
    assert "pids" in applied and "thread_pid" not in applied


def test_nsproxy_pid_ns_rename_at_3_11() -> None:
    assert {r.member for r in rules_for("init_nsproxy", (3, 10))} >= {"pid_ns"}
    assert "pid_ns_for_children" not in {r.member for r in rules_for("init_nsproxy", (3, 10))}
    assert "pid_ns" not in {r.member for r in rules_for("init_nsproxy", (4, 19))}


def test_mm_owner_rule_stops_at_3_16() -> None:
    assert _rule("owner", "init_mm").until == (3, 16)
    assert "owner" in {r.member for r in rules_for("init_mm", (3, 15))}
    assert "owner" not in {r.member for r in rules_for("init_mm", (3, 16))}
    assert "owner" not in {r.member for r in rules_for("init_mm", None)}


@pytest.mark.parametrize(
    ("since", "until", "release", "applies"),
    [
        (None, None, None, True),
        (None, None, (3, 10), True),
        ((4, 19), None, None, False),
        ((4, 19), None, (4, 18), False),
        ((4, 19), None, (4, 19), True),
        (None, (4, 19), (4, 19), False),
        (None, (4, 19), (4, 18), True),
        ((3, 11), (5, 6), (5, 6), False),
    ],
)
def test_applies_to_window(
    since: tuple[int, int] | None,
    until: tuple[int, int] | None,
    release: tuple[int, int] | None,
    applies: bool,
) -> None:
    rule = AnchorRule("s", "m", "init_task", "self", since=since, until=until)
    assert rule.applies_to(release) is applies
    assert rule.is_bounded is (since is not None or until is not None)


def test_unknown_release_withholds_only_bounded_rules() -> None:
    withheld = unapplied_bounded_rules(None)
    assert withheld and all(r.is_bounded for r in withheld)
    assert unapplied_bounded_rules((5, 10)) == ()
    unbounded = {r.member for r in rules_for("init_task", None)}
    assert "fs" in unbounded and "thread_pid" not in unbounded


def test_describe_names_the_set_for_ordinal_rules() -> None:
    assert _rule("fs").describe() == "task_struct.fs"
    assert _rule("cred").describe() == "task_struct.{real_cred,cred}"
    assert _rule("mmlist", "init_mm").describe() == "mm_struct.mmlist"


def test_hop_members_are_listed_in_the_table() -> None:
    hop = {r.member for r in ANCHOR_RULES if r.kind == "deref_hop"}
    assert hop == {"children", "sibling", "tasks", "ptraced", "ptrace_entry"}


def test_string_rule_carries_comm_width() -> None:
    comm = _rule("comm")
    assert comm.kind == "string" and comm.targets == IDLE_COMM_SPELLINGS and comm.width == 16


def test_comm_spellings_are_the_per_cpu_and_the_bare_idle_name() -> None:
    """``"swapper/0"`` on the spike kernels, bare ``"swapper"`` measured on 2.6.26; one hit."""
    comm = _rule("comm")
    assert comm.targets == ("swapper/0", "swapper") and comm.expect == 1
    assert b"swapper\x00" not in b"swapper/0\x00"  # the needles exclude each other at one offset
    assert IDLE_COMM_SPELLINGS is IDLE_TASK_COMMS  # one home for the spelling, in core


def test_boundary_rules_carry_a_role_and_no_targets() -> None:
    """The port's labels come from `init_mm_boundary_aliases` at solve time."""
    boundary = {r.member: r for r in ANCHOR_RULES if r.kind == "boundary"}
    assert set(boundary) == {"start_code", "brk"}
    assert boundary["start_code"].role == "start_code" and boundary["brk"].role == "brk"
    assert all(r.targets is None for r in boundary.values())
    assert all(r.role is None for r in ANCHOR_RULES if r.kind != "boundary")


def test_the_table_spells_no_port_specific_symbol() -> None:
    """x86's names reach the solver through the architecture, never through this table."""
    named = {name for r in ANCHOR_RULES for name in r.targets or ()}
    assert not named & {"startup_64", "__brk_base", "init_top_pgt", "init_level4_pgt"}
    assert _rule("pgd", "init_mm").targets == ("swapper_pg_dir",)
