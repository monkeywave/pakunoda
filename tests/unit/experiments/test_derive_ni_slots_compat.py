"""Tests for the compat-table derivation helpers of derive_ni_slots.py."""

from __future__ import annotations

from typing import Any

import derive_ni_slots as ni

N = 0x1100


def _table(
    version: tuple[int, ...], length: int, slots: set[int], ni_value: int = N
) -> dict[str, Any]:
    values = [ni_value if i in slots else 0x2000 + i for i in range(length)]
    return {
        "version": version,
        "length": length,
        "ni_slots": sorted(slots),
        "values": values,
        "ni": ni_value,
        "dump": "d",
    }


def test_reassigned_slots_are_ni_then_real_but_not_retirements() -> None:
    old = _table((6, 8), 10, {3, 5})
    new = _table((6, 11), 10, {3, 7})
    assert ni.reassigned_slots([new, old]) == {5}


def test_reassigned_slots_ignore_a_table_too_short_to_hold_the_slot() -> None:
    assert ni.reassigned_slots([_table((5, 4), 10, {9}), _table((6, 1), 8, set())]) == set()


def test_derive_generations_is_cumulative_bounded_and_skips_unsafe() -> None:
    own = [_table((5, 4), 12, {1, 2, 11}), _table((5, 10), 12, {1, 2, 4, 11})]
    got = ni.derive_generations(own, bound=10, unsafe={2})
    assert got == [
        {"since": [5, 4], "slots": "1", "count": 1},
        {"since": [5, 10], "slots": "4", "count": 1},
    ]


def test_must_not_hold_is_own_assigned_and_sibling_always_ni() -> None:
    own = [_table((5, 4), 10, {1})]
    others = {
        "native": [_table((5, 4), 10, {1, 2, 3}), _table((5, 10), 10, {2, 3, 4})],
        "empty": [],
    }
    assert ni.must_not_hold(own, others) == {"native": [2, 3]}


def test_slots_at_accumulates_from_the_floor() -> None:
    generations = ni.parse_generations(
        [{"since": [5, 4], "slots": "1-2"}, {"since": [5, 10], "slots": "7"}]
    )
    assert ni.slots_at(generations, (5, 3, 0)) == set()
    assert ni.slots_at(generations, (5, 4, 0)) == {1, 2}
    assert ni.slots_at(generations, (6, 1, 0)) == {1, 2, 7}


def test_score_candidate_needs_hits_length_and_no_forbidden_stub() -> None:
    table = _table((5, 4), 10, {1, 2, 5})
    assert ni.score_candidate(table, {1, 2}, {3})["accepted"]
    assert not ni.score_candidate(table, {1, 2}, {5})["accepted"]
    assert not ni.score_candidate(table, {1, 2, 3}, set())["accepted"]
    assert not ni.score_candidate(table, {1, 12}, set())["length_ok"]
    assert ni.score_candidate(table, set(), set())["rate"] is None


def _record(
    arch: str, version: tuple[int, ...], tables: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    return {
        "arch": arch,
        "version": list(version),
        "ni_runtime": hex(N),
        "dump": "d",
        "tables": {
            name: {"length": t["length"], "ni_slots": t["ni_slots"], "_values": t["values"]}
            for name, t in tables.items()
        },
    }


def test_aggregate_compat_separates_the_twin_and_scores_across_arches() -> None:
    native = _table((5, 4), 20, {5, 6})
    x32 = _table((5, 4), 30, {1, 5, 6, 25})
    arm = _table((6, 1), 20, {1, 5, 6, 7})
    records = [
        _record("x86_64", (5, 4), {"sys_call_table": native, "x32_sys_call_table": x32}),
        _record("aarch64", (6, 1), {"sys_call_table": arm}),
    ]
    got = ni.aggregate_compat(records)
    row = got["x32_sys_call_table"]
    assert row["family_bound"] == 20  # 25 lies past the native table: not pinned
    assert row["generations"] == [{"since": [5, 4], "slots": "1,5-6", "count": 3}]
    assert row["cross_hits"]["x86_64:x32_sys_call_table@5.4"]["accepted"]
    assert not row["cross_hits"]["x86_64:sys_call_table@5.4"]["accepted"]
    # A cross-arch decoy the toy row cannot rule out: reported, not hidden.
    assert row["cross_hits"]["aarch64:sys_call_table@6.1"]["accepted"]
    assert set(got) == {"x32_sys_call_table"}


def test_table_records_skip_dumps_without_the_table_or_of_another_arch() -> None:
    records = [
        _record("x86_64", (5, 4), {"sys_call_table": _table((5, 4), 4, {1})}),
        {"arch": "x86_64", "dump": "e", "error": "x"},
    ]
    assert ni.table_records(records, "x86_64", "ia32_sys_call_table") == []
    assert len(ni.table_records(records, "x86_64", "sys_call_table")) == 1
    assert ni.table_records(records, "aarch64", "sys_call_table") == []
