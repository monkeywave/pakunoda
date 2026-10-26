"""Tests for the pure helpers of derive_ni_slots.py."""

from __future__ import annotations

from typing import Any

import derive_ni_slots as ni

NI, TEXT = 0x1100, (0x1000, 0x2000)


def _record(version: tuple[int, ...], length: int, slots: list[int]) -> dict[str, Any]:
    return {"version": version, "length": length, "ni_slots": slots}


# --- parse_version ------------------------------------------------------------
def test_parse_version_reads_three_components() -> None:
    assert ni.parse_version("Linux version 6.8.0-106-generic (buildd@x)") == (6, 8, 0)


def test_parse_version_accepts_two_components_and_rejects_noise() -> None:
    assert ni.parse_version("Linux version 6.1-rc1") == (6, 1)
    assert ni.parse_version("Linux version %s (%s)") == ()


# --- most_common_value / table_length / ni_slots ------------------------------
def test_most_common_value_breaks_ties_low_and_handles_empty() -> None:
    assert ni.most_common_value([5, 3, 5, 3, 9]) == 3
    assert ni.most_common_value([]) is None


def test_table_length_stops_at_first_non_text_value() -> None:
    assert ni.table_length([0x1000, 0x1FFF, 0x2000, 0x1500], *TEXT) == 2
    assert ni.table_length([0x1000, 0x1500], *TEXT) == 2


def test_ni_slots_ignores_entries_past_length() -> None:
    assert ni.ni_slots([NI, 0x1200, NI, NI], NI, 3) == [0, 2]


# --- compact_ranges / hit_rate ------------------------------------------------
def test_compact_ranges_merges_runs_and_dedups() -> None:
    assert ni.compact_ranges([7, 1, 2, 3, 3, 9, 10]) == "1-3,7,9-10"
    assert ni.compact_ranges([]) == ""


def test_hit_rate_counts_only_pinned_slots_in_range() -> None:
    got = ni.hit_rate([NI, 0x1200, NI], NI, [0, 1, 2, 50])
    assert got == {"pinned_in_range": 3, "hits": 2, "rate": 0.6667}
    assert ni.hit_rate([], NI, [0])["rate"] is None


# --- shift_explains_table -----------------------------------------------------
def test_shift_explains_table_accepts_shifted_mode_on_ni() -> None:
    shift = 0x10000
    values = [0x1200 + shift, NI + shift, NI + shift, 0]
    assert ni.shift_explains_table(values, shift, NI, TEXT)


def test_shift_explains_table_rejects_unaligned_or_wrong_mode() -> None:
    assert not ni.shift_explains_table([0x1201, NI + 1, NI + 1], 1, NI, TEXT)
    assert not ni.shift_explains_table([0x1200, 0x1300, 0x1300, NI], 0, NI, TEXT)
    assert not ni.shift_explains_table([0, 0, 0], 0, NI, TEXT)


# --- summarize_arch / bucket_summaries ----------------------------------------
def test_summarize_arch_splits_always_and_version_dependent() -> None:
    records = [_record((5, 4), 10, [3, 4]), _record((6, 8), 12, [3, 4, 5, 11])]
    got = ni.summarize_arch(records)
    assert got["always_ni"] == [3, 4] and got["min_length"] == 10
    assert got["version_dependent"] == {"5": {"ni_in": ["6.8"], "handler_in": ["5.4"]}}
    assert "11" not in got["version_dependent"]  # 5.4 table is too short to hold it


def test_summarize_arch_of_nothing_is_empty() -> None:
    assert ni.summarize_arch([]) == {}


def test_bucket_summaries_filters_by_major_minor() -> None:
    records = [_record((5, 4, 0), 10, [3]), _record((6, 8, 0), 10, [3, 5])]
    got = ni.bucket_summaries(records, ((5, 1), (6, 1), (7, 0)))
    assert set(got) == {">=5.1", ">=6.1"}
    assert got[">=6.1"]["always_ni"] == [3, 5]


# --- symbol helpers -----------------------------------------------------------
def test_reverse_symbols_and_next_symbol_after() -> None:
    symbols = {
        "a": {"address": 0x1000},
        "b": {"address": 0x1000},
        "c": {"address": 0x3000},
        "d": {"type": {}},
    }
    assert ni.reverse_symbols(symbols, 0x1000, 0x2000) == {0x1000: ["a", "b"]}
    assert ni.next_symbol_after([0x1000, 0x3000], 0x1000) == 0x3000
    assert ni.next_symbol_after([0x1000], 0x1000) is None


def test_symbolize_falls_back_to_link_hex() -> None:
    assert ni.symbolize(0x1100, 0x100, {0x1000: ["sys_x"]}) == "sys_x"
    assert ni.symbolize(0x1200, 0x100, {}) == "0x1100"


def test_strip_private_drops_underscore_keys_recursively() -> None:
    assert ni.strip_private({"a": [{"_v": 1, "b": 2}], "_x": 3}) == {"a": [{"b": 2}]}


def test_first_address_takes_first_placed_name_and_raises_when_none() -> None:
    symbols = {"a": {"address": 0}, "b": {"address": 0x10}}
    assert ni.first_address(symbols, ("a", "b")) == ("b", 0x10)
    assert ni.text_range({"_stext": {"address": 1}, "_etext": {"address": 2}}) == (1, 2)
    try:
        ni.required(symbols, "a")
    except KeyError:
        return
    raise AssertionError("an address-0 symbol must not count as placed")
