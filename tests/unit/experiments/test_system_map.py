"""Tests for experiments/system_map.py.

Pins the three format facts the loader exists to handle: type-letter filtering,
repeated names, and the tiny absolute constants that make a raw exact-match
count uninterpretable at the low end.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from system_map import (
    RELEVANT_TYPE_LETTERS,
    TEXT_TYPE_LETTERS,
    SystemMap,
    load_system_map,
    parse_system_map_line,
)

# A miniature System.map with every hazard the loader must survive: absolute
# constants at address 0, a weak symbol that must be filtered, a repeated
# file-static name, a blank line and a malformed one.
SAMPLE_MAP = """\
00000000 A VDSO32_PRELINK
00000400 A VDSO32_sigreturn
c0100000 T _stext
c0100010 t local_helper
c0200000 t local_helper
c0300000 D init_task
c0300100 b some_bss
c0400000 W weak_thing

garbage-line
"""


@pytest.fixture()
def sample(tmp_path: Path) -> SystemMap:
    path = tmp_path / "System.map-test"
    path.write_text(SAMPLE_MAP, encoding="utf-8")
    return load_system_map(path)


def test_parse_line_returns_address_type_and_name() -> None:
    assert parse_system_map_line("c0100000 T _stext") == (0xC0100000, "T", "_stext")


def test_parse_line_rejects_irrelevant_type_letter() -> None:
    assert parse_system_map_line("c0400000 W weak_thing") is None


def test_parse_line_rejects_short_and_malformed_lines() -> None:
    assert parse_system_map_line("c0100000 T") is None
    assert parse_system_map_line("notahex T _stext") is None
    assert parse_system_map_line("c0100000 TT _stext") is None


def test_relevant_letters_are_the_documented_set() -> None:
    assert RELEVANT_TYPE_LETTERS == frozenset("DdBbRrTtA")
    assert TEXT_TYPE_LETTERS <= RELEVANT_TYPE_LETTERS


def test_symbols_are_isf_shaped(sample: SystemMap) -> None:
    """The mapping feeds isf_agreement.compare_symbols with no adapter."""
    assert sample.symbols["_stext"] == {"address": 0xC0100000}


def test_weak_symbol_is_filtered_not_skipped(sample: SystemMap) -> None:
    assert "weak_thing" not in sample.symbols
    assert sample.filtered_by_type == 1
    assert sample.skipped_lines == 1  # the garbage line


def test_repeated_name_keeps_every_address(sample: SystemMap) -> None:
    assert sample.addresses_by_name["local_helper"] == (0xC0100010, 0xC0200000)
    assert sample.duplicate_names == 1


def test_repeated_name_canonicalises_to_the_lowest_address(sample: SystemMap) -> None:
    assert sample.symbols["local_helper"]["address"] == 0xC0100010


def test_matches_accepts_any_occurrence_of_a_repeated_name(sample: SystemMap) -> None:
    assert sample.matches("local_helper", 0xC0100010)
    assert sample.matches("local_helper", 0xC0200000)
    assert not sample.matches("local_helper", 0xDEADBEEF)


def test_matches_is_false_for_an_unknown_name(sample: SystemMap) -> None:
    assert not sample.matches("never_linked", 0xC0100000)


def test_text_floor_is_the_lowest_text_address(sample: SystemMap) -> None:
    assert sample.text_floor == 0xC0100000


def test_absolute_constants_fall_below_the_text_floor(sample: SystemMap) -> None:
    """The coincidence separator: VDSO32_PRELINK at 0x0 matches anything."""
    assert not sample.is_above_text_floor("VDSO32_PRELINK")
    assert not sample.is_above_text_floor("VDSO32_sigreturn")
    assert sample.is_above_text_floor("init_task")


def test_is_above_text_floor_is_false_without_any_text_symbols(tmp_path: Path) -> None:
    path = tmp_path / "System.map-notext"
    path.write_text("00000000 A VDSO32_PRELINK\n", encoding="utf-8")
    loaded = load_system_map(path)
    assert loaded.text_floor is None
    assert not loaded.is_above_text_floor("VDSO32_PRELINK")


def test_type_letter_counts_tally_the_admitted_lines(sample: SystemMap) -> None:
    assert sample.type_letter_counts == {"A": 2, "D": 1, "T": 1, "b": 1, "t": 2}


def test_total_lines_counts_every_non_blank_line(sample: SystemMap) -> None:
    assert sample.total_lines == 9
