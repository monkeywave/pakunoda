"""Tests for experiments/system_map.py.

Pins the three format facts the loader exists to handle: type-letter filtering,
repeated names, and the tiny absolute constants that make a raw exact-match
count uninterpretable at the low end.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from system_map import (
    RELEVANT_TYPE_LETTERS,
    TEXT_TYPE_LETTERS,
    SystemMap,
    load_system_map,
    parse_system_map_line,
)

if TYPE_CHECKING:
    from pathlib import Path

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
    assert RELEVANT_TYPE_LETTERS == frozenset("DdBbRrTtA")  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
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


# ---------------------------------------------------------------------------
# Frame alignment
# ---------------------------------------------------------------------------

#: A ``/proc/kallsyms``-sized correction: big enough that a shifted address can
#: never coincide with an unshifted one in `SAMPLE_MAP`.
RUNTIME_SHIFT = 0x2000_0000


@pytest.fixture()
def shifted(tmp_path: Path) -> SystemMap:
    path = tmp_path / "System.map-runtime"
    path.write_text(SAMPLE_MAP, encoding="utf-8")
    return load_system_map(path, shift=RUNTIME_SHIFT)


def test_the_default_shift_reads_the_file_as_it_stands(
    sample: SystemMap, tmp_path: Path
) -> None:
    """``shift=0`` must be the old behaviour exactly, not merely close to it.

    Every corpus row but one relies on this: a ``System.map`` is already in the
    link frame, so the loader that scores it has to be byte-for-byte the loader
    that scored it before frames were declarable.
    """
    path = tmp_path / "System.map-explicit-zero"
    path.write_text(SAMPLE_MAP, encoding="utf-8")
    explicit = load_system_map(path, shift=0)

    assert sample.shift == 0
    assert explicit.shift == 0
    assert explicit.symbols == sample.symbols
    assert explicit.addresses_by_name == sample.addresses_by_name
    assert explicit.text_floor == sample.text_floor


def test_a_shift_moves_symbols_addresses_and_floor_together(
    sample: SystemMap, shifted: SystemMap
) -> None:
    """One subtraction, applied before all three are derived, so none can drift.

    ``symbols`` and ``addresses_by_name`` are what a comparison scores against
    and ``text_floor`` is what tells its matches from coincidences; a shift that
    reached two of the three would silently reclassify every match near the
    floor.
    """
    assert shifted.symbols["_stext"] == {"address": 0xC0100000 - RUNTIME_SHIFT}
    assert shifted.addresses_by_name["local_helper"] == (
        0xC0100010 - RUNTIME_SHIFT,
        0xC0200000 - RUNTIME_SHIFT,
    )
    assert shifted.text_floor == sample.text_floor - RUNTIME_SHIFT
    assert shifted.shift == RUNTIME_SHIFT


def test_a_shift_changes_no_line_or_letter_tally(
    sample: SystemMap, shifted: SystemMap
) -> None:
    """Moving addresses says nothing about how much of the file was read."""
    assert shifted.total_lines == sample.total_lines
    assert shifted.skipped_lines == sample.skipped_lines
    assert shifted.filtered_by_type == sample.filtered_by_type
    assert shifted.duplicate_names == sample.duplicate_names
    assert shifted.type_letter_counts == sample.type_letter_counts


def test_the_lookups_answer_in_the_shifted_frame(shifted: SystemMap) -> None:
    """``matches`` and ``is_above_text_floor`` read the moved addresses, not the file's.

    Both are the questions a bucket run actually asks, so a shift that reached
    the dataclass fields but not these two would score the same zero it was
    applied to remove.
    """
    assert shifted.matches("_stext", 0xC0100000 - RUNTIME_SHIFT)
    assert not shifted.matches("_stext", 0xC0100000)
    assert shifted.is_above_text_floor("init_task")
    assert not shifted.is_above_text_floor("VDSO32_PRELINK")
