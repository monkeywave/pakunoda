"""Tests for the dwarfdump ``module.dwarf`` parser.

What carries correctness weight here is the measured table, not the grammar.
A parser that reads every attribute and still puts ``task_struct.comm`` one
byte off produces a profile Volatility runs and prints wrong process names
from, so the offsets in `MEASURED` are asserted literally against two real
donor files from two dwarfdump dialects thirteen years apart.

``comm`` is the assertion to be most careful with.  553 on the 2.6.26 i386
build is deliberately not 4-byte aligned: ``char comm[16]`` has alignment 1
and directly follows the one-byte ``jit_keyring`` at +552 under
``CONFIG_KEYS``.  Anything that "corrects" it to 552 or 556 has broken the
parser, not fixed the test.

The fixtures under ``tests/fixtures/dwarf/`` are verbatim slices of those two
files -- the original bytes of the DIEs for the types asserted, with the
compile-unit header retained -- so the numbers below are the same numbers the
full 3.3 MB and 1.0 MB originals give.  That equivalence is itself asserted,
against the originals, by the tests at the bottom of this file, which skip
when the originals are not on this machine.
"""

from __future__ import annotations

import os
import pathlib

import pytest

from pakunoda.recovery.dwarfdump_profile import (
    PROVENANCE,
    VOLATILITY3_REQUIRED_AGGREGATES,
    DwarfDialect,
    DwarfDumpFormatError,
    DwarfEnumerator,
    DwarfKind,
    DwarfMember,
    DwarfProfile,
    TypeRef,
    _array_count,
    _definition_rank,
    _fold_array_count,
    _Die,
    _index_by_name,
    _iter_attributes,
    _parse_die_line,
    _parse_int,
    _parse_optional_int,
    _pointer_size,
    _type_ref,
    array_length,
    compilation_flags,
    detect_dialect,
    load_dwarfdump,
    parse_dwarfdump,
    struct_layout,
)

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "dwarf"
DECIMAL_FIXTURE = FIXTURES / "debian_2_6_26_i386.dwarf"
HEX_FIXTURE = FIXTURES / "debian_4_19_i686.dwarf"

#: Full donor files, outside the repo.  Present only on the machine that
#: acquired them; every test using them skips otherwise.
FULL_DECIMAL = (
    pathlib.Path.home()
    / "Downloads"
    / "temp_extract_dir 2"
    / "Ulysses"
    / "Debian5_26"
    / "volatility-master"
    / "tools"
    / "linux"
    / "module.dwarf"
)

#: The measured ground truth, verified against raw memory for both builds.
#: Keyed by fixture path so a single parametrisation covers both dialects.
MEASURED: dict[str, dict[str, object]] = {
    "debian_2_6_26_i386": {
        "dialect": DwarfDialect.DECIMAL,
        "task_struct_size": 1052,
        "offsets": {
            "comm": 553,
            "pid": 272,
            "tgid": 276,
            "tasks": 212,
            "mm": 236,
            "active_mm": 240,
            "files": 732,
            "fs": 728,
        },
        # cred arrived in 2.6.29; this build keeps uid inline in task_struct.
        "task_struct_cred": None,
        "task_struct_uid": 468,
        "module_size": 576,
        "missing": ("cred", "idr"),
    },
    "debian_4_19_i686": {
        "dialect": DwarfDialect.HEXADECIMAL,
        "task_struct_size": 6016,
        "offsets": {
            "comm": 1164,
            "pid": 908,
            "tgid": 912,
            "tasks": 748,
            "mm": 788,
            "active_mm": 792,
            "files": 1208,
            "fs": 1204,
        },
        "task_struct_cred": 1160,
        "task_struct_uid": None,
        "module_size": 512,
        "missing": (),
    },
}

BOTH_FIXTURES = [DECIMAL_FIXTURE, HEX_FIXTURE]


def _load(path: pathlib.Path) -> DwarfProfile:
    return load_dwarfdump(path)


def _expected(path: pathlib.Path) -> dict[str, object]:
    return MEASURED[path.stem]


# --- The measured table, both dialects ---------------------------------------


class TestMeasuredGroundTruth:
    """The offsets a wrong answer here would corrupt a whole profile with."""

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_task_struct_size_matches_the_measured_value(self, path: pathlib.Path) -> None:
        task_struct = _load(path).aggregate("task_struct")

        assert task_struct is not None
        assert task_struct.byte_size == _expected(path)["task_struct_size"]

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_every_measured_task_struct_offset_matches(self, path: pathlib.Path) -> None:
        task_struct = _load(path).aggregate("task_struct")
        assert task_struct is not None

        offsets = _expected(path)["offsets"]
        assert isinstance(offsets, dict)

        assert {name: task_struct.member_offset(name) for name in offsets} == offsets

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_comm_keeps_its_unaligned_offset(self, path: pathlib.Path) -> None:
        """``char comm[16]`` has alignment 1, so its offset need not be a multiple of 4.

        On 2.6.26 it is 553, directly after the one-byte ``jit_keyring`` at
        +552.  Rounding it to 552 or 556 is the defect this test exists for.
        """
        task_struct = _load(path).aggregate("task_struct")
        assert task_struct is not None

        offsets = _expected(path)["offsets"]
        assert isinstance(offsets, dict)
        comm = task_struct.member_offset("comm")

        assert comm == offsets["comm"]
        assert array_length(_load(path), task_struct.member("comm")) == 16  # type: ignore[arg-type]

    def test_the_2_6_26_comm_offset_is_odd(self) -> None:
        """Stated separately because the value's oddness is the point."""
        task_struct = _load(DECIMAL_FIXTURE).aggregate("task_struct")

        assert task_struct is not None
        assert task_struct.member_offset("comm") == 553
        assert task_struct.member_offset("comm") % 4 != 0

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_list_head_is_eight_bytes_on_both_builds(self, path: pathlib.Path) -> None:
        list_head = _load(path).aggregate("list_head")

        assert list_head is not None
        assert list_head.byte_size == 8

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_module_offsets_agree_across_thirteen_years(self, path: pathlib.Path) -> None:
        """``state``/``list``/``name`` sit identically on both builds; only sizeof differs."""
        profile = _load(path)
        module = profile.aggregate("module")
        assert module is not None

        assert module.member_offset("state") == 0
        assert module.member_offset("list") == 4
        assert module.member_offset("name") == 12
        assert module.byte_size == _expected(path)["module_size"]

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_module_name_is_a_sixty_byte_array(self, path: pathlib.Path) -> None:
        """``MODULE_NAME_LEN`` is ``64 - sizeof(unsigned long)`` = 60 on 32-bit."""
        profile = _load(path)
        module = profile.aggregate("module")
        assert module is not None
        name = module.member("name")
        assert name is not None

        assert array_length(profile, name) == 60

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_pointer_width_is_four_bytes_on_both_i386_builds(self, path: pathlib.Path) -> None:
        assert _load(path).pointer_size == 4


class TestCredAbsenceOn2626:
    """The 2.6.26 file is missing two types Volatility 3 requires.

    Not a parse failure: ``cred`` only arrived in kernel 2.6.29, and ``idr``
    is an include gap in that era's ``module.c``.  The emitter has to
    synthesise tombstones for both, so the absence is asserted rather than
    tolerated.
    """

    def test_exactly_cred_and_idr_are_missing_from_2_6_26(self) -> None:
        assert _load(DECIMAL_FIXTURE).missing_aggregates() == ("cred", "idr")

    def test_nothing_required_is_missing_from_4_19(self) -> None:
        assert _load(HEX_FIXTURE).missing_aggregates() == ()

    def test_2_6_26_task_struct_has_no_cred_member(self) -> None:
        task_struct = _load(DECIMAL_FIXTURE).aggregate("task_struct")

        assert task_struct is not None
        assert task_struct.member("cred") is None
        assert task_struct.member_offset("cred") is None

    def test_2_6_26_carries_uid_inline_instead(self) -> None:
        """The pre-cred layout keeps the credential fields in the task itself."""
        task_struct = _load(DECIMAL_FIXTURE).aggregate("task_struct")

        assert task_struct is not None
        assert task_struct.member_offset("uid") == 468

    def test_4_19_moved_uid_into_a_124_byte_cred(self) -> None:
        profile = _load(HEX_FIXTURE)
        task_struct = profile.aggregate("task_struct")
        cred = profile.aggregate("cred")
        assert task_struct is not None
        assert cred is not None

        assert task_struct.member_offset("cred") == 1160
        assert cred.byte_size == 124
        assert cred.member_offset("uid") == 4

    def test_missing_aggregates_honours_a_caller_supplied_list(self) -> None:
        profile = _load(DECIMAL_FIXTURE)

        assert profile.missing_aggregates(["task_struct", "nonesuch"]) == ("nonesuch",)

    def test_missing_aggregates_preserves_the_requested_order(self) -> None:
        profile = _load(DECIMAL_FIXTURE)

        assert profile.missing_aggregates(["idr", "cred"]) == ("idr", "cred")

    def test_the_default_required_list_is_the_volatility3_one(self) -> None:
        profile = _load(DECIMAL_FIXTURE)

        assert profile.missing_aggregates() == profile.missing_aggregates(
            VOLATILITY3_REQUIRED_AGGREGATES
        )


# --- Dialect detection -------------------------------------------------------


class TestDetectDialect:
    """Detection reads the DIE offset column, which every DIE line has."""

    def test_the_2_6_26_file_is_the_decimal_dialect(self) -> None:
        assert detect_dialect(DECIMAL_FIXTURE.read_text()) is DwarfDialect.DECIMAL

    def test_the_4_19_file_is_the_hexadecimal_dialect(self) -> None:
        assert detect_dialect(HEX_FIXTURE.read_text()) is DwarfDialect.HEXADECIMAL

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_the_parsed_profile_reports_the_detected_dialect(self, path: pathlib.Path) -> None:
        assert _load(path).dialect is _expected(path)["dialect"]

    def test_a_single_decimal_die_line_is_enough(self) -> None:
        text = "\n.debug_info\n\n<0><0+11><DW_TAG_compile_unit> DW_AT_name<m.c>\n"

        assert detect_dialect(text) is DwarfDialect.DECIMAL

    def test_a_single_hex_die_line_is_enough(self) -> None:
        text = "\n.debug_info\n\n<0><0x0+0xb><DW_TAG_compile_unit> DW_AT_name<m.c>\n"

        assert detect_dialect(text) is DwarfDialect.HEXADECIMAL

    def test_an_uppercase_hex_prefix_is_recognised(self) -> None:
        text = "<0><0X10+0xb><DW_TAG_compile_unit> DW_AT_name<m.c>"

        assert detect_dialect(text) is DwarfDialect.HEXADECIMAL

    def test_leading_non_die_lines_are_skipped(self) -> None:
        text = "\n.debug_info\n\n\n<1><0x1d><DW_TAG_base_type> DW_AT_name<int>"

        assert detect_dialect(text) is DwarfDialect.HEXADECIMAL

    def test_a_file_with_no_die_lines_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="no DW_TAG_"):
            detect_dialect(".debug_info\n\nnot a dwarfdump listing at all\n")

    def test_an_empty_file_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError):
            detect_dialect("")

    def test_detection_does_not_decide_the_radix_of_member_offsets(self) -> None:
        """The 4.19 file is hex-dialect yet writes member offsets in decimal.

        This is the trap the parser must not fall into: were the file-level
        dialect used to pick a radix, ``1164`` would be read as ``0x1164``.
        """
        profile = _load(HEX_FIXTURE)
        task_struct = profile.aggregate("task_struct")
        assert task_struct is not None

        assert profile.dialect is DwarfDialect.HEXADECIMAL
        assert task_struct.member_offset("comm") == 1164
        assert task_struct.member_offset("comm") != 0x1164


# --- Number reading ----------------------------------------------------------


class TestParseInt:
    """Every numeric rendering either dialect emits, plus its decorations."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("1052", 1052),
            ("0x00001780", 6016),
            ("0x1780", 6016),
            ("0X1780", 6016),
            ("0", 0),
            ("  12  ", 12),
            ("DW_OP_plus_uconst 0", 0),
            ("DW_OP_plus_uconst 553", 553),
            ("DW_OP_plus_uconst 0x229", 553),
        ],
    )
    def test_reads_both_radixes_and_the_location_expression(self, raw: str, expected: int) -> None:
        assert _parse_int(raw, "data_member_location") == expected

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("128 (-128)", 128),
            ("136 (-120)", 136),
            ("0xffffffff80000000 (-2147483648)", 0xFFFFFFFF80000000),
            ("0xffffffffffffffff (-1)", 0xFFFFFFFFFFFFFFFF),
        ],
    )
    def test_the_unsigned_reading_wins_over_dwarfdumps_signed_gloss(
        self, raw: str, expected: int
    ) -> None:
        """dwarfdump prints ``128 (-128)`` for a one-byte 128; 128 is the offset."""
        assert _parse_int(raw, "data_member_location") == expected

    def test_a_negative_gloss_never_produces_a_negative_offset(self) -> None:
        assert _parse_int("128 (-128)", "data_member_location") >= 0

    def test_an_empty_value_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="no numeric value"):
            _parse_int("", "byte_size")

    def test_a_bare_location_opcode_with_no_operand_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="no numeric value"):
            _parse_int("DW_OP_plus_uconst", "data_member_location")

    def test_a_non_numeric_value_is_refused_by_name(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="byte_size"):
            _parse_int("yes(1)", "byte_size")

    def test_the_refusal_is_a_parse_error_not_a_value_error(self) -> None:
        """Callers catch `ParseError`; a raw `ValueError` would escape them."""
        from pakunoda.errors import ParseError

        with pytest.raises(ParseError):
            _parse_int("nope", "byte_size")

    def test_a_malformed_hex_value_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="not an integer"):
            _parse_int("0xzz", "byte_size")


class TestParseOptionalInt:
    """Used only where a value is usually numeric but need not be."""

    def test_reads_an_ordinary_value(self) -> None:
        assert _parse_optional_int("42") == 42

    def test_returns_none_for_a_byte_block(self) -> None:
        """The 4.19 file carries a six-byte MAC address as a const_value."""
        assert _parse_optional_int("0180c2000000") is None

    def test_returns_none_for_an_empty_value(self) -> None:
        assert _parse_optional_int("") is None


# --- Attribute scanning ------------------------------------------------------


class TestIterAttributes:
    """Nested angle brackets are why this is not one regex."""

    def test_reads_a_flat_attribute_run(self) -> None:
        attrs = " DW_AT_name<task_struct> DW_AT_byte_size<1052>"

        assert list(_iter_attributes(attrs)) == [
            ("name", "task_struct"),
            ("byte_size", "1052"),
        ]

    def test_a_nested_type_reference_is_not_truncated(self) -> None:
        """``DW_AT_type<<0x1d>>`` has the value ``<0x1d>``, brackets included."""
        assert list(_iter_attributes(" DW_AT_type<<0x0000001d>>")) == [("type", "<0x0000001d>")]

    def test_a_value_containing_a_path_is_kept_whole(self) -> None:
        attrs = " DW_AT_decl_file<0x19 /usr/src/linux/include/linux/sched.h>"

        assert list(_iter_attributes(attrs)) == [
            ("decl_file", "0x19 /usr/src/linux/include/linux/sched.h")
        ]

    def test_a_long_producer_string_is_kept_whole(self) -> None:
        attrs = " DW_AT_producer<GNU C89 8.3.0 -m32 -march=geode> DW_AT_language<DW_LANG_C89>"

        assert list(_iter_attributes(attrs)) == [
            ("producer", "GNU C89 8.3.0 -m32 -march=geode"),
            ("language", "DW_LANG_C89"),
        ]

    def test_an_empty_run_yields_nothing(self) -> None:
        assert list(_iter_attributes("")) == []

    def test_attribute_order_is_preserved_as_written(self) -> None:
        """The 2.6.26 file puts DW_AT_sibling before DW_AT_name on some DIEs."""
        attrs = " DW_AT_sibling<<11833>> DW_AT_name<task_struct>"

        assert [name for name, _ in _iter_attributes(attrs)] == ["sibling", "name"]

    def test_an_unterminated_value_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="unterminated DW_AT_name"):
            list(_iter_attributes(" DW_AT_name<task_struct"))


# --- DIE line parsing --------------------------------------------------------


class TestParseDieLine:
    def test_parses_a_decimal_member_line(self) -> None:
        line = (
            "<2><9588><DW_TAG_member> DW_AT_name<state> DW_AT_type<<38139>> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 0>"
        )

        die = _parse_die_line(line)

        assert die is not None
        assert die.depth == 2
        assert die.offset == 9588
        assert die.tag == "DW_TAG_member"
        assert die.attributes["name"] == "state"

    def test_parses_a_hex_structure_line(self) -> None:
        line = "<1><0x1141><DW_TAG_structure_type> DW_AT_name<task_struct> DW_AT_byte_size<0x1780>"

        die = _parse_die_line(line)

        assert die is not None
        assert die.offset == 0x1141
        assert die.attributes["byte_size"] == "0x1780"

    def test_the_compile_unit_length_suffix_is_discarded(self) -> None:
        """The CU line is ``<0><0x24997+0xb>``; the ``+0xb`` is a header length."""
        die = _parse_die_line("<0><0x24997+0xb><DW_TAG_compile_unit> DW_AT_name<m.c>")

        assert die is not None
        assert die.offset == 0x24997

    def test_a_decimal_compile_unit_length_suffix_is_discarded(self) -> None:
        die = _parse_die_line("<0><72827+11><DW_TAG_compile_unit> DW_AT_name<m.c>")

        assert die is not None
        assert die.offset == 72827

    @pytest.mark.parametrize("line", ["", "   ", ".debug_info", "not a die line", "<garbage>"])
    def test_non_die_lines_are_skipped_rather_than_refused(self, line: str) -> None:
        """Blank lines separate records in the 2.6.26 dialect; the banner opens both."""
        assert _parse_die_line(line) is None


class TestTypeRefResolution:
    """References are zero-padded where definitions are not."""

    def test_a_zero_padded_reference_matches_an_unpadded_definition(self) -> None:
        """``DW_AT_type<<0x0000bfc4>>`` must point at the DIE ``<1><0xbfc4>``."""
        ref = _type_ref({"type": "<0x0000bfc4>"}, cu_index=0)

        assert ref == TypeRef(0, 0xBFC4)

    def test_a_decimal_reference_resolves(self) -> None:
        assert _type_ref({"type": "<16056>"}, cu_index=0) == TypeRef(0, 16056)

    def test_an_absent_type_attribute_is_void(self) -> None:
        assert _type_ref({}, cu_index=0) is None

    def test_the_reference_is_scoped_to_the_current_compile_unit(self) -> None:
        assert _type_ref({"type": "<0x1d>"}, cu_index=1) == TypeRef(1, 0x1D)

    def test_padding_is_actually_present_in_the_real_file(self) -> None:
        """Guards the premise: if 4.19 stopped padding, this test should say so."""
        text = HEX_FIXTURE.read_text()

        assert "DW_AT_type<<0x0000" in text


class TestPerCompileUnitOffsets:
    """dwarfdump restarts its offset column at each compile unit."""

    def test_both_full_dialect_fixtures_have_one_compile_unit(self) -> None:
        """The fixtures are sliced from CU 0 only; the originals hold two."""
        for path in BOTH_FIXTURES:
            assert len(_load(path).compilation_units) == 1

    def test_colliding_offsets_in_two_units_stay_distinct(self) -> None:
        text = (
            "<0><0x0+0xb><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><0x1d><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<0x4>\n"
            "<0><0x24997+0xb><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><0x1d><DW_TAG_base_type> DW_AT_name<long> DW_AT_byte_size<0x8>\n"
        )

        profile = parse_dwarfdump(text)

        assert profile.compilation_units == ("a.c", "b.c")
        assert profile.types[TypeRef(0, 0x1D)].name == "int"
        assert profile.types[TypeRef(1, 0x1D)].name == "long"
        assert len(profile.types) == 2

    def test_a_member_reference_stays_inside_its_own_unit(self) -> None:
        text = (
            "<0><0x0+0xb><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><0x10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<0x4>\n"
            "<2><0x20><DW_TAG_member> DW_AT_name<f> DW_AT_type<<0x00000030>> "
            "DW_AT_data_member_location<0>\n"
            "<0><0x100+0xb><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><0x10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<0x8>\n"
        )

        profile = parse_dwarfdump(text)
        member = profile.types[TypeRef(0, 0x10)].members[0]

        assert member.type_ref == TypeRef(0, 0x30)


# --- Deduplication across compile units --------------------------------------


class TestDefinitionSelection:
    """A full definition always beats a forward declaration."""

    def test_a_forward_declaration_never_wins(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
            "<2><110><DW_TAG_member> DW_AT_name<f> DW_AT_data_member_location"
            "<DW_OP_plus_uconst 4>\n"
            "<0><900+11><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_declaration<yes(1)>\n"
        )

        profile = parse_dwarfdump(text)
        chosen = profile.aggregate("t")

        assert chosen is not None
        assert chosen.byte_size == 8
        assert chosen.member_offset("f") == 4

    def test_a_declaration_seen_first_is_still_not_chosen(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_declaration<yes(1)>\n"
            "<0><900+11><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
            "<2><110><DW_TAG_member> DW_AT_name<f> DW_AT_data_member_location"
            "<DW_OP_plus_uconst 4>\n"
        )

        profile = parse_dwarfdump(text)
        chosen = profile.aggregate("t")

        assert chosen is not None
        assert chosen.ref.cu_index == 1

    def test_the_fuller_of_two_definitions_wins(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
            "<0><900+11><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
            "<2><110><DW_TAG_member> DW_AT_name<f> DW_AT_data_member_location"
            "<DW_OP_plus_uconst 4>\n"
        )

        chosen = parse_dwarfdump(text).aggregate("t")

        assert chosen is not None
        assert len(chosen.members) == 1

    def test_ties_break_on_the_earliest_compile_unit(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
            "<0><900+11><DW_TAG_compile_unit> DW_AT_name<b.c>\n"
            "<1><100><DW_TAG_structure_type> DW_AT_name<t> DW_AT_byte_size<8>\n"
        )

        chosen = parse_dwarfdump(text).aggregate("t")

        assert chosen is not None
        assert chosen.ref == TypeRef(0, 100)

    def test_anonymous_aggregates_are_not_indexed_by_name(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><100><DW_TAG_union_type> DW_AT_byte_size<8>\n"
        )

        profile = parse_dwarfdump(text)

        assert profile.aggregates == {}
        assert TypeRef(0, 100) in profile.types

    def test_index_by_name_filters_on_kind(self) -> None:
        profile = _load(DECIMAL_FIXTURE)
        values = list(profile.types.values())

        only_enums = _index_by_name(values, frozenset({DwarfKind.ENUM}))

        assert "task_struct" not in only_enums
        assert all(profile.types[ref].kind is DwarfKind.ENUM for ref in only_enums.values())


class TestDefinitionRank:
    """The sort key `_index_by_name` compares with a bare ``>``."""

    def _stub(self, cu: int, off: int, members: int) -> object:
        from pakunoda.recovery.dwarfdump_profile import DwarfType

        return DwarfType(
            ref=TypeRef(cu, off),
            kind=DwarfKind.STRUCT,
            tag="DW_TAG_structure_type",
            name="t",
            members=tuple(DwarfMember(f"m{i}", None, i) for i in range(members)),
        )

    def test_more_members_ranks_higher(self) -> None:
        assert _definition_rank(self._stub(0, 10, 3)) > _definition_rank(  # type: ignore[arg-type]
            self._stub(0, 10, 1)  # type: ignore[arg-type]
        )

    def test_an_earlier_compile_unit_ranks_higher_on_a_tie(self) -> None:
        assert _definition_rank(self._stub(0, 10, 2)) > _definition_rank(  # type: ignore[arg-type]
            self._stub(1, 10, 2)  # type: ignore[arg-type]
        )

    def test_a_lower_offset_ranks_higher_on_a_full_tie(self) -> None:
        assert _definition_rank(self._stub(0, 10, 2)) > _definition_rank(  # type: ignore[arg-type]
            self._stub(0, 20, 2)  # type: ignore[arg-type]
        )

    def test_enumerators_count_as_detail(self) -> None:
        from pakunoda.recovery.dwarfdump_profile import DwarfType

        bare = DwarfType(TypeRef(0, 1), DwarfKind.ENUM, "DW_TAG_enumeration_type", "e")
        filled = DwarfType(
            TypeRef(0, 1),
            DwarfKind.ENUM,
            "DW_TAG_enumeration_type",
            "e",
            enumerators=(DwarfEnumerator("A", 0),),
        )

        assert _definition_rank(filled) > _definition_rank(bare)


# --- Arrays ------------------------------------------------------------------


class TestArrays:
    def test_the_count_is_the_upper_bound_plus_one(self) -> None:
        die = _Die(2, 0, "DW_TAG_subrange_type", {"upper_bound": "59"})

        assert _array_count(die) == 60

    def test_a_hex_upper_bound_reads_correctly(self) -> None:
        die = _Die(2, 0, "DW_TAG_subrange_type", {"upper_bound": "0x3b"})

        assert _array_count(die) == 60

    def test_a_subrange_with_no_upper_bound_has_no_count(self) -> None:
        """A flexible array member: ``char name[]``. Common in both files."""
        assert _array_count(_Die(2, 0, "DW_TAG_subrange_type", {})) is None

    def test_an_upper_bound_of_zero_means_one_element(self) -> None:
        assert _array_count(_Die(2, 0, "DW_TAG_subrange_type", {"upper_bound": "0"})) == 1

    def test_array_length_resolves_through_a_typedef(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_base_type> DW_AT_name<char> DW_AT_byte_size<1>\n"
            "<1><20><DW_TAG_array_type> DW_AT_type<<10>>\n"
            "<2><25><DW_TAG_subrange_type> DW_AT_upper_bound<15>\n"
            "<1><30><DW_TAG_typedef> DW_AT_name<alias> DW_AT_type<<20>>\n"
        )

        profile = parse_dwarfdump(text)
        member = DwarfMember("f", TypeRef(0, 30), 0)

        assert array_length(profile, member) == 16

    def test_array_length_resolves_through_a_const_qualifier(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_base_type> DW_AT_name<char> DW_AT_byte_size<1>\n"
            "<1><20><DW_TAG_array_type> DW_AT_type<<10>>\n"
            "<2><25><DW_TAG_subrange_type> DW_AT_upper_bound<7>\n"
            "<1><30><DW_TAG_const_type> DW_AT_type<<20>>\n"
        )

        profile = parse_dwarfdump(text)

        assert array_length(profile, DwarfMember("f", TypeRef(0, 30), 0)) == 8

    def test_array_length_is_none_for_a_non_array_member(self) -> None:
        profile = _load(DECIMAL_FIXTURE)
        task_struct = profile.aggregate("task_struct")
        assert task_struct is not None
        pid = task_struct.member("pid")
        assert pid is not None

        assert array_length(profile, pid) is None

    def test_array_length_is_none_for_a_void_member(self) -> None:
        profile = _load(DECIMAL_FIXTURE)

        assert array_length(profile, DwarfMember("f", None, 0)) is None


# --- Bitfields ---------------------------------------------------------------


class TestBitfields:
    """``DW_AT_bit_offset`` counts from the MSB; ISF wants the LSB."""

    def test_a_bitfield_member_keeps_all_three_raw_attributes(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_structure_type> DW_AT_name<d> DW_AT_byte_size<8>\n"
            "<2><20><DW_TAG_member> DW_AT_name<base1> DW_AT_byte_size<4> "
            "DW_AT_bit_size<8> DW_AT_bit_offset<24> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
        )

        member = parse_dwarfdump(text).types[TypeRef(0, 10)].members[0]

        assert member.is_bitfield
        assert member.bit_size == 8
        assert member.bit_offset == 24
        assert member.storage_size == 4
        assert member.offset == 4

    def test_the_little_endian_position_counts_from_the_lsb(self) -> None:
        """A 4-byte unit, 8 bits wide, MSB offset 24 -> LSB position 0."""
        member = DwarfMember("f", None, 0, bit_size=8, bit_offset=24, storage_size=4)

        assert member.bit_position(little_endian=True) == 0

    def test_a_second_little_endian_position(self) -> None:
        member = DwarfMember("f", None, 0, bit_size=4, bit_offset=20, storage_size=4)

        assert member.bit_position(little_endian=True) == 8

    def test_a_big_endian_target_uses_the_dwarf_value_unchanged(self) -> None:
        member = DwarfMember("f", None, 0, bit_size=8, bit_offset=24, storage_size=4)

        assert member.bit_position(little_endian=False) == 24

    def test_a_non_bitfield_refuses_to_report_a_bit_position(self) -> None:
        member = DwarfMember("f", None, 0)

        with pytest.raises(DwarfDumpFormatError, match="not a bitfield"):
            member.bit_position(little_endian=True)

    def test_a_bitfield_without_a_storage_size_is_refused(self) -> None:
        member = DwarfMember("f", None, 0, bit_size=8, bit_offset=24)

        with pytest.raises(DwarfDumpFormatError, match="no DW_AT_byte_size"):
            member.bit_position(little_endian=True)

    def test_a_non_bitfield_member_carries_no_storage_size(self) -> None:
        """``storage_size`` is only meaningful for a bitfield, so it stays None."""
        profile = _load(HEX_FIXTURE)
        task_struct = profile.aggregate("task_struct")
        assert task_struct is not None
        pid = task_struct.member("pid")
        assert pid is not None

        assert not pid.is_bitfield
        assert pid.storage_size is None

    def test_the_real_4_19_task_struct_has_bitfields(self) -> None:
        """Guards the premise that this fixture exercises the bitfield path."""
        task_struct = _load(HEX_FIXTURE).aggregate("task_struct")
        assert task_struct is not None

        bitfields = [m for m in task_struct.members if m.is_bitfield]

        assert bitfields
        assert all(m.storage_size is not None for m in bitfields)


# --- Anonymous members -------------------------------------------------------


class TestAnonymousMembers:
    """Kept, not dropped: dropping them is a prototype defect to avoid."""

    def test_an_unnamed_member_is_retained_with_its_type_reference(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_union_type> DW_AT_byte_size<8>\n"
            "<1><20><DW_TAG_structure_type> DW_AT_name<outer> DW_AT_byte_size<8>\n"
            "<2><30><DW_TAG_member> DW_AT_type<<10>> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        )

        outer = parse_dwarfdump(text).aggregate("outer")
        assert outer is not None
        (member,) = outer.members

        assert member.is_anonymous
        assert member.name is None
        assert member.type_ref == TypeRef(0, 10)

    def test_the_anonymous_members_type_is_reachable_for_flattening(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_union_type> DW_AT_byte_size<8>\n"
            "<2><15><DW_TAG_member> DW_AT_name<inner> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
            "<1><20><DW_TAG_structure_type> DW_AT_name<outer> DW_AT_byte_size<8>\n"
            "<2><30><DW_TAG_member> DW_AT_type<<10>> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
        )

        profile = parse_dwarfdump(text)
        outer = profile.aggregate("outer")
        assert outer is not None

        nested = profile.resolve(outer.members[0].type_ref)

        assert nested is not None
        assert nested.kind is DwarfKind.UNION
        assert nested.member_offset("inner") == 0

    def test_member_offsets_omits_anonymous_members(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><20><DW_TAG_structure_type> DW_AT_name<outer> DW_AT_byte_size<8>\n"
            "<2><30><DW_TAG_member> DW_AT_data_member_location<DW_OP_plus_uconst 0>\n"
            "<2><40><DW_TAG_member> DW_AT_name<named> "
            "DW_AT_data_member_location<DW_OP_plus_uconst 4>\n"
        )

        outer = parse_dwarfdump(text).aggregate("outer")

        assert outer is not None
        assert len(outer.members) == 2
        assert outer.member_offsets == {"named": 4}

    def test_the_real_4_19_file_contains_anonymous_members(self) -> None:
        """Guards the premise; the full file has 137 of them."""
        profile = _load(HEX_FIXTURE)

        anonymous = [m for t in profile.types.values() for m in t.members if m.is_anonymous]

        assert anonymous

    def test_a_member_with_no_location_defaults_to_offset_zero(self) -> None:
        """What a union member looks like: no DW_AT_data_member_location."""
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><20><DW_TAG_union_type> DW_AT_name<u> DW_AT_byte_size<8>\n"
            "<2><30><DW_TAG_member> DW_AT_name<a>\n"
        )

        union = parse_dwarfdump(text).aggregate("u")

        assert union is not None
        assert union.member_offset("a") == 0


# --- Enums -------------------------------------------------------------------


class TestEnums:
    def test_enumerators_are_read_in_order(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_enumeration_type> DW_AT_name<module_state> DW_AT_byte_size<4>\n"
            "<2><20><DW_TAG_enumerator> DW_AT_name<MODULE_STATE_LIVE> DW_AT_const_value<0>\n"
            "<2><30><DW_TAG_enumerator> DW_AT_name<MODULE_STATE_COMING> DW_AT_const_value<1>\n"
        )

        enum = parse_dwarfdump(text).enum("module_state")

        assert enum is not None
        assert enum.byte_size == 4
        assert enum.enumerators == (
            DwarfEnumerator("MODULE_STATE_LIVE", 0),
            DwarfEnumerator("MODULE_STATE_COMING", 1),
        )

    def test_the_real_2_6_26_module_state_enum_is_read(self) -> None:
        enum = _load(DECIMAL_FIXTURE).enum("module_state")

        assert enum is not None
        assert enum.byte_size == 4
        assert enum.enumerators[0] == DwarfEnumerator("MODULE_STATE_LIVE", 0)

    def test_a_negative_enumerator_value_is_kept(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_enumeration_type> DW_AT_name<e> DW_AT_byte_size<4>\n"
            "<2><20><DW_TAG_enumerator> DW_AT_name<NEG> DW_AT_const_value<-1>\n"
        )

        enum = parse_dwarfdump(text).enum("e")

        assert enum is not None
        assert enum.enumerators == (DwarfEnumerator("NEG", -1),)

    def test_an_enumerator_with_an_unreadable_value_is_dropped(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_enumeration_type> DW_AT_name<e> DW_AT_byte_size<4>\n"
            "<2><20><DW_TAG_enumerator> DW_AT_name<OK> DW_AT_const_value<1>\n"
            "<2><30><DW_TAG_enumerator> DW_AT_name<BAD> DW_AT_const_value<0180c2000000>\n"
        )

        enum = parse_dwarfdump(text).enum("e")

        assert enum is not None
        assert enum.enumerators == (DwarfEnumerator("OK", 1),)

    def test_an_unnamed_enumerator_is_dropped(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_enumeration_type> DW_AT_name<e> DW_AT_byte_size<4>\n"
            "<2><20><DW_TAG_enumerator> DW_AT_const_value<1>\n"
        )

        enum = parse_dwarfdump(text).enum("e")

        assert enum is not None
        assert enum.enumerators == ()

    def test_an_enum_records_its_underlying_type_where_stated(self) -> None:
        """The 4.19 dialect adds DW_AT_type to enumeration DIEs; 2.6.26 does not."""
        text = (
            "<0><0x0+0xb><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><0x1d><DW_TAG_base_type> DW_AT_name<unsigned int> DW_AT_byte_size<0x4>\n"
            "<1><0x30><DW_TAG_enumeration_type> DW_AT_name<e> DW_AT_byte_size<0x4> "
            "DW_AT_type<<0x0000001d>>\n"
        )

        enum = parse_dwarfdump(text).enum("e")

        assert enum is not None
        assert enum.target == TypeRef(0, 0x1D)


# --- Qualifier stripping -----------------------------------------------------


class TestStripQualifiers:
    def test_a_typedef_chain_resolves_to_the_struct(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<8>\n"
            "<1><20><DW_TAG_typedef> DW_AT_name<t1> DW_AT_type<<10>>\n"
            "<1><30><DW_TAG_typedef> DW_AT_name<t2> DW_AT_type<<20>>\n"
        )

        profile = parse_dwarfdump(text)
        resolved = profile.strip_qualifiers(TypeRef(0, 30))

        assert resolved is not None
        assert resolved.name == "s"

    def test_const_and_volatile_are_both_transparent(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<4>\n"
            "<1><20><DW_TAG_const_type> DW_AT_type<<10>>\n"
            "<1><30><DW_TAG_volatile_type> DW_AT_type<<20>>\n"
        )

        resolved = parse_dwarfdump(text).strip_qualifiers(TypeRef(0, 30))

        assert resolved is not None
        assert resolved.name == "int"

    def test_restrict_is_transparent_too(self) -> None:
        """RESTRICT missing from the chain is a named prototype defect."""
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<4>\n"
            "<1><20><DW_TAG_restrict_type> DW_AT_type<<10>>\n"
        )

        resolved = parse_dwarfdump(text).strip_qualifiers(TypeRef(0, 20))

        assert resolved is not None
        assert resolved.name == "int"

    def test_a_pointer_is_not_stripped(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_base_type> DW_AT_name<int> DW_AT_byte_size<4>\n"
            "<1><20><DW_TAG_pointer_type> DW_AT_byte_size<4> DW_AT_type<<10>>\n"
        )

        resolved = parse_dwarfdump(text).strip_qualifiers(TypeRef(0, 20))

        assert resolved is not None
        assert resolved.kind is DwarfKind.POINTER

    def test_a_chain_ending_in_void_resolves_to_none(self) -> None:
        text = "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n<1><20><DW_TAG_const_type>\n"

        assert parse_dwarfdump(text).strip_qualifiers(TypeRef(0, 20)) is None

    def test_a_dangling_reference_resolves_to_none(self) -> None:
        profile = _load(DECIMAL_FIXTURE)

        assert profile.strip_qualifiers(TypeRef(0, 999_999_999)) is None

    def test_a_none_reference_resolves_to_none(self) -> None:
        assert _load(DECIMAL_FIXTURE).strip_qualifiers(None) is None

    def test_a_qualifier_cycle_terminates(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_typedef> DW_AT_name<a> DW_AT_type<<20>>\n"
            "<1><20><DW_TAG_typedef> DW_AT_name<b> DW_AT_type<<10>>\n"
        )

        resolved = parse_dwarfdump(text).strip_qualifiers(TypeRef(0, 10))

        assert resolved is not None
        assert resolved.name in {"a", "b"}


# --- Lookup helpers ----------------------------------------------------------


class TestLookupHelpers:
    def test_resolve_returns_none_for_none(self) -> None:
        assert _load(DECIMAL_FIXTURE).resolve(None) is None

    def test_resolve_returns_none_for_an_unknown_reference(self) -> None:
        assert _load(DECIMAL_FIXTURE).resolve(TypeRef(9, 9)) is None

    def test_aggregate_returns_none_for_an_unknown_name(self) -> None:
        assert _load(DECIMAL_FIXTURE).aggregate("no_such_struct") is None

    def test_enum_returns_none_for_an_unknown_name(self) -> None:
        assert _load(DECIMAL_FIXTURE).enum("no_such_enum") is None

    def test_base_type_reads_a_named_base_type(self) -> None:
        base = _load(DECIMAL_FIXTURE).base_type("long unsigned int")

        assert base is not None
        assert base.byte_size == 4
        assert base.encoding == "DW_ATE_unsigned"

    def test_base_type_returns_none_for_an_unknown_name(self) -> None:
        assert _load(DECIMAL_FIXTURE).base_type("no_such_base") is None

    def test_is_aggregate_is_true_for_structs_and_unions_only(self) -> None:
        profile = _load(DECIMAL_FIXTURE)
        task_struct = profile.aggregate("task_struct")
        base = profile.base_type("long unsigned int")

        assert task_struct is not None
        assert base is not None
        assert task_struct.is_aggregate
        assert not base.is_aggregate

    def test_member_returns_none_for_an_unknown_member(self) -> None:
        task_struct = _load(DECIMAL_FIXTURE).aggregate("task_struct")

        assert task_struct is not None
        assert task_struct.member("no_such_field") is None

    def test_member_offsets_preserves_declaration_order(self) -> None:
        module = _load(DECIMAL_FIXTURE).aggregate("module")

        assert module is not None
        assert list(module.member_offsets)[:3] == ["state", "list", "name"]

    def test_struct_layout_returns_size_and_offsets(self) -> None:
        size, offsets = struct_layout(_load(DECIMAL_FIXTURE), "task_struct")

        assert size == 1052
        assert offsets["comm"] == 553

    def test_struct_layout_is_empty_for_an_absent_type(self) -> None:
        assert struct_layout(_load(DECIMAL_FIXTURE), "cred") == (None, {})

    def test_an_other_kind_is_kept_rather_than_dropped(self) -> None:
        """A subroutine type must resolve, so a pointer to it does not dangle."""
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_subroutine_type> DW_AT_prototyped<yes(1)>\n"
        )

        resolved = parse_dwarfdump(text).resolve(TypeRef(0, 10))

        assert resolved is not None
        assert resolved.kind is DwarfKind.OTHER
        assert resolved.tag == "DW_TAG_subroutine_type"


class TestPointerSize:
    def test_a_single_agreed_width_is_reported(self) -> None:
        from pakunoda.recovery.dwarfdump_profile import DwarfType

        pointers = [
            DwarfType(TypeRef(0, i), DwarfKind.POINTER, "DW_TAG_pointer_type", byte_size=4)
            for i in range(3)
        ]

        assert _pointer_size(pointers) == 4

    def test_disagreeing_widths_report_unknown_rather_than_a_vote(self) -> None:
        from pakunoda.recovery.dwarfdump_profile import DwarfType

        pointers = [
            DwarfType(TypeRef(0, 1), DwarfKind.POINTER, "DW_TAG_pointer_type", byte_size=4),
            DwarfType(TypeRef(0, 2), DwarfKind.POINTER, "DW_TAG_pointer_type", byte_size=8),
        ]

        assert _pointer_size(pointers) is None

    def test_no_pointer_types_reports_unknown(self) -> None:
        assert _pointer_size([]) is None

    def test_the_2_6_26_file_agrees_on_four_bytes_across_818_pointers(self) -> None:
        """Measured: all 818 pointer types in the full file carry byte_size 4."""
        profile = _load(DECIMAL_FIXTURE)

        widths = {t.byte_size for t in profile.types.values() if t.kind is DwarfKind.POINTER}

        assert widths == {4}
        assert profile.pointer_size == 4


# --- Producer / provenance ---------------------------------------------------


class TestProducerAndProvenance:
    def test_the_4_19_producer_records_the_32_bit_target(self) -> None:
        flags = compilation_flags(_load(HEX_FIXTURE))

        assert "-m32" in flags
        assert "-march=geode" in flags

    def test_the_2_6_26_producer_records_no_flags(self) -> None:
        """gcc 4.1 did not put its command line in DW_AT_producer."""
        profile = _load(DECIMAL_FIXTURE)

        assert profile.producer is not None
        assert "GNU C 4.1.3" in profile.producer
        assert compilation_flags(profile) == ()

    def test_compilation_flags_is_empty_when_there_is_no_producer(self) -> None:
        text = "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"

        assert compilation_flags(parse_dwarfdump(text)) == ()

    def test_the_compile_unit_name_is_recorded(self) -> None:
        units = _load(DECIMAL_FIXTURE).compilation_units

        assert len(units) == 1
        assert units[0].endswith("module.c")

    def test_the_provenance_tag_names_the_donor_file(self) -> None:
        assert PROVENANCE == "dwarfdump module.dwarf"


# --- Refusals ----------------------------------------------------------------


class TestRefusals:
    def test_a_file_with_no_compile_unit_is_refused(self) -> None:
        text = "<1><10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<8>\n"

        with pytest.raises(DwarfDumpFormatError, match="DIE before any DW_TAG_compile_unit"):
            parse_dwarfdump(text)

    def test_a_text_with_no_dies_at_all_is_refused(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="no DW_TAG_"):
            parse_dwarfdump("just some text\n")

    def test_a_malformed_byte_size_is_refused_not_silently_zeroed(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<huge>\n"
        )

        with pytest.raises(DwarfDumpFormatError, match="byte_size"):
            parse_dwarfdump(text)

    def test_a_malformed_member_location_is_refused(self) -> None:
        text = (
            "<0><0+11><DW_TAG_compile_unit> DW_AT_name<a.c>\n"
            "<1><10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<8>\n"
            "<2><20><DW_TAG_member> DW_AT_name<f> DW_AT_data_member_location<nope>\n"
        )

        with pytest.raises(DwarfDumpFormatError, match="data_member_location"):
            parse_dwarfdump(text)

    def test_every_refusal_is_catchable_as_a_parse_error(self) -> None:
        from pakunoda.errors import ParseError

        with pytest.raises(ParseError):
            parse_dwarfdump("nothing here")

    def test_a_missing_file_is_refused_with_its_path(self) -> None:
        missing = FIXTURES / "does_not_exist.dwarf"

        with pytest.raises(DwarfDumpFormatError, match="cannot read"):
            load_dwarfdump(missing)

    def test_a_directory_is_refused_rather_than_crashing(self) -> None:
        with pytest.raises(DwarfDumpFormatError, match="cannot read"):
            load_dwarfdump(FIXTURES)

    def test_undecodable_bytes_do_not_cost_the_layouts(self, tmp_path: pathlib.Path) -> None:
        """A build host's non-UTF-8 comp-dir must not lose the whole file."""
        path = tmp_path / "odd.dwarf"
        path.write_bytes(
            b"<0><0+11><DW_TAG_compile_unit> DW_AT_name<\xff\xfe.c>\n"
            b"<1><10><DW_TAG_structure_type> DW_AT_name<s> DW_AT_byte_size<8>\n"
        )

        profile = load_dwarfdump(path)

        assert profile.aggregate("s") is not None


# --- Whole-file shape --------------------------------------------------------


class TestWholeFileShape:
    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_the_fixture_parses_into_a_populated_profile(self, path: pathlib.Path) -> None:
        profile = _load(path)

        assert profile.types
        assert profile.aggregates
        assert profile.base_types

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_every_type_is_keyed_by_its_own_reference(self, path: pathlib.Path) -> None:
        profile = _load(path)

        assert all(ref == value.ref for ref, value in profile.types.items())

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_every_indexed_name_resolves_to_a_type_of_the_right_kind(
        self, path: pathlib.Path
    ) -> None:
        profile = _load(path)

        for name, ref in profile.aggregates.items():
            resolved = profile.resolve(ref)
            assert resolved is not None, name
            assert resolved.is_aggregate
            assert resolved.name == name
            assert not resolved.is_declaration

    @pytest.mark.parametrize("path", BOTH_FIXTURES, ids=lambda p: p.stem)
    def test_no_member_offset_is_negative(self, path: pathlib.Path) -> None:
        """Guards against believing dwarfdump's parenthesised signed gloss."""
        profile = _load(path)

        assert all(m.offset >= 0 for t in profile.types.values() for m in t.members)

    def test_parsing_is_idempotent(self) -> None:
        text = DECIMAL_FIXTURE.read_text()

        first = parse_dwarfdump(text)
        second = parse_dwarfdump(text)

        assert first.types == second.types
        assert first.aggregates == second.aggregates


# --- Equivalence with the full donor files -----------------------------------


@pytest.mark.skipif(
    not FULL_DECIMAL.exists(),
    reason=f"{FULL_DECIMAL.name} (2.6.26 donor) not on this machine",
)
class TestFullDecimalDonorFile:
    """The committed fixture must give the same numbers as the 1.0 MB original."""

    def test_the_full_file_reproduces_the_measured_table(self) -> None:
        profile = load_dwarfdump(FULL_DECIMAL)
        task_struct = profile.aggregate("task_struct")
        assert task_struct is not None

        assert task_struct.byte_size == 1052
        assert task_struct.member_offsets["comm"] == 553
        assert task_struct.member_offset("pid") == 272
        assert task_struct.member_offset("tgid") == 276
        assert task_struct.member_offset("tasks") == 212
        assert task_struct.member_offset("mm") == 236
        assert task_struct.member_offset("active_mm") == 240
        assert task_struct.member_offset("files") == 732
        assert task_struct.member_offset("fs") == 728
        assert task_struct.member_offset("cred") is None
        assert task_struct.member_offset("uid") == 468

    def test_the_full_file_is_missing_exactly_cred_and_idr(self) -> None:
        assert load_dwarfdump(FULL_DECIMAL).missing_aggregates() == ("cred", "idr")

    def test_the_full_file_holds_two_compile_units(self) -> None:
        """The fixture keeps only CU 0; the original has module.c and module.mod.c."""
        units = load_dwarfdump(FULL_DECIMAL).compilation_units

        assert len(units) == 2
        assert units[0].endswith("module.c")
        assert units[1].endswith("module.mod.c")

    def test_all_818_pointer_types_are_four_bytes(self) -> None:
        profile = load_dwarfdump(FULL_DECIMAL)

        pointers = [t for t in profile.types.values() if t.kind is DwarfKind.POINTER]

        assert len(pointers) == 818
        assert {t.byte_size for t in pointers} == {4}
        assert profile.pointer_size == 4

    def test_the_fixture_and_the_original_agree_on_every_shared_layout(self) -> None:
        full = load_dwarfdump(FULL_DECIMAL)
        sliced = _load(DECIMAL_FIXTURE)

        for name in sliced.aggregates:
            assert struct_layout(sliced, name) == struct_layout(full, name), name

    def test_the_declaration_in_the_second_unit_does_not_win(self) -> None:
        """CU 1 holds task_struct as a bare DW_AT_declaration."""
        profile = load_dwarfdump(FULL_DECIMAL)
        chosen = profile.aggregate("task_struct")

        declarations = [
            t for t in profile.types.values() if t.name == "task_struct" and t.is_declaration
        ]

        assert declarations
        assert chosen is not None
        assert not chosen.is_declaration
        assert chosen.ref.cu_index == 0


@pytest.mark.skipif(
    not os.environ.get("PAKUNODA_DWARF_419"),
    reason="PAKUNODA_DWARF_419 not set — skipping full 4.19 donor test",
)
class TestFullHexDonorFile:
    """The 4.19 original lives in a zip outside the repo.

    Point ``PAKUNODA_DWARF_419`` at an extracted copy of
    ``volatility/tools/linux/module.dwarf`` from
    ``Debian_4.19.0-12-686_profile.zip`` to run these.
    """

    def _profile(self) -> DwarfProfile:
        path = pathlib.Path(os.environ["PAKUNODA_DWARF_419"])
        if not path.exists():
            pytest.skip(f"{path} not available")
        return load_dwarfdump(path)

    def test_the_full_file_reproduces_the_measured_table(self) -> None:
        task_struct = self._profile().aggregate("task_struct")
        assert task_struct is not None

        assert task_struct.byte_size == 6016
        assert task_struct.member_offset("comm") == 1164
        assert task_struct.member_offset("pid") == 908
        assert task_struct.member_offset("tgid") == 912
        assert task_struct.member_offset("tasks") == 748
        assert task_struct.member_offset("mm") == 788
        assert task_struct.member_offset("active_mm") == 792
        assert task_struct.member_offset("files") == 1208
        assert task_struct.member_offset("fs") == 1204
        assert task_struct.member_offset("cred") == 1160

    def test_the_full_file_defines_1292_structure_dies(self) -> None:
        """Measured with grep on the original; a sanity check on coverage."""
        profile = self._profile()

        structures = [t for t in profile.types.values() if t.tag == "DW_TAG_structure_type"]

        assert len(structures) == 1292

    def test_the_fixture_and_the_original_agree_on_every_shared_layout(self) -> None:
        full = self._profile()
        sliced = _load(HEX_FIXTURE)

        for name in sliced.aggregates:
            assert struct_layout(sliced, name) == struct_layout(full, name), name


class TestFoldArrayCount:
    """`_fold_array_count` folds one `DW_TAG_subrange_type` into the running count.

    C lays a multi-dimensional array out contiguously, so the flattened element
    count is the product of the per-dimension counts.  Keeping only the last
    subrange -- what this helper replaced -- sized ``radix_tree_node.tags``
    (``unsigned long tags[3][1]``) at 8 bytes instead of 24, and the donor's own
    ``DW_AT_byte_size`` for that struct is what settles it: member offset 552
    plus 24 is exactly 576.
    """

    def test_the_first_dimension_starts_the_count(self) -> None:
        assert _fold_array_count(None, 3) == 3

    def test_a_second_dimension_multiplies_rather_than_replaces(self) -> None:
        # radix_tree_node.tags: unsigned long tags[3][1] -> 3 elements, not 1.
        assert _fold_array_count(_fold_array_count(None, 3), 1) == 3

    def test_three_dimensions_fold_left_to_right(self) -> None:
        count = None
        for dimension in (13, 8, 2):
            count = _fold_array_count(count, dimension)

        assert count == 208

    def test_an_unbounded_dimension_makes_the_whole_count_unknown(self) -> None:
        assert _fold_array_count(65, None) is None

    def test_a_bounded_dimension_after_an_unbounded_one_reports_its_own_count(self) -> None:
        """The documented ambiguity: ``None`` also means "nothing folded yet".

        C admits this only as ``x[][4]``, which neither donor file contains, and
        both readings tell a caller the same thing -- do not trust this length.
        """
        assert _fold_array_count(None, 4) == 4

