"""Tests for the structural type-section walk in `parsers.btf.shape`.

The walk is what tells a real type section from the fields of an in-memory
`struct btf` whose header copy tiles perfectly. Measured on a kernel 7.0.12
image, one such copy was accepted as a kernel-sized BTF and ended the scan
before the real vmlinux BTF was reached.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.parsers.btf.header import decode_btf_sections
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.layout import BTFLayoutTable, layout_table_for
from pakunoda.parsers.btf.shape import (
    BTF_TYPE_RECORD_SIZE,
    TypeSectionDefect,
    find_type_section_defect,
)
from tests.fixtures.generate_fixtures import (
    ABI_MIPS32BE,
    DEFAULT_ABI,
    SyntheticAbi,
    builtin_layout_section,
    filler_btf_types,
    generate_bitfield_btf,
    generate_enum_btf,
    generate_modern_btf,
    generate_struct_btf,
    make_btf_blob,
    make_btf_type,
    struct_btf_lookalike_types,
)

LE = Endianness.LITTLE.value
BUILTIN = BTFLayoutTable.builtin()
FIXTURE_BTF_FILES = sorted((Path(__file__).parents[3] / "fixtures").rglob("*.btf"))


def _defect_of(blob: bytes, abi: SyntheticAbi = DEFAULT_ABI) -> TypeSectionDefect | None:
    """Walk *blob*'s type section with the layout table the parser would use."""
    endian = abi.endianness.value
    hdr_len = struct.unpack_from(f"{endian}I", blob, 4)[0]
    sections = decode_btf_sections(blob[:hdr_len], hdr_len, endian)
    assert sections is not None
    start = hdr_len + sections.type_off
    types = blob[start : start + sections.type_len]
    return find_type_section_defect(types, layout_table_for(blob, sections, endian), endian)


def _int_record() -> bytes:
    return make_btf_type(1, BTFKind.INT, 0, 4) + struct.pack("<I", 32)


class TestWellFormedSectionsPass:
    @pytest.mark.parametrize(
        "blob",
        [generate_struct_btf(), generate_bitfield_btf(), generate_enum_btf()],
        ids=["struct", "bitfield", "enum"],
    )
    def test_classic_24_byte_blobs(self, blob: bytes) -> None:
        assert _defect_of(blob) is None

    def test_modern_32_byte_layout_blob(self) -> None:
        assert _defect_of(generate_modern_btf()) is None

    def test_big_endian_blob(self) -> None:
        assert _defect_of(generate_struct_btf(abi=ABI_MIPS32BE), ABI_MIPS32BE) is None

    def test_split_btf_like_blob_with_names_past_its_own_strings(self) -> None:
        """Module BTF names index the base string table; that is not a defect."""
        types = make_btf_type(0x40000, BTFKind.INT, 0, 4) + struct.pack("<I", 32)
        types += make_btf_type(0x40010, BTFKind.STRUCT, 1, 4)
        types += struct.pack("<III", 0x40020, 0x10001, 0)
        blob = make_btf_blob(types, b"module_name\x00")
        assert _defect_of(blob) is None

    def test_an_empty_section_has_no_defect(self) -> None:
        assert find_type_section_defect(b"", BUILTIN, LE) is None

    def test_filler_records_tile_exactly(self) -> None:
        assert find_type_section_defect(filler_btf_types(4096 + 12), BUILTIN, LE) is None

    def test_unknown_kind_described_by_the_layout_section_passes(self) -> None:
        """Kind 127 is sizeable once the blob's own layout section covers it."""
        rows = tuple((0, 0) for _ in range(len(BTFKind), 127)) + ((4, 8),)
        types = make_btf_type(0, 127, 2, 0) + b"\x00" * (4 + 2 * 8) + _int_record()
        blob = make_btf_blob(types, b"\x00x\x00", layout_data=builtin_layout_section(extra=rows))
        assert _defect_of(blob) is None


def _record_then_int(record: bytes) -> bytes:
    """*record* followed by an INT, so a mis-sized payload shifts the INT."""
    return record + _int_record()


class TestEveryKindIsSizedLikeTheKernel:
    """One well-formed record per kind whose payload rule is easy to get wrong.

    Each is followed by an INT, so a walk that sizes the record wrongly lands
    mid-payload, reads a garbage kind or runs off the end, and reports it.
    """

    @pytest.mark.parametrize(
        "record",
        [
            # FUNC: vlen is the linkage (static/global/extern), not a count.
            make_btf_type(1, BTFKind.FUNC, 1, 2),
            make_btf_type(1, BTFKind.FUNC, 2, 2),
            # FWD: kflag picks struct/union; there is no payload either way.
            make_btf_type(1, BTFKind.FWD, 0, 0, kflag=1),
            # VAR: one 4-byte linkage word.
            make_btf_type(1, BTFKind.VAR, 0, 1) + struct.pack("<I", 1),
            # DATASEC: vlen 12-byte btf_var_secinfo entries.
            make_btf_type(1, BTFKind.DATASEC, 2, 16) + struct.pack("<III", 1, 0, 8) * 2,
            # ENUM64: vlen 12-byte btf_enum64 entries.
            make_btf_type(1, BTFKind.ENUM64, 2, 8) + struct.pack("<III", 1, 0, 1) * 2,
            # DECL_TAG: one 4-byte component_idx.
            make_btf_type(1, BTFKind.DECL_TAG, 0, 1) + struct.pack("<i", -1),
            # TYPE_TAG: no payload.
            make_btf_type(1, BTFKind.TYPE_TAG, 0, 1),
        ],
        ids=[
            "func-vlen1",
            "func-vlen2",
            "fwd-kflag",
            "var",
            "datasec",
            "enum64",
            "decl_tag",
            "type_tag",
        ],
    )
    def test_record_tiles(self, record: bytes) -> None:
        assert find_type_section_defect(_record_then_int(record), BUILTIN, LE) is None


class TestParserFixturesPass:
    """Every checked-in `.btf` fixture the parser accepts must also walk clean."""

    def test_fixtures_exist(self) -> None:
        assert FIXTURE_BTF_FILES, "no .btf fixtures found under tests/fixtures"

    @pytest.mark.parametrize("path", FIXTURE_BTF_FILES, ids=lambda p: p.name)
    def test_fixture_type_section_tiles(self, path: Path) -> None:
        assert _defect_of(path.read_bytes()) is None


class TestDefectsAreReported:
    def test_kind_zero_record_is_rejected(self) -> None:
        types = _int_record() + make_btf_type(1, BTFKind.VOID, 0, 0)
        defect = find_type_section_defect(types, BUILTIN, LE)
        assert defect == TypeSectionDefect(
            type_id=2, offset=16, reason="kind 0 (BTF_KIND_UNKN) is never a type record"
        )

    def test_kind_127_without_a_layout_section_is_rejected(self) -> None:
        types = _int_record() + make_btf_type(0, 127, 0, 0)
        defect = find_type_section_defect(types, BUILTIN, LE)
        assert defect is not None
        assert (defect.type_id, defect.offset) == (2, 16)
        assert "kind 127" in defect.reason

    def test_truncated_payload_is_rejected(self) -> None:
        # A STRUCT declaring two members but carrying one.
        types = make_btf_type(1, BTFKind.STRUCT, 2, 4) + struct.pack("<III", 1, 1, 0)
        defect = find_type_section_defect(types, BUILTIN, LE)
        assert defect is not None
        assert (defect.type_id, defect.offset) == (1, 0)
        assert "past the end" in defect.reason

    def test_trailing_slack_shorter_than_a_record_is_rejected(self) -> None:
        types = _int_record() + b"\x00" * 4
        defect = find_type_section_defect(types, BUILTIN, LE)
        assert defect is not None
        assert (defect.type_id, defect.offset) == (2, 16)
        assert "trailing" in defect.reason

    def test_trailing_slack_of_a_whole_record_is_rejected(self) -> None:
        types = _int_record() + b"\x00" * BTF_TYPE_RECORD_SIZE
        defect = find_type_section_defect(types, BUILTIN, LE)
        assert defect is not None and defect.type_id == 2

    def test_a_record_header_cut_short_is_rejected(self) -> None:
        defect = find_type_section_defect(_int_record()[:8], BUILTIN, LE)
        assert defect is not None
        assert (defect.type_id, defect.offset) == (1, 0)

    def test_struct_btf_lookalike_is_rejected_at_the_first_record(self) -> None:
        """The measured false positive: `struct btf` fields behind a header copy."""
        blob = make_btf_blob(struct_btf_lookalike_types(4096), b"\x00" * 4096)
        defect = _defect_of(blob)
        assert defect is not None
        assert (defect.type_id, defect.offset) == (1, 0)
        assert "kind 0" in defect.reason

    def test_big_endian_bytes_read_little_endian_are_rejected(self) -> None:
        types = make_btf_type(1, BTFKind.INT, 0, 4, abi=ABI_MIPS32BE)
        types += ABI_MIPS32BE.pack("I", 32)
        assert find_type_section_defect(types, BUILTIN, LE) is not None
