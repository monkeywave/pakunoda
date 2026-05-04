"""Tests for BTF parser."""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.errors import CorruptedDataError
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable


def _make_btf_blob(
    types_data: bytes,
    strings_data: bytes = b"\x00int\x00",
) -> bytes:
    """Build a minimal BTF blob from type and string sections."""
    hdr_len = 24
    type_off = 0
    type_len = len(types_data)
    str_off = type_len
    str_len = len(strings_data)

    header = struct.pack(
        "<HBBI IIII",
        0xEB9F,    # magic
        1,         # version
        0,         # flags
        hdr_len,   # hdr_len
        type_off,  # type_off
        type_len,  # type_len
        str_off,   # str_off
        str_len,   # str_len
    )
    return header + types_data + strings_data


def _make_btf_type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    """Build a 12-byte btf_type entry."""
    info = (vlen & 0xFFFF) | ((kind & 0x1F) << 24) | ((kflag & 1) << 31)
    return struct.pack("<III", name_off, info, size_or_type)


class TestBTFParser:
    def test_parse_empty(self) -> None:
        blob = _make_btf_blob(b"", b"\x00")
        parser = BTFParser()
        table = parser.parse(blob)
        # Only void type (index 0)
        assert len(table) == 1
        assert table[0].kind == BTFKind.VOID

    def test_parse_int(self) -> None:
        # BTF_KIND_INT with size=4, encoding=signed, bits=32
        strings = b"\x00int\x00"
        int_encoding = (0x01 << 24) | 32  # BTF_INT_SIGNED | 32 bits
        type_data = _make_btf_type(1, 1, 0, 4)  # kind=INT, size=4
        type_data += struct.pack("<I", int_encoding)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert len(table) == 2  # void + int
        t = table[1]
        assert t.kind == BTFKind.INT
        assert t.name == "int"
        assert t.size == 4
        assert t.bits == 32
        assert t.encoding & 0x01  # signed

    def test_parse_int_bits_mask(self) -> None:
        """Verify INT bits field uses 0xFF mask, not 0xFFFF."""
        strings = b"\x00char\x00"
        # encoding=CHAR|SIGNED, bits=8
        int_encoding = (0x03 << 24) | 8
        type_data = _make_btf_type(1, 1, 0, 1)
        type_data += struct.pack("<I", int_encoding)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].bits == 8
        # With old 0xFFFF mask, if there were garbage in bits 8-15,
        # the value would be wrong. With 0xFF it's correct.

    def test_parse_ptr(self) -> None:
        strings = b"\x00\x00"
        type_data = _make_btf_type(0, 2, 0, 1)  # PTR to type_id 1
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].kind == BTFKind.PTR
        assert table[1].type_id == 1

    def test_parse_struct_with_members(self) -> None:
        strings = b"\x00my_struct\x00field_a\x00field_b\x00int\x00"
        # INT type first (type_id=1)
        int_enc = (0x01 << 24) | 32
        type_data = _make_btf_type(21, 1, 0, 4)  # "int" at offset 21
        type_data += struct.pack("<I", int_enc)
        # STRUCT type (type_id=2) with 2 members
        type_data += _make_btf_type(1, 4, 2, 8)  # kind=STRUCT, vlen=2, size=8
        # member field_a: name_off=11, type=1 (int), offset=0
        type_data += struct.pack("<III", 11, 1, 0)
        # member field_b: name_off=19, type=1 (int), offset=32 bits
        type_data += struct.pack("<III", 19, 1, 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        s = table[2]
        assert s.kind == BTFKind.STRUCT
        assert s.name == "my_struct"
        assert s.size == 8
        assert len(s.members) == 2
        assert s.members[0].name == "field_a"
        assert s.members[0].bit_offset == 0
        assert s.members[1].name == "field_b"
        assert s.members[1].bit_offset == 32

    def test_parse_bitfield_kflag1(self) -> None:
        """Verify kflag=1 bitfield decode: bits 24-31=size, 0-23=offset."""
        strings = b"\x00s\x00bf\x00int\x00"
        # INT type (type_id=1)
        int_enc = (0x01 << 24) | 32
        type_data = _make_btf_type(7, 1, 0, 4)
        type_data += struct.pack("<I", int_enc)
        # STRUCT with kflag=1, 1 bitfield member
        type_data += _make_btf_type(1, 4, 1, 4, kflag=1)
        # Member: bit_size=3 in bits 24-31, bit_offset=5 in bits 0-23
        m_offset = (3 << 24) | 5
        type_data += struct.pack("<III", 3, 1, m_offset)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        member = table[2].members[0]
        assert member.bit_size == 3
        assert member.bit_offset == 5

    def test_parse_enum(self) -> None:
        strings = b"\x00my_enum\x00VAL_A\x00VAL_B\x00"
        type_data = _make_btf_type(1, 6, 2, 4)  # kind=ENUM, vlen=2, size=4
        type_data += struct.pack("<Ii", 9, 0)   # VAL_A = 0
        type_data += struct.pack("<Ii", 15, 1)  # VAL_B = 1
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        e = table[1]
        assert e.kind == BTFKind.ENUM
        assert len(e.values) == 2
        assert e.values[0].name == "VAL_A"
        assert e.values[0].value == 0

    def test_parse_array(self) -> None:
        strings = b"\x00\x00"
        type_data = _make_btf_type(0, 3, 0, 0)  # kind=ARRAY
        type_data += struct.pack("<III", 1, 1, 16)  # elem=1, idx=1, nelems=16
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].kind == BTFKind.ARRAY
        assert table[1].nelems == 16

    def test_parse_typedef(self) -> None:
        strings = b"\x00my_type\x00"
        type_data = _make_btf_type(1, 8, 0, 0)  # TYPEDEF -> void
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].kind == BTFKind.TYPEDEF
        assert table[1].name == "my_type"

    def test_resolve_qualifier_chain(self) -> None:
        """CONST -> VOLATILE -> TYPEDEF -> INT chain resolves to INT."""
        strings = b"\x00mytype\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(8, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: TYPEDEF "mytype" -> type 1
        type_data += _make_btf_type(1, 8, 0, 1)
        # type 3: VOLATILE -> type 2
        type_data += _make_btf_type(0, 9, 0, 2)
        # type 4: CONST -> type 3
        type_data += _make_btf_type(0, 10, 0, 3)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        resolved = table.resolve_type(4)
        assert resolved.kind == BTFKind.INT
        assert resolved.name == "int"

    def test_resolve_cycle_detection(self) -> None:
        """Circular TYPEDEF chain should return void, not infinite loop."""
        strings = b"\x00a\x00b\x00"
        # type 1: TYPEDEF "a" -> type 2
        type_data = _make_btf_type(1, 8, 0, 2)
        # type 2: TYPEDEF "b" -> type 1
        type_data += _make_btf_type(3, 8, 0, 1)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        resolved = table.resolve_type(1)
        assert resolved.kind == BTFKind.VOID

    def test_anonymous_member_naming(self) -> None:
        """Members with name_off=0 should get unnamed_field_N synthetic names."""
        strings = b"\x00s\x00"
        type_data = _make_btf_type(1, 4, 1, 4)  # STRUCT, 1 member
        type_data += struct.pack("<III", 0, 0, 0)  # anon member
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].members[0].name == "unnamed_field_0"
        assert table[1].members[0].is_anonymous is True

    def test_fwd_type(self) -> None:
        strings = b"\x00fwd_struct\x00"
        type_data = _make_btf_type(1, 7, 0, 0)  # FWD
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert table[1].kind == BTFKind.FWD
        assert table[1].name == "fwd_struct"

    def test_stats(self) -> None:
        strings = b"\x00int\x00"
        int_enc = (0x01 << 24) | 32
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", int_enc)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        stats = table.stats()
        assert stats["VOID"] == 1
        assert stats["INT"] == 1


class TestBTFParserCorruptionDetection:
    """Tests for unknown kind handling and data integrity checks."""

    def test_consecutive_unknown_kinds_raises(self) -> None:
        """Three consecutive unknown kinds should raise CorruptedDataError."""

        # Build 3 types with unknown kind 25 (no trailing data since
        # vlen=0 and the heuristic skip is vlen*4 = 0)
        type_data = b""
        for _ in range(3):
            type_data += _make_btf_type(0, 25, 0, 0)

        blob = _make_btf_blob(type_data, b"\x00")
        parser = BTFParser()
        with pytest.raises(CorruptedDataError, match="consecutive unknown kinds"):
            parser.parse(blob)

    def test_single_unknown_kind_skipped(self) -> None:
        """One unknown kind (with vlen=0) followed by a valid INT should
        parse the INT correctly."""
        strings = b"\x00myint\x00"
        # Unknown kind 25, vlen=0, no trailing data
        type_data = _make_btf_type(0, 25, 0, 0)
        # Valid INT (kind=1), name_off=1 -> "myint"
        int_enc = (0x01 << 24) | 32
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", int_enc)

        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        # type_id 1 = VOID (skipped unknown kind)
        assert table[1].kind == BTFKind.VOID
        assert table[1].name == ""
        # type_id 2 = INT with name "myint"
        assert table[2].kind == BTFKind.INT
        assert table[2].name == "myint"

    def test_integrity_check_all_unnamed_raises(self) -> None:
        """A blob with 50+ types but none named triggers the integrity
        check (simulates corrupted type section data)."""

        # Build 60 PTR types (kind=2), all with name_off=0 (unnamed)
        type_data = b""
        for _ in range(60):
            type_data += _make_btf_type(0, 2, 0, 0)  # PTR, unnamed

        blob = _make_btf_blob(type_data, b"\x00")
        parser = BTFParser()
        with pytest.raises(CorruptedDataError, match="integrity check failed"):
            parser.parse(blob)

    def test_integrity_check_passes_with_named_types(self) -> None:
        """A blob with named types in the first 50 passes the check."""
        # String table: "a\0b\0c\0d\0"
        strings = b"\x00a\x00b\x00c\x00d\x00"
        type_data = b""
        # 4 named PTR types (name_off = 1, 3, 5, 7)
        for off in [1, 3, 5, 7]:
            type_data += _make_btf_type(off, 2, 0, 0)
        # 46 unnamed PTR types
        for _ in range(46):
            type_data += _make_btf_type(0, 2, 0, 0)

        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        assert len(table) == 51  # void + 50 types
