"""Tests for BTF parser."""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch.base import Endianness
from pakunoda.errors import CorruptedDataError, TruncatedDataError
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import (
    MAX_RESOLVE_DEPTH,
    BTFParser,
    BTFStringTable,
    BTFType,
    BTFTypeTable,
)
from tests.fixtures.generate_fixtures import make_btf_blob, make_btf_type


def _make_btf_blob(
    types_data: bytes,
    strings_data: bytes = b"\x00int\x00",
) -> bytes:
    """Build a minimal BTF blob from type and string sections.

    A thin wrapper over the shared builder, kept only for the default string
    section every test here relies on.
    """
    return make_btf_blob(types_data, strings_data)


def _make_btf_type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    """Build a 12-byte btf_type entry."""
    return make_btf_type(name_off, kind, vlen, size_or_type, kflag)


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

    def test_unknown_kind_without_a_layout_section_raises(self) -> None:
        """An unsizeable kind is refused rather than guessed past.

        The parser used to skip ``vlen * 4`` bytes and tolerate two such
        types before giving up.  That guess is wrong for any kind with a
        fixed payload or an element size other than 4, and being wrong
        desynchronises every type after it -- so a blob that cannot be
        measured is now rejected on the first occurrence.  The blob's own
        layout section is what makes a future kind sizeable; see
        ``test_btf_layout.py``.
        """
        type_data = _make_btf_type(0, 25, 0, 0)

        with pytest.raises(CorruptedDataError, match="unknown to this parser"):
            BTFParser().parse(_make_btf_blob(type_data, b"\x00"))

    def test_unknown_kind_names_itself_in_the_error(self) -> None:
        """The message must say which kind to add, since that is the fix."""
        type_data = _make_btf_type(0, 25, 0, 0)

        with pytest.raises(CorruptedDataError, match="kind 25"):
            BTFParser().parse(_make_btf_blob(type_data, b"\x00"))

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


class TestNameSortedBTF:
    """Modern pahole emits name-sorted BTF, so every anonymous type is first.

    libbpf detects the ordering (``btf_check_sorted``) and binary-searches by
    name.  Measured on an Ubuntu 26.04 / 7.0.0-30 vmlinux: 82,089 unnamed
    types precede the first named one, which is id 82,090 of 168,880.  A gate
    that samples a *prefix* of the type table therefore sees zero names and
    rejects a perfectly healthy blob -- which is exactly what shipped.
    """

    def test_unnamed_block_before_the_named_block_parses(self) -> None:
        strings = b"\x00a\x00b\x00c\x00d\x00"
        type_data = b"".join(_make_btf_type(0, 2, 0, 0) for _ in range(80))
        for off in (1, 3, 5, 7):
            type_data += _make_btf_type(off, 2, 0, 0)

        table = BTFParser().parse(_make_btf_blob(type_data, strings))

        assert len(table) == 85  # void + 80 unnamed + 4 named
        assert table[1].name == ""
        assert table[81].name == "a"

    def test_named_count_spans_the_whole_table(self) -> None:
        """The three names may sit anywhere -- here, the very last entries."""
        strings = b"\x00a\x00b\x00c\x00"
        type_data = b"".join(_make_btf_type(0, 2, 0, 0) for _ in range(200))
        for off in (1, 3, 5):
            type_data += _make_btf_type(off, 2, 0, 0)

        table = BTFParser().parse(_make_btf_blob(type_data, strings))

        assert len(table) == 204


class TestTypeSectionExactConsumption:
    """A type section is a tight packing, so the walk must land on its end.

    This is the rule libbpf applies in ``btf_parse_type_sec``; here it is the
    primary integrity signal, replacing the prefix sample.
    """

    def test_trailing_bytes_reject_a_large_blob(self) -> None:
        strings = b"\x00a\x00"
        type_data = b"".join(_make_btf_type(1, 2, 0, 0) for _ in range(60))

        with pytest.raises(CorruptedDataError, match="consumed"):
            BTFParser().parse(_make_btf_blob(type_data + b"\x00" * 4, strings))

    def test_truncated_final_payload_rejects_a_large_blob(self) -> None:
        """An INT whose trailing encoding word is clipped breaks the packing."""
        type_data = b"".join(_int(1) for _ in range(60))

        with pytest.raises(CorruptedDataError, match="consumed"):
            BTFParser().parse(_make_btf_blob(type_data[:-2], b"\x00a\x00"))

    def test_a_large_section_cannot_escape_by_breaking_early(self) -> None:
        """The second clause of the judging scope, and it needs its own test.

        A blob that desynchronises at type 5 has fewer than
        `_INTEGRITY_MIN_TYPES` types, so the type-count clause alone would
        wave it through as "too small to judge". The section-size clause is
        the only thing standing between a multi-megabyte decoy and a
        five-type table reported as a success.
        """
        type_data = b"".join(_make_btf_type(1, 2, 0, 0) for _ in range(4))
        type_data += _make_btf_type(1, BTFKind.STRUCT, 200, 8)  # claims 2400 B
        type_data += b"\x00" * 1024                             # supplies 1024

        with pytest.raises(CorruptedDataError, match="consumed"):
            BTFParser().parse(_make_btf_blob(type_data, b"\x00a\x00"))

    def test_small_hostile_blob_still_degrades_entry_by_entry(self) -> None:
        """Below the judging threshold the documented degradation is kept.

        See ``TestDataSecMalformed`` -- a handful of types is too small a
        sample to condemn a blob over.
        """
        type_data = _var(1, 0) + _make_btf_type(1, BTFKind.DATASEC, 4, 64)
        type_data += struct.pack("<III", 1, 0x10, 4)

        table = BTFParser().parse(_make_btf_blob(type_data, b"\x00alpha\x00"))

        assert len(table) == 2  # void + alpha; the overlong DATASEC dropped


class TestNameOffsetCensus:
    """A valid blob never names a type past the end of its string section."""

    def test_out_of_range_names_reject_a_large_blob(self) -> None:
        strings = b"\x00a\x00b\x00c\x00"
        type_data = b"".join(_make_btf_type(1, 2, 0, 0) for _ in range(50))
        type_data += b"".join(
            _make_btf_type(0xDEADBEEF, 2, 0, 0) for _ in range(10)
        )

        with pytest.raises(CorruptedDataError, match="beyond the end"):
            BTFParser().parse(_make_btf_blob(type_data, strings))


class TestTypeTableIteration:
    """``__getitem__`` clamps out-of-range ids, so ``__iter__`` is required."""

    def test_iteration_terminates(self) -> None:
        table = BTFTypeTable([
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.INT, name="int"),
        ])

        # Without an explicit __iter__, Python's legacy sequence protocol
        # would call __getitem__(2), __getitem__(3), ... forever, because an
        # out-of-range id yields void instead of raising IndexError.
        assert [t.name for t in table] == ["", "int"]
        assert len(list(table)) == len(table)


# ────────────────────────────────────────────────────────────────────
# BTFStringTable edge cases (covers lines 87, 90)
# ────────────────────────────────────────────────────────────────────

class TestBTFStringTable:
    """Tests for BTFStringTable boundary conditions."""

    def test_negative_offset_returns_empty(self) -> None:
        """Negative offset should return empty string."""
        st = BTFStringTable(b"\x00hello\x00")
        assert st.get(-1) == ""

    def test_offset_beyond_length_returns_empty(self) -> None:
        """Offset >= data length should return empty string."""
        st = BTFStringTable(b"\x00hello\x00")
        assert st.get(100) == ""

    def test_no_null_terminator(self) -> None:
        """Data with no trailing null should use end of data as boundary."""
        st = BTFStringTable(b"\x00abc")
        assert st.get(1) == "abc"


# ────────────────────────────────────────────────────────────────────
# BTFTypeTable accessor methods (covers lines 112-118, 127-140, 144-162)
# ────────────────────────────────────────────────────────────────────

class TestBTFTypeTable:
    """Tests for BTFTypeTable lookup, resolution, and property methods."""

    @pytest.fixture()
    def sample_table(self) -> BTFTypeTable:
        """Table with void(0), INT(1), STRUCT(2), UNION(3), ENUM(4), TYPEDEF(5)."""
        types = [
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.INT, name="int", size=4, bits=32),
            BTFType(id=2, kind=BTFKind.STRUCT, name="task_struct", size=8),
            BTFType(id=3, kind=BTFKind.UNION, name="my_union", size=4),
            BTFType(id=4, kind=BTFKind.ENUM, name="my_enum", size=4),
            BTFType(id=5, kind=BTFKind.TYPEDEF, name="pid_t", type_id=1),
        ]
        return BTFTypeTable(types)

    def test_getitem_negative_returns_void(self, sample_table: BTFTypeTable) -> None:
        """Negative type_id should return the void type."""
        result = sample_table[-1]
        assert result.kind == BTFKind.VOID

    def test_getitem_beyond_length_returns_void(self, sample_table: BTFTypeTable) -> None:
        """type_id >= len(types) should return the void type."""
        result = sample_table[999]
        assert result.kind == BTFKind.VOID

    def test_get_by_name_found(self, sample_table: BTFTypeTable) -> None:
        """get_by_name should return matching types."""
        results = sample_table.get_by_name("int")
        assert len(results) == 1
        assert results[0].kind == BTFKind.INT

    def test_get_by_name_not_found(self, sample_table: BTFTypeTable) -> None:
        """get_by_name for missing name should return empty list."""
        results = sample_table.get_by_name("nonexistent")
        assert results == []

    def test_resolve_type_out_of_bounds(self, sample_table: BTFTypeTable) -> None:
        """resolve_type with type_id beyond table returns void."""
        result = sample_table.resolve_type(999)
        assert result.kind == BTFKind.VOID

    def test_resolve_type_name_returns_name(self, sample_table: BTFTypeTable) -> None:
        """resolve_type_name should return the resolved type name."""
        assert sample_table.resolve_type_name(5) == "int"  # TYPEDEF -> INT

    def test_resolve_type_name_void_fallback(self, sample_table: BTFTypeTable) -> None:
        """resolve_type_name for void type should return 'void'."""
        assert sample_table.resolve_type_name(0) == "void"

    def test_structs_property(self, sample_table: BTFTypeTable) -> None:
        """structs property should return only named STRUCT types."""
        structs = sample_table.structs
        assert len(structs) == 1
        assert structs[0].name == "task_struct"

    def test_unions_property(self, sample_table: BTFTypeTable) -> None:
        """unions property should return only named UNION types."""
        unions = sample_table.unions
        assert len(unions) == 1
        assert unions[0].name == "my_union"

    def test_enums_property(self, sample_table: BTFTypeTable) -> None:
        """enums property should return only named ENUM and ENUM64 types."""
        enums = sample_table.enums
        assert len(enums) == 1
        assert enums[0].name == "my_enum"

    def test_enums_includes_enum64(self) -> None:
        """enums property should include ENUM64 types."""
        types = [
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.ENUM64, name="big_enum", size=8),
        ]
        table = BTFTypeTable(types)
        enums = table.enums
        assert len(enums) == 1
        assert enums[0].name == "big_enum"

    def test_stats_counts_kinds(self, sample_table: BTFTypeTable) -> None:
        """stats should count all kinds present."""
        s = sample_table.stats()
        assert s["VOID"] == 1
        assert s["INT"] == 1
        assert s["STRUCT"] == 1
        assert s["UNION"] == 1
        assert s["ENUM"] == 1
        assert s["TYPEDEF"] == 1

    def test_resolve_type_depth_limit(self) -> None:
        """Exceeding MAX_RESOLVE_DEPTH should return void."""
        # Build a chain of TYPEDEF types longer than MAX_RESOLVE_DEPTH
        chain_len = MAX_RESOLVE_DEPTH + 5
        types = [BTFType(id=0, kind=BTFKind.VOID, name="")]
        for i in range(1, chain_len + 1):
            next_id = i + 1 if i < chain_len else 0
            types.append(BTFType(id=i, kind=BTFKind.TYPEDEF, name=f"t{i}", type_id=next_id))
        table = BTFTypeTable(types)
        # Start from the beginning of the chain — it should hit depth limit
        result = table.resolve_type(1)
        assert result.kind == BTFKind.VOID


# ────────────────────────────────────────────────────────────────────
# Qualifier chain resolution (covers lines 295-296, 302-304)
# ────────────────────────────────────────────────────────────────────

class TestQualifierChainResolution:
    """Tests for resolving through VOLATILE, CONST, RESTRICT, TYPE_TAG."""

    def test_restrict_chain(self) -> None:
        """RESTRICT -> INT should resolve to INT."""
        strings = b"\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(1, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: RESTRICT -> type 1
        type_data += _make_btf_type(0, BTFKind.RESTRICT, 0, 1)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        resolved = table.resolve_type(2)
        assert resolved.kind == BTFKind.INT

    def test_type_tag_chain(self) -> None:
        """TYPE_TAG -> CONST -> INT should resolve to INT."""
        strings = b"\x00int\x00tag\x00"
        # type 1: INT
        type_data = _make_btf_type(1, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: CONST -> type 1
        type_data += _make_btf_type(0, BTFKind.CONST, 0, 1)
        # type 3: TYPE_TAG "tag" -> type 2
        type_data += _make_btf_type(5, BTFKind.TYPE_TAG, 0, 2)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        resolved = table.resolve_type(3)
        assert resolved.kind == BTFKind.INT

    def test_volatile_qualifier(self) -> None:
        """VOLATILE -> STRUCT should resolve to STRUCT."""
        strings = b"\x00my_s\x00"
        # type 1: STRUCT (empty)
        type_data = _make_btf_type(1, BTFKind.STRUCT, 0, 8)
        # type 2: VOLATILE -> type 1
        type_data += _make_btf_type(0, BTFKind.VOLATILE, 0, 1)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        resolved = table.resolve_type(2)
        assert resolved.kind == BTFKind.STRUCT


# ────────────────────────────────────────────────────────────────────
# Header validation edge cases (covers lines 174, 181, 183, 194, 196)
# ────────────────────────────────────────────────────────────────────

class TestBTFHeaderValidation:
    """Tests for BTF header error detection."""

    def test_blob_too_small_for_header(self) -> None:
        """Blob shorter than 24 bytes should raise TruncatedDataError."""
        parser = BTFParser()
        with pytest.raises(TruncatedDataError, match="too small for header"):
            parser.parse(b"\x00" * 23)

    def test_bad_magic(self) -> None:
        """Invalid BTF magic should raise CorruptedDataError."""
        blob = struct.pack("<HBBI IIII", 0xDEAD, 1, 0, 24, 0, 0, 0, 0)
        parser = BTFParser()
        with pytest.raises(CorruptedDataError, match="Bad BTF magic"):
            parser.parse(blob)

    def test_unsupported_version(self) -> None:
        """BTF version != 1 should raise CorruptedDataError."""
        blob = struct.pack("<HBBI IIII", 0xEB9F, 2, 0, 24, 0, 0, 0, 0)
        parser = BTFParser()
        with pytest.raises(CorruptedDataError, match="Unsupported BTF version"):
            parser.parse(blob)

    def test_type_section_truncated(self) -> None:
        """Type section extending beyond blob should raise TruncatedDataError."""
        # type_len=9999 but blob is only 24 bytes + tiny string
        blob = struct.pack("<HBBI IIII", 0xEB9F, 1, 0, 24, 0, 9999, 9999, 1) + b"\x00"
        parser = BTFParser()
        with pytest.raises(TruncatedDataError, match="Type section extends"):
            parser.parse(blob)

    def test_string_section_truncated(self) -> None:
        """String section extending beyond blob should raise TruncatedDataError."""
        # type_len=0, str_off=0, str_len=9999 but only 1 byte of string data
        blob = struct.pack("<HBBI IIII", 0xEB9F, 1, 0, 24, 0, 0, 0, 9999) + b"\x00"
        parser = BTFParser()
        with pytest.raises(TruncatedDataError, match="String section extends"):
            parser.parse(blob)


# ────────────────────────────────────────────────────────────────────
# Untested BTF kinds: FLOAT, ENUM64, DECL_TAG, TYPE_TAG, DATASEC, VAR, FUNC, FUNC_PROTO
# (covers lines 328-384)
# ────────────────────────────────────────────────────────────────────

class TestBTFKindsParsing:
    """Tests for BTF kind-specific parsing branches."""

    def test_parse_float(self) -> None:
        """FLOAT kind should set size from size_or_type."""
        strings = b"\x00_Float16\x00"
        type_data = _make_btf_type(1, BTFKind.FLOAT, 0, 2)  # 2-byte float
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[1].kind == BTFKind.FLOAT
        assert table[1].name == "_Float16"
        assert table[1].size == 2

    def test_parse_enum64(self) -> None:
        """ENUM64 kind should parse 64-bit enum values correctly."""
        strings = b"\x00big_enum\x00VAL_HI\x00VAL_LO\x00"
        # ENUM64 with 2 values, size=8
        type_data = _make_btf_type(1, BTFKind.ENUM64, 2, 8)
        # VAL_HI = 0x1_00000001 (hi=1, lo=1)
        type_data += struct.pack("<III", 10, 1, 1)
        # VAL_LO = 0 (hi=0, lo=0)
        type_data += struct.pack("<III", 17, 0, 0)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        e = table[1]
        assert e.kind == BTFKind.ENUM64
        assert e.name == "big_enum"
        assert len(e.values) == 2
        assert e.values[0].name == "VAL_HI"
        assert e.values[0].value == 0x1_00000001
        assert e.values[1].value == 0

    def test_parse_enum64_signed_negative(self) -> None:
        """ENUM64 with kflag=1 and large value should produce negative int."""
        strings = b"\x00se\x00NEG\x00"
        # ENUM64 kflag=1 (signed), 1 value, size=8
        type_data = _make_btf_type(1, BTFKind.ENUM64, 1, 8, kflag=1)
        # NEG = 0xFFFFFFFF_FFFFFFFF -> should become -1
        type_data += struct.pack("<III", 4, 0xFFFFFFFF, 0xFFFFFFFF)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[1].values[0].value == -1

    def test_parse_var(self) -> None:
        """VAR kind should set type_id and skip 4-byte linkage field."""
        strings = b"\x00my_var\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(8, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: VAR -> type 1, followed by 4 bytes linkage
        type_data += _make_btf_type(1, BTFKind.VAR, 0, 1)
        type_data += struct.pack("<I", 0)  # linkage = 0
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[2].kind == BTFKind.VAR
        assert table[2].name == "my_var"
        assert table[2].type_id == 1

    def test_parse_datasec(self) -> None:
        """DATASEC kind should set size and skip vlen*12 trailing bytes."""
        strings = b"\x00.bss\x00"
        # DATASEC with 1 entry (vlen=1), size=256
        type_data = _make_btf_type(1, BTFKind.DATASEC, 1, 256)
        # Each entry: type_id(4) + offset(4) + size(4) = 12 bytes
        type_data += struct.pack("<III", 0, 0, 64)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[1].kind == BTFKind.DATASEC
        assert table[1].name == ".bss"
        assert table[1].size == 256

    def test_parse_decl_tag(self) -> None:
        """DECL_TAG kind should set type_id and skip 4-byte component_idx."""
        strings = b"\x00my_tag\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(8, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: DECL_TAG -> type 1, followed by 4 bytes component_idx
        type_data += _make_btf_type(1, BTFKind.DECL_TAG, 0, 1)
        type_data += struct.pack("<I", 0)  # component_idx = 0
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[2].kind == BTFKind.DECL_TAG
        assert table[2].name == "my_tag"
        assert table[2].type_id == 1

    def test_parse_func(self) -> None:
        """FUNC kind should set type_id (references a FUNC_PROTO)."""
        strings = b"\x00my_func\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(9, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FUNC_PROTO -> return type 1, no params
        type_data += _make_btf_type(0, BTFKind.FUNC_PROTO, 0, 1)
        # type 3: FUNC "my_func" -> type 2 (FUNC_PROTO)
        type_data += _make_btf_type(1, BTFKind.FUNC, 0, 2)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[3].kind == BTFKind.FUNC
        assert table[3].name == "my_func"
        assert table[3].type_id == 2

    def test_parse_func_proto_with_params(self) -> None:
        """FUNC_PROTO should parse return type and parameters."""
        strings = b"\x00int\x00arg1\x00arg2\x00"
        # type 1: INT
        type_data = _make_btf_type(1, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FUNC_PROTO -> return type 1, 2 params
        type_data += _make_btf_type(0, BTFKind.FUNC_PROTO, 2, 1)
        # param arg1: name_off=5, type_id=1
        type_data += struct.pack("<II", 5, 1)
        # param arg2: name_off=10, type_id=1
        type_data += struct.pack("<II", 10, 1)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        fp = table[2]
        assert fp.kind == BTFKind.FUNC_PROTO
        assert fp.type_id == 1  # return type
        assert len(fp.params) == 2
        assert fp.params[0] == ("arg1", 1)
        assert fp.params[1] == ("arg2", 1)

    def test_parse_union(self) -> None:
        """UNION kind should parse members like STRUCT."""
        strings = b"\x00my_union\x00x\x00y\x00int\x00"
        # type 1: INT
        type_data = _make_btf_type(10, BTFKind.INT, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: UNION "my_union" with 2 members, size=4
        type_data += _make_btf_type(1, BTFKind.UNION, 2, 4)
        type_data += struct.pack("<III", 10, 1, 0)   # x: int @ 0
        type_data += struct.pack("<III", 12, 1, 0)   # y: int @ 0
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        u = table[2]
        assert u.kind == BTFKind.UNION
        assert u.name == "my_union"
        assert len(u.members) == 2
        assert u.members[0].name == "x"

    def test_parse_enum_signed_kflag(self) -> None:
        """ENUM with kflag=1 should parse values as signed."""
        strings = b"\x00se\x00NEG\x00"
        # ENUM kflag=1 (signed), 1 value, size=4
        type_data = _make_btf_type(1, BTFKind.ENUM, 1, 4, kflag=1)
        # NEG = -1 (signed 32-bit)
        type_data += struct.pack("<Ii", 4, -1)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert table[1].values[0].value == -1


# ────────────────────────────────────────────────────────────────────
# Truncation edge cases (covers lines 260, 274, 284-285, 317, 328-340 truncation paths)
# ────────────────────────────────────────────────────────────────────

class TestBTFTruncation:
    """Tests for truncated type section handling (early break paths)."""

    def test_int_truncated_trailing_data(self) -> None:
        """INT type with truncated trailing 4 bytes should stop parsing."""
        strings = b"\x00int\x00"
        # INT header only — missing the 4-byte trailing encoding data
        type_data = _make_btf_type(1, BTFKind.INT, 0, 4)
        # Don't add the struct.pack("<I", ...) trailing data
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        # Parser should break before adding the INT type
        assert len(table) == 1  # only void

    def test_array_truncated_trailing_data(self) -> None:
        """ARRAY type with truncated trailing 12 bytes should stop parsing."""
        strings = b"\x00\x00"
        # ARRAY header only — missing the 12-byte trailing data
        type_data = _make_btf_type(0, BTFKind.ARRAY, 0, 0)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_struct_members_overflow(self) -> None:
        """STRUCT with vlen claiming more members than available should break."""
        strings = b"\x00s\x00"
        # STRUCT claiming 5 members but only providing bytes for 0
        type_data = _make_btf_type(1, BTFKind.STRUCT, 5, 40)
        # No member data at all
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void — parser broke early

    def test_enum_truncated(self) -> None:
        """ENUM with vlen claiming values but truncated data should break."""
        strings = b"\x00e\x00"
        # ENUM claiming 3 values (24 bytes needed) but providing 0
        type_data = _make_btf_type(1, BTFKind.ENUM, 3, 4)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_enum64_truncated(self) -> None:
        """ENUM64 with vlen claiming values but truncated data should break."""
        strings = b"\x00e\x00"
        # ENUM64 claiming 2 values (24 bytes needed) but providing 0
        type_data = _make_btf_type(1, BTFKind.ENUM64, 2, 8)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_func_proto_truncated(self) -> None:
        """FUNC_PROTO with truncated param data should break."""
        strings = b"\x00\x00"
        # FUNC_PROTO with 2 params (16 bytes needed) but providing 0
        type_data = _make_btf_type(0, BTFKind.FUNC_PROTO, 2, 0)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_var_truncated(self) -> None:
        """VAR with truncated linkage field should break."""
        strings = b"\x00v\x00"
        # VAR header only — missing the 4-byte linkage
        type_data = _make_btf_type(1, BTFKind.VAR, 0, 0)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_datasec_truncated(self) -> None:
        """DATASEC with truncated entry data should break."""
        strings = b"\x00d\x00"
        # DATASEC claiming 2 entries (24 bytes) but providing 0
        type_data = _make_btf_type(1, BTFKind.DATASEC, 2, 128)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void

    def test_decl_tag_truncated(self) -> None:
        """DECL_TAG with truncated component_idx should break."""
        strings = b"\x00t\x00"
        # DECL_TAG header only — missing the 4-byte component_idx
        type_data = _make_btf_type(1, BTFKind.DECL_TAG, 0, 0)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        assert len(table) == 1  # only void


# ────────────────────────────────────────────────────────────────────
# Anonymous members (covers lines 273-278, 301-304)
# ────────────────────────────────────────────────────────────────────

class TestAnonymousMembers:
    """Tests for anonymous struct/union member naming."""

    def test_multiple_anonymous_members(self) -> None:
        """Multiple unnamed members should get incrementing synthetic names."""
        strings = b"\x00s\x00named\x00"
        # STRUCT with 3 members: 2 anonymous + 1 named
        type_data = _make_btf_type(1, BTFKind.STRUCT, 3, 12)
        type_data += struct.pack("<III", 0, 0, 0)    # unnamed_field_0
        type_data += struct.pack("<III", 3, 0, 32)   # named
        type_data += struct.pack("<III", 0, 0, 64)   # unnamed_field_1
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        members = table[1].members
        assert len(members) == 3
        assert members[0].name == "unnamed_field_0"
        assert members[0].is_anonymous is True
        assert members[1].name == "named"
        assert members[1].is_anonymous is False
        assert members[2].name == "unnamed_field_1"
        assert members[2].is_anonymous is True


# ────────────────────────────────────────────────────────────────────
# Big-endian parsing (covers Endianness parameter usage)
# ────────────────────────────────────────────────────────────────────

class TestBTFBigEndian:
    """Tests for BTF parsing with big-endian byte order."""

    def test_parse_int_big_endian(self) -> None:
        """BTF INT should parse correctly with big-endian format."""
        strings = b"\x00int\x00"
        int_encoding = (0x01 << 24) | 32
        type_data = struct.pack(">III", 1, (BTFKind.INT << 24), 4)
        type_data += struct.pack(">I", int_encoding)
        hdr_len = 24
        header = struct.pack(
            ">HBBI IIII",
            0xEB9F, 1, 0, hdr_len,
            0, len(type_data), len(type_data), len(strings),
        )
        blob = header + type_data + strings
        parser = BTFParser(endianness=Endianness.BIG)
        table = parser.parse(blob)
        assert table[1].kind == BTFKind.INT
        assert table[1].name == "int"
        assert table[1].bits == 32


# ────────────────────────────────────────────────────────────────────
# DATASEC members and VAR linkage
# ────────────────────────────────────────────────────────────────────

def _int(name_off: int) -> bytes:
    """Build a 4-byte signed BTF_KIND_INT entry plus its trailing encoding word."""
    return _make_btf_type(name_off, BTFKind.INT, 0, 4) + struct.pack(
        "<I", (0x01 << 24) | 32
    )


def _var(name_off: int, type_id: int, linkage: int = 0) -> bytes:
    """Build a BTF_KIND_VAR entry plus its trailing linkage word."""
    return _make_btf_type(name_off, BTFKind.VAR, 0, type_id) + struct.pack(
        "<I", linkage
    )


def _datasec(name_off: int, size: int, entries: list[tuple[int, int, int]]) -> bytes:
    """Build a BTF_KIND_DATASEC entry plus its btf_var_secinfo triples."""
    data = _make_btf_type(name_off, BTFKind.DATASEC, len(entries), size)
    for var_type, offset, var_size in entries:
        data += struct.pack("<III", var_type, offset, var_size)
    return data


class TestDataSecMembers:
    """The .data..percpu DATASEC is the only BTF source of variable addresses."""

    # strings: 1=".data..percpu" 15="alpha" 21="beta" 26="gamma" 32="int"
    _STRINGS = b"\x00.data..percpu\x00alpha\x00beta\x00gamma\x00int\x00"

    def _well_formed(self) -> bytes:
        type_data = _int(32)                                       # 1: int
        type_data += _var(15, 1, linkage=1)                        # 2: alpha
        type_data += _var(21, 1, linkage=1)                        # 3: beta
        type_data += _var(26, 1, linkage=0)                        # 4: gamma
        type_data += _datasec(1, 0x2CF28, [                        # 5: section
            (2, 0x1000, 4),
            (3, 0x1ad00, 8),
            (4, 0x2bc40, 16),
        ])
        return _make_btf_blob(type_data, self._STRINGS)

    def test_variables_resolved_by_name(self) -> None:
        table = BTFParser().parse(self._well_formed())
        sec = table.datasecs[".data..percpu"]
        assert sec.name == ".data..percpu"
        assert sec.size == 0x2CF28
        assert sec.variables == {"alpha": 0x1000, "beta": 0x1AD00, "gamma": 0x2BC40}

    def test_datasec_type_keeps_raw_secinfo(self) -> None:
        table = BTFParser().parse(self._well_formed())
        assert table[5].var_secinfo == [
            (2, 0x1000, 4), (3, 0x1AD00, 8), (4, 0x2BC40, 16)
        ]

    def test_no_datasecs_yields_empty_mapping(self) -> None:
        """A BTF blob without DATASECs exposes an empty mapping, not None."""
        strings = b"\x00int\x00"
        type_data = _int(1)
        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        assert table.datasecs == {}
        assert table.datasecs.get(".data..percpu") is None

    def test_forward_referenced_var(self) -> None:
        """A DATASEC may precede the VARs it points at."""
        type_data = _datasec(1, 64, [(2, 0x10, 4)])                # 1: section
        type_data += _var(15, 0)                                   # 2: alpha
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x10}

    def test_empty_variable_name_skipped(self) -> None:
        """A nameless VAR cannot key the mapping, but its section survives."""
        type_data = _var(0, 0)                                     # 1: unnamed
        type_data += _var(15, 0)                                   # 2: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4), (2, 0x20, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x20}

    def test_duplicate_variable_name_keeps_first(self) -> None:
        type_data = _var(15, 0)                                    # 1: alpha
        type_data += _var(15, 0)                                   # 2: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4), (2, 0x20, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x10}

    def test_var_offsets_are_section_relative(self) -> None:
        """Offsets are stored verbatim — ISF addresses per-CPU symbols this way."""
        type_data = _var(15, 0)
        type_data += _datasec(1, 0x2CF28, [(1, 0x159E0, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables["alpha"] == 0x159E0


class TestDataSecMalformed:
    """Hostile secinfo must degrade entry by entry, never crash the parse."""

    _STRINGS = b"\x00.data..percpu\x00alpha\x00beta\x00"

    def test_var_type_id_out_of_range(self) -> None:
        type_data = _var(15, 0)                                    # 1: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4), (9999, 0x20, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x10}

    def test_var_type_id_zero_is_void(self) -> None:
        type_data = _datasec(1, 64, [(0, 0x10, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {}

    def test_var_type_id_points_at_non_var(self) -> None:
        """A secinfo entry aimed at an INT is dropped, not mis-named."""
        type_data = _int(21)                                       # 1: beta INT
        type_data += _var(15, 1)                                   # 2: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4), (2, 0x20, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x20}

    def test_var_name_off_past_string_section(self) -> None:
        type_data = _var(0xDEADBEEF, 0)                            # 1: bad name
        type_data += _var(15, 0)                                   # 2: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4), (2, 0x20, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs[".data..percpu"].variables == {"alpha": 0x20}

    def test_datasec_name_off_past_string_section(self) -> None:
        """A nameless section cannot be keyed, and the types still parse."""
        type_data = _var(15, 0)
        type_data += _datasec(0xDEADBEEF, 64, [(1, 0x10, 4)])
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs == {}
        assert table[1].name == "alpha"

    def test_vlen_overruns_type_section(self) -> None:
        """An overlong vlen stops the walk without raising or half-reading."""
        type_data = _var(15, 0)                                    # 1: alpha
        type_data += _make_btf_type(1, BTFKind.DATASEC, 4, 64)     # claims 48 B
        type_data += struct.pack("<III", 1, 0x10, 4)               # supplies 12
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        assert table.datasecs == {}
        assert len(table) == 2  # void + alpha, the DATASEC dropped
        assert table[1].name == "alpha"

    def test_duplicate_section_name_keeps_first(self) -> None:
        type_data = _var(15, 0)                                    # 1: alpha
        type_data += _var(21, 0)                                   # 2: beta
        type_data += _datasec(1, 64, [(1, 0x10, 4)])               # 3
        type_data += _datasec(1, 128, [(2, 0x20, 4)])              # 4
        table = BTFParser().parse(_make_btf_blob(type_data, self._STRINGS))
        sec = table.datasecs[".data..percpu"]
        assert sec.size == 64
        assert sec.variables == {"alpha": 0x10}


class TestDataSecDoesNotDisturbTheWalk:
    """Types surrounding a DATASEC must parse exactly as they did before."""

    def test_types_after_datasec_are_unshifted(self) -> None:
        strings = b"\x00.data..percpu\x00alpha\x00s\x00m\x00int\x00"
        type_data = _var(15, 0)                                    # 1: alpha
        type_data += _datasec(1, 64, [(1, 0x10, 4)])               # 2: section
        type_data += _make_btf_type(21, BTFKind.STRUCT, 1, 8)      # 3: struct s
        type_data += struct.pack("<III", 23, 1, 0)                 # member m
        type_data += _int(25)                                      # 4: int
        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        assert len(table) == 5
        assert table[3].kind == BTFKind.STRUCT
        assert table[3].name == "s"
        assert [m.name for m in table[3].members] == ["m"]
        assert table[4].kind == BTFKind.INT
        assert table[4].name == "int"
        assert table[4].bits == 32

    def test_non_datasec_types_carry_no_secinfo(self) -> None:
        strings = b"\x00int\x00"
        type_data = _int(1)
        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        assert table[1].var_secinfo == []
