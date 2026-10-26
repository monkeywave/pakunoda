"""Tests for ISF generator."""

from __future__ import annotations

import base64
import logging
import struct

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator, _definition_rank
from pakunoda.generators.isf_validator import dangling_type_references, validate_isf
from pakunoda.generators.known_symbols import CPU_COUNT_SENTINEL
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import (
    BTFMember,
    BTFParser,
    BTFType,
    BTFTypeTable,
)


def _make_btf_blob(types_data: bytes, strings_data: bytes) -> bytes:
    hdr_len = 24
    header = struct.pack(
        "<HBBI IIII",
        0xEB9F,
        1,
        0,
        hdr_len,
        0,
        len(types_data),
        len(types_data),
        len(strings_data),
    )
    return header + types_data + strings_data


def _make_btf_type(name_off: int, kind: int, vlen: int, size_or_type: int, kflag: int = 0) -> bytes:
    info = (vlen & 0xFFFF) | ((kind & 0x1F) << 24) | ((kflag & 1) << 31)
    return struct.pack("<III", name_off, info, size_or_type)


def _minimal_table():
    """Return a BTFTypeTable with just type 0 (void) and type 1 (INT 'int')."""
    strings = b"\x00int\x00"
    type_data = _make_btf_type(1, 1, 0, 4)
    type_data += struct.pack("<I", (0x01 << 24) | 32)
    blob = _make_btf_blob(type_data, strings)
    return BTFParser().parse(blob)


def _table_with_structs(*names: str):
    """A BTFTypeTable holding INT 'int' plus one empty named STRUCT per name.

    `_emit_symbols` refuses to type a symbol against a struct this profile
    does not define, so any test asserting a curated struct descriptor
    survives has to supply the struct as well -- which is the point: the
    curated map's targets are not free-floating names.
    """
    strings = b"\x00int\x00" + b"".join(n.encode() + b"\x00" for n in names)
    name_offsets: list[int] = []
    offset = len(b"\x00int\x00")
    for name in names:
        name_offsets.append(offset)
        offset += len(name) + 1

    type_data = _make_btf_type(1, 1, 0, 4)  # type 1: INT "int"
    type_data += struct.pack("<I", (0x01 << 24) | 32)
    for name_off in name_offsets:  # STRUCT, no members
        type_data += _make_btf_type(name_off, 4, 0, 8)
    return BTFParser().parse(_make_btf_blob(type_data, strings))


def _make_cpumask_table(size: int, kind: int = 4):
    """Return a BTFTypeTable containing a single type named 'cpumask'.

    `kind` defaults to 4 (STRUCT); pass a different BTF kind constant
    (e.g. 5 = UNION) to build a non-STRUCT 'cpumask' entry for negative
    path tests of _derive_nr_cpus_from_btf.
    """
    strings = b"\x00cpumask\x00"
    type_data = _make_btf_type(1, kind, 0, size)
    blob = _make_btf_blob(type_data, strings)
    return BTFParser().parse(blob)


class _BTFBuilder:
    """Assemble a BTFTypeTable from readable type declarations.

    The hand-computed string offsets the older fixtures use do not scale to the
    multi-typedef tables the alias tests need, so this interns names and hands
    back the type_id of each type as it is appended.
    """

    def __init__(self) -> None:
        self._strings = bytearray(b"\x00")
        self._offsets: dict[str, int] = {"": 0}
        self._types = b""
        self._last_id = 0

    def _off(self, name: str) -> int:
        if name not in self._offsets:
            self._offsets[name] = len(self._strings)
            self._strings += name.encode() + b"\x00"
        return self._offsets[name]

    def _append(self, raw: bytes) -> int:
        self._types += raw
        self._last_id += 1
        return self._last_id

    def int_(self, name: str, size: int, *, signed: bool = True) -> int:
        encoding = 0x01 if signed else 0x00
        return self._append(
            _make_btf_type(self._off(name), 1, 0, size)
            + struct.pack("<I", (encoding << 24) | (size * 8))
        )

    def aggregate(
        self,
        name: str,
        members: list[tuple[str, int, int]],
        size: int,
        *,
        union: bool = False,
    ) -> int:
        raw = _make_btf_type(self._off(name), 5 if union else 4, len(members), size)
        for member_name, member_type, bit_offset in members:
            raw += struct.pack("<III", self._off(member_name), member_type, bit_offset)
        return self._append(raw)

    def bitfield_aggregate(
        self, name: str, members: list[tuple[str, int, int, int]], size: int
    ) -> int:
        """A kflag=1 STRUCT whose members carry (bit_offset, bit_size)."""
        raw = _make_btf_type(self._off(name), 4, len(members), size, 1)
        for member_name, member_type, bit_offset, bit_size in members:
            raw += struct.pack(
                "<III",
                self._off(member_name),
                member_type,
                ((bit_size & 0xFF) << 24) | (bit_offset & 0x00FFFFFF),
            )
        return self._append(raw)

    def enum(self, name: str, values: list[tuple[str, int]], size: int = 4) -> int:
        raw = _make_btf_type(self._off(name), 6, len(values), size)
        for value_name, value in values:
            raw += struct.pack("<II", self._off(value_name), value)
        return self._append(raw)

    def typedef(self, name: str, target: int) -> int:
        return self._append(_make_btf_type(self._off(name), 8, 0, target))

    def pointer(self, target: int) -> int:
        return self._append(_make_btf_type(0, 2, 0, target))

    def const(self, target: int) -> int:
        return self._append(_make_btf_type(0, 10, 0, target))

    def build(self) -> BTFTypeTable:
        return BTFParser().parse(_make_btf_blob(self._types, bytes(self._strings)))


def _typedef_showcase_table() -> BTFTypeTable:
    """Every typedef shape the alias rule has to distinguish, in one table.

    Mirrors the real kernel declarations: `kernel_cap_t` over an anonymous
    struct, `spinlock_t` over a named one, `pid_t` over a scalar, plus the
    union, enum, pointer and nested-chain variants.
    """
    b = _BTFBuilder()
    int_ = b.int_("int", 4)
    u64 = b.int_("__u64", 8, signed=False)
    cap_struct = b.aggregate("", [("val", u64, 0)], 8)
    kernel_cap_t = b.typedef("kernel_cap_t", cap_struct)
    spinlock = b.aggregate("spinlock", [("rlock", int_, 0)], 4)
    spinlock_t = b.typedef("spinlock_t", spinlock)
    pid_t = b.typedef("pid_t", int_)
    sigval = b.aggregate("sigval", [("sival_int", int_, 0)], 8, union=True)
    sigval_t = b.typedef("sigval_t", sigval)
    color = b.enum("color", [("RED", 0), ("GREEN", 1)])
    color_t = b.typedef("color_t", color)
    intptr_t = b.typedef("intptr_t", b.pointer(int_))
    nested_t = b.typedef("nested_t", spinlock_t)
    const_cap_t = b.typedef("const_cap_t", b.const(kernel_cap_t))
    b.aggregate("cred", [("cap_effective", kernel_cap_t, 0)], 8)
    b.aggregate(
        "task_struct",
        [
            ("alloc_lock", spinlock_t, 0),
            ("pid", pid_t, 32),
            ("sig", sigval_t, 64),
            ("hue", color_t, 128),
            ("ptr", intptr_t, 192),
            ("nested", nested_t, 256),
            ("frozen_caps", const_cap_t, 320),
        ],
        64,
    )
    return b.build()


class TestISFGenerator:
    def test_basic_generation(self) -> None:
        """Generate ISF from a minimal BTF with one struct."""
        strings = b"\x00task_struct\x00pid\x00int\x00"
        # type 1: INT "int"
        type_data = _make_btf_type(16, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "task_struct" with 1 member
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 13, 1, 0)  # "pid", type=int, offset=0

        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        arch = X86_64Arch()
        gen = ISFGenerator(table, arch)
        store = gen.generate()

        assert "task_struct" in store.user_types
        assert "int" in store.base_types
        assert "pointer" in store.base_types
        assert store.base_types["pointer"]["size"] == 8

    def test_isf_dict_structure(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        isf = store.to_isf_dict()
        assert isf["metadata"]["format"] == "6.2.0"
        assert "base_types" in isf
        assert "user_types" in isf
        assert "enums" in isf
        assert "symbols" in isf

    def test_symbol_types_not_void(self) -> None:
        """Symbols should use known_symbols types, not void."""
        table = _table_with_structs("task_struct", "list_head")
        symbols = {"init_task": 0xFFFF0000, "modules": 0xFFFF1000}
        gen = ISFGenerator(table, X86_64Arch(), symbols=symbols)
        store = gen.generate()
        assert store.symbols["init_task"]["type"]["kind"] == "struct"
        assert store.symbols["init_task"]["type"]["name"] == "task_struct"

    def test_banner_constant_data(self) -> None:
        """linux_banner should have base64 constant_data."""
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        banner = b"Linux version 6.1.0"
        symbols = {"linux_banner": 0xFFFF0000}
        gen = ISFGenerator(table, X86_64Arch(), symbols=symbols, banner_bytes=banner)
        store = gen.generate()
        cd = store.symbols["linux_banner"]["constant_data"]
        decoded = base64.b64decode(cd)
        assert decoded == banner + b"\n\x00"

    def test_endianness_in_base_types(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        assert store.base_types["int"]["endian"] == "little"

    def test_validation(self) -> None:
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        parser = BTFParser()
        table = parser.parse(blob)
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()
        isf = store.to_isf_dict()
        result = validate_isf(isf)
        assert result.is_valid
        assert "pointer" in isf["base_types"]


# ---------------------------------------------------------------------------
# Coverage-targeted tests below
# ---------------------------------------------------------------------------


class TestEmitBtfBaseTypes:
    """Tests for _emit_btf_base_types — lines 130-148."""

    def test_novel_int_type_emitted(self) -> None:
        """A BTF INT with a name not in the required set gets emitted."""
        # "my_custom_int" is not in the required base types table
        strings = b"\x00my_custom_int\x00"
        type_data = _make_btf_type(1, 1, 0, 2)  # INT, size=2
        # encoding: signed (0x01), 16 bits
        type_data += struct.pack("<I", (0x01 << 24) | 16)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "my_custom_int" in store.base_types
        bt = store.base_types["my_custom_int"]
        assert bt["size"] == 2
        assert bt["signed"] is True
        assert bt["kind"] == "int"
        assert bt["endian"] == "little"

    def test_bool_encoding_kind(self) -> None:
        """A BTF INT with BTF_INT_BOOL encoding should produce kind='bool'."""
        strings = b"\x00my_bool\x00"
        type_data = _make_btf_type(1, 1, 0, 1)  # INT, size=1
        # encoding: bool (0x04), 8 bits
        type_data += struct.pack("<I", (0x04 << 24) | 8)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "my_bool" in store.base_types
        assert store.base_types["my_bool"]["kind"] == "bool"

    def test_char_encoding_kind(self) -> None:
        """A BTF INT with BTF_INT_CHAR encoding should produce kind='char'."""
        strings = b"\x00my_char\x00"
        type_data = _make_btf_type(1, 1, 0, 1)  # INT, size=1
        # encoding: char+signed (0x02|0x01 = 0x03), 8 bits
        type_data += struct.pack("<I", (0x03 << 24) | 8)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "my_char" in store.base_types
        assert store.base_types["my_char"]["kind"] == "char"
        assert store.base_types["my_char"]["signed"] is True

    def test_duplicate_int_not_overwritten(self) -> None:
        """A BTF INT named 'int' should not overwrite the required 'int'."""
        strings = b"\x00int\x00"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()
        # The required base type 'int' has size=4, signed=True
        assert store.base_types["int"]["size"] == 4
        assert store.base_types["int"]["signed"] is True

    def test_float_btf_type_emitted(self) -> None:
        """A BTF FLOAT type with a novel name gets emitted as a base type."""
        strings = b"\x00__fp16\x00"
        type_data = _make_btf_type(1, 16, 0, 2)  # FLOAT kind=16, size=2
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "__fp16" in store.base_types
        bt = store.base_types["__fp16"]
        assert bt["size"] == 2
        assert bt["signed"] is False
        assert bt["kind"] == "float"
        assert bt["endian"] == "little"

    def test_float_duplicate_not_overwritten(self) -> None:
        """A BTF FLOAT named 'float' should not overwrite the required one."""
        strings = b"\x00float\x00"
        type_data = _make_btf_type(1, 16, 0, 4)  # FLOAT kind=16, size=4
        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        store = ISFGenerator(table, X86_64Arch()).generate()
        # Required 'float' has size=4
        assert store.base_types["float"]["size"] == 4
        assert store.base_types["float"]["kind"] == "float"


class TestEmitUserTypes:
    """Tests for _emit_user_types — lines 155-210, bitfields, unions, FWD, anon."""

    def test_struct_with_bitfield_members(self) -> None:
        """Struct with kflag=1 should emit bitfield type descriptors."""
        strings = b"\x00bf_struct\x00flags\x00mode\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(27, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "bf_struct" kflag=1, 2 members
        type_data += _make_btf_type(1, 4, 2, 4, kflag=1)
        # member "flags": bit_size=3, bit_offset=0
        type_data += struct.pack("<III", 11, 1, (3 << 24) | 0)
        # member "mode": bit_size=5, bit_offset=3
        type_data += struct.pack("<III", 17, 1, (5 << 24) | 3)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        bf = store.user_types["bf_struct"]
        assert bf["kind"] == "struct"
        assert bf["size"] == 4

        flags_field = bf["fields"]["flags"]
        assert flags_field["type"]["kind"] == "bitfield"
        assert flags_field["type"]["bit_length"] == 3
        assert flags_field["type"]["bit_position"] == 0
        assert flags_field["offset"] == 0

        mode_field = bf["fields"]["mode"]
        assert mode_field["type"]["kind"] == "bitfield"
        assert mode_field["type"]["bit_length"] == 5
        assert mode_field["type"]["bit_position"] == 3
        assert mode_field["offset"] == 0

    def test_bitfield_over_an_enum_keeps_the_wrapper(self) -> None:
        """Both kinds the schema allows must survive the guard.

        Enum-typed bitfields are real -- 21 of them in a 6.11 x86_64 profile --
        so a guard that accepted only `base` would silently downgrade them.
        """
        b = _BTFBuilder()
        color = b.enum("color", [("RED", 0), ("GREEN", 1)])
        b.bitfield_aggregate("holder", [("c", color, 0, 2)], 4)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        assert store.user_types["holder"]["fields"]["c"]["type"] == {
            "kind": "bitfield",
            "bit_length": 2,
            "bit_position": 0,
            "type": {"kind": "enum", "name": "color"},
        }

    def test_bitfield_over_a_qualified_scalar_keeps_the_wrapper(self) -> None:
        """`const int x : 3` resolves to a base descriptor before the guard sees
        it, so the qualifier does not cost the member its bitfield."""
        b = _BTFBuilder()
        int_ = b.int_("int", 4)
        b.bitfield_aggregate("holder", [("x", b.const(int_), 3, 5)], 4)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        assert store.user_types["holder"]["fields"]["x"]["type"] == {
            "kind": "bitfield",
            "bit_length": 5,
            "bit_position": 3,
            "type": {"kind": "base", "name": "int"},
        }

    def test_bitfield_over_a_scalar_typedef_keeps_the_wrapper(self) -> None:
        """`__u32 x : 3` likewise: scalar typedefs are chased through."""
        b = _BTFBuilder()
        u32 = b.typedef("__u32", b.int_("unsigned int", 4, signed=False))
        b.bitfield_aggregate("holder", [("x", u32, 0, 3)], 4)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        assert store.user_types["holder"]["fields"]["x"]["type"] == {
            "kind": "bitfield",
            "bit_length": 3,
            "bit_position": 0,
            "type": {"kind": "base", "name": "unsigned int"},
        }

    def test_bitfield_over_a_pointer_degrades_to_a_plain_field(self) -> None:
        """Defence in depth for type tables the BTF parser did not build.

        No real BTF encodes a pointer bitfield, but `ResearchTypeTable` used to
        set `bit_size` on every recovered member, and the resulting
        `{"kind": "bitfield", "type": {"kind": "pointer", ...}}` matched none of
        the schema's seven `type_descriptor` alternatives. The offset must
        survive the degradation -- it is the one fact structural recovery
        actually established.
        """
        b = _BTFBuilder()
        ptr = b.pointer(b.int_("int", 4))
        b.bitfield_aggregate("holder", [("p", ptr, 64, 64)], 16)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        field = store.user_types["holder"]["fields"]["p"]
        assert field["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "base", "name": "int"},
        }
        assert field["offset"] == 8

    def test_degraded_bitfield_still_validates_against_the_schema(self) -> None:
        """The end the guard exists to serve: a loadable profile."""
        b = _BTFBuilder()
        ptr = b.pointer(b.int_("int", 4))
        b.bitfield_aggregate("holder", [("p", ptr, 0, 64)], 8)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        result = validate_isf(store.to_isf_dict(), check_schema=True)

        assert not [e for e in result.errors if e.startswith("JSON schema")]

    def test_union_type(self) -> None:
        """Union types should be emitted with kind='union'."""
        strings = b"\x00my_union\x00a\x00b\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(14, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: UNION "my_union" with 2 members, size=4
        type_data += _make_btf_type(1, 5, 2, 4)  # kind=5 is UNION
        type_data += struct.pack("<III", 10, 1, 0)  # member "a", type=int, offset=0
        type_data += struct.pack("<III", 12, 1, 0)  # member "b", type=int, offset=0

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        u = store.user_types["my_union"]
        assert u["kind"] == "union"
        assert u["size"] == 4
        assert "a" in u["fields"]
        assert "b" in u["fields"]

    def test_anonymous_struct_member(self) -> None:
        """Anonymous (unnamed) members should have 'anonymous': True."""
        # String table: \0outer\0int\0
        # The unnamed member will get a synthetic name from the parser.
        strings = b"\x00outer\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(7, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "outer" with 1 unnamed member (name_off=0 -> "")
        type_data += _make_btf_type(1, 4, 1, 4)
        type_data += struct.pack("<III", 0, 1, 0)  # name_off=0 -> empty name -> anonymous

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        outer = store.user_types["outer"]
        # The parser names it "unnamed_field_0"
        assert "unnamed_field_0" in outer["fields"]
        assert outer["fields"]["unnamed_field_0"]["anonymous"] is True

    def test_fwd_declaration_tombstone(self) -> None:
        """FWD declarations should be emitted as size-0 tombstones."""
        strings = b"\x00fwd_struct\x00int\x00"
        type_data = b""
        # type 1: INT "int" (so we have a named type)
        type_data += _make_btf_type(12, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FWD "fwd_struct", kflag=0 -> struct
        type_data += _make_btf_type(1, 7, 0, 0)  # kind=7 is FWD

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "fwd_struct" in store.user_types
        fwd = store.user_types["fwd_struct"]
        assert fwd["kind"] == "struct"
        assert fwd["size"] == 0
        assert fwd["fields"] == {}

    def test_fwd_union_tombstone(self) -> None:
        """FWD with kflag=1 should produce a union tombstone."""
        strings = b"\x00fwd_union\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(11, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FWD "fwd_union", kflag=1 -> union
        type_data += _make_btf_type(1, 7, 0, 0, kflag=1)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        fwd = store.user_types["fwd_union"]
        assert fwd["kind"] == "union"
        assert fwd["size"] == 0

    def test_fwd_not_emitted_if_definition_exists(self) -> None:
        """FWD tombstone is skipped when a full definition already exists."""
        strings = b"\x00my_struct\x00field_a\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(18, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "my_struct" with 1 member
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 11, 1, 0)  # "field_a", type=int, offset=0
        # type 3: FWD "my_struct" (should be skipped because type 2 defines it)
        type_data += _make_btf_type(1, 7, 0, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # The full definition should win
        s = store.user_types["my_struct"]
        assert s["size"] == 8
        assert "field_a" in s["fields"]

    def test_deduplication_prefers_larger_definition(self) -> None:
        """When duplicate struct names exist, the one with more members wins."""
        strings = b"\x00dup\x00a\x00b\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(10, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "dup" with 1 member, size=4
        type_data += _make_btf_type(1, 4, 1, 4)
        type_data += struct.pack("<III", 5, 1, 0)  # "a"
        # type 3: STRUCT "dup" with 2 members, size=8
        type_data += _make_btf_type(1, 4, 2, 8)
        type_data += struct.pack("<III", 5, 1, 0)  # "a"
        type_data += struct.pack("<III", 7, 1, 32)  # "b"

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        s = store.user_types["dup"]
        assert s["size"] == 8
        assert "a" in s["fields"]
        assert "b" in s["fields"]

    def test_anonymous_struct_gets_synthetic_name(self) -> None:
        """A struct with no name gets a deterministic unnamed_* name."""
        strings = b"\x00field_x\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(9, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT with name_off=0 (anonymous), 1 member
        type_data += _make_btf_type(0, 4, 1, 4)
        type_data += struct.pack("<III", 1, 1, 0)  # "field_x"

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # Should have an unnamed_* entry
        anon_names = [n for n in store.user_types if n.startswith("unnamed_")]
        assert len(anon_names) == 1
        assert store.user_types[anon_names[0]]["size"] == 4

    def test_nested_struct_via_pointer(self) -> None:
        """A struct member that is a pointer to another struct."""
        strings = b"\x00parent\x00child\x00ptr_field\x00val\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(30, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "child" with 1 member
        type_data += _make_btf_type(8, 4, 1, 4)
        type_data += struct.pack("<III", 24, 1, 0)  # "val": int @ 0
        # type 3: PTR to child (type 2)
        type_data += _make_btf_type(0, 2, 0, 2)
        # type 4: STRUCT "parent" with 1 member: ptr to child
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 14, 3, 0)  # "ptr_field": ptr @ 0

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        parent = store.user_types["parent"]
        ptr_desc = parent["fields"]["ptr_field"]["type"]
        assert ptr_desc["kind"] == "pointer"
        assert ptr_desc["subtype"]["kind"] == "struct"
        assert ptr_desc["subtype"]["name"] == "child"


class TestEmitEnums:
    """Tests for _emit_enums — lines 254-276."""

    def test_standard_enum_emission(self) -> None:
        """Standard ENUM with unsigned constants."""
        strings = b"\x00color\x00RED\x00GREEN\x00BLUE\x00"
        type_data = b""
        # type 1: ENUM "color" with 3 values, size=4, kflag=0 (unsigned)
        type_data += _make_btf_type(1, 6, 3, 4, kflag=0)
        type_data += struct.pack("<II", 7, 0)  # RED=0
        type_data += struct.pack("<II", 11, 1)  # GREEN=1
        type_data += struct.pack("<II", 17, 2)  # BLUE=2

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "color" in store.enums
        e = store.enums["color"]
        assert e["size"] == 4
        assert e["base"] == "unsigned int"
        assert e["constants"]["RED"] == 0
        assert e["constants"]["GREEN"] == 1
        assert e["constants"]["BLUE"] == 2

    def test_signed_enum(self) -> None:
        """ENUM with kflag=1 should use signed base type."""
        strings = b"\x00result\x00ERR\x00OK\x00"
        type_data = b""
        # type 1: ENUM "result" with 2 values, size=4, kflag=1 (signed)
        type_data += _make_btf_type(1, 6, 2, 4, kflag=1)
        type_data += struct.pack("<Ii", 8, -1)  # ERR=-1
        type_data += struct.pack("<Ii", 12, 0)  # OK=0

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        e = store.enums["result"]
        assert e["base"] == "int"
        assert e["constants"]["ERR"] == -1
        assert e["constants"]["OK"] == 0

    def test_enum64_emission(self) -> None:
        """ENUM64 should use 'long long' base type."""
        strings = b"\x00big_enum\x00LARGE\x00ZERO\x00"
        type_data = b""
        # type 1: ENUM64 "big_enum" with 2 values, size=8, kflag=0 (unsigned)
        type_data += _make_btf_type(1, 19, 2, 8, kflag=0)
        # LARGE = 0x1_00000001 (lo=1, hi=1)
        type_data += struct.pack("<III", 10, 1, 1)
        # ZERO = 0
        type_data += struct.pack("<III", 16, 0, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "big_enum" in store.enums
        e = store.enums["big_enum"]
        assert e["size"] == 8
        assert e["base"] == "long long unsigned int"
        assert e["constants"]["LARGE"] == 0x1_00000001
        assert e["constants"]["ZERO"] == 0

    def test_enum64_signed(self) -> None:
        """ENUM64 with kflag=1 should use signed long long base type."""
        strings = b"\x00s_enum64\x00NEG\x00"
        type_data = b""
        # type 1: ENUM64 "s_enum64", 1 value, size=8, kflag=1 (signed)
        type_data += _make_btf_type(1, 19, 1, 8, kflag=1)
        # NEG = -1 (lo=0xFFFFFFFF, hi=0xFFFFFFFF -> 0xFFFFFFFFFFFFFFFF -> -1 signed)
        # "NEG" is at offset 10 in the string table
        type_data += struct.pack("<III", 10, 0xFFFFFFFF, 0xFFFFFFFF)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        e = store.enums["s_enum64"]
        assert e["base"] == "long long int"
        assert e["constants"]["NEG"] == -1

    def test_anonymous_enum_gets_synthetic_name(self) -> None:
        """An enum with no name gets a deterministic unnamed_* name."""
        strings = b"\x00VAL_A\x00"
        type_data = b""
        # type 1: ENUM with name_off=0 (anonymous), 1 value, size=4
        type_data += _make_btf_type(0, 6, 1, 4)
        type_data += struct.pack("<II", 1, 42)  # VAL_A=42

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        anon_names = [n for n in store.enums if n.startswith("unnamed_")]
        assert len(anon_names) == 1
        assert store.enums[anon_names[0]]["constants"]["VAL_A"] == 42


class TestEmitSymbols:
    """Tests for _emit_symbols — lines 293-311."""

    def test_known_symbol_type_resolution(self) -> None:
        """Symbols in known_symbols.py should get their known type."""
        table = _table_with_structs("task_struct", "list_head")
        symbols = {"init_task": 0xDEAD0000, "modules": 0xDEAD1000}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        assert store.symbols["init_task"]["address"] == 0xDEAD0000
        assert store.symbols["init_task"]["type"]["kind"] == "struct"
        assert store.symbols["init_task"]["type"]["name"] == "task_struct"
        assert store.symbols["modules"]["type"]["kind"] == "struct"
        assert store.symbols["modules"]["type"]["name"] == "list_head"

    def test_unknown_symbol_gets_void(self) -> None:
        """Symbols not in known_symbols should get void type."""
        table = _minimal_table()
        symbols = {"some_random_symbol": 0x1234}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        assert store.symbols["some_random_symbol"]["type"]["kind"] == "base"
        assert store.symbols["some_random_symbol"]["type"]["name"] == "void"

    def test_banner_without_bytes_no_constant_data(self) -> None:
        """linux_banner without banner_bytes should not have constant_data."""
        table = _minimal_table()
        symbols = {"linux_banner": 0xBEEF}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        assert "constant_data" not in store.symbols["linux_banner"]

    def test_banner_with_bytes_has_constant_data(self) -> None:
        """linux_banner with banner_bytes should have base64 constant_data."""
        table = _minimal_table()
        banner = b"Linux version 5.4.0"
        symbols = {"linux_banner": 0xBEEF}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols, banner_bytes=banner).generate()

        cd = store.symbols["linux_banner"]["constant_data"]
        decoded = base64.b64decode(cd)
        assert decoded == banner + b"\n\x00"

    def test_banner_constant_data_is_byte_identical_to_the_open_coded_encoder(
        self,
    ) -> None:
        """T4: routing this emitter through `encode_banner_constant_data`.

        The expected value is hardcoded rather than recomputed with the shared
        helper: recomputing it would only prove the helper agrees with itself,
        while this string is what the emitter produced before the refactor and
        is what Volatility's `MultiStringScanner` has to find in `.rodata`.
        """
        table = _minimal_table()
        symbols = {"linux_banner": 0xBEEF}
        store = ISFGenerator(
            table,
            X86_64Arch(),
            symbols=symbols,
            banner_bytes=b"Linux version 5.4.0",
        ).generate()

        assert store.symbols["linux_banner"]["constant_data"] == "TGludXggdmVyc2lvbiA1LjQuMAoA"

    def test_symbol_type_from_btf_var(self) -> None:
        """Symbol matching a BTF VAR entry should use the VAR's type, not void."""
        # Build: type1=INT, type2=VAR "my_global" -> type1
        strings = b"\x00int\x00my_global\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: VAR "my_global", type_id=1
        type_data += _make_btf_type(5, 14, 0, 1)  # kind=14=VAR, type_id=1
        type_data += struct.pack("<I", 1)  # linkage (global)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        symbols = {"my_global": 0x5000}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        sym_type = store.symbols["my_global"]["type"]
        assert sym_type["kind"] == "base"
        assert sym_type["name"] == "int"

    def test_symbol_func_stays_void(self) -> None:
        """Symbol matching a BTF FUNC (not VAR) should remain void."""
        strings = b"\x00int\x00my_func\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FUNC_PROTO returning int, 0 params
        type_data += _make_btf_type(0, 13, 0, 1)  # kind=13=FUNC_PROTO, ret type=1
        # type 3: FUNC "my_func" -> FUNC_PROTO type 2
        type_data += _make_btf_type(5, 12, 0, 2)  # kind=12=FUNC

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)

        symbols = {"my_func": 0x6000}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        sym_type = store.symbols["my_func"]["type"]
        assert sym_type["kind"] == "base"
        assert sym_type["name"] == "void"


class TestCuratedTypesMustResolveInThisProfile:
    """`_emit_symbols` never writes a type reference this profile cannot
    satisfy.

    `KNOWN_SYMBOL_TYPES` is a static, corpus-derived map, so it names types
    the dump in hand need not carry -- `printk_ringbuffer` did not exist
    before 5.10, and a partially recovered BTF string section can drop any
    name at all. On this path `metadata.producer.profile_mode` is
    `reconstructed`, so every such reference is a hard validation error, not
    a warning.
    """

    def test_curated_type_is_withheld_when_the_profile_lacks_the_struct(
        self,
    ) -> None:
        """The guard fires: `prb`'s curated pointer-to-`printk_ringbuffer`
        becomes void on a profile whose BTF never mentions that struct."""
        table = _table_with_structs("task_struct")
        store = ISFGenerator(table, X86_64Arch(), symbols={"prb": 0xFFFF_4000}).generate()

        assert "printk_ringbuffer" not in store.user_types
        assert store.symbols["prb"]["type"] == {"kind": "base", "name": "void"}
        assert store.symbols["prb"]["address"] == 0xFFFF_4000

    def test_curated_type_survives_when_the_profile_defines_the_struct(
        self,
    ) -> None:
        """The non-vacuous negative: the same symbol on a profile that *does*
        define `printk_ringbuffer` keeps the curated pointer type."""
        table = _table_with_structs("printk_ringbuffer")
        store = ISFGenerator(table, X86_64Arch(), symbols={"prb": 0xFFFF_4000}).generate()

        assert store.symbols["prb"]["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "struct", "name": "printk_ringbuffer"},
        }

    def test_guard_looks_through_pointers_arrays_and_enums(self) -> None:
        """Three curated shapes at once: a bare struct (`init_task`), a
        pointer (`module_kset`) and an array of structs (`taint_flags`). None
        of their targets is defined, so all three fall back."""
        table = _table_with_structs("unrelated")
        symbols = {"init_task": 1, "module_kset": 2, "taint_flags": 3}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        void = {"kind": "base", "name": "void"}
        assert [store.symbols[n]["type"] for n in symbols] == [void, void, void]

    def test_base_typed_curated_symbols_are_untouched(self) -> None:
        """A curated descriptor naming a base type Pakunoda always emits must
        never be caught by the guard -- otherwise it voids nearly everything."""
        table = _table_with_structs()
        symbols = {"jiffies": 1, "cap_last_cap": 2, "swapper_pg_dir": 3}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        assert store.symbols["jiffies"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }
        assert store.symbols["cap_last_cap"]["type"] == {
            "kind": "base",
            "name": "int",
        }
        assert store.symbols["swapper_pg_dir"]["type"] == {
            "kind": "base",
            "name": "long unsigned int",
        }

    def test_btf_answer_is_preferred_over_void_when_curated_is_withheld(
        self,
    ) -> None:
        """Fallback order: BTF first, void only when BTF has nothing either.

        `iomem_resource` is curated as `struct resource`. Here the profile
        defines no `resource`, but BTF types the symbol as a VAR pointing at
        `struct io_region` -- so that, not void, is what gets emitted.
        """
        strings = b"\x00int\x00io_region\x00iomem_resource\x00"
        # type 1: INT "int"
        type_data = _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "io_region", no members
        type_data += _make_btf_type(5, 4, 0, 8)
        # type 3: VAR "iomem_resource" -> type 2
        type_data += _make_btf_type(15, 14, 0, 2)
        type_data += struct.pack("<I", 1)  # linkage: global

        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        store = ISFGenerator(table, X86_64Arch(), symbols={"iomem_resource": 0x7000}).generate()

        assert "resource" not in store.user_types
        assert store.symbols["iomem_resource"]["type"] == {
            "kind": "struct",
            "name": "io_region",
        }

    def test_emitted_profile_has_no_authored_dangling_references(self) -> None:
        """The invariant the guard exists to make true by construction, read
        back off a whole emitted profile by the validator that checks it."""
        table = _table_with_structs("task_struct")
        symbols = {
            "init_task": 1,
            "prb": 2,
            "taint_flags": 3,
            "ftrace_ops_list": 4,
            "module_kset": 5,
            "iomem_resource": 6,
            "jiffies": 7,
        }
        isf = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate().to_isf_dict()

        assert isf["symbols"]["init_task"]["type"] == {
            "kind": "struct",
            "name": "task_struct",
        }
        assert dangling_type_references(isf).authored == {}

    def test_typedef_named_fields_resolve_to_emitted_definitions(self) -> None:
        """Naming a typedef at a field site must not dangle the reference.

        Field-position dangles land in `inherited`, not `authored`, so the
        assertion that actually covers the typedef-alias rule is the one on
        `inherited`: every `spinlock_t`/`kernel_cap_t` a field names has to have
        an entry `_emit_typedef_user_types` really created.
        """
        isf = (
            ISFGenerator(_typedef_showcase_table(), X86_64Arch(), symbols={"init_task": 1})
            .generate()
            .to_isf_dict()
        )

        report = dangling_type_references(isf)
        assert report.authored == {}
        assert report.inherited == {}

    def test_fallbacks_are_reported_once_not_per_symbol(self, caplog) -> None:
        """One aggregated line naming every symbol, not one line each."""
        table = _table_with_structs()
        symbols = {"prb": 1, "taint_flags": 2, "module_kset": 3}
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        fallback_lines = [
            r.getMessage()
            for r in caplog.records
            if "fell back from their curated type" in r.getMessage()
        ]
        assert len(fallback_lines) == 1
        assert "module_kset, prb, taint_flags" in fallback_lines[0]

    def test_nothing_is_logged_when_every_curated_type_resolves(self, caplog) -> None:
        """The negative for the log: a clean run says nothing at all."""
        table = _table_with_structs("task_struct")
        with caplog.at_level(logging.DEBUG, logger="pakunoda.generators.isf_generator"):
            ISFGenerator(table, X86_64Arch(), symbols={"init_task": 1}).generate()

        assert not [
            r for r in caplog.records if "fell back from their curated type" in r.getMessage()
        ]


class TestPerCpuOffsetNrCpusDerivation:
    """Tests for _derive_nr_cpus_from_btf / _resolve_cpu_dimensioned_array.

    __per_cpu_offset's real array length is NR_CPUS, derived from
    sizeof(struct cpumask) * 8 (DECLARE_BITMAP rounds up to a whole
    unsigned long, i.e. a multiple of 64).
    """

    def test_derives_nr_cpus_from_cpumask_struct_size(self) -> None:
        """A cpumask STRUCT of size 1024 derives NR_CPUS=8192."""
        table = _make_cpumask_table(size=1024)
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() == 8192

    def test_no_cpumask_struct_returns_none(self) -> None:
        """No 'cpumask' entry at all in BTF -> None (fallback path)."""
        table = _minimal_table()
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() is None

    def test_non_struct_cpumask_rejected(self) -> None:
        """A 'cpumask' that isn't a STRUCT (e.g. a UNION) is rejected."""
        table = _make_cpumask_table(size=1024, kind=5)  # kind=5=UNION
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() is None

    def test_zero_size_cpumask_rejected(self) -> None:
        """A zero-size 'cpumask' STRUCT is rejected."""
        table = _make_cpumask_table(size=0)
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() is None

    def test_negative_size_cpumask_rejected(self) -> None:
        """A negative-size 'cpumask' STRUCT is rejected.

        The BTF wire format cannot encode a negative size (it's an
        unsigned dword in the on-disk format), so this path is exercised
        via direct construction of the production BTFType/BTFTypeTable
        classes rather than through the wire-format helpers used
        elsewhere in this file.
        """
        table = BTFTypeTable([BTFType(id=0, kind=BTFKind.STRUCT, name="cpumask", size=-8)])
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() is None

    def test_absurd_size_cpumask_rejected(self) -> None:
        """A cpumask size implying an absurd NR_CPUS is rejected."""
        # size=100_000 -> nr_cpus=800_000, far past the 65536 sanity bound.
        table = _make_cpumask_table(size=100_000)
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._derive_nr_cpus_from_btf() is None

    def test_per_cpu_offset_gets_derived_count(self) -> None:
        """End-to-end: __per_cpu_offset's emitted count uses the derived NR_CPUS."""
        table = _make_cpumask_table(size=1024)
        symbols = {"__per_cpu_offset": 0xABCD0000}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        sym_type = store.symbols["__per_cpu_offset"]["type"]
        assert sym_type["kind"] == "array"
        assert sym_type["count"] == 8192

    def test_per_cpu_offset_falls_back_to_sentinel_without_cpumask(self) -> None:
        """End-to-end: no cpumask in BTF -> count stays at CPU_COUNT_SENTINEL (1).

        This is the no-regression case: every dump that previously emitted
        count=1 for __per_cpu_offset must keep doing so when its BTF has
        no cpumask struct to derive from.
        """
        table = _minimal_table()
        symbols = {"__per_cpu_offset": 0xABCD0000}
        store = ISFGenerator(table, X86_64Arch(), symbols=symbols).generate()

        sym_type = store.symbols["__per_cpu_offset"]["type"]
        assert sym_type["kind"] == "array"
        assert sym_type["count"] == CPU_COUNT_SENTINEL
        assert sym_type["count"] == 1

    def test_corpus_cpumask_sizes_derive_expected_nr_cpus(self) -> None:
        """Table-driven: real ground-truth (cpumask_size, NR_CPUS) pairs from the corpus."""
        corpus = [
            (1024, 8192),  # ten dumps
            (640, 5120),  # centos-7
            (512, 4096),  # one dump
            (64, 512),  # two dumps
            (32, 256),  # two dumps
        ]
        for cpumask_size, expected_nr_cpus in corpus:
            table = _make_cpumask_table(size=cpumask_size)
            gen = ISFGenerator(table, X86_64Arch())
            assert gen._derive_nr_cpus_from_btf() == expected_nr_cpus


class TestAnonTypeName:
    """Tests for _anon_type_name — lines 313-328."""

    def test_deterministic_name(self) -> None:
        """Same anonymous type should always produce the same name."""
        strings = b"\x00field_a\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(9, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: anonymous struct with 1 member
        type_data += _make_btf_type(0, 4, 1, 4)
        type_data += struct.pack("<III", 1, 1, 0)  # "field_a", int, offset 0

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        name1 = gen._anon_type_name(2)
        name2 = gen._anon_type_name(2)
        assert name1 == name2
        assert name1.startswith("unnamed_")
        assert len(name1) == len("unnamed_") + 16  # 16 hex chars

    def test_different_structs_different_names(self) -> None:
        """Different anonymous types should produce different names."""
        strings = b"\x00fa\x00fb\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(7, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: anonymous struct with member "fa"
        type_data += _make_btf_type(0, 4, 1, 4)
        type_data += struct.pack("<III", 1, 1, 0)
        # type 3: anonymous struct with member "fb"
        type_data += _make_btf_type(0, 4, 1, 4)
        type_data += struct.pack("<III", 4, 1, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        name_a = gen._anon_type_name(2)
        name_b = gen._anon_type_name(3)
        assert name_a != name_b

    def test_anon_enum_name(self) -> None:
        """Anonymous enum should also get a deterministic name using values."""
        strings = b"\x00AA\x00"
        type_data = b""
        # type 1: anonymous ENUM with 1 value
        type_data += _make_btf_type(0, 6, 1, 4)
        type_data += struct.pack("<II", 1, 99)  # AA=99

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        name = gen._anon_type_name(1)
        assert name.startswith("unnamed_")


class TestMakeTypeDescriptor:
    """Tests for _make_type_descriptor — lines 330-377."""

    def test_pointer_descriptor(self) -> None:
        """PTR type should produce a pointer descriptor with subtype."""
        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: PTR to type 1
        type_data += _make_btf_type(0, 2, 0, 1)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "pointer"
        assert desc["subtype"]["kind"] == "base"
        assert desc["subtype"]["name"] == "int"

    def test_array_descriptor(self) -> None:
        """ARRAY type should produce an array descriptor."""
        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: ARRAY of int[10]
        type_data += _make_btf_type(0, 3, 0, 0)
        type_data += struct.pack("<III", 1, 1, 10)  # elem=1, idx=1, nelems=10

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "array"
        assert desc["count"] == 10
        assert desc["subtype"]["kind"] == "base"
        assert desc["subtype"]["name"] == "int"

    def test_struct_ref_descriptor(self) -> None:
        """STRUCT type in a descriptor should produce a struct ref."""
        strings = b"\x00my_s\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(6, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "my_s" with 0 members
        type_data += _make_btf_type(1, 4, 0, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "struct"
        assert desc["name"] == "my_s"

    def test_union_ref_descriptor(self) -> None:
        """UNION type in a descriptor should produce a union ref."""
        strings = b"\x00my_u\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(6, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: UNION "my_u" with 0 members
        type_data += _make_btf_type(1, 5, 0, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "union"
        assert desc["name"] == "my_u"

    def test_enum_ref_descriptor(self) -> None:
        """ENUM type in a descriptor should produce an enum ref."""
        strings = b"\x00my_e\x00VA\x00"
        type_data = b""
        # type 1: ENUM "my_e" with 1 value
        type_data += _make_btf_type(1, 6, 1, 4)
        type_data += struct.pack("<II", 6, 0)  # VA=0

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(1)
        assert desc["kind"] == "enum"
        assert desc["name"] == "my_e"

    def test_enum64_ref_descriptor(self) -> None:
        """ENUM64 type in a descriptor should produce an enum ref."""
        strings = b"\x00my_e64\x00XY\x00"
        type_data = b""
        # type 1: ENUM64 "my_e64" with 1 value
        type_data += _make_btf_type(1, 19, 1, 8)
        type_data += struct.pack("<III", 8, 1, 0)  # XY = 1

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(1)
        assert desc["kind"] == "enum"
        assert desc["name"] == "my_e64"

    def test_typedef_resolves_through(self) -> None:
        """TYPEDEF should resolve through to the underlying type."""
        strings = b"\x00int\x00myint\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: TYPEDEF "myint" -> type 1
        type_data += _make_btf_type(5, 8, 0, 1)  # kind=8=TYPEDEF

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "base"
        assert desc["name"] == "int"

    def test_const_volatile_restrict_resolve_through(self) -> None:
        """CONST/VOLATILE/RESTRICT qualifiers should resolve through."""
        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: CONST -> type 1
        type_data += _make_btf_type(0, 10, 0, 1)  # kind=10=CONST
        # type 3: VOLATILE -> type 2
        type_data += _make_btf_type(0, 9, 0, 2)  # kind=9=VOLATILE
        # type 4: RESTRICT -> type 3
        type_data += _make_btf_type(0, 11, 0, 3)  # kind=11=RESTRICT

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(4)
        assert desc["kind"] == "base"
        assert desc["name"] == "int"

    def test_type_tag_resolves_through(self) -> None:
        """TYPE_TAG should resolve through to the underlying type."""
        strings = b"\x00int\x00my_tag\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: TYPE_TAG "my_tag" -> type 1
        type_data += _make_btf_type(5, 18, 0, 1)  # kind=18=TYPE_TAG

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "base"
        assert desc["name"] == "int"

    def test_fwd_descriptor(self) -> None:
        """FWD type should produce a struct or union descriptor."""
        strings = b"\x00fwd_s\x00"
        type_data = b""
        # type 1: FWD "fwd_s", kflag=0 -> struct
        type_data += _make_btf_type(1, 7, 0, 0, kflag=0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(1)
        assert desc["kind"] == "struct"
        assert desc["name"] == "fwd_s"

    def test_fwd_union_descriptor(self) -> None:
        """FWD type with kflag=1 should produce a union descriptor."""
        strings = b"\x00fwd_u\x00"
        type_data = b""
        # type 1: FWD "fwd_u", kflag=1 -> union
        type_data += _make_btf_type(1, 7, 0, 0, kflag=1)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(1)
        assert desc["kind"] == "union"
        assert desc["name"] == "fwd_u"

    def test_func_proto_descriptor(self) -> None:
        """FUNC_PROTO should produce a function descriptor."""
        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: FUNC_PROTO, return type=int, 0 params
        type_data += _make_btf_type(0, 13, 0, 1)  # kind=13

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "function"

    def test_void_for_invalid_type_id(self) -> None:
        """Out-of-range type_id should return void descriptor."""
        table = _minimal_table()
        gen = ISFGenerator(table, X86_64Arch())

        # type_id 0 (void)
        desc0 = gen._make_type_descriptor(0)
        assert desc0 == {"kind": "base", "name": "void"}

        # type_id beyond table size
        desc_big = gen._make_type_descriptor(9999)
        assert desc_big == {"kind": "base", "name": "void"}

        # negative type_id
        desc_neg = gen._make_type_descriptor(-1)
        assert desc_neg == {"kind": "base", "name": "void"}

    def test_descriptor_caching(self) -> None:
        """Descriptor results should be cached for repeated lookups."""
        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc1 = gen._make_type_descriptor(1)
        desc2 = gen._make_type_descriptor(1)
        assert desc1 is desc2  # same object from cache

    def test_float_descriptor(self) -> None:
        """FLOAT type in a descriptor should produce a base type ref."""
        strings = b"\x00my_float\x00"
        type_data = b""
        # type 1: FLOAT "my_float", size=4
        type_data += _make_btf_type(1, 16, 0, 4)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(1)
        assert desc["kind"] == "base"
        assert desc["name"] == "my_float"

    def test_anonymous_struct_descriptor(self) -> None:
        """Anonymous struct descriptor uses _anon_type_name."""
        strings = b"\x00fa\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(4, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT with name_off=0 (anonymous), 1 member
        type_data += _make_btf_type(0, 4, 1, 4)
        type_data += struct.pack("<III", 1, 1, 0)  # "fa"

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "struct"
        assert desc["name"].startswith("unnamed_")

    def test_anonymous_union_descriptor(self) -> None:
        """Anonymous union descriptor uses _anon_type_name."""
        strings = b"\x00xa\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(4, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: UNION with name_off=0 (anonymous), 1 member
        type_data += _make_btf_type(0, 5, 1, 4)
        type_data += struct.pack("<III", 1, 1, 0)  # "xa"

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        desc = gen._make_type_descriptor(2)
        assert desc["kind"] == "union"
        assert desc["name"].startswith("unnamed_")

    def test_anonymous_fwd_descriptor(self) -> None:
        """A nameless FWD becomes void, not a reference nothing defines.

        The old ``__fwd_{type_id}`` spelling named a type the tombstone loop
        in ``_emit_user_types`` never emitted -- it requires a truthy name --
        so every nameless FWD was a guaranteed dangling reference, and a hard
        validation error on the pure-BTF path where the profile mode is
        ``reconstructed``.
        """
        strings = b"\x00"
        type_data = b""
        # type 1: FWD with name_off=0 (anonymous)
        type_data += _make_btf_type(0, 7, 0, 0, kflag=0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        assert gen._make_type_descriptor(1) == {"kind": "base", "name": "void"}

    def test_nameless_fwd_leaves_no_dangling_reference(self) -> None:
        """End-to-end: a struct member typed by a nameless FWD validates.

        The regression this pins is not the descriptor's shape but its
        consequence -- a whole emitted profile in which the member's type
        resolves to a definition that exists.
        """
        strings = b"\x00holder\x00opaque\x00"
        # type 1: FWD, no name
        type_data = _make_btf_type(0, 7, 0, 0, kflag=0)
        # type 2: PTR to the nameless FWD
        type_data += _make_btf_type(0, 2, 0, 1)
        # type 3: STRUCT "holder" { "opaque": ptr }
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 8, 2, 0)

        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        isf = ISFGenerator(table, X86_64Arch()).generate().to_isf_dict()

        member = isf["user_types"]["holder"]["fields"]["opaque"]["type"]
        assert member == {
            "kind": "pointer",
            "subtype": {"kind": "base", "name": "void"},
        }
        assert not [n for n in isf["user_types"] if n.startswith("__fwd_")]
        assert dangling_type_references(isf).authored == {}

    def test_named_fwd_still_gets_a_reference_and_a_tombstone(self) -> None:
        """The negative: a FWD that *has* a name keeps its struct reference,
        because the tombstone loop defines it. The nameless fix must not void
        every forward declaration."""
        strings = b"\x00opaque_thing\x00"
        type_data = _make_btf_type(1, 7, 0, 0, kflag=0)

        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        gen = ISFGenerator(table, X86_64Arch())
        store = gen.generate()

        assert gen._make_type_descriptor(1) == {
            "kind": "struct",
            "name": "opaque_thing",
        }
        assert store.user_types["opaque_thing"] == {
            "kind": "struct",
            "size": 0,
            "fields": {},
        }


class TestEmitTypedefUserTypes:
    """Tests for _emit_typedef_user_types — lines 218-246."""

    def test_typedef_struct_alias(self) -> None:
        """TYPEDEF pointing to a STRUCT creates a user_types alias."""
        strings = b"\x00atomic_t\x00atomic\x00counter\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(26, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "atomic" with 1 member
        type_data += _make_btf_type(10, 4, 1, 4)
        type_data += struct.pack("<III", 17, 1, 0)  # "counter": int @ 0
        # type 3: TYPEDEF "atomic_t" -> type 2
        type_data += _make_btf_type(1, 8, 0, 2)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # Both "atomic" and "atomic_t" should exist in user_types
        assert "atomic" in store.user_types
        assert "atomic_t" in store.user_types
        assert store.user_types["atomic_t"]["size"] == 4

    def test_typedef_enum_alias(self) -> None:
        """TYPEDEF pointing to an ENUM creates an enums alias.

        Because generate() calls _emit_enums after _emit_typedef_user_types,
        we call _emit_enums first to populate the store, then call
        _emit_typedef_user_types to exercise the enum alias branch.
        """
        from pakunoda.core.type_store import TypeStore

        strings = b"\x00color_t\x00color\x00RED\x00"
        type_data = b""
        # type 1: ENUM "color" with 1 value
        type_data += _make_btf_type(9, 6, 1, 4)
        type_data += struct.pack("<II", 15, 0)  # RED=0
        # type 2: TYPEDEF "color_t" -> type 1
        type_data += _make_btf_type(1, 8, 0, 1)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        store = TypeStore()
        # Emit enums first so that the typedef can find the source
        gen._emit_enums(store)
        assert "color" in store.enums

        # Now emit typedef user types -- this should create the alias
        gen._emit_typedef_user_types(store)
        assert "color_t" in store.enums
        assert store.enums["color_t"]["constants"]["RED"] == 0

    def test_typedef_through_const_to_struct(self) -> None:
        """TYPEDEF -> CONST -> STRUCT should still resolve to the struct."""
        strings = b"\x00alias_t\x00real_s\x00f\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(16, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "real_s" with 1 member
        type_data += _make_btf_type(9, 4, 1, 4)
        type_data += struct.pack("<III", 15, 1, 0)  # "f"
        # type 3: CONST -> type 2
        type_data += _make_btf_type(0, 10, 0, 2)
        # type 4: TYPEDEF "alias_t" -> type 3 (CONST -> STRUCT)
        type_data += _make_btf_type(1, 8, 0, 3)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert "alias_t" in store.user_types
        assert store.user_types["alias_t"]["kind"] == "struct"


class TestEmitVol3TypeAliases:
    """Tests for _emit_vol3_type_aliases — line 252."""

    def test_module_sect_attr_alias(self) -> None:
        """module_sect_attrs should get aliased as module_sect_attr."""
        strings = b"\x00module_sect_attrs\x00attr\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(23, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "module_sect_attrs" with 1 member
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 19, 1, 0)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # The alias should be created
        assert "module_sect_attr" in store.user_types
        assert "module_sect_attrs" in store.user_types
        assert store.user_types["module_sect_attr"] == store.user_types["module_sect_attrs"]

    def test_the_alias_is_a_copy_and_not_the_same_object(self) -> None:
        """Patching one name must not silently patch the other.

        The two are separate types in dwarf2json's own output -- the plural
        holds an array of the singular -- so sharing one dict misdescribes the
        profile and hands any later member-patching pass a way to corrupt the
        source it copied from. Nothing mutates a `user_types` value in place
        today; this pins the property before something does.
        """
        strings = b"\x00module_sect_attrs\x00attr\x00int\x00"
        type_data = _make_btf_type(23, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        type_data += _make_btf_type(1, 4, 1, 8)
        type_data += struct.pack("<III", 19, 1, 0)

        table = BTFParser().parse(_make_btf_blob(type_data, strings))
        store = ISFGenerator(table, X86_64Arch()).generate()

        alias = store.user_types["module_sect_attr"]
        source = store.user_types["module_sect_attrs"]
        assert alias is not source
        assert alias["fields"] is not source["fields"]

        alias["fields"]["injected"] = {"offset": 0, "type": {"kind": "base", "name": "int"}}
        assert "injected" not in source["fields"]


class TestEdgeCases:
    """Tests for remaining edge-case guard clauses."""

    def test_deduplication_skips_smaller_redefinition(self) -> None:
        """When a second struct has fewer members and smaller size, skip it."""
        strings = b"\x00dup\x00a\x00b\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(10, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "dup" with 2 members, size=8 (the bigger one first)
        type_data += _make_btf_type(1, 4, 2, 8)
        type_data += struct.pack("<III", 5, 1, 0)  # "a"
        type_data += struct.pack("<III", 7, 1, 32)  # "b"
        # type 3: STRUCT "dup" with 1 member, size=4 (smaller -> should be skipped)
        type_data += _make_btf_type(1, 4, 1, 4)
        type_data += struct.pack("<III", 5, 1, 0)  # "a"

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # The first definition (2 members, size=8) should win
        s = store.user_types["dup"]
        assert s["size"] == 8
        assert len(s["fields"]) == 2

    def test_typedef_struct_duplicate_skipped(self) -> None:
        """TYPEDEF alias is skipped when the name is already in user_types."""
        # Build: STRUCT "alias_name", then STRUCT "src", TYPEDEF "alias_name" -> "src"
        # The typedef should be skipped because "alias_name" already exists.
        strings = b"\x00alias_name\x00src\x00f\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(19, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "alias_name" with 1 member
        type_data += _make_btf_type(1, 4, 1, 4)
        type_data += struct.pack("<III", 16, 1, 0)  # "f"
        # type 3: STRUCT "src" with 1 member
        type_data += _make_btf_type(12, 4, 1, 8)
        type_data += struct.pack("<III", 16, 1, 0)  # "f"
        # type 4: TYPEDEF "alias_name" -> type 3 ("src")
        type_data += _make_btf_type(1, 8, 0, 3)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        store = ISFGenerator(table, X86_64Arch()).generate()

        # "alias_name" should retain the original STRUCT definition (size=4)
        assert store.user_types["alias_name"]["size"] == 4

    def test_typedef_enum_duplicate_skipped(self) -> None:
        """TYPEDEF enum alias is skipped when the name already in enums."""
        from pakunoda.core.type_store import TypeStore

        strings = b"\x00dup_e\x00src_e\x00VA\x00"
        type_data = b""
        # type 1: ENUM "src_e" with 1 value
        type_data += _make_btf_type(7, 6, 1, 4)
        type_data += struct.pack("<II", 13, 10)  # VA=10
        # type 2: TYPEDEF "dup_e" -> type 1
        type_data += _make_btf_type(1, 8, 0, 1)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        store = TypeStore()
        gen._emit_enums(store)
        # Pre-populate "dup_e" so the typedef alias branch hits the skip
        store.enums["dup_e"] = {"size": 4, "base": "int", "constants": {"EXISTING": 99}}
        gen._emit_typedef_user_types(store)

        # The existing entry should NOT be overwritten
        assert store.enums["dup_e"]["constants"]["EXISTING"] == 99

    def test_max_resolve_depth_returns_void(self) -> None:
        """Exceeding MAX_RESOLVE_DEPTH should return void."""
        from pakunoda.generators.isf_generator import MAX_RESOLVE_DEPTH

        strings = b"\x00int\x00"
        type_data = b""
        # type 1: INT "int"
        type_data += _make_btf_type(1, 1, 0, 4)
        type_data += struct.pack("<I", (0x01 << 24) | 32)

        blob = _make_btf_blob(type_data, strings)
        table = BTFParser().parse(blob)
        gen = ISFGenerator(table, X86_64Arch())

        # Call with depth exceeding MAX_RESOLVE_DEPTH
        desc = gen._make_type_descriptor(1, depth=MAX_RESOLVE_DEPTH + 1)
        assert desc == {"kind": "base", "name": "void"}


class TestTypedefFieldDescriptors:
    """A field whose BTF type is a TYPEDEF over an aggregate keeps the typedef
    name, because Volatility binds its extension classes by ISF type name."""

    @staticmethod
    def _field_type(table: BTFTypeTable, struct_name: str, field: str) -> dict:
        store = ISFGenerator(table, X86_64Arch()).generate()
        return store.user_types[struct_name]["fields"][field]["type"]

    def test_typedef_over_anonymous_struct_emits_typedef_name(self) -> None:
        """`cred.cap_effective` is `kernel_cap_t`, not `unnamed_<hash>`."""
        table = _typedef_showcase_table()
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert store.user_types["cred"]["fields"]["cap_effective"]["type"] == {
            "kind": "struct",
            "name": "kernel_cap_t",
        }
        assert store.user_types["kernel_cap_t"]["size"] == 8

    def test_anonymous_aggregate_without_typedef_keeps_unnamed_entry(self) -> None:
        """The `unnamed_<hash>` entries survive; dwarf2json keeps them too."""
        store = ISFGenerator(_typedef_showcase_table(), X86_64Arch()).generate()

        unnamed = [n for n in store.user_types if n.startswith("unnamed_")]
        assert len(unnamed) == 1
        assert store.user_types[unnamed[0]]["fields"]["val"]["offset"] == 0

    def test_typedef_over_named_struct_prefers_the_typedef_name(self) -> None:
        """`spinlock_t`, not `spinlock`, even though both are user_types."""
        table = _typedef_showcase_table()
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert store.user_types["task_struct"]["fields"]["alloc_lock"]["type"] == {
            "kind": "struct",
            "name": "spinlock_t",
        }
        assert "spinlock" in store.user_types

    def test_typedef_over_union_emits_union_kind(self) -> None:
        """The emitted kind follows the resolved aggregate, not the typedef."""
        assert self._field_type(_typedef_showcase_table(), "task_struct", "sig") == {
            "kind": "union",
            "name": "sigval_t",
        }

    def test_typedef_over_int_still_chases_through(self) -> None:
        """`task_struct.pid` is plain `int`, matching dwarf2json."""
        assert self._field_type(_typedef_showcase_table(), "task_struct", "pid") == {
            "kind": "base",
            "name": "int",
        }

    def test_typedef_over_enum_still_chases_through(self) -> None:
        """Only STRUCT/UNION targets keep the typedef name."""
        assert self._field_type(_typedef_showcase_table(), "task_struct", "hue") == {
            "kind": "enum",
            "name": "color",
        }

    def test_typedef_over_pointer_still_chases_through(self) -> None:
        """A pointer descriptor has no name slot to carry the typedef."""
        assert self._field_type(_typedef_showcase_table(), "task_struct", "ptr") == {
            "kind": "pointer",
            "subtype": {"kind": "base", "name": "int"},
        }

    def test_nested_typedef_chain_keeps_the_outermost_name(self) -> None:
        """`nested_t` -> `spinlock_t` -> `spinlock` emits `nested_t`."""
        table = _typedef_showcase_table()
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert store.user_types["task_struct"]["fields"]["nested"]["type"] == {
            "kind": "struct",
            "name": "nested_t",
        }
        assert "spinlock_t" in store.user_types
        assert "nested_t" in store.user_types

    def test_typedef_through_const_to_struct_keeps_the_typedef_name(self) -> None:
        """CONST between typedef and struct does not break the alias."""
        assert self._field_type(_typedef_showcase_table(), "task_struct", "frozen_caps") == {
            "kind": "struct",
            "name": "const_cap_t",
        }

    def test_typedef_colliding_with_a_struct_name_chases_through(self) -> None:
        """No alias entry is emitted for a taken name, so none may be named.

        `_emit_typedef_user_types` leaves `alias_name` as the struct that
        already owns it; naming the typedef here would point the field at the
        wrong definition.
        """
        b = _BTFBuilder()
        int_ = b.int_("int", 4)
        b.aggregate("alias_name", [("f", int_, 0)], 4)
        src = b.aggregate("src", [("g", int_, 0)], 8)
        collided = b.typedef("alias_name", src)
        b.aggregate("holder", [("x", collided, 0)], 8)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        assert store.user_types["holder"]["fields"]["x"]["type"] == {
            "kind": "struct",
            "name": "src",
        }
        assert store.user_types["alias_name"]["size"] == 4

    def test_second_typedef_of_a_name_chases_through(self) -> None:
        """Only the typedef that actually wins the name may be named."""
        b = _BTFBuilder()
        int_ = b.int_("int", 4)
        first = b.aggregate("first", [("f", int_, 0)], 4)
        second = b.aggregate("second", [("g", int_, 0)], 8)
        won = b.typedef("dup_t", first)
        lost = b.typedef("dup_t", second)
        b.aggregate("holder", [("a", won, 0), ("b", lost, 64)], 16)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        fields = store.user_types["holder"]["fields"]
        assert fields["a"]["type"] == {"kind": "struct", "name": "dup_t"}
        assert fields["b"]["type"] == {"kind": "struct", "name": "second"}
        assert store.user_types["dup_t"]["size"] == 4

    def test_typedef_alias_map_is_computed_once(self) -> None:
        """The map is memoised; `_make_type_descriptor` is on the hot path."""
        gen = ISFGenerator(_typedef_showcase_table(), X86_64Arch())

        assert gen._typedef_aliases() is gen._typedef_aliases()

    def test_bitfield_over_an_aggregate_typedef_degrades_to_a_plain_field(
        self,
    ) -> None:
        """The alias rule still names the typedef; the wrapper is dropped.

        C has no bitfield of struct type, and ISF 6.2.0 says so too: a
        `bitfield`'s inner `type` is `oneOf [type_base, type_enum]`, so wrapping
        `inner_t` here produced a document Volatility refuses to load. This
        test used to assert the wrapper was emitted. The alias half of its
        intent -- the typedef keeps its own name inside a bitfield member's
        descriptor -- is what survives, because that is the part a real profile
        depends on.
        """
        b = _BTFBuilder()
        int_ = b.int_("int", 4)
        inner = b.aggregate("inner", [("f", int_, 0)], 4)
        alias = b.typedef("inner_t", inner)
        b.bitfield_aggregate("bits", [("flag", alias, 0, 3)], 4)
        store = ISFGenerator(b.build(), X86_64Arch()).generate()

        assert store.user_types["bits"]["fields"]["flag"]["type"] == {
            "kind": "struct",
            "name": "inner_t",
        }

    def test_typedef_over_an_aggregate_with_no_entry_chases_through(self) -> None:
        """The defensive skip: a typedef whose target owns no user_types entry.

        Every STRUCT/UNION the emitter walks does get a key, so this is only
        reachable once `BTFType.id` disagrees with the type's index -- which is
        exactly the invariant a partially recovered table is allowed to break.
        The rule then has to fall back rather than name an entry nobody emits.
        """
        types = [
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.INT, name="int", size=4, bits=32),
            BTFType(
                id=99,
                kind=BTFKind.STRUCT,
                name="",
                size=4,
                members=[BTFMember(name="v", type_id=1, bit_offset=0)],
            ),
            BTFType(id=3, kind=BTFKind.TYPEDEF, name="orphan_t", type_id=2),
            BTFType(
                id=4,
                kind=BTFKind.STRUCT,
                name="holder",
                size=4,
                members=[BTFMember(name="f", type_id=3, bit_offset=0)],
            ),
        ]
        store = ISFGenerator(BTFTypeTable(types), X86_64Arch()).generate()

        assert "orphan_t" not in store.user_types
        descriptor = store.user_types["holder"]["fields"]["f"]["type"]
        assert descriptor["kind"] == "struct"
        assert descriptor["name"].startswith("unnamed_")


class TestDefinitionRank:
    """Tests for `_definition_rank`, the user_types dominance key."""

    def test_field_count_outranks_size(self) -> None:
        """More fields beats a bigger declared size, whatever the sizes are."""
        assert _definition_rank(3, 8) > _definition_rank(2, 100)

    def test_size_breaks_ties_on_equal_field_count(self) -> None:
        """With the same field count, the larger declared size ranks higher."""
        assert _definition_rank(2, 16) > _definition_rank(2, 8)

    def test_tombstone_ranks_below_any_populated_definition(self) -> None:
        """A zero-field entry loses even when it claims the whole allocation."""
        assert _definition_rank(0, 4096) < _definition_rank(1, 1)

    def test_identical_inputs_rank_equal(self) -> None:
        """Equal rank is genuinely equal, so the incumbent survives a `<=`."""
        assert _definition_rank(2, 8) == _definition_rank(2, 8)


class TestDeduplicationDominance:
    """A hollow duplicate must never displace a populated definition (D6).

    The old rule kept the incumbent only when it won on member count *and* on
    size, so a zero-field duplicate that merely declared a larger size cleared
    the `and` and overwrote a fully populated struct.
    """

    @staticmethod
    def _dup_table(first: tuple[int, list[int]], second: tuple[int, list[int]]):
        """Two same-named STRUCTs `dup`, each given as (size, member name ids).

        Member name ids index into the fixed string table below: 0 -> "a",
        1 -> "b", 2 -> "c". Every member is typed `int` and packed end to end,
        which is enough for the emitter and keeps the fixture readable.
        """
        strings = b"\x00dup\x00a\x00b\x00c\x00int\x00"
        member_offsets = [5, 7, 9]
        type_data = _make_btf_type(11, 1, 0, 4)  # type 1: INT "int"
        type_data += struct.pack("<I", (0x01 << 24) | 32)
        for size, member_ids in (first, second):
            type_data += _make_btf_type(1, 4, len(member_ids), size)
            for slot, member_id in enumerate(member_ids):
                type_data += struct.pack("<III", member_offsets[member_id], 1, slot * 32)
        return BTFParser().parse(_make_btf_blob(type_data, strings))

    def test_hollow_larger_duplicate_does_not_displace_definition(self) -> None:
        """The D6 regression: 0 fields at size 64 must not evict 2 fields."""
        table = self._dup_table((8, [0, 1]), (64, []))
        store = ISFGenerator(table, X86_64Arch()).generate()

        survivor = store.user_types["dup"]
        assert set(survivor["fields"]) == {"a", "b"}
        assert survivor["size"] == 8

    def test_more_members_but_smaller_size_wins(self) -> None:
        """Field count is the primary signal, so it outranks a larger size."""
        table = self._dup_table((100, [0, 1]), (8, [0, 1, 2]))
        store = ISFGenerator(table, X86_64Arch()).generate()

        winner = store.user_types["dup"]
        assert set(winner["fields"]) == {"a", "b", "c"}
        assert winner["size"] == 8

    def test_equal_rank_keeps_the_incumbent(self) -> None:
        """A tie is resolved by arrival order, not by the later definition."""
        table = self._dup_table((4, [0]), (4, [1]))
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert set(store.user_types["dup"]["fields"]) == {"a"}

    def test_members_collapsing_to_fewer_fields_do_not_displace(self) -> None:
        """The cheap member-count pre-filter is not the last word.

        Same-named members collapse in the emitted `fields` dict, so a
        challenger can carry more members yet produce fewer fields. The
        re-check on the built dict is what stops that from losing fields.
        """
        table = self._dup_table((4, [0, 1]), (4, [2, 2, 2]))
        store = ISFGenerator(table, X86_64Arch()).generate()

        assert set(store.user_types["dup"]["fields"]) == {"a", "b"}

    def test_key_set_is_independent_of_which_definition_wins(self) -> None:
        """`_aggregate_type_names` replays the key set, so it must still match.

        Its docstring promises deduplication only decides *which* definition
        owns a name, never whether the key exists. This pins that promise on a
        fixture whose dedup outcome the new rule flips.
        """
        from pakunoda.core.type_store import TypeStore

        for first, second in (
            ((8, [0, 1]), (64, [])),
            ((100, [0, 1]), (8, [0, 1, 2])),
        ):
            generator = ISFGenerator(self._dup_table(first, second), X86_64Arch())
            store = TypeStore()
            generator._emit_user_types(store)

            assert set(store.user_types) == generator._aggregate_type_names()
