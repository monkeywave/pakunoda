"""Tests for ResearchTypeTable adapter."""

from __future__ import annotations

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.research.research_type_table import (
    _BASE_PTR_ID,
    _BASE_UCHAR_ID,
    _BASE_UINT_ID,
    _BASE_ULONG_ID,
    _BASE_USHORT_ID,
    _BASE_VOID_ID,
    _FIRST_USER_TYPE_ID,
    ResearchTypeTable,
    _infer_field_name,
)
from pakunoda.research.synthetic_bases import (
    _LIST_HEAD_ID,
    _LIST_HEAD_PTR_ID,
)

# 6 synthetic base types (IDs 0-5) plus the synthetic `struct list_head` and
# the pointer to it (IDs 6-7) are always created.
_NUM_BASE_TYPES = _FIRST_USER_TYPE_ID


class TestResearchTypeTable:
    def test_empty(self) -> None:
        table = ResearchTypeTable({})
        assert len(table) == _NUM_BASE_TYPES  # base types only
        assert table[0].name == ""  # void type

    def test_base_types_created(self) -> None:
        table = ResearchTypeTable({})
        assert table[_BASE_VOID_ID].kind == BTFKind.VOID
        assert table[_BASE_PTR_ID].kind == BTFKind.PTR
        assert table[_BASE_UINT_ID].kind == BTFKind.INT
        assert table[_BASE_UINT_ID].name == "unsigned int"
        assert table[_BASE_UINT_ID].bits == 32
        assert table[_BASE_USHORT_ID].name == "unsigned short"
        assert table[_BASE_USHORT_ID].bits == 16
        assert table[_BASE_UCHAR_ID].name == "unsigned char"
        assert table[_BASE_UCHAR_ID].bits == 8
        assert table[_BASE_ULONG_ID].name == "unsigned long"
        assert table[_BASE_ULONG_ID].bits == 64

    def test_with_discovered_types(self) -> None:
        discovered = {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {0: "pointer", 8: "u32"},
            },
        }
        table = ResearchTypeTable(discovered)
        assert len(table) == _NUM_BASE_TYPES + 1
        assert len(table.structs) == 1
        assert table.structs[0].name == "task_struct"
        assert table.structs[0].size == 4096

    def test_indexing(self) -> None:
        discovered = {"test": {"kind": "struct", "size": 64, "fields": {}}}
        table = ResearchTypeTable(discovered)
        assert table[0].name == ""  # void
        assert table[_FIRST_USER_TYPE_ID].name == "test"
        assert table[99].name == ""  # out of bounds -> void fallback

    def test_multiple_types(self) -> None:
        discovered = {
            "mm_struct": {"kind": "struct", "size": 512, "fields": {0: "pointer"}},
            "dentry": {"kind": "struct", "size": 192, "fields": {0: "u32", 8: "pointer"}},
        }
        table = ResearchTypeTable(discovered)
        assert len(table) == _NUM_BASE_TYPES + 2
        assert len(table.structs) == 2

    def test_get_by_name(self) -> None:
        discovered = {"task_struct": {"kind": "struct", "size": 4096, "fields": {}}}
        table = ResearchTypeTable(discovered)
        results = table.get_by_name("task_struct")
        assert len(results) == 1
        assert results[0].name == "task_struct"

    def test_get_by_name_missing(self) -> None:
        table = ResearchTypeTable({})
        results = table.get_by_name("nonexistent")
        assert results == []

    def test_field_members_created(self) -> None:
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {0: "pointer", 16: "u32"},
            },
        }
        table = ResearchTypeTable(discovered)
        struct_type = table[_FIRST_USER_TYPE_ID]
        assert len(struct_type.members) == 2
        # Descriptive names: ptr_0x0000, val_0x0010
        assert struct_type.members[0].name == "ptr_0x0000"
        assert struct_type.members[1].name == "val_0x0010"

    def test_field_type_ids_assigned(self) -> None:
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {0: "pointer", 8: "u32", 12: "u16", 14: "u8"},
            },
        }
        table = ResearchTypeTable(discovered)
        members = table[_FIRST_USER_TYPE_ID].members
        assert members[0].type_id == _BASE_PTR_ID
        assert members[1].type_id == _BASE_UINT_ID
        assert members[2].type_id == _BASE_USHORT_ID
        assert members[3].type_id == _BASE_UCHAR_ID

    def test_no_recovered_field_is_a_bitfield(self) -> None:
        """`bit_size` is BTF_MEMBER_BITFIELD_SIZE, not the member's width.

        A structurally recovered field is a whole aligned slot, never a C
        bitfield, so every member must carry 0. Passing the width here instead
        made `ISFGenerator` wrap every recovered member -- pointers included --
        in an ISF `bitfield` descriptor that schema 6.2.0 rejects.
        """
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {
                    0: "pointer",
                    8: "u32",
                    12: "u16",
                    14: "u8",
                    16: "list_head",
                    32: "zero",
                    40: "unknown",
                },
            },
        }
        table = ResearchTypeTable(discovered)
        members = table[_FIRST_USER_TYPE_ID].members
        assert [m.bit_size for m in members] == [0] * 7

    def test_field_widths_come_from_the_base_type(self) -> None:
        """The width the removed `_FIELD_BIT_SIZE` table claimed to carry is
        already on the base type each field references."""
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 32,
                "fields": {0: "u32", 4: "u16", 6: "u8", 8: "u64"},
            },
        }
        table = ResearchTypeTable(discovered)
        members = table[_FIRST_USER_TYPE_ID].members
        assert [table[m.type_id].bits for m in members] == [32, 16, 8, 64]

    def test_nullable_pointer_and_string(self) -> None:
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 32,
                "fields": {0: "nullable_pointer", 8: "string"},
            },
        }
        table = ResearchTypeTable(discovered)
        members = table[_FIRST_USER_TYPE_ID].members
        assert members[0].type_id == _BASE_PTR_ID
        assert members[0].bit_size == 0
        assert members[0].name == "ptr_0x0000"
        assert members[1].type_id == _BASE_UCHAR_ID
        assert members[1].bit_size == 0
        assert members[1].name == "str_0x0008"


class TestInferFieldName:
    def test_pointer(self) -> None:
        assert _infer_field_name(0, "pointer") == "ptr_0x0000"

    def test_u32(self) -> None:
        assert _infer_field_name(16, "u32") == "val_0x0010"

    def test_unknown(self) -> None:
        assert _infer_field_name(8, "unknown") == "field_0x0008"

    def test_list_head(self) -> None:
        assert _infer_field_name(256, "list_head") == "list_0x0100"

    def test_unrecognized_type(self) -> None:
        assert _infer_field_name(0, "bogus") == "field_0x0000"


class TestResearchTypeTableProducesLoadableISF:
    """The research leg's whole point is a profile Volatility can load.

    These reach through `ISFGenerator` on purpose: the defect these pin was
    invisible at the adapter's own boundary -- a `BTFMember` carrying a width
    in `bit_size` looks harmless until the emitter reads it as
    BTF_MEMBER_BITFIELD_SIZE and wraps the member in an ISF `bitfield` that
    schema 6.2.0 forbids.
    """

    _DISCOVERED = {
        "chain_0x1d78_3nodes": {
            "kind": "struct",
            "size": 64,
            "fields": {0: "pointer", 8: "u32", 16: "list_head", 24: "string"},
        },
    }

    def _emit(self) -> dict:
        store = ISFGenerator(ResearchTypeTable(self._DISCOVERED), X86_64Arch()).generate()
        return store.to_isf_dict()

    def test_recovered_pointer_is_a_plain_pointer_field(self) -> None:
        fields = self._emit()["user_types"]["chain_0x1d78_3nodes"]["fields"]

        assert fields["ptr_0x0000"]["type"] == {
            "kind": "pointer",
            "subtype": {"kind": "base", "name": "void"},
        }

    def test_no_recovered_field_is_emitted_as_a_bitfield(self) -> None:
        fields = self._emit()["user_types"]["chain_0x1d78_3nodes"]["fields"]

        # The third is `list_head`, which since R98 is an embedded 16-byte
        # `struct list_head` rather than a bare 8-byte pointer.
        assert [f["type"]["kind"] for f in fields.values()] == [
            "pointer",
            "base",
            "struct",
            "base",
        ]

    def test_emitted_isf_conforms_to_the_schema(self) -> None:
        """The measured symptom: `data.user_types....type must be valid exactly
        by one definition (0 matches found)`, which stopped Volatility loading
        the profile at all."""
        result = validate_isf(self._emit(), check_schema=True)

        assert result.is_valid, result.errors


class TestSyntheticListHead:
    """R98: a recovered `list_head` field is a 16-byte struct, not a pointer.

    `struct list_head { struct list_head *next, *prev; }` is invariant across
    every Linux kernel and both supported architectures (x86-64 and ARM64 are
    both LP64), so asserting it is a derivation, not the fabrication of a
    layout the tool never observed. The 8-byte `void *` it replaces exposed
    `next` and no `prev` -- any backwards list walk read the wrong word -- and
    understated the field's extent by half.
    """

    def test_synthetic_struct_is_two_pointers_wide(self) -> None:
        table = ResearchTypeTable({})
        lh = table[_LIST_HEAD_ID]

        assert lh.kind == BTFKind.STRUCT
        assert lh.name == "list_head"
        assert lh.size == 16
        assert [(m.name, m.bit_offset) for m in lh.members] == [
            ("next", 0),
            ("prev", 64),
        ]

    def test_members_point_at_the_struct_itself(self) -> None:
        """The self-reference: `next`/`prev` are `struct list_head *`.

        This is a forward reference (ID 6 refers to ID 7) inside the list
        `build_synthetic_bases` returns, which is exactly what the project's
        type_id DAG is for.
        """
        table = ResearchTypeTable({})
        lh = table[_LIST_HEAD_ID]

        assert {m.type_id for m in lh.members} == {_LIST_HEAD_PTR_ID}
        ptr = table[_LIST_HEAD_PTR_ID]
        assert ptr.kind == BTFKind.PTR
        assert ptr.type_id == _LIST_HEAD_ID
        assert table.resolve_type(ptr.type_id) is lh

    def test_type_id_equals_list_index_for_every_type(self) -> None:
        """`BTFTypeTable.__getitem__` indexes by position, so the two IDs the
        synthetic `list_head` claims must be the positions it occupies."""
        discovered = {
            "a": {"kind": "struct", "size": 8, "fields": {0: "pointer"}},
            "b": {"kind": "union", "size": 8, "fields": {0: "u32"}},
        }
        table = ResearchTypeTable(discovered)

        assert [t.id for t in table.types] == list(range(len(table.types)))
        assert table[_FIRST_USER_TYPE_ID].name == "a"
        assert table[_FIRST_USER_TYPE_ID + 1].name == "b"

    def test_list_head_field_references_the_struct(self) -> None:
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {0: "pointer", 8: "list_head"},
            },
        }
        table = ResearchTypeTable(discovered)
        members = table[_FIRST_USER_TYPE_ID].members

        assert members[0].type_id == _BASE_PTR_ID
        assert members[1].type_id == _LIST_HEAD_ID
        assert table[members[1].type_id].size == 16

    def test_other_field_classifications_are_unchanged(self) -> None:
        """R98 touches one entry of `_FIELD_TYPE_MAP` and no other."""
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {
                    0: "pointer",
                    8: "nullable_pointer",
                    16: "u32",
                    20: "u16",
                    22: "u8",
                    24: "u64",
                    32: "zero",
                    40: "string",
                    48: "unknown",
                },
            },
        }
        members = ResearchTypeTable(discovered)[_FIRST_USER_TYPE_ID].members

        assert [m.type_id for m in members] == [
            _BASE_PTR_ID,
            _BASE_PTR_ID,
            _BASE_UINT_ID,
            _BASE_USHORT_ID,
            _BASE_UCHAR_ID,
            _BASE_ULONG_ID,
            _BASE_ULONG_ID,
            _BASE_UCHAR_ID,
            _BASE_VOID_ID,
        ]

    def test_scaffolding_is_not_counted_as_a_recovered_struct(self) -> None:
        """`pipeline` gates WS8 on `rtt.structs` being non-empty and reports
        its length as "recovered N types". An always-present synthetic
        `list_head` would make that guard unreachable and the count wrong."""
        assert ResearchTypeTable({}).structs == []

        discovered = {"task_struct": {"kind": "struct", "size": 4096, "fields": {}}}
        assert [s.name for s in ResearchTypeTable(discovered).structs] == [
            "task_struct",
        ]

    def test_field_offsets_come_from_the_keys_not_from_field_widths(self) -> None:
        """Nothing derives a field's offset by adding the previous field's
        size: `_build_type_list` reads each offset straight off the
        `discovered_types` key. A `list_head` growing from 8 to 16 bytes
        therefore cannot shift any neighbour."""
        discovered = {
            "test_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {0: "list_head", 16: "u32", 24: "pointer"},
            },
        }
        members = ResearchTypeTable(discovered)[_FIRST_USER_TYPE_ID].members

        assert [m.bit_offset for m in members] == [0, 128, 192]


class TestListHeadNameCollision:
    """`TypeLabeler`/`FieldMapper` may independently name a recovered type
    `list_head`. Both definitions then live in the table, and the generator's
    dedup in `_emit_user_types` decides which one owns the ISF entry: the
    incumbent is kept only when it has at least as many fields *and* at least
    as large a size."""

    @staticmethod
    def _emit(discovered: dict) -> dict:
        store = ISFGenerator(ResearchTypeTable(discovered), X86_64Arch()).generate()
        return store.to_isf_dict()

    def test_both_definitions_are_present_in_the_table(self) -> None:
        discovered = {
            "list_head": {
                "kind": "struct",
                "size": 16,
                "fields": {0: "pointer", 8: "pointer"},
            },
        }
        table = ResearchTypeTable(discovered)

        assert [t.id for t in table.get_by_name("list_head")] == [
            _LIST_HEAD_ID,
            _FIRST_USER_TYPE_ID,
        ]
        # The recovered one is a genuine discovery and still counts.
        assert [s.id for s in table.structs] == [_FIRST_USER_TYPE_ID]

    def test_synthetic_wins_against_an_equally_sparse_recovery(self) -> None:
        """Two anonymous `ptr_0x...` members carry strictly less information
        than a named `next`/`prev` pair typed as `struct list_head *`."""
        discovered = {
            "list_head": {
                "kind": "struct",
                "size": 16,
                "fields": {0: "pointer", 8: "pointer"},
            },
        }
        entry = self._emit(discovered)["user_types"]["list_head"]

        assert entry["size"] == 16
        assert sorted(entry["fields"]) == ["next", "prev"]

    def test_a_fuller_recovery_wins_over_the_synthetic(self) -> None:
        """The generator's existing policy -- more fields beats fewer -- is
        left alone. A recovery that saw three members knows something the
        synthetic does not."""
        discovered = {
            "list_head": {
                "kind": "struct",
                "size": 24,
                "fields": {0: "pointer", 8: "pointer", 16: "u64"},
            },
        }
        entry = self._emit(discovered)["user_types"]["list_head"]

        assert entry["size"] == 24
        assert sorted(entry["fields"]) == [
            "ptr_0x0000",
            "ptr_0x0008",
            "val_0x0010",
        ]

    def test_the_colliding_profile_stays_schema_valid(self) -> None:
        discovered = {
            "list_head": {
                "kind": "struct",
                "size": 16,
                "fields": {0: "pointer", 8: "pointer"},
            },
            "chain_0x1d78_3nodes": {
                "kind": "struct",
                "size": 64,
                "fields": {0: "list_head", 16: "u32"},
            },
        }
        result = validate_isf(self._emit(discovered), check_schema=True)

        assert result.is_valid, result.errors


class TestListHeadReachesTheEmittedISF:
    """`list_head` is one of the type names Volatility's `set_type_class`
    requires before it will construct a Linux symbol table at all, and it is
    listed in `isf_validator.CRITICAL_STRUCTS`. Emitting the synthetic struct
    supplies it on the research leg, which had none."""

    _DISCOVERED = {
        "chain_0x1d78_3nodes": {
            "kind": "struct",
            "size": 64,
            "fields": {0: "pointer", 8: "u32", 16: "list_head", 32: "string"},
        },
    }

    def _emit(self) -> dict:
        store = ISFGenerator(ResearchTypeTable(self._DISCOVERED), X86_64Arch()).generate()
        return store.to_isf_dict()

    def test_user_types_gains_list_head(self) -> None:
        user_types = self._emit()["user_types"]

        assert user_types["list_head"] == {
            "kind": "struct",
            "size": 16,
            "fields": {
                "next": {
                    "type": {
                        "kind": "pointer",
                        "subtype": {"kind": "struct", "name": "list_head"},
                    },
                    "offset": 0,
                },
                "prev": {
                    "type": {
                        "kind": "pointer",
                        "subtype": {"kind": "struct", "name": "list_head"},
                    },
                    "offset": 8,
                },
            },
        }

    def test_recovered_field_is_the_embedded_struct(self) -> None:
        fields = self._emit()["user_types"]["chain_0x1d78_3nodes"]["fields"]

        assert fields["list_0x0010"] == {
            "type": {"kind": "struct", "name": "list_head"},
            "offset": 16,
        }

    def test_emitted_isf_conforms_to_the_schema(self) -> None:
        """The self-referential pointer must not leave a dangling type
        reference: `list_head` names an entry that exists."""
        result = validate_isf(self._emit(), check_schema=True)

        assert result.is_valid, result.errors
