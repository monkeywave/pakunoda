"""Tests for ResearchTypeTable adapter."""
from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.research.research_type_table import (
    ResearchTypeTable,
    _BASE_PTR_ID,
    _BASE_UCHAR_ID,
    _BASE_UINT_ID,
    _BASE_ULONG_ID,
    _BASE_USHORT_ID,
    _BASE_VOID_ID,
    _FIRST_USER_TYPE_ID,
    _infer_field_name,
)

# 6 synthetic base types are always created (IDs 0-5).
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

    def test_field_bit_sizes(self) -> None:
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
        assert members[0].bit_size == 64   # pointer
        assert members[1].bit_size == 32   # u32
        assert members[2].bit_size == 16   # u16
        assert members[3].bit_size == 8    # u8
        assert members[4].bit_size == 128  # list_head
        assert members[5].bit_size == 64   # zero
        assert members[6].bit_size == 0    # unknown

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
        assert members[0].bit_size == 64
        assert members[0].name == "ptr_0x0000"
        assert members[1].type_id == _BASE_UCHAR_ID
        assert members[1].bit_size == 8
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
