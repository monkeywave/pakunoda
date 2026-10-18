"""Tests for ISFTypeTable adapter (ISF JSON -> BTFTypeTable)."""
from __future__ import annotations

from pakunoda.research.cross_discipline.isf_type_table import ISFTypeTable


class TestISFTypeTable:
    """Verify ISF-to-BTFTypeTable conversion."""

    def test_struct_count_matches_isf(self) -> None:
        """Number of structs in table matches ISF user_types."""
        user_types = {
            "task_struct": {
                "kind": "struct",
                "size": 4096,
                "fields": {
                    "stack": {"type": {"kind": "pointer"}, "offset": 0},
                },
            },
            "mm_struct": {
                "kind": "struct",
                "size": 1024,
                "fields": {},
            },
            "some_enum": {
                "kind": "enum",
                "size": 4,
            },
        }
        table = ISFTypeTable(user_types)
        # Only struct/union entries, not enums -- plus the synthetic
        # `list_head` every adapter gets from `build_synthetic_bases` (R98).
        assert len(table.structs) == 3
        names = {s.name for s in table.structs}
        assert names == {"task_struct", "mm_struct", "list_head"}

    def test_field_offsets_correct(self) -> None:
        """ISF byte offset is converted to BTFMember bit_offset."""
        user_types = {
            "cred": {
                "kind": "struct",
                "size": 200,
                "fields": {
                    "uid": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 4},
                    "gid": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 8},
                },
            },
        }
        table = ISFTypeTable(user_types)
        structs = table.get_by_name("cred")
        assert len(structs) == 1
        members = structs[0].members
        offsets = {m.name: m.bit_offset for m in members}
        assert offsets["uid"] == 32   # 4 * 8
        assert offsets["gid"] == 64   # 8 * 8

    def test_empty_isf(self) -> None:
        """Empty user_types produces table with only base types."""
        table = ISFTypeTable({})
        # The 6 synthetic base types, plus the synthetic `struct list_head`
        # and the pointer to it that `build_synthetic_bases` adds (R98).
        assert len(table.types) == 8
        assert [s.name for s in table.structs] == ["list_head"]

    def test_base_type_resolution(self) -> None:
        """Pointer and base type fields get correct type_ids."""
        from pakunoda.research.cross_discipline.isf_type_table import (
            _BASE_PTR_ID,
            _BASE_UINT_ID,
            _BASE_ULONG_ID,
        )

        user_types = {
            "test_struct": {
                "kind": "struct",
                "size": 24,
                "fields": {
                    "ptr_field": {
                        "type": {"kind": "pointer", "subtype": {"kind": "base"}},
                        "offset": 0,
                    },
                    "int_field": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 8},
                    "long_field": {
                        "type": {"kind": "base", "name": "long unsigned int"},
                        "offset": 12,
                    },
                },
            },
        }
        table = ISFTypeTable(user_types)
        members = table.get_by_name("test_struct")[0].members
        type_ids = {m.name: m.type_id for m in members}
        assert type_ids["ptr_field"] == _BASE_PTR_ID
        assert type_ids["int_field"] == _BASE_UINT_ID
        assert type_ids["long_field"] == _BASE_ULONG_ID

    def test_union_kind(self) -> None:
        """Union entries are handled correctly."""
        user_types = {
            "test_union": {
                "kind": "union",
                "size": 8,
                "fields": {
                    "a": {"type": {"kind": "base", "name": "int"}, "offset": 0},
                },
            },
        }
        table = ISFTypeTable(user_types)
        assert len(table.unions) == 1
        assert table.unions[0].name == "test_union"
