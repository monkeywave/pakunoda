"""ResearchTypeTable: adapter bridging discovered_types to BTFTypeTable interface.

When BTF is not available (pre-5.4 kernels), structural analysis may discover
types with field offsets. This adapter wraps those discoveries in a format
compatible with ISFGenerator, which expects a BTFTypeTable-like object.
"""
from __future__ import annotations

from typing import Any

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

# Base type IDs for synthetic types created by ResearchTypeTable.
_BASE_VOID_ID = 0
_BASE_PTR_ID = 1
_BASE_UINT_ID = 2
_BASE_USHORT_ID = 3
_BASE_UCHAR_ID = 4
_BASE_ULONG_ID = 5
_FIRST_USER_TYPE_ID = 6

# Map FieldProber classifications to base type IDs.
_FIELD_TYPE_MAP: dict[str, int] = {
    "pointer": _BASE_PTR_ID,
    "nullable_pointer": _BASE_PTR_ID,
    "u32": _BASE_UINT_ID,
    "u16": _BASE_USHORT_ID,
    "u64": _BASE_ULONG_ID,
    "u8": _BASE_UCHAR_ID,
    "zero": _BASE_ULONG_ID,
    "string": _BASE_UCHAR_ID,
    "unknown": _BASE_VOID_ID,
    "list_head": _BASE_PTR_ID,
}

# Bit sizes for inferred field types.
_FIELD_BIT_SIZE: dict[str, int] = {
    "pointer": 64,
    "nullable_pointer": 64,
    "u32": 32,
    "u16": 16,
    "u64": 64,
    "u8": 8,
    "string": 8,
    "zero": 64,
    "list_head": 128,
}

# Descriptive prefixes for generated field names.
_FIELD_NAME_PREFIX: dict[str, str] = {
    "pointer": "ptr",
    "nullable_pointer": "ptr",
    "u32": "val",
    "u16": "val",
    "u64": "val",
    "u8": "byte",
    "zero": "reserved",
    "string": "str",
    "list_head": "list",
    "unknown": "field",
}


def _infer_field_name(offset: int, field_type: str) -> str:
    """Generate a descriptive field name from offset and type."""
    prefix = _FIELD_NAME_PREFIX.get(field_type, "field")
    return f"{prefix}_{offset:#06x}"


class ResearchTypeTable(BTFTypeTable):
    """Wraps research-discovered types as a BTFTypeTable subclass.

    ISFGenerator expects a BTFTypeTable. By subclassing, we get full
    type compatibility including resolve_type(), structs/unions/enums
    properties, and indexing — all inherited from BTFTypeTable.
    """

    def __init__(
        self,
        discovered_types: dict[str, dict[str, Any]],
        field_name_overrides: dict[str, dict[int, str]] | None = None,
    ) -> None:
        types = self._build_type_list(discovered_types, field_name_overrides)
        super().__init__(types)

    @staticmethod
    def _build_type_list(
        discovered_types: dict[str, dict[str, Any]],
        field_name_overrides: dict[str, dict[int, str]] | None = None,
    ) -> list[BTFType]:
        """Convert discovered_types dict to BTFType list with type inference."""
        types: list[BTFType] = []

        # Synthetic base types (IDs 0-5) that field members reference.
        types.append(BTFType(id=_BASE_VOID_ID, kind=BTFKind.VOID, name=""))
        types.append(BTFType(
            id=_BASE_PTR_ID, kind=BTFKind.PTR, name="",
            type_id=_BASE_VOID_ID,
        ))
        types.append(BTFType(
            id=_BASE_UINT_ID, kind=BTFKind.INT, name="unsigned int",
            size=4, encoding=0, bits=32,
        ))
        types.append(BTFType(
            id=_BASE_USHORT_ID, kind=BTFKind.INT, name="unsigned short",
            size=2, encoding=0, bits=16,
        ))
        types.append(BTFType(
            id=_BASE_UCHAR_ID, kind=BTFKind.INT, name="unsigned char",
            size=1, encoding=0, bits=8,
        ))
        types.append(BTFType(
            id=_BASE_ULONG_ID, kind=BTFKind.INT, name="unsigned long",
            size=8, encoding=0, bits=64,
        ))

        overrides = field_name_overrides or {}

        next_type_id = _FIRST_USER_TYPE_ID
        for name, type_dict in discovered_types.items():
            kind_str = type_dict.get("kind", "struct")
            kind = BTFKind.STRUCT if kind_str == "struct" else BTFKind.UNION
            size = type_dict.get("size", 0)

            # Convert field definitions to BTFMember objects.
            members: list[BTFMember] = []
            fields = type_dict.get("fields", {})
            for offset_key, field_type in sorted(
                fields.items(),
                key=lambda x: int(x[0]) if str(x[0]).isdigit() else 0,
            ):
                offset = (
                    int(offset_key)
                    if isinstance(offset_key, str) and offset_key.isdigit()
                    else (offset_key if isinstance(offset_key, int) else 0)
                )

                type_id = _FIELD_TYPE_MAP.get(str(field_type), _BASE_VOID_ID)
                bit_size = _FIELD_BIT_SIZE.get(str(field_type), 0)
                type_overrides = overrides.get(name, {})
                member_name = type_overrides.get(
                    offset, _infer_field_name(offset, str(field_type)),
                )

                members.append(BTFMember(
                    name=member_name,
                    type_id=type_id,
                    bit_offset=offset * 8,
                    bit_size=bit_size,
                ))

            types.append(BTFType(
                id=next_type_id,
                kind=kind,
                name=name,
                size=size,
                members=members,
            ))
            next_type_id += 1

        return types

    def get_by_name(self, name: str) -> list[BTFType]:
        """Look up types by name."""
        ids = self._name_index.get(name, [])
        return [self.types[i] for i in ids]
