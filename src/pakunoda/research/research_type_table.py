"""ResearchTypeTable: adapter bridging discovered_types to BTFTypeTable interface.

When BTF is not available (pre-5.4 kernels), structural analysis may discover
types with field offsets. This adapter wraps those discoveries in a format
compatible with ISFGenerator, which expects a BTFTypeTable-like object.
"""

from __future__ import annotations

from typing import Any

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.research.synthetic_bases import (
    _BASE_PTR_ID,
    _BASE_UCHAR_ID,
    _BASE_UINT_ID,
    _BASE_ULONG_ID,
    _BASE_USHORT_ID,
    _BASE_VOID_ID,
    _FIRST_USER_TYPE_ID,
    _LIST_HEAD_ID,
    _SYNTHETIC_AGGREGATE_IDS,
    build_synthetic_bases,
)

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
    # An embedded `struct list_head`, not a pointer to one -- a `tasks` or
    # `mnt_list` member *is* the 16-byte pair, and that is how Volatility
    # walks it. Pointing this at `_BASE_PTR_ID` (R98) claimed 8 bytes and
    # exposed only `next`, so every backwards walk read the wrong word.
    # `_LIST_HEAD_ID` is the synthetic struct `build_synthetic_bases` emits;
    # see its docstring for why asserting that one layout is sound where
    # inventing any other would not be.
    "list_head": _LIST_HEAD_ID,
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


def _member_offset(offset_key: Any) -> int:
    """Byte offset of a discovered field from its (str or int) dict key; 0 if neither."""
    return (
        int(offset_key)
        if isinstance(offset_key, str) and offset_key.isdigit()
        else (offset_key if isinstance(offset_key, int) else 0)
    )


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
        # Synthetic scaffolding (IDs 0-7) that field members reference.
        types = build_synthetic_bases()

        overrides = field_name_overrides or {}

        next_type_id = _FIRST_USER_TYPE_ID
        for name, type_dict in discovered_types.items():
            types.append(
                ResearchTypeTable._build_aggregate(
                    next_type_id,
                    name,
                    type_dict,
                    overrides,
                )
            )
            next_type_id += 1

        return types

    @staticmethod
    def _build_aggregate(
        type_id: int,
        name: str,
        type_dict: dict[str, Any],
        overrides: dict[str, dict[int, str]],
    ) -> BTFType:
        """Build the STRUCT (or UNION) BTFType for one discovered type."""
        kind_str = type_dict.get("kind", "struct")
        kind = BTFKind.STRUCT if kind_str == "struct" else BTFKind.UNION
        size = type_dict.get("size", 0)
        members = ResearchTypeTable._build_members(name, type_dict, overrides)
        return BTFType(
            id=type_id,
            kind=kind,
            name=name,
            size=size,
            members=members,
        )

    @staticmethod
    def _build_members(
        name: str,
        type_dict: dict[str, Any],
        overrides: dict[str, dict[int, str]],
    ) -> list[BTFMember]:
        """Convert a discovered type's field definitions to BTFMember objects.

        `bit_size` is BTF's `BTF_MEMBER_BITFIELD_SIZE`, not the width
        of the member: it means "this member is a C bitfield of N
        bits", and 0 means "not a bitfield at all". A field the
        structural prober recovered is never a bitfield -- the prober
        classifies whole aligned slots (a pointer, a u32, a string),
        and its width is already carried by the base type
        `_FIELD_TYPE_MAP` selects. Passing the width here instead
        made `ISFGenerator._emit_user_types` wrap *every* recovered
        member in an ISF `bitfield` descriptor -- 7,662 of them on a
        real dump, pointers included -- which ISF schema 6.2.0
        forbids (a bitfield's inner type must be a base type or an
        enum), so Volatility refused to load the profile at all.
        """
        members: list[BTFMember] = []
        fields = type_dict.get("fields", {})
        for offset_key, field_type in sorted(
            fields.items(),
            key=lambda x: int(x[0]) if str(x[0]).isdigit() else 0,
        ):
            offset = _member_offset(offset_key)
            type_id = _FIELD_TYPE_MAP.get(str(field_type), _BASE_VOID_ID)
            type_overrides = overrides.get(name, {})
            member_name = type_overrides.get(
                offset,
                _infer_field_name(offset, str(field_type)),
            )
            members.append(
                BTFMember(
                    name=member_name,
                    type_id=type_id,
                    bit_offset=offset * 8,
                    bit_size=0,
                )
            )
        return members

    @property
    def structs(self) -> list[BTFType]:
        """Named STRUCTs this adapter *recovered*, excluding scaffolding.

        `build_synthetic_bases` injects a `list_head` that structural analysis
        did not find, so the inherited property would report one struct for an
        empty `discovered_types`. Callers in `pipeline` use this count both to
        report "recovered N types" and to bail out when nothing was recovered;
        counting the scaffolding would make the second check unreachable.
        Emission is unaffected -- `ISFGenerator._emit_user_types` walks
        `self.types`, not this property, so `list_head` still reaches the ISF.
        """
        return [t for t in super().structs if t.id not in _SYNTHETIC_AGGREGATE_IDS]

    def get_by_name(self, name: str) -> list[BTFType]:
        """Look up types by name."""
        ids = self._name_index.get(name, [])
        return [self.types[i] for i in ids]
