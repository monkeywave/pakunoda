"""ISFTypeTable: adapter converting Vol3 ISF JSON user_types to BTFTypeTable.

Allows R6 cross-discipline algorithms to consume dwarf2json-generated ISF
profiles using the same BTFTypeTable interface as native BTF parsing.
"""
from __future__ import annotations

from typing import Any

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

_BASE_VOID_ID = 0
_BASE_PTR_ID = 1
_BASE_UINT_ID = 2
_BASE_USHORT_ID = 3
_BASE_UCHAR_ID = 4
_BASE_ULONG_ID = 5
_FIRST_USER_TYPE_ID = 6

_BASE_NAME_MAP: dict[str, int] = {
    "int": _BASE_UINT_ID,
    "unsigned int": _BASE_UINT_ID,
    "unsigned short": _BASE_USHORT_ID,
    "short": _BASE_USHORT_ID,
    "unsigned char": _BASE_UCHAR_ID,
    "char": _BASE_UCHAR_ID,
    "unsigned long": _BASE_ULONG_ID,
    "long": _BASE_ULONG_ID,
    "long unsigned int": _BASE_ULONG_ID,
    "long int": _BASE_ULONG_ID,
    "void": _BASE_VOID_ID,
}


def _resolve_field_type(type_desc: dict[str, Any]) -> int:
    """Map an ISF type descriptor to a synthetic base type ID."""
    kind = type_desc.get("kind", "")
    if kind == "pointer":
        return _BASE_PTR_ID
    if kind == "base":
        return _BASE_NAME_MAP.get(type_desc.get("name", ""), _BASE_VOID_ID)
    return _BASE_VOID_ID


class ISFTypeTable(BTFTypeTable):
    """BTFTypeTable populated from Volatility 3 ISF JSON user_types."""

    def __init__(
        self,
        user_types: dict[str, dict[str, Any]],
        base_types: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        types = _build_synthetic_bases()
        type_id = _FIRST_USER_TYPE_ID
        for name, entry in user_types.items():
            entry_kind = entry.get("kind", "")
            if entry_kind not in ("struct", "union"):
                continue
            btf_kind = BTFKind.STRUCT if entry_kind == "struct" else BTFKind.UNION
            members = [
                BTFMember(
                    name=fname,
                    type_id=_resolve_field_type(finfo.get("type", {})),
                    bit_offset=finfo.get("offset", 0) * 8,
                )
                for fname, finfo in entry.get("fields", {}).items()
            ]
            types.append(BTFType(id=type_id, kind=btf_kind, name=name,
                                 size=entry.get("size", 0), members=members))
            type_id += 1
        super().__init__(types)


def _build_synthetic_bases() -> list[BTFType]:
    """Create the fixed synthetic base types at IDs 0-5."""
    return [
        BTFType(id=_BASE_VOID_ID, kind=BTFKind.VOID, name="void", size=0),
        BTFType(id=_BASE_PTR_ID, kind=BTFKind.PTR, name="", size=8),
        BTFType(id=_BASE_UINT_ID, kind=BTFKind.INT, name="unsigned int", size=4),
        BTFType(id=_BASE_USHORT_ID, kind=BTFKind.INT, name="unsigned short", size=2),
        BTFType(id=_BASE_UCHAR_ID, kind=BTFKind.INT, name="unsigned char", size=1),
        BTFType(id=_BASE_ULONG_ID, kind=BTFKind.INT, name="unsigned long", size=8),
    ]
