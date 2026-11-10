"""A BTFTypeTable built from Volatility 3 ISF ``user_types``.

Lets the cross-discipline algorithms read a dwarf2json ISF through the same
interface as parsed BTF. Only structs and unions are carried over; each field
keeps its byte offset, and its type collapses to a synthetic pointer, a sized
unsigned base type, or void.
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
    build_synthetic_bases,
)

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
    """Synthetic type ID for an ISF field type: pointer, known base type, else void."""
    kind = type_desc.get("kind", "")
    if kind == "pointer":
        return _BASE_PTR_ID
    if kind == "base":
        return _BASE_NAME_MAP.get(type_desc.get("name", ""), _BASE_VOID_ID)
    return _BASE_VOID_ID


class ISFTypeTable(BTFTypeTable):
    """BTFTypeTable populated from Volatility 3 ISF JSON user_types.

    *base_types* is accepted for signature compatibility and not read.
    """

    def __init__(
        self,
        user_types: dict[str, dict[str, Any]],
        base_types: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        types = build_synthetic_bases()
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
            types.append(
                BTFType(
                    id=type_id, kind=btf_kind, name=name, size=entry.get("size", 0), members=members
                )
            )
            type_id += 1
        super().__init__(types)
