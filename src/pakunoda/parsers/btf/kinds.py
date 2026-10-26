"""BTF type kind definitions and constants."""

from __future__ import annotations

from enum import IntEnum


class BTFKind(IntEnum):
    """BTF type kinds (from include/uapi/linux/btf.h)."""

    VOID = 0
    INT = 1
    PTR = 2
    ARRAY = 3
    STRUCT = 4
    UNION = 5
    ENUM = 6
    FWD = 7
    TYPEDEF = 8
    VOLATILE = 9
    CONST = 10
    RESTRICT = 11
    FUNC = 12
    FUNC_PROTO = 13
    VAR = 14
    DATASEC = 15
    FLOAT = 16
    DECL_TAG = 17
    TYPE_TAG = 18
    ENUM64 = 19


# Kinds that are "qualifiers" — chase through to find the real type
QUALIFIER_KINDS: frozenset[BTFKind] = frozenset(
    {
        BTFKind.TYPEDEF,
        BTFKind.VOLATILE,
        BTFKind.CONST,
        BTFKind.RESTRICT,
        BTFKind.TYPE_TAG,
    }
)

# Trailing data size per kind (beyond the 12-byte btf_type header)
# For kinds with vlen, the size is per-entry; multiply by vlen.
TRAILING_FIXED: dict[BTFKind, int] = {
    BTFKind.INT: 4,
    BTFKind.ARRAY: 12,
    BTFKind.VAR: 4,
    BTFKind.DECL_TAG: 4,
}

TRAILING_PER_VLEN: dict[BTFKind, int] = {
    BTFKind.STRUCT: 12,
    BTFKind.UNION: 12,
    BTFKind.ENUM: 8,
    BTFKind.FUNC_PROTO: 8,
    BTFKind.DATASEC: 12,
    BTFKind.ENUM64: 12,
}

# INT encoding flags (bits 24-27 of the trailing u32)
BTF_INT_SIGNED = 0x01
BTF_INT_CHAR = 0x02
BTF_INT_BOOL = 0x04
