"""Shared synthetic base type constants and builder for research adapters.

Both ResearchTypeTable and ISFTypeTable need the same 6 synthetic base types
(void, pointer, unsigned int/short/char/long) at fixed IDs 0-5.  This module
defines the constants and the builder once so the two adapters stay in sync.
"""
from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFType

# Synthetic base type IDs (0-5).  User-defined struct/union types start at 6.
_BASE_VOID_ID = 0
_BASE_PTR_ID = 1
_BASE_UINT_ID = 2
_BASE_USHORT_ID = 3
_BASE_UCHAR_ID = 4
_BASE_ULONG_ID = 5
_FIRST_USER_TYPE_ID = 6


def build_synthetic_bases() -> list[BTFType]:
    """Create the 6 fixed synthetic base types at IDs 0-5."""
    return [
        BTFType(id=_BASE_VOID_ID, kind=BTFKind.VOID, name=""),
        BTFType(
            id=_BASE_PTR_ID, kind=BTFKind.PTR, name="",
            type_id=_BASE_VOID_ID, size=8,
        ),
        BTFType(
            id=_BASE_UINT_ID, kind=BTFKind.INT, name="unsigned int",
            size=4, encoding=0, bits=32,
        ),
        BTFType(
            id=_BASE_USHORT_ID, kind=BTFKind.INT, name="unsigned short",
            size=2, encoding=0, bits=16,
        ),
        BTFType(
            id=_BASE_UCHAR_ID, kind=BTFKind.INT, name="unsigned char",
            size=1, encoding=0, bits=8,
        ),
        BTFType(
            id=_BASE_ULONG_ID, kind=BTFKind.INT, name="unsigned long",
            size=8, encoding=0, bits=64,
        ),
    ]
