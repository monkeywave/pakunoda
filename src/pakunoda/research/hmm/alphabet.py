"""Discrete field-type alphabet for Profile HMMs.

Defines the observation symbols used by Profile HMMs to detect kernel
struct instances in raw memory dumps. Each symbol represents a
semantic field type (pointer, integer, list_head, etc.) rather than
a raw byte value, giving the HMM a compact, architecture-aware
vocabulary.

Two classification paths exist:
- **ISF-based** (training time): classify_isf_field() maps ISF type
  descriptors to FieldTypeSymbol using full type information.
- **Memory-based** (scan time): FieldTypeClassifier.classify_slot()
  heuristically labels raw 8-byte slots from a memory dump.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any

# ---------------------------------------------------------------------------
# Symbol alphabet
# ---------------------------------------------------------------------------

class FieldTypeSymbol(Enum):
    """Discrete observation symbol for a struct field type."""

    PTR = "P"              # pointer (any subtype), 8 bytes on x86_64
    INT8 = "1"             # 1-byte integer (signed or unsigned)
    INT16 = "2"            # 2-byte integer
    INT32 = "4"            # 4-byte integer
    INT64 = "8"            # 8-byte integer
    LIST_HEAD = "L"        # struct list_head (16 bytes, 2 consecutive ptrs)
    HLIST_HEAD = "H"       # struct hlist_head (1 pointer)
    HLIST_NODE = "h"       # struct hlist_node (2 pointers)
    CHAR_ARRAY = "C"       # char[N] (comm field, name buffers)
    EMBEDDED_STRUCT = "S"  # inline/embedded struct (not pointer-to)
    UNION = "U"            # inline union
    ENUM = "E"             # enum type
    BITFIELD = "B"         # bitfield
    BOOL = "b"             # _Bool
    ATOMIC = "A"           # atomic_t / atomic_long_t / atomic64_t
    CALLBACK = "F"         # function pointer
    PADDING = "_"          # gap / padding bytes
    UNKNOWN = "?"          # unresolvable type


# Convenience: number of distinct symbols (including UNKNOWN).
ALPHABET_SIZE: int = len(FieldTypeSymbol)


# ---------------------------------------------------------------------------
# Field record (training-time representation)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldRecord:
    """One field inside a struct, annotated with its HMM symbol.

    Produced during ISF-to-alphabet conversion (training pipeline).
    """

    name: str               # field name from ISF
    offset: int             # byte offset in struct
    size: int               # field size in bytes
    symbol: FieldTypeSymbol
    type_detail: str        # e.g. "struct list_head", "int", "char[16]"


# ---------------------------------------------------------------------------
# ISF type descriptor → FieldTypeSymbol
# ---------------------------------------------------------------------------

# Struct names that map to ATOMIC.
_ATOMIC_NAMES: frozenset[str] = frozenset({
    "atomic_t",
    "atomic_long_t",
    "atomic64_t",
    "refcount_t",
})


def _is_callback(type_desc: dict[str, Any]) -> bool:
    """Return True if *type_desc* is a pointer to a function."""
    if type_desc.get("kind") != "pointer":
        return False
    subtype = type_desc.get("subtype", {})
    return bool(subtype.get("kind") == "function")


def _classify_base(
    name: str,
    base_types: dict[str, Any],
) -> FieldTypeSymbol:
    """Classify a base-type descriptor by name and size."""
    if name in ("_Bool", "bool"):
        return FieldTypeSymbol.BOOL
    size: int = base_types.get(name, {}).get("size", 0)
    return _size_to_int_symbol(size)


def _size_to_int_symbol(size: int) -> FieldTypeSymbol:
    """Map a byte size to the corresponding INT symbol."""
    match size:
        case 1:
            return FieldTypeSymbol.INT8
        case 2:
            return FieldTypeSymbol.INT16
        case 4:
            return FieldTypeSymbol.INT32
        case 8:
            return FieldTypeSymbol.INT64
        case _:
            return FieldTypeSymbol.UNKNOWN


def classify_isf_field(
    type_desc: dict[str, Any],
    base_types: dict[str, Any],
    user_types: dict[str, Any],
) -> FieldTypeSymbol:
    """Map an ISF field type descriptor to a :class:`FieldTypeSymbol`.

    Parameters
    ----------
    type_desc:
        The ``"type"`` value from an ISF field entry.
    base_types:
        The top-level ``"base_types"`` dict from the ISF document.
    user_types:
        The top-level ``"user_types"`` dict from the ISF document.

    Returns
    -------
    FieldTypeSymbol
        The best-matching alphabet symbol for *type_desc*.
    """
    kind: str = type_desc.get("kind", "")

    match kind:
        case "pointer":
            return _classify_pointer(type_desc)
        case "struct":
            return _classify_struct(type_desc.get("name", ""))
        case "union":
            return FieldTypeSymbol.UNION
        case "enum":
            return FieldTypeSymbol.ENUM
        case "bitfield":
            return FieldTypeSymbol.BITFIELD
        case "array":
            return _classify_array(type_desc, base_types, user_types)
        case "base":
            return _classify_base(type_desc.get("name", ""), base_types)
        case _:
            return FieldTypeSymbol.UNKNOWN  # void / unrecognised


def _classify_pointer(type_desc: dict[str, Any]) -> FieldTypeSymbol:
    """Classify a pointer descriptor, checking for a callback first."""
    if _is_callback(type_desc):
        return FieldTypeSymbol.CALLBACK
    return FieldTypeSymbol.PTR


def _classify_struct(name: str) -> FieldTypeSymbol:
    """Classify a struct-kind descriptor by its name."""
    if name == "list_head":
        return FieldTypeSymbol.LIST_HEAD
    if name == "hlist_head":
        return FieldTypeSymbol.HLIST_HEAD
    if name == "hlist_node":
        return FieldTypeSymbol.HLIST_NODE
    if name in _ATOMIC_NAMES:
        return FieldTypeSymbol.ATOMIC
    return FieldTypeSymbol.EMBEDDED_STRUCT


def _classify_array(
    type_desc: dict[str, Any],
    base_types: dict[str, Any],
    user_types: dict[str, Any],
) -> FieldTypeSymbol:
    """Classify an array type descriptor."""
    subtype: dict[str, Any] = type_desc.get("subtype", {})
    if subtype.get("kind") == "base" and subtype.get("name") == "char":
        return FieldTypeSymbol.CHAR_ARRAY
    # Recurse into the element type.
    return classify_isf_field(subtype, base_types, user_types)


# ---------------------------------------------------------------------------
# Symbol coarsening (training ↔ runtime parity)
# ---------------------------------------------------------------------------

# The ISF classifier produces 18 fine-grained symbols (LIST_HEAD,
# CALLBACK, ATOMIC, etc.) but the runtime memory classifier can only
# produce ~7 distinguishable symbols (PTR, INT8/16/32, PADDING,
# CHAR_ARRAY, UNKNOWN). Training on fine-grained symbols and scoring
# against coarse runtime symbols causes catastrophic mismatch.
#
# The coarsening map projects each ISF symbol to the symbol the runtime
# classifier would produce for the same memory content:

_COARSEN_MAP: dict[FieldTypeSymbol, FieldTypeSymbol] = {
    FieldTypeSymbol.LIST_HEAD: FieldTypeSymbol.PTR,        # 2 consecutive ptrs → each slot is PTR
    FieldTypeSymbol.HLIST_HEAD: FieldTypeSymbol.PTR,       # 1 pointer → PTR
    FieldTypeSymbol.HLIST_NODE: FieldTypeSymbol.PTR,       # 2 consecutive ptrs → each slot is PTR
    FieldTypeSymbol.CALLBACK: FieldTypeSymbol.PTR,         # function pointer → PTR
    FieldTypeSymbol.ATOMIC: FieldTypeSymbol.INT32,         # atomic_t (4 bytes) → INT32
    FieldTypeSymbol.ENUM: FieldTypeSymbol.INT32,           # enum (typically 4 bytes) → INT32
    FieldTypeSymbol.BOOL: FieldTypeSymbol.INT8,            # _Bool (1 byte) → INT8
    FieldTypeSymbol.EMBEDDED_STRUCT: FieldTypeSymbol.UNKNOWN,  # can't resolve without recursion
    FieldTypeSymbol.UNION: FieldTypeSymbol.UNKNOWN,        # depends on active member
}


def coarsen_symbol(symbol: FieldTypeSymbol) -> FieldTypeSymbol:
    """Map a fine-grained ISF symbol to its runtime-equivalent coarse symbol.

    Symbols already in the runtime vocabulary (PTR, INT8/16/32/64,
    PADDING, CHAR_ARRAY, BITFIELD, UNKNOWN) pass through unchanged.
    """
    return _COARSEN_MAP.get(symbol, symbol)


def coarsen_field_record(record: FieldRecord) -> FieldRecord:
    """Return a copy of *record* with its symbol coarsened."""
    coarsened = coarsen_symbol(record.symbol)
    if coarsened is record.symbol:
        return record
    return FieldRecord(
        name=record.name,
        offset=record.offset,
        size=record.size,
        symbol=coarsened,
        type_detail=record.type_detail,
    )


# ---------------------------------------------------------------------------
# ISF type descriptor → byte size
# ---------------------------------------------------------------------------

_POINTER_SIZE: int = 8  # x86_64 — parameterise when adding 32-bit arches


def resolve_isf_field_size(
    type_desc: dict[str, Any],
    base_types: dict[str, Any],
    user_types: dict[str, Any],
) -> int:
    """Return the byte size of an ISF type descriptor.

    Parameters
    ----------
    type_desc:
        The ``"type"`` value from an ISF field entry.
    base_types:
        The top-level ``"base_types"`` dict from the ISF document.
    user_types:
        The top-level ``"user_types"`` dict from the ISF document.

    Returns
    -------
    int
        Size in bytes (0 when the size cannot be determined).
    """
    kind: str = type_desc.get("kind", "")

    match kind:
        case "pointer":
            return _POINTER_SIZE
        case "base":
            name = type_desc.get("name", "")
            return int(base_types.get(name, {}).get("size", 0))
        case "struct" | "union":
            name = type_desc.get("name", "")
            return int(user_types.get(name, {}).get("size", 0))
        case "array":
            return _array_size(type_desc, base_types, user_types)
        case "bitfield":
            return _bitfield_byte_size(type_desc)
        case "enum":
            return int(type_desc.get("size", 4))
        case _:
            return 0


def _bitfield_byte_size(type_desc: dict[str, Any]) -> int:
    """Bytes spanned by a bitfield descriptor: ``ceil(bit_size / 8)``."""
    bit_size: int = type_desc.get("bit_size", 0)
    return math.ceil(bit_size / 8)


def _array_size(
    type_desc: dict[str, Any],
    base_types: dict[str, Any],
    user_types: dict[str, Any],
) -> int:
    """Compute the total byte size of an array descriptor."""
    count: int = type_desc.get("count", 0)
    subtype: dict[str, Any] = type_desc.get("subtype", {})
    element_size = resolve_isf_field_size(subtype, base_types, user_types)
    return count * element_size


# ---------------------------------------------------------------------------
# Runtime memory classifier
# ---------------------------------------------------------------------------

def _popcount(value: int) -> int:
    """Return the number of set bits in *value*."""
    return bin(value).count("1")


def _is_printable_ascii(data: bytes) -> bool:
    """Return True if every byte is printable ASCII (32-126) or NUL."""
    return all(b == 0 or 32 <= b <= 126 for b in data)


class FieldTypeClassifier:
    """Heuristic classifier for raw memory slots.

    Used at scan time to convert contiguous dump bytes into a sequence
    of :class:`FieldTypeSymbol` observations that the Profile HMM can
    score.

    Parameters
    ----------
    va_lo:
        Lowest valid kernel virtual address (inclusive).
    va_hi:
        Highest valid kernel virtual address (inclusive).
    endian_prefix:
        ``struct`` format prefix (``"<"`` little-endian, ``">"`` big-endian).
    """

    def __init__(
        self,
        va_lo: int,
        va_hi: int,
        endian_prefix: str = "<",
    ) -> None:
        self._va_lo = va_lo
        self._va_hi = va_hi
        self._fmt = f"{endian_prefix}Q"

    # ------------------------------------------------------------------ #
    # Single-slot classification
    # ------------------------------------------------------------------ #

    def classify_slot(self, raw_bytes: bytes) -> FieldTypeSymbol:
        """Classify a single 8-byte slot from raw memory.

        Priority order:
        1. All zeros -> PADDING
        2. Kernel VA range -> PTR
        3. Small-value analysis (upper 32 bits zero):
           <256 -> INT8, <65536 -> INT16, else -> INT32
        4. Few bits set (popcount <= 8, value < 4 GiB) -> BITFIELD
        5. All printable ASCII (or NUL) -> CHAR_ARRAY
        6. Otherwise -> UNKNOWN
        """
        if len(raw_bytes) < 8:
            return FieldTypeSymbol.UNKNOWN

        value: int = struct.unpack(self._fmt, raw_bytes[:8])[0]
        if value == 0:
            return FieldTypeSymbol.PADDING
        if self._va_lo <= value <= self._va_hi:
            return FieldTypeSymbol.PTR
        if self._is_small_integer(value):
            return self._classify_small_integer(value)
        if value < 0x1_0000_0000 and _popcount(value) <= 8:
            return FieldTypeSymbol.BITFIELD
        if _is_printable_ascii(raw_bytes[:8]):
            return FieldTypeSymbol.CHAR_ARRAY

        return FieldTypeSymbol.UNKNOWN

    # ------------------------------------------------------------------ #
    # Sequence classification
    # ------------------------------------------------------------------ #

    def classify_sequence(self, data: bytes) -> list[FieldTypeSymbol]:
        """Classify contiguous bytes into 8-byte-aligned field type symbols.

        Parameters
        ----------
        data:
            Raw memory bytes whose length should be a multiple of 8.
            Trailing bytes (less than 8) are ignored.

        Returns
        -------
        list[FieldTypeSymbol]
            One symbol per 8-byte slot.
        """
        slot_count = len(data) // 8
        return [
            self.classify_slot(data[i * 8 : (i + 1) * 8])
            for i in range(slot_count)
        ]

    # ------------------------------------------------------------------ #
    # Private helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _is_small_integer(value: int) -> bool:
        """Return True if the upper 32 bits are zero."""
        return (value >> 32) == 0

    @staticmethod
    def _classify_small_integer(value: int) -> FieldTypeSymbol:
        """Dispatch a small (fits-in-32-bit) value to INT8/16/32."""
        if value < 256:
            return FieldTypeSymbol.INT8
        if value < 65536:
            return FieldTypeSymbol.INT16
        return FieldTypeSymbol.INT32
