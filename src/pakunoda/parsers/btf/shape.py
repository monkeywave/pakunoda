"""Structural shape of a BTF type section: does it tile as type records?

A header copy is cheap to find in memory and says nothing about the bytes
behind it.  The kernel keeps one inside every live ``struct btf``, followed by
that struct's own fields -- counts, zeros, kernel pointers -- so a candidate
whose header tiles perfectly can still have no type section at all.  Measured
on a 7.0.12 image, such a copy decoded as six kind-0 records and then kind
127, and it was accepted as a kernel-sized BTF that ended the search early.

`find_type_section_defect` answers the one question that separates the two:
walking the section as ``btf_type`` records sized by the layout table, the
way the parser and libbpf's ``btf_parse_type_sec`` do, does every record have
a sizeable, non-zero kind and does the walk land exactly on the end?

Name offsets are deliberately not checked: split (module) BTF indexes its
base blob's string table, so an out-of-range name is not a structural defect.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.parsers.btf.kinds import BTFKind

if TYPE_CHECKING:
    from pakunoda.parsers.btf.layout import BTFLayoutTable

__all__ = [
    "BTF_INFO_KIND_MASK",
    "BTF_INFO_KIND_SHIFT",
    "BTF_INFO_VLEN_MASK",
    "BTF_TYPE_RECORD_SIZE",
    "TypeSectionDefect",
    "find_type_section_defect",
]

#: ``sizeof(struct btf_type)``: name_off, info, size_or_type.
BTF_TYPE_RECORD_SIZE = 12

_INFO_OFFSET = 4

#: ``btf_type.info`` fields: kind in bits 24-30, vlen in bits 0-23 (Linux 7.2
#: widened both; every older blob fits the wider masks unchanged).
BTF_INFO_KIND_SHIFT = 24
BTF_INFO_KIND_MASK = 0x7F
BTF_INFO_VLEN_MASK = 0xFFFFFF


@dataclass(frozen=True, slots=True)
class TypeSectionDefect:
    """The first place a type section stops reading as type records.

    ``type_id`` counts from 1 within this section, so for split BTF it is
    relative to the section rather than the base blob's id space.
    ``offset`` is relative to the start of the type section.
    """

    type_id: int
    offset: int
    reason: str


def find_type_section_defect(
    types: bytes | memoryview, layouts: BTFLayoutTable, endian: str
) -> TypeSectionDefect | None:
    """Walk *types* record by record; return the first defect, or None.

    *endian* is a :mod:`struct` byte-order prefix, as the parser passes it.
    A defect is a kind-0 record (the kernel's ``btf_check_meta`` refuses
    ``BTF_KIND_UNKN`` too), a kind no table can size, or a record or payload
    that runs past the end -- which also covers trailing slack shorter than a
    record, so a walk that returns None consumed the section exactly.
    """
    payloads = layouts.payload_table()
    width = len(payloads)
    end = len(types)
    read_info = struct.Struct(f"{endian}I").unpack_from
    pos, type_id = 0, 1
    while pos < end:
        if pos + BTF_TYPE_RECORD_SIZE > end:
            return _short_record(type_id, pos, end)
        info = read_info(types, pos + _INFO_OFFSET)[0]
        kind = (info >> BTF_INFO_KIND_SHIFT) & BTF_INFO_KIND_MASK
        entry = payloads[kind] if kind < width else None
        if kind == BTFKind.VOID or entry is None:
            return _unsizeable_kind(type_id, pos, kind)
        next_pos = pos + BTF_TYPE_RECORD_SIZE + entry[0] + (info & BTF_INFO_VLEN_MASK) * entry[1]
        if next_pos > end:
            return _payload_overrun(type_id, pos, kind, next_pos - end)
        pos = next_pos
        type_id += 1
    return None


def _short_record(type_id: int, offset: int, end: int) -> TypeSectionDefect:
    """The defect for trailing slack too short to hold a type record."""
    return TypeSectionDefect(
        type_id, offset, f"{end - offset} trailing bytes are too short for a type record"
    )


def _payload_overrun(type_id: int, offset: int, kind: int, excess: int) -> TypeSectionDefect:
    """The defect for a record whose payload runs *excess* bytes past the end."""
    return TypeSectionDefect(
        type_id, offset, f"kind {kind} payload runs {excess} bytes past the end"
    )


def _unsizeable_kind(type_id: int, offset: int, kind: int) -> TypeSectionDefect:
    """The defect for a record whose kind is 0 or that no table can size."""
    if kind == BTFKind.VOID:
        reason = "kind 0 (BTF_KIND_UNKN) is never a type record"
    else:
        reason = f"kind {kind} is neither built in nor described by a layout section"
    return TypeSectionDefect(type_id, offset, reason)
