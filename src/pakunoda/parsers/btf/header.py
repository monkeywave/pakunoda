"""BTF container geometry: where the sections are, and whether they add up.

``struct btf_header`` is a fixed 8-byte prefix (magic, version, flags,
hdr_len) followed by a run of ``(off, len)`` u32 pairs: types and strings,
plus, since Linux 7.1, a third pair for the kind-layout section (taking the
header from 24 bytes to 32).

This module does not hard-code which pairs exist. It decodes however many
``hdr_len`` declares and checks one identity: the non-empty sections, sorted
by offset, tile the payload from offset 0 with no overlap and no gap beyond
alignment padding. For a 24-byte header that generalises the classic
``str_off == type_off + type_len`` check; a header grown by a future release
still validates without changes here.

Offsets are relative to the end of the header, per the UAPI comment.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import BTF_MAGIC

__all__ = ["BTFSections", "decode_btf_sections", "read_btf_endianness"]

_PREFIX_SIZE = 8  # magic(2) + version(1) + flags(1) + hdr_len(4)
_PAIR_SIZE = 8


@dataclass(frozen=True, slots=True)
class BTFSections:
    """The sections a BTF header declares, once they have been shown to tile."""

    hdr_len: int
    type_off: int
    type_len: int
    str_off: int
    str_len: int
    layout_off: int
    layout_len: int
    #: ``(off, len)`` pairs beyond the three this codebase understands.
    extra: tuple[tuple[int, int], ...]
    #: End of the last section, relative to the end of the header.
    payload_end: int

    @property
    def total_size(self) -> int:
        """Bytes to carve so every declared section is covered."""
        return self.hdr_len + self.payload_end

    @property
    def has_layout(self) -> bool:
        return self.layout_len > 0


def decode_btf_sections(header: bytes, hdr_len: int, endian: str) -> BTFSections | None:
    """Decode and validate a BTF header's section table.

    ``header`` must hold at least ``hdr_len`` bytes.  Returns None when the
    sections do not tile -- that is a rejected candidate, not an error, since
    the scanner offers up every 4-byte magic match in the image.
    """
    pairs = _decode_section_pairs(header, hdr_len, endian)
    payload_end = None if pairs is None else _tiled_payload_end(pairs)
    if pairs is None or payload_end is None:
        return None
    type_off, type_len = pairs[0]
    str_off, str_len = pairs[1]
    layout_off, layout_len = pairs[2] if len(pairs) > 2 else (0, 0)
    return BTFSections(
        hdr_len=hdr_len,
        type_off=type_off,
        type_len=type_len,
        str_off=str_off,
        str_len=str_len,
        layout_off=layout_off,
        layout_len=layout_len,
        extra=tuple(pairs[3:]),
        payload_end=payload_end,
    )


def _decode_section_pairs(header: bytes, hdr_len: int, endian: str) -> list[tuple[int, int]] | None:
    """Unpack the header's ``(off, len)`` pairs, or None if it has no whole set."""
    # A header is a prefix plus whole (off, len) pairs; anything else (a
    # 28-byte header, say) is not a container this format can describe.
    if (hdr_len - _PREFIX_SIZE) % _PAIR_SIZE:
        return None
    pair_count = (hdr_len - _PREFIX_SIZE) // _PAIR_SIZE
    if pair_count < 2 or len(header) < _PREFIX_SIZE + pair_count * _PAIR_SIZE:
        return None
    return [
        struct.unpack_from(f"{endian}II", header, _PREFIX_SIZE + i * _PAIR_SIZE)
        for i in range(pair_count)
    ]


def _tiled_payload_end(pairs: list[tuple[int, int]]) -> int | None:
    """End of the last section if the non-empty sections tile, else None."""
    # A zero-length section is absent, not misplaced: libbpf leaves
    # layout_off at 0 when it emits no layout section.
    present = sorted(pair for pair in pairs if pair[1])
    if not present:
        return None

    # Zero, not the first section's own offset: the payload begins where the
    # header ends, and seeding from the data would let `type_off` be anything.
    cursor = 0
    for off, length in present:
        if not _is_alignment_gap(off - cursor):
            return None
        cursor = off + length
    return cursor


def _is_alignment_gap(gap: int) -> bool:
    """True when two sections abut, save for 0-3 bytes of alignment padding.

    The string section's length is byte-granular, so an encoder that appends a
    section after it must pad to a multiple of 4; a random offset still lands
    in this window with probability 2^-30. Alignment of the sections themselves
    is the consumer's check: only the u32-array sections must be 4-aligned.
    """
    return 0 <= gap <= 3


def read_btf_endianness(data: bytes) -> Endianness | None:
    """The byte order *data*'s BTF magic is written in, or None if it has none.

    Decided from the two-byte magic alone, as the scanner does: ``0xEB9F``
    reads correctly in exactly one byte order.
    """
    # Not `arch.orientation.btf_magic_pattern`: that also pins version and flags.
    if len(data) < 2:
        return None
    for order in (Endianness.LITTLE, Endianness.BIG):
        if struct.unpack_from(f"{order.value}H", data, 0)[0] == BTF_MAGIC:
            return order
    return None
