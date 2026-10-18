"""BTF container geometry: where the sections are, and whether they add up.

``struct btf_header`` is a fixed 8-byte prefix (magic, version, flags,
hdr_len) followed by a run of ``(off, len)`` u32 **pairs**.  That shape has
held since BTF landed in 2018 with two pairs -- types and strings -- and it is
exactly how Linux 7.1 added a third for the kind-layout section, taking the
header from 24 bytes to 32.

So this module does not hard-code which pairs exist.  It decodes however many
``hdr_len`` declares and checks one identity: the non-empty sections, sorted
by offset, tile the payload with no gap and no overlap.  For a 24-byte header
that identity *is* the old ``str_off == type_off + type_len`` check, byte for
byte.  For a 32-byte header it adds a second equality.  For a header a future
release grows again, it holds without anyone editing this file -- which is the
point, because the previous hard-coded version of this check silently rejected
every 7.2 vmlinux BTF.

Offsets are relative to the end of the header, per the UAPI comment.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

__all__ = ["BTFSections", "decode_btf_sections"]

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


def decode_btf_sections(
    header: bytes, hdr_len: int, endian: str
) -> BTFSections | None:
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


def _decode_section_pairs(
    header: bytes, hdr_len: int, endian: str
) -> list[tuple[int, int]] | None:
    """Unpack the header's ``(off, len)`` pairs, or None if it has no whole set."""
    # A header is a prefix plus whole (off, len) pairs. Anything else -- a
    # 28-byte header, say -- is not a container this format can describe, and
    # saying so here rather than floor-dividing the leftovers away spares
    # every caller from having to special-case the sizes in between.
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
    # header ends, so seeding the cursor from the data left `type_off` free to
    # be anything at all and still "tile".
    cursor = 0
    for off, length in present:
        if not _is_alignment_gap(off - cursor):
            return None
        cursor = off + length
    return cursor


def _is_alignment_gap(gap: int) -> bool:
    """True when two sections abut, save for alignment padding.

    Two deliberate choices:

    A gap of 0-3 bytes is allowed rather than demanding exact abutment.
    The string section's length is byte-granular, so the moment an
    encoder appends a section after it, it must pad to the next multiple
    of 4 -- insisting on abutment would reject that blob, which is this
    bug one release later.  It costs almost nothing: a random offset
    lands in a 4-byte window with probability 2^-30, so this still
    discriminates byte order about as sharply as the equality it
    generalises.

    Alignment of the sections themselves is NOT checked here, because it
    is not a property of the container: libbpf requires `type_off` and
    `layout_off` to be 4-aligned because those sections are u32 arrays,
    and says nothing about `str_off` because that one is bytes.  A rule
    that cannot name its sections cannot know which need aligning, so
    that check belongs to whoever consumes the section.
    """
    return 0 <= gap <= 3
