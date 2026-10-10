"""VMware checkpoint (``.vmsn`` / ``.vmss``) region-table parsing.

A VMware ``.vmem`` is guest RAM with the holes left out. A guest with more
than about 3 GiB has its RAM split around the PCI hole below 4 GiB, and the
``.vmem`` stores the pieces back to back, so file offset stops being physical
address at the first split: on the Ubuntu 6.5.0-41 image the file's fourth
GiB is guest physical 4-5 GiB. Where the pieces go is recorded only in the
sibling checkpoint file, in the ``memory`` group's ``regionPPN`` /
``regionPageNum`` / ``regionSize`` tags -- the ``.vmem`` itself has no header
at all, which is why `detect_format` cannot see it and this module is reached
from the dump's *path* instead.

Ported from Volatility 3's ``layers/vmware.py`` (``VmwareLayer._read_header``
and ``VmwareStacker.stack``), keeping only what the region table needs, with
every read bounds-checked. Volatility is not imported. The module knows
nothing about `MemoryDump`; `memory_dump.VMwareFormat` turns the regions into
a `DumpFormat`.
"""

from __future__ import annotations

import logging
import mmap
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

from pakunoda.errors import CorruptedDataError, TruncatedDataError

logger = logging.getLogger(__name__)

#: The four checkpoint magics Volatility accepts. The low nibble of the first
#: byte is the format version, which decides how wide a blob's length is.
VMWARE_MAGICS = frozenset(
    {b"\xd0\xbe\xd2\xbe", b"\xd1\xba\xd1\xba", b"\xd2\xbe\xd2\xbe", b"\xd3\xbe\xd3\xbe"}
)

#: VMware pages are 4 KiB on every guest it emulates; the region tags count them.
VMWARE_PAGE_SIZE = 0x1000

_HEADER = struct.Struct("<4sII")  # magic, unknown, group count
_GROUP = struct.Struct("<64sQQ")  # name, tag offset, unknown
_INDEX = struct.Struct("<I")

#: Tag data sizes that mean "a length-prefixed blob follows" rather than a value.
_BLOB_SIZE_CODES = (62, 63)

#: A raw group count above this is garbage, not a checkpoint. The real file
#: has 97 groups; the cap only stops a corrupted count from driving a huge loop.
_MAX_GROUPS = 4096

_TagKey = tuple[str, tuple[int, ...]]


@dataclass(frozen=True)
class VMwareRegion:
    """One run of guest RAM: where it sits physically and where in the ``.vmem``."""

    physical_start: int
    file_offset: int
    length: int


def checkpoint_sibling(vmem_path: Path) -> Path | None:
    """The ``.vmss`` or ``.vmsn`` beside *vmem_path*, or None.

    Only a ``.vmem`` has one. ``.vmss`` (suspend state) is preferred over
    ``.vmsn`` (snapshot), the order Volatility's stacker tries them in.
    """
    if vmem_path.suffix.lower() != ".vmem":
        return None
    for suffix in (".vmss", ".vmsn"):
        candidate = vmem_path.with_suffix(suffix)
        if candidate.is_file():
            return candidate
    return None


def load_regions(checkpoint_path: Path) -> list[VMwareRegion]:
    """Parse *checkpoint_path*'s memory region table.

    Memory-mapped rather than read, because a ``.vmss`` may embed the whole
    of guest RAM in its ``memory`` group. An empty list means the checkpoint
    records no split: the ``.vmem`` is then flat and file offset is physical.
    """
    with open(checkpoint_path, "rb") as handle:
        if checkpoint_path.stat().st_size == 0:
            raise TruncatedDataError(f"VMware checkpoint is empty: {checkpoint_path}")
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return parse_regions(data)


def parse_regions(data: bytes | mmap.mmap) -> list[VMwareRegion]:
    """The region table of a checkpoint held in *data*.

    Raises `TruncatedDataError` when a structure runs past the end and
    `CorruptedDataError` when the magic, the ``memory`` group or a region's
    tags are missing or nonsensical. Never guesses.
    """
    magic, _, group_count = _unpack(_HEADER, data, 0)
    if magic not in VMWARE_MAGICS:
        raise CorruptedDataError(f"Not a VMware checkpoint: magic {magic.hex()}")
    tags = _read_tags(data, _memory_group_offset(data, group_count), magic[0] & 0xF)
    return _regions_from_tags(tags)


def _unpack(layout: struct.Struct, data: bytes | mmap.mmap, offset: int) -> tuple[Any, ...]:
    if offset < 0 or offset + layout.size > len(data):
        raise TruncatedDataError(
            f"VMware checkpoint truncated: {layout.size} bytes at {offset:#x} "
            f"past its end ({len(data):#x})"
        )
    return layout.unpack_from(data, offset)


def _memory_group_offset(data: bytes | mmap.mmap, group_count: int) -> int:
    """File offset of the ``memory`` group's first tag."""
    if group_count > _MAX_GROUPS:
        raise CorruptedDataError(f"VMware checkpoint claims {group_count} groups")
    for index in range(group_count):
        name, tag_offset, _ = _unpack(_GROUP, data, _HEADER.size + index * _GROUP.size)
        if name.rstrip(b"\x00") == b"memory":
            return int(tag_offset)
    raise CorruptedDataError("VMware checkpoint has no 'memory' group")


def _read_tags(data: bytes | mmap.mmap, offset: int, version: int) -> dict[_TagKey, int | None]:
    """Every tag of one group, up to its ``(flags=0, name_len=0)`` terminator.

    Values up to eight bytes are decoded little-endian; wider values and blobs
    are kept as None, since the region table needs neither.
    """
    tags: dict[_TagKey, int | None] = {}
    while True:
        flags, name_len = _bytes_at(data, offset, 2)
        if flags == 0 and name_len == 0:
            return tags
        key, value, offset = _read_one_tag(data, offset, flags, name_len, version)
        tags[key] = value


def _read_one_tag(
    data: bytes | mmap.mmap, offset: int, flags: int, name_len: int, version: int
) -> tuple[_TagKey, int | None, int]:
    """``(key, value, offset of the next tag)`` for the tag at *offset*."""
    name = _bytes_at(data, offset + 2, name_len).decode("latin-1")
    index_count = (flags >> 6) & 3
    indices = tuple(
        int(_unpack(_INDEX, data, offset + 2 + name_len + i * _INDEX.size)[0])
        for i in range(index_count)
    )
    body = offset + 2 + name_len + index_count * _INDEX.size
    data_len = flags & 0x3F
    if data_len in _BLOB_SIZE_CODES:
        return (name, indices), None, _skip_blob(data, body, version)
    raw = _bytes_at(data, body, data_len)
    value = int.from_bytes(raw, "little") if data_len <= 8 else None
    return (name, indices), value, body + data_len


def _skip_blob(data: bytes | mmap.mmap, body: int, version: int) -> int:
    """Offset just past a blob: two length words, two pad bytes, then the bytes.

    The length word is four bytes wide in version 0 checkpoints and eight
    after that, as Volatility reads it.
    """
    width = 4 if version == 0 else 8
    blob_len = int.from_bytes(_bytes_at(data, body, width), "little")
    end = body + 2 * width + 2 + blob_len
    if end > len(data):
        raise TruncatedDataError(
            f"VMware checkpoint blob at {body:#x} declares {blob_len} bytes past its end"
        )
    return end


def _bytes_at(data: bytes | mmap.mmap, offset: int, length: int) -> bytes:
    if offset + length > len(data):
        raise TruncatedDataError(
            f"VMware checkpoint truncated: {length} bytes at {offset:#x} past its end"
        )
    return bytes(data[offset : offset + length])


def _regions_from_tags(tags: Mapping[_TagKey, int | None]) -> list[VMwareRegion]:
    """Build the regions; an absent or zero ``regionsCount`` means a flat ``.vmem``."""
    count = tags.get(("regionsCount", ())) or 0
    regions = [_region(tags, index) for index in range(count)]
    logger.debug("VMware region table: %s", regions)
    return regions


def _region(tags: Mapping[_TagKey, int | None], index: int) -> VMwareRegion:
    pages = [tags.get((name, (index,))) for name in ("regionPPN", "regionPageNum", "regionSize")]
    if any(value is None for value in pages) or pages[2] == 0:
        raise CorruptedDataError(f"VMware region {index} is incomplete or empty: {pages}")
    ppn, page_num, size = (int(value or 0) * VMWARE_PAGE_SIZE for value in pages)
    return VMwareRegion(physical_start=ppn, file_offset=page_num, length=size)
