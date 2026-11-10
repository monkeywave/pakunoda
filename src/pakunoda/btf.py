"""Parse a kernel's BTF blob into a type table -- the library API.

`pakunoda.probes.scan_btf` finds BTF candidates in an image; this module reads
one candidate's bytes and parses them. The table it returns is what
`pakunoda.isf.generate_isf` turns into a Volatility 3 profile::

    from pakunoda import btf, isf, probes

    with probes.open_dump("image.lime") as dump:
        candidate = probes.scan_btf(dump, "x86_64")[0]
        table = btf.parse_btf(btf.read_btf_blob(dump, candidate))
    profile = isf.generate_isf(table, "x86_64")

A raw ``/sys/kernel/btf/vmlinux`` file parses the same way, from its bytes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pakunoda.arch.base import Endianness
from pakunoda.errors import UnsupportedFormatError
from pakunoda.parsers.btf.header import read_btf_endianness
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.scan_result import ScanResult

__all__ = ["BTFTypeTable", "parse_btf", "read_btf_blob"]

#: The `ScanResult.metadata` key a BTF candidate records its blob length under.
_BLOB_SIZE_KEY = "total_size"


def parse_btf(data: bytes, *, endianness: Literal["little", "big"] | None = None) -> BTFTypeTable:
    """Parse a raw BTF blob into a `BTFTypeTable`.

    Args:
        data: The blob, starting at its ``0xEB9F`` magic.
        endianness: The blob's byte order. None reads it from the magic,
            which is unambiguous; pass it only to force one.

    Returns:
        The parsed type table, every type reachable by id.

    Raises:
        pakunoda.errors.UnsupportedFormatError: *endianness* is None and
            *data* does not start with a BTF magic in either byte order.
        pakunoda.errors.ParseError: The blob is truncated or malformed.
    """
    return BTFParser(endianness=_byte_order(data, endianness)).parse(data)


def _byte_order(data: bytes, endianness: Literal["little", "big"] | None) -> Endianness:
    """*endianness* as an `Endianness`, or the one *data*'s magic is written in."""
    if endianness == "little":
        return Endianness.LITTLE
    if endianness == "big":
        return Endianness.BIG
    detected = read_btf_endianness(data)
    if detected is None:
        raise UnsupportedFormatError("data does not start with a BTF magic (0xEB9F)")
    return detected


def read_btf_blob(dump: MemoryDump, candidate: ScanResult) -> bytes:
    """The whole BTF blob a `pakunoda.probes.scan_btf` candidate describes.

    Args:
        dump: The open dump the candidate was found in.
        candidate: One result of `pakunoda.probes.scan_btf`.

    Returns:
        The blob's bytes, ready for `parse_btf`.

    Raises:
        ValueError: *candidate* is not a BTF scan result.
        pakunoda.errors.MemoryAccessError: The blob cannot be read from *dump*.
    """
    if candidate.data is not None:
        return candidate.data
    size = candidate.metadata.get(_BLOB_SIZE_KEY)
    if not isinstance(size, int):
        raise ValueError(f"{candidate.scanner_name!r} result at {candidate.offset:#x} is not BTF")
    return dump.read(candidate.offset, size)
