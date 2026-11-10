"""Pre-flight check on whether a dump holds memory content at all.

A capture can be the right size, cover the right physical range, and still
contain nothing: an acquisition tool that fails to read a frame usually writes
*something* for it, and if the read path is broken every frame gets the same
placeholder. The result is a file that looks like a memory image to every
downstream stage -- the scanners run to completion, find nothing, and report a
missing artifact, which reads as "this kernel has no BTF" rather than "this
dump has no kernel".

The check is exact rather than statistical, because aborting is final: a
sample could miss the few live pages of a sparse real image. Every mapped page
is compared, and a dump is refused only when all of them are identical.

That costs little on real dumps: chunks are compared against the repeated first
page with one memcmp, and a dump with content fails that compare almost at
once. Only a dump that really is one page repeated is read to the end.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.constants import PAGE_SIZE_4K
from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: Comparison granularity. Independent of the target's own page size: a dump
#: whose 4 KiB granules are all identical has identical granules at every
#: larger size too, so the smallest common one is the safe choice.
PAGE_SIZE = PAGE_SIZE_4K

#: Bytes of the repeated page quoted in the diagnostic message.
PREFIX_LENGTH = 16

#: Distinct pages after which a dump is plainly real. Counting past this would
#: hash another gigabyte to refine a number nothing reads.
ENOUGH_DISTINCT = 8

#: Bytes per read, a multiple of PAGE_SIZE so chunks split evenly into pages.
#: Small on purpose: a real dump is judged from its first chunk, so this size is
#: nearly the whole cost of the common case, while the all-identical scan is
#: driven by mmap readahead rather than by this size.
_CHUNK_SIZE = 256 * 1024


@dataclass(frozen=True)
class DumpViability:
    """What the dump's own pages say about whether it holds anything.

    ``is_viable`` false means no extractor can succeed on this file, and the
    reason says why in terms of the pages seen rather than what was missing.
    ``distinct_pages`` saturates at :data:`ENOUGH_DISTINCT`.
    """

    pages_examined: int
    distinct_pages: int
    is_viable: bool
    reason: str | None = None


def assess_dump_viability(dump: MemoryDump) -> DumpViability:
    """Judge whether a dump holds any content beyond one endlessly repeated page."""
    ranges = _whole_page_ranges(dump.format.physical_ranges())
    if not ranges:
        return DumpViability(pages_examined=0, distinct_pages=0, is_viable=True)
    modal = dump.read(ranges[0][0], PAGE_SIZE)
    distinct, examined = _count_distinct_pages(dump, ranges, modal)
    viable = distinct > 1
    logger.debug("Dump viability: %d distinct pages in %d examined", distinct, examined)
    return DumpViability(
        pages_examined=examined,
        distinct_pages=distinct,
        is_viable=viable,
        reason=None if viable else _format_reason(examined, modal),
    )


def _whole_page_ranges(
    ranges: list[tuple[int, int]],
    page_size: int = PAGE_SIZE,
) -> list[tuple[int, int]]:
    """Mapped ranges truncated to whole pages, dropping those too small.

    The ranges are the format's physical ranges, not raw file offsets, so a
    hole between LiME or ELF segments is never read as a page of zeroes.
    """
    return [
        (start, start + (end - start) // page_size * page_size)
        for start, end in ranges
        if end - start >= page_size
    ]


def _count_distinct_pages(
    dump: MemoryDump,
    ranges: list[tuple[int, int]],
    modal: bytes,
) -> tuple[int, int]:
    """Count distinct pages, stopping once the dump is clearly real.

    Returns ``(distinct, pages_examined)``. A chunk equal to ``modal`` repeated
    is skipped with one comparison, which is what keeps the all-identical case
    at memcmp speed instead of hashing every page.
    """
    reference = modal * (_CHUNK_SIZE // PAGE_SIZE)
    seen = {modal}
    examined = 0
    try:
        for chunk in _iter_chunks(dump, ranges):
            if chunk == reference[: len(chunk)]:
                examined += len(chunk) // PAGE_SIZE
                continue
            for page in _split_pages(chunk):
                examined += 1
                seen.add(page)
                if len(seen) >= ENOUGH_DISTINCT:
                    return len(seen), examined
    except OutOfBoundsError:
        return _assume_content_after_truncation(seen, examined)
    return len(seen), examined


def _assume_content_after_truncation(
    seen: set[bytes],
    examined: int,
) -> tuple[int, int]:
    """The ``(distinct, examined)`` answer for a range the file does not hold.

    A truncated capture cannot be proven uniform, and refusing a real dump on
    incomplete evidence is worse than a vague message, so this reports enough
    distinct pages to pass and lets the scanners speak.
    """
    logger.warning(
        "Dump viability: range unreadable after %d pages; assuming content",
        examined,
    )
    return max(len(seen), 2), examined


def _iter_chunks(
    dump: MemoryDump,
    ranges: list[tuple[int, int]],
) -> Iterator[bytes]:
    """Yield each mapped range in ``_CHUNK_SIZE`` pieces, never crossing one.

    ``MemoryDump.read`` raises `OutOfBoundsError` on a span that runs past its
    readable range, and bytes past a segment join belong to the next segment,
    so every chunk is clipped to its range end.
    """
    for start, end in ranges:
        for offset in range(start, end, _CHUNK_SIZE):
            yield dump.read(offset, min(_CHUNK_SIZE, end - offset))


def _split_pages(chunk: bytes, page_size: int = PAGE_SIZE) -> Iterator[bytes]:
    """Yield each whole page of a chunk."""
    for start in range(0, len(chunk) - page_size + 1, page_size):
        yield chunk[start : start + page_size]


def _format_reason(pages: int, modal: bytes) -> str:
    """Explain an unusable dump in terms of the pages actually seen."""
    return (
        f"Dump contains no recoverable memory content: all {pages} of its "
        f"{PAGE_SIZE // 1024} KiB pages are byte-identical "
        f"({_describe_prefix(modal[:PREFIX_LENGTH])}). This is a failed "
        "acquisition, not a kernel without BTF: the capture tool wrote the "
        "same placeholder page for every frame. Re-acquire the dump."
    )


def _describe_prefix(prefix: bytes) -> str:
    """Render a page prefix so the reason names what the tool actually wrote."""
    if not any(prefix):
        return "all zero"
    hexed = " ".join(f"{byte:02x}" for byte in prefix[:8])
    printable = bytes(byte for byte in prefix if 0x20 <= byte < 0x7F)
    return f"{hexed} ... {printable!r}" if printable else f"{hexed} ..."
