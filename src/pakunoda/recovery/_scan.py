"""The chunked physical sweep, for carves with no signature to search for.

A recovery that must decode a candidate at *every* aligned offset --
``module_list`` for ``struct module`` frames, ``kernel_tables`` for
``bug_entry`` records -- has nothing to search for and uses
``iter_scan_chunks``: walk each ``physical_ranges`` segment, round the start up
to the record's alignment, and hand back chunks whose boundaries never split a
candidate frame. A recovery that can name the bytes it looks for uses
``arch.base.physical_regions`` with the dump's ``scan_pattern`` /
``scan_patterns`` instead, which search the mapping in place and are cheaper.
The chunk copy itself is a negligible share of a sweep's cost.

``iter_window_chunks`` is the virtual-address counterpart for sweeps over a
kernel VA window.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from pakunoda.core.memory_dump import MemoryDump

#: Bytes read per physical sweep step. Large enough that the per-chunk Python
#: overhead amortises; small enough not to materialise a dump-sized buffer.
SCAN_CHUNK = 4 * 1024 * 1024

#: Passed as ``max_results`` where a sweep must not be capped. Both
#: ``scan_pattern`` and ``scan_patterns`` default it to 1024 and return as soon
#: as they reach it, so a carve that wants every hit has to say so: the default
#: would silently truncate, and a truncated sweep is indistinguishable from a
#: dump that simply held fewer records. A short needle such as ``Linux\0`` hits
#: hundreds of times in a single image.
UNCAPPED = sys.maxsize

#: Bytes per step of a VA-window sweep (`iter_window_chunks`).
WINDOW_CHUNK = 1024 * 1024


def find_all(buf: bytes, needle: bytes) -> Iterator[int]:
    """Every offset of *needle* in *buf*, overlapping matches included."""
    offset = buf.find(needle)
    while offset >= 0:
        yield offset
        offset = buf.find(needle, offset + 1)


def iter_scan_chunks(
    dump: MemoryDump, frame_size: int, alignment: int
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(physical base, bytes)`` chunks covering every whole frame in the dump.

    Each chunk resumes one *alignment* step past the last whole frame of the
    previous one, so no candidate frame is split at a boundary and every base
    stays aligned. Chunks stay within ``physical_ranges`` (a LiME/ELF gap is
    never read across), and a failed read ends that segment, not the sweep.
    """
    for start, end in dump.format.physical_ranges():
        base = -(-start // alignment) * alignment  # round up to alignment
        while base + frame_size <= end:
            size = min(SCAN_CHUNK, end - base)
            try:
                chunk = dump.read(base, size)
            except OutOfBoundsError:
                break
            # MemoryDump raises rather than truncating, but a stand-in dump that
            # returns a short buffer would drive `last_frame_off` negative and
            # walk `base` backwards, so end the segment instead of looping.
            if len(chunk) < frame_size:
                break
            yield base, chunk
            last_frame_off = ((len(chunk) - frame_size) // alignment) * alignment
            base += last_frame_off + alignment


def iter_window_chunks(
    window: tuple[int, int],
    overlap: int,
    read_window_bytes: Callable[[int, int], bytes | None],
    align: int,
    chunk: int = WINDOW_CHUNK,
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(va, bytes)`` chunks over the half-open VA *window*, each overlapping the next.

    Starts at the window start rounded up to *align* and steps by *chunk*; each
    read runs *overlap* bytes further (clipped to the window), so a candidate of
    ``overlap + 1`` bytes straddling a boundary is whole in the earlier chunk.
    Unreadable chunks are skipped; duplicates in the overlap are the caller's.
    """
    start, end = window
    base = -(-start // align) * align
    while base < end:
        buf = read_window_bytes(base, min(chunk + overlap, end - base))
        if buf:
            yield base, buf
        base += chunk
