"""Shared physical-sweep primitive for the content-carving recoveries.

Several recoveries locate a fixed-size record by stepping aligned physical
offsets across the dump and decoding each candidate -- ``module_list`` for
``struct module`` frames, ``kernel_tables`` for ``bug_entry`` records, and any
future PREL32 table carve. They all need the same tiling: walk each
``physical_ranges`` segment, round the start up to the record's alignment, and
hand back the dump bytes in chunks whose boundaries never split a candidate
frame. That loop lived twice, verbatim, before it moved here -- the same reason
``_reads.py`` exists, extracting the shared lookup once both callers needed it.

This stays a free function over ``MemoryDump`` rather than a method on it: the
callers are recoveries in this package, and keeping the sweep beside them (not
on the dump type every layer depends on) matches where ``_reads`` put the shared
pointer read.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.core.memory_dump import MemoryDump

#: Bytes read per physical sweep step. Large enough that the per-chunk Python
#: overhead amortises; small enough not to materialise a dump-sized buffer.
SCAN_CHUNK = 4 * 1024 * 1024


def iter_scan_chunks(
    dump: MemoryDump, frame_size: int, alignment: int
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(base, bytes)`` chunks covering every whole frame in the dump.

    The next chunk resumes one alignment step past the last whole frame the
    current chunk held, so successive chunks tile each segment without a gap and
    no candidate frame is missed at a boundary, while each base stays aligned so
    callers step through at *alignment*. Chunks are clipped to ``physical_ranges``
    so a LiME/ELF gap is never read across, and a read failing at a ragged
    segment edge ends that segment rather than the whole sweep.
    """
    for start, end in dump.format.physical_ranges():
        base = -(-start // alignment) * alignment  # round up to alignment
        while base + frame_size <= end:
            size = min(SCAN_CHUNK, end - base)
            try:
                chunk = dump.read(base, size)
            except OutOfBoundsError:
                break
            # `size >= frame_size` holds (the `while` bounds it), and MemoryDump
            # raises rather than truncating, so a short read is unreachable with
            # the real type -- but a stand-in dump that returns a short buffer
            # would drive `last_frame_off` negative and walk `base` backwards, so
            # end the segment instead of looping.
            if len(chunk) < frame_size:
                break
            yield base, chunk
            last_frame_off = ((len(chunk) - frame_size) // alignment) * alignment
            base += last_frame_off + alignment
