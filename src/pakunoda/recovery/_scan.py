"""Shared physical-sweep primitives for the content-carving recoveries.

Two of them, and which one a carve wants is decided by whether it has a
signature, not by which is faster. A recovery that must decode a candidate at
*every* aligned offset -- ``module_list`` for ``struct module`` frames,
``kernel_tables`` for ``bug_entry`` records -- has nothing to search for and
wants ``iter_scan_chunks``. A recovery that can name the bytes it is looking for
wants ``physical_regions`` and the dump's own ``scan_pattern`` /
``scan_patterns``, which search the mapping in place. Only where a signature
exists is the second also cheaper: measured on ``memory.vmem`` (4.0 GB,
page-cache warm), the chunked sweep spends 3.19 s carving ``new_utsname``
candidates where the in-place search spends 2.22 s. Note where that saving is
*not*: materialising all 4.0 GB in 4 MiB chunks accounts for only 0.09 s of the
3.19 s, so the copy was never the cost and removing it from a signature-less
carve would buy nothing.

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

import sys
from typing import TYPE_CHECKING

from pakunoda.arch.base import ScanRegion
from pakunoda.errors import OutOfBoundsError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.core.memory_dump import MemoryDump

#: Bytes read per physical sweep step. Large enough that the per-chunk Python
#: overhead amortises; small enough not to materialise a dump-sized buffer.
SCAN_CHUNK = 4 * 1024 * 1024

#: Passed as ``max_results`` where a sweep must not be capped. Both
#: ``scan_pattern`` and ``scan_patterns`` default it to 1024 and return as soon
#: as they reach it, so a carve that wants every hit has to say so: the default
#: would silently truncate, and a truncated sweep is indistinguishable from a
#: dump that simply held fewer records. ``memory.vmem`` alone holds 349
#: ``Linux\0`` hits and a larger image holds more.
UNCAPPED = sys.maxsize


def physical_regions(dump: MemoryDump, description: str) -> list[ScanRegion]:
    """Every segment of *dump* believed to be memory, as byte-aligned regions.

    Named for ``physical_ranges`` rather than for the dump, because the two are
    not the same thing and the difference is the point. The dump's own scanners
    clip to ``readable_ranges``, which on an anchored ``/proc/kcore`` also covers
    the vmalloc window -- readable, genuinely part of the file, and describing
    virtual memory, so a hit inside it is one ``containing_segment`` refuses on
    the way to decoding it. Excluding it is a second pass these carves are right
    not to pay, but it is a policy, and a name promising "the whole dump" would
    hide the policy from the fourth caller. Alignment is 1 because every caller
    is looking for an ASCII literal, which no linker promises to align.

    The four lines this replaces stood verbatim in ``ksymtab``'s string-anchor
    sweep and ``system_map``'s anchor sweep; ``utsname``'s record sweep is the
    third caller that would have written them a third time, which is what made
    the extraction worth doing -- the same reason the chunked sweep below and the
    shared reads in ``_reads`` were pulled out.
    """
    return [
        ScanRegion(start=start, end=end, alignment=1, description=description)
        for start, end in dump.format.physical_ranges()
    ]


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
