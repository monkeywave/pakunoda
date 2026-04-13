"""PointerOracle: scan for kernel VA pointers in memory dumps."""
from __future__ import annotations

import logging
import struct
from collections import Counter
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# Page size for density analysis
_PAGE_SIZE = 4096
# Minimum pointers per page to be considered "dense"
_MIN_DENSITY = 8


class PointerOracle(ResearchAlgorithmBase):
    """Scan for kernel VA pointers to find pointer-dense regions.

    On x86_64, kernel VA starts at 0xFFFF_8000_0000_0000. Only ~1/65536
    random 8-byte values pass this prefix check, giving a false positive
    rate of 2^-16 per value.

    Mode A (ACCELERATE): Finds pointer density peaks that reveal kernel
    .data/.rodata regions, narrowing BTF scan from ~1GB to ~8MB.
    """

    @property
    def name(self) -> str:
        return "pointer_oracle"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.ACCELERATE

    @property
    def description(self) -> str:
        return "Scan for kernel VA pointers (2^-16 FP rate on x86_64)"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        arch = context.arch
        dump = context.dump

        # A7: arch.is_kernel_va applies arch.mask_pointer first, so ARM64
        # KASAN_SW_TAGS / MTE tagged pointers (top byte) are recognized.
        # Direct va_lo<=value<=va_hi inline checks would miss those.
        is_kernel_va = arch.is_kernel_va

        # Scan for 8-byte aligned values in kernel VA range
        pointer_locations: list[int] = []
        page_density: Counter[int] = Counter()

        dump_size = len(dump)
        chunk_size = 1024 * 1024  # 1MB chunks
        endian_prefix = "<" if arch.endianness.value == "<" else ">"
        unpack_fmt = f"{endian_prefix}Q"

        for chunk_start in range(0, dump_size, chunk_size):
            chunk_end = min(chunk_start + chunk_size, dump_size)
            try:
                chunk = dump.read_chunk(chunk_start, chunk_end - chunk_start)
            except Exception:
                continue

            # Scan 8-byte aligned values
            for offset in range(0, len(chunk) - 7, 8):
                value = struct.unpack_from(unpack_fmt, chunk, offset)[0]
                if is_kernel_va(value):
                    phys_offset = chunk_start + offset
                    pointer_locations.append(phys_offset)
                    page = phys_offset // _PAGE_SIZE
                    page_density[page] += 1

        if not pointer_locations:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no kernel VA pointers found in dump",),
            )]

        # Find dense pages (likely kernel .data/.rodata)
        dense_pages = [
            (page, count) for page, count in page_density.most_common()
            if count >= _MIN_DENSITY
        ]

        if not dense_pages:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.2,
                evidence=(
                    f"found {len(pointer_locations)} pointers but no dense pages",
                ),
                metadata={
                    "total_pointers": len(pointer_locations),
                    "pointer_locations": pointer_locations[:1000],
                },
            )]

        # Build narrowed regions from dense page clusters
        narrowed_regions = _cluster_pages(dense_pages)

        confidence = min(0.9, 0.3 + 0.1 * len(dense_pages))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"found {len(pointer_locations)} kernel VA pointers",
                f"{len(dense_pages)} dense pages (>={_MIN_DENSITY} ptrs/page)",
                f"clustered into {len(narrowed_regions)} scan regions",
            ),
            narrowed_regions=tuple(narrowed_regions),
            metadata={
                "total_pointers": len(pointer_locations),
                "dense_page_count": len(dense_pages),
                "top_pages": dense_pages[:20],
                "pointer_locations": pointer_locations[:1000],
            },
        )]


def _cluster_pages(
    dense_pages: list[tuple[int, int]],
    gap_threshold: int = 16,  # max gap in pages between clusters
) -> list[tuple[int, int]]:
    """Cluster dense pages into contiguous regions.

    Returns list of (start_offset, end_offset) byte ranges.
    """
    if not dense_pages:
        return []

    # Sort by page number
    sorted_pages = sorted(dense_pages, key=lambda p: p[0])

    clusters: list[tuple[int, int]] = []
    cluster_start = sorted_pages[0][0]
    cluster_end = sorted_pages[0][0]

    for page, _count in sorted_pages[1:]:
        if page - cluster_end <= gap_threshold:
            cluster_end = page
        else:
            clusters.append((
                cluster_start * _PAGE_SIZE,
                (cluster_end + 1) * _PAGE_SIZE,
            ))
            cluster_start = page
            cluster_end = page

    clusters.append((
        cluster_start * _PAGE_SIZE,
        (cluster_end + 1) * _PAGE_SIZE,
    ))

    return clusters
