"""PointerOracle: scan for kernel VA pointers in memory dumps."""

from __future__ import annotations

import logging
import random
import struct
from collections import Counter
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# Minimum pointers per page to be considered "dense"
_MIN_DENSITY = 8
# Maximum pointer locations stored in metadata for downstream algorithms
_MAX_POINTER_LOCATIONS = 10_000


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
        # Use arch page size for density analysis (ARM64 may use 16K/64K)
        page_size = getattr(context.arch, "page_size", 4096)
        pointer_locations, page_density = _scan_kernel_pointers(context, page_size)

        if not pointer_locations:
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.0,
                    evidence=("no kernel VA pointers found in dump",),
                )
            ]

        dense_pages = _dense_pages(page_density)
        sampled_locations = _sample_locations(pointer_locations)

        if not dense_pages:
            return [self._sparse_result(pointer_locations, sampled_locations)]
        return [self._dense_result(pointer_locations, dense_pages, sampled_locations, page_size)]

    def _sparse_result(
        self,
        pointer_locations: list[int],
        sampled_locations: list[int],
    ) -> ResearchResult:
        """Result for a dump with kernel pointers but no dense pages."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.2,
            evidence=(f"found {len(pointer_locations)} pointers but no dense pages",),
            metadata={
                "total_pointers": len(pointer_locations),
                "pointer_locations": sampled_locations,
            },
        )

    def _dense_result(
        self,
        pointer_locations: list[int],
        dense_pages: list[tuple[int, int]],
        sampled_locations: list[int],
        page_size: int,
    ) -> ResearchResult:
        """Result with narrowed regions built from dense page clusters."""
        narrowed_regions = _cluster_pages(dense_pages, page_size=page_size)
        confidence = min(0.9, 0.3 + 0.1 * len(dense_pages))
        return ResearchResult(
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
                "pointer_locations": sampled_locations,
            },
        )


def _scan_kernel_pointers(
    context: ResearchContext,
    page_size: int,
) -> tuple[list[int], Counter[int]]:
    """Scan 8-byte aligned values in every physical range for kernel VAs.

    A7: arch.is_kernel_va applies arch.mask_pointer first, so ARM64
    KASAN_SW_TAGS / MTE tagged pointers (top byte) are recognized; direct
    va_lo<=value<=va_hi inline checks would miss those.

    Iterates over the physical address ranges of the dump format, which
    correctly handles LiME (multiple segments with gaps), ELF core
    (PT_LOAD segments) and raw (single range). Using the file size instead
    would read LiME headers as data and miss addresses in segment gaps.
    """
    dump = context.dump
    is_kernel_va = context.arch.is_kernel_va
    pointer_locations: list[int] = []
    page_density: Counter[int] = Counter()
    chunk_size = 1024 * 1024  # 1MB chunks
    unpack_fmt = f"{context.arch.endianness.value}Q"

    for range_start, range_end in dump.format.physical_ranges():
        for chunk_start in range(range_start, range_end, chunk_size):
            chunk_end = min(chunk_start + chunk_size, range_end)
            try:
                chunk = dump.read_chunk(chunk_start, chunk_end - chunk_start)
            except Exception:
                continue
            _scan_chunk_pointers(
                chunk,
                chunk_start,
                unpack_fmt,
                is_kernel_va,
                page_size,
                pointer_locations,
                page_density,
            )
    return pointer_locations, page_density


def _scan_chunk_pointers(
    chunk: bytes,
    chunk_start: int,
    unpack_fmt: str,
    is_kernel_va: Callable[[int], bool],
    page_size: int,
    pointer_locations: list[int],
    page_density: Counter[int],
) -> None:
    """Record every 8-byte aligned kernel-VA value in chunk and its page."""
    for offset in range(0, len(chunk) - 7, 8):
        value = struct.unpack_from(unpack_fmt, chunk, offset)[0]
        if is_kernel_va(value):
            phys_offset = chunk_start + offset
            pointer_locations.append(phys_offset)
            page_density[phys_offset // page_size] += 1


def _dense_pages(page_density: Counter[int]) -> list[tuple[int, int]]:
    """Pages with >= _MIN_DENSITY pointers (likely kernel .data/.rodata)."""
    return [(page, count) for page, count in page_density.most_common() if count >= _MIN_DENSITY]


def _sample_locations(pointer_locations: list[int]) -> list[int]:
    """Stratified sampling of pointer locations for downstream algorithms.

    Picks up to _MAX_POINTER_LOCATIONS spread evenly across the dump rather
    than truncating to the first N (which biases toward low PA).
    """
    if len(pointer_locations) > _MAX_POINTER_LOCATIONS:
        rng = random.Random(42)  # deterministic for reproducibility
        return rng.sample(pointer_locations, _MAX_POINTER_LOCATIONS)
    return pointer_locations


def _cluster_pages(
    dense_pages: list[tuple[int, int]],
    gap_threshold: int = 16,  # max gap in pages between clusters
    page_size: int = 4096,
) -> list[tuple[int, int]]:
    """Cluster dense pages into contiguous regions.

    Returns list of (start_offset, end_offset) byte ranges.
    """
    if not dense_pages:
        return []

    sorted_pages = sorted(dense_pages, key=lambda p: p[0])

    clusters: list[tuple[int, int]] = []
    cluster_start = sorted_pages[0][0]
    cluster_end = sorted_pages[0][0]

    for page, _count in sorted_pages[1:]:
        if page - cluster_end <= gap_threshold:
            cluster_end = page
        else:
            clusters.append((cluster_start * page_size, (cluster_end + 1) * page_size))
            cluster_start = page
            cluster_end = page

    clusters.append((cluster_start * page_size, (cluster_end + 1) * page_size))
    return clusters
