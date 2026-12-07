"""InitTaskFinder: string-anchored init_task discovery via swapper/0.

A fallback for when kallsyms is unavailable. Searches for the "swapper/0"
comm field of task_struct, scores the surrounding memory, and reports the
physical address of the best-scoring comm field (not the struct start).

Also guesses 5-level paging (LA57) from nearby pointers that fall in
kernel ranges only 5-level paging uses.
"""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

from pakunoda.init_task import SWAPPER_COMM_HIT_PATTERNS, reads_swapper_comm
from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# comm field search patterns
_SWAPPER_PATTERNS = SWAPPER_COMM_HIT_PATTERNS

# Plausible offsets of comm within task_struct (varies by kernel version);
# not read by the current scoring.
_COMM_OFFSET_RANGE = range(1200, 3200, 8)

# Direct-map bases (default page_offset_base) under 5-level and 4-level paging.
_LA57_VA_PREFIX = 0xFF11_0000_0000_0000
_NORMAL_VA_PREFIX = 0xFFFF_8000_0000_0000

# Kernel-half regions that exist only under 5-level paging, inclusive, per
# Documentation/arch/x86/x86_64/mm.rst. Every 4-level kernel address has top
# 16 bits 0xFFFF, so none of these can be one. The 0xFF00-0xFF0F guard hole
# and the 0xFF10 LDT remap are left out: no ordinary kernel pointer targets them.
_LA57_ONLY_VA_RANGES: tuple[tuple[int, int], ...] = (
    (_LA57_VA_PREFIX, 0xFF90_FFFF_FFFF_FFFF),  # direct mapping of all physical memory
    (0xFFA0_0000_0000_0000, 0xFFD1_FFFF_FFFF_FFFF),  # vmalloc/ioremap space
    (0xFFD4_0000_0000_0000, 0xFFD5_FFFF_FFFF_FFFF),  # virtual memory map (vmemmap)
)


class InitTaskFinder(ResearchAlgorithmBase):
    """Find init_task by searching for "swapper/0" comm field.

    The comm of the idle task is "swapper/0" (bare "swapper" on old
    kernels). Each hit is scored by four checks: a zero pid, a pair of
    kernel-VA pointers (``tasks``) and a NULL ``mm`` within fixed windows
    before comm, and an exact comm match. Addresses are physical.
    """

    @property
    def name(self) -> str:
        return "init_task_finder"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "String-anchored init_task discovery via swapper/0"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        dump = context.dump
        arch = context.arch
        endian_prefix = "<" if arch.endianness.value == "<" else ">"

        swapper_locations = _find_swapper_locations(dump)
        if not swapper_locations:
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.0,
                    evidence=("no swapper/0 pattern found in dump",),
                )
            ]

        candidates = _score_candidates(dump, swapper_locations, arch, endian_prefix)
        if not candidates:
            return [self._unvalidated_result(swapper_locations)]
        return [self._best_candidate_result(dump, swapper_locations, candidates, endian_prefix)]

    def _unvalidated_result(self, swapper_locations: list[int]) -> ResearchResult:
        """Build the result for swapper strings none of which validated."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.2,
            evidence=(
                f"found {len(swapper_locations)} swapper/0 strings "
                "but none validated as task_struct",
            ),
            metadata={"swapper_locations": swapper_locations[:10]},
        )

    def _best_candidate_result(
        self,
        dump: object,
        swapper_locations: list[int],
        candidates: list[tuple[int, float]],
        endian_prefix: str,
    ) -> ResearchResult:
        """Pick the best-scoring candidate, detect LA57 near it, and report.

        Records the comm field location; the init_task address itself
        needs the struct start.
        """
        candidates.sort(key=lambda c: c[1], reverse=True)
        best_comm_phys, best_score = candidates[0]
        la57_detected = _detect_la57(dump, best_comm_phys, endian_prefix)
        confidence = min(0.9, 0.3 + best_score * 0.6)
        discovered_symbols: dict[str, int] = {"init_task_comm": best_comm_phys}
        evidence_items = _candidate_evidence(
            best_comm_phys,
            best_score,
            len(candidates),
            len(swapper_locations),
            la57_detected,
        )
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence_items),
            discovered_symbols=discovered_symbols,
            metadata={
                "swapper_locations": swapper_locations[:10],
                "candidates": [(addr, score) for addr, score in candidates[:5]],
                "la57_detected": la57_detected,
            },
        )


def _score_candidates(
    dump: object,
    swapper_locations: list[int],
    arch: ArchDefinition,
    endian_prefix: str,
) -> list[tuple[int, float]]:
    """Validate each swapper location as task_struct.comm -> (comm_phys, score) with score > 0."""
    candidates: list[tuple[int, float]] = []  # (comm_phys, score)
    for comm_phys in swapper_locations:
        score = _validate_init_task(dump, comm_phys, arch, endian_prefix)
        if score > 0:
            candidates.append((comm_phys, score))
    return candidates


def _candidate_evidence(
    best_comm_phys: int,
    best_score: float,
    candidate_count: int,
    location_count: int,
    la57_detected: bool,
) -> list[str]:
    """Evidence lines for the best init_task candidate."""
    evidence_items = [
        f"found swapper/0 at {best_comm_phys:#x} (score={best_score:.2f})",
        f"{candidate_count} validated candidates from {location_count} locations",
    ]
    if la57_detected:
        evidence_items.append("LA57 (5-level paging) detected")
    return evidence_items


def _find_swapper_locations(dump: object) -> list[int]:
    """Search the dump, in 4 MB chunks, for up to 20 swapper comm patterns."""
    swapper_locations: list[int] = []
    dump_len = len(dump)  # type: ignore[arg-type]
    chunk_size = 4 * 1024 * 1024  # 4 MB chunks

    for pattern in _SWAPPER_PATTERNS:
        for chunk_start in range(0, dump_len, chunk_size):
            try:
                chunk = dump.read_chunk(  # type: ignore[attr-defined]
                    chunk_start,
                    min(chunk_size + len(pattern), dump_len - chunk_start),
                )
            except Exception:
                continue
            _append_pattern_hits(chunk, pattern, chunk_start, swapper_locations)
    return swapper_locations


def _append_pattern_hits(
    chunk: bytes,
    pattern: bytes,
    chunk_start: int,
    swapper_locations: list[int],
) -> None:
    """Append every hit of ``pattern`` in ``chunk`` until 20 locations are held."""
    search_offset = 0
    while len(swapper_locations) < 20:
        pos = chunk.find(pattern, search_offset)
        if pos == -1:
            break
        swapper_locations.append(chunk_start + pos)
        search_offset = pos + 1


def _validate_init_task(
    dump: object,
    comm_phys: int,
    arch: ArchDefinition,
    endian_prefix: str,
) -> float:
    """Validate if comm_phys is the comm field of init_task.

    Returns the fraction (0.0-1.0) of the four checks that pass.
    ``arch.is_kernel_va`` masks pointer tags, so ARM64 tagged pointers count.
    """
    score = 0.0
    total_checks = 4

    if _pid_zero_before(dump, comm_phys, endian_prefix):
        score += 1.0
    if _tasks_pointers_before(dump, comm_phys, arch, endian_prefix):
        score += 1.0
    if _null_mm_before(dump, comm_phys, endian_prefix):
        score += 1.0
    if _comm_is_swapper(dump, comm_phys):
        score += 1.0

    return score / total_checks if total_checks > 0 else 0.0


def _pid_zero_before(dump: object, comm_phys: int, endian_prefix: str) -> bool:
    """Check 1: pid = 0 at some offset 56-184 bytes before comm."""
    for pid_delta in range(56, 192, 8):
        pid_phys = comm_phys - pid_delta
        if pid_phys < 0:
            continue
        try:
            raw = dump.read_chunk(pid_phys, 4)  # type: ignore[attr-defined]
            pid_val = struct.unpack(f"{endian_prefix}I", raw)[0]
            if pid_val == 0:
                return True
        except Exception:
            continue
    return False


def _tasks_pointers_before(
    dump: object,
    comm_phys: int,
    arch: ArchDefinition,
    endian_prefix: str,
) -> bool:
    """Check 2: a tasks list_head (two kernel VAs) 200-496 bytes before comm."""
    for tasks_delta in range(200, 500, 8):
        tasks_phys = comm_phys - tasks_delta
        if tasks_phys < 0:
            continue
        try:
            raw = dump.read_chunk(tasks_phys, 16)  # type: ignore[attr-defined]
            p1, p2 = struct.unpack(f"{endian_prefix}QQ", raw)
            if arch.is_kernel_va(p1) and arch.is_kernel_va(p2):
                return True
        except Exception:
            continue
    return False


def _null_mm_before(dump: object, comm_phys: int, endian_prefix: str) -> bool:
    """Check 3: mm pointer = NULL (kernel thread) 400-896 bytes before comm."""
    for mm_delta in range(400, 900, 8):
        mm_phys = comm_phys - mm_delta
        if mm_phys < 0:
            continue
        try:
            raw = dump.read_chunk(mm_phys, 8)  # type: ignore[attr-defined]
            mm_val = struct.unpack(f"{endian_prefix}Q", raw)[0]
            if mm_val == 0:
                return True
        except Exception:
            continue
    return False


def _comm_is_swapper(dump: object, comm_phys: int) -> bool:
    """Check 4: comm field is exactly "swapper/0" (or "swapper") + null padding."""
    try:
        raw = dump.read_chunk(comm_phys, 16)  # type: ignore[attr-defined]
        return reads_swapper_comm(raw)
    except Exception:
        return False


def _detect_la57(
    dump: object,
    near_phys: int,
    endian_prefix: str,
) -> bool:
    """True when at least 5 nearby values lie in LA57-only ranges and outnumber 0xFFFF ones."""
    la57_count, normal_count = _count_pointer_prefixes(dump, near_phys, endian_prefix)
    return la57_count > normal_count and la57_count >= 5


def _count_pointer_prefixes(
    dump: object,
    near_phys: int,
    endian_prefix: str,
) -> tuple[int, int]:
    """Sample pointers within +-4 KiB of the swapper -> (LA57-only count, 0xFFFF count)."""
    la57_count = 0
    normal_count = 0
    for delta in range(-4096, 4096, 8):
        phys = near_phys + delta
        if phys < 0:
            continue
        try:
            raw = dump.read_chunk(phys, 8)  # type: ignore[attr-defined]
            val = struct.unpack(f"{endian_prefix}Q", raw)[0]
        except Exception:
            continue

        if _is_la57_only_va(val):
            la57_count += 1
        elif val >> 48 == 0xFFFF:
            normal_count += 1
    return la57_count, normal_count


def _is_la57_only_va(value: int) -> bool:
    """True if *value* lies in a kernel region that only 5-level paging maps."""
    return any(lo <= value <= hi for lo, hi in _LA57_ONLY_VA_RANGES)
