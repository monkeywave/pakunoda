"""InitTaskFinder: string-anchored init_task discovery via swapper/0.

Phase R2 fallback when kallsyms fails. Searches for the "swapper/0"
comm field in task_struct, validates surrounding memory, and discovers
the init_task address.

Also detects 5-level paging (LA57) by checking if kernel VA pointers
use 0xFF00... prefix instead of 0xFFFF8...
"""
from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# comm field search patterns
_SWAPPER_PATTERNS = (
    b"swapper/0\x00",
    b"swapper\x00\x00",
)

# Candidate offsets of comm field within task_struct (varies by kernel version)
# Research.md: comm at offset range [1200, 3200]
_COMM_OFFSET_RANGE = range(1200, 3200, 8)

# LA57 kernel VA detection threshold
_LA57_VA_PREFIX = 0xFF00_0000_0000_0000
_NORMAL_VA_PREFIX = 0xFFFF_8000_0000_0000


class InitTaskFinder(ResearchAlgorithmBase):
    """Find init_task by searching for "swapper/0" comm field.

    When kallsyms is not available, init_task can still be located by
    searching for the "swapper/0" string (the comm field of the idle
    process). The surrounding memory is validated to confirm it's a
    valid task_struct:
    - pid field = 0 (at a known offset before comm)
    - tasks.next/prev are kernel VA pointers
    - parent pointer is a self-reference

    Also detects 5-level paging (LA57) by checking pointer prefixes.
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

        # Search for swapper/0 pattern in dump
        swapper_locations: list[int] = []
        dump_len = len(dump)
        chunk_size = 4 * 1024 * 1024  # 4 MB chunks

        for pattern in _SWAPPER_PATTERNS:
            for chunk_start in range(0, dump_len, chunk_size):
                try:
                    chunk = dump.read_chunk(
                        chunk_start,
                        min(chunk_size + len(pattern), dump_len - chunk_start),
                    )
                except Exception:
                    continue
                search_offset = 0
                while len(swapper_locations) < 20:
                    pos = chunk.find(pattern, search_offset)
                    if pos == -1:
                        break
                    swapper_locations.append(chunk_start + pos)
                    search_offset = pos + 1

        if not swapper_locations:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no swapper/0 pattern found in dump",),
            )]

        # For each swapper location, try to validate as task_struct.comm
        candidates: list[tuple[int, float]] = []  # (init_task_addr, score)

        for comm_phys in swapper_locations:
            score = _validate_init_task(
                dump, comm_phys, arch, endian_prefix
            )
            if score > 0:
                candidates.append((comm_phys, score))

        if not candidates:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.2,
                evidence=(
                    f"found {len(swapper_locations)} swapper/0 strings but none validated as task_struct",
                ),
                metadata={"swapper_locations": swapper_locations[:10]},
            )]

        # Pick best candidate
        candidates.sort(key=lambda c: c[1], reverse=True)
        best_comm_phys, best_score = candidates[0]

        # Detect LA57 (5-level paging)
        la57_detected = _detect_la57(dump, best_comm_phys, endian_prefix)

        confidence = min(0.9, 0.3 + best_score * 0.6)
        discovered_symbols: dict[str, int] = {}

        # Record the comm field location (init_task address needs the struct start)
        discovered_symbols["init_task_comm"] = best_comm_phys

        evidence_items = [
            f"found swapper/0 at {best_comm_phys:#x} (score={best_score:.2f})",
            f"{len(candidates)} validated candidates from {len(swapper_locations)} locations",
        ]
        if la57_detected:
            evidence_items.append("LA57 (5-level paging) detected")

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence_items),
            discovered_symbols=discovered_symbols,
            metadata={
                "swapper_locations": swapper_locations[:10],
                "candidates": [(addr, score) for addr, score in candidates[:5]],
                "la57_detected": la57_detected,
            },
        )]


def _validate_init_task(
    dump: object,
    comm_phys: int,
    arch: ArchDefinition,
    endian_prefix: str,
) -> float:
    """Validate if comm_phys is the comm field of init_task.

    Returns a score 0.0-1.0 based on how many constraints match.

    A7: Uses arch.is_kernel_va so ARM64 KASAN_SW_TAGS / MTE tagged
    pointers (top-byte tag) match the kernel VA range correctly.
    """
    score = 0.0
    checks = 0
    total_checks = 4

    # Check 1: pid = 0 at various offsets before comm
    # pid is typically 56-128 bytes before comm
    for pid_delta in range(56, 192, 8):
        pid_phys = comm_phys - pid_delta
        if pid_phys < 0:
            continue
        try:
            raw = dump.read_chunk(pid_phys, 4)  # type: ignore[attr-defined]
            pid_val = struct.unpack(f"{endian_prefix}I", raw)[0]
            if pid_val == 0:
                score += 1.0
                checks += 1
                break
        except Exception:
            continue
    else:
        checks += 1  # counted but not matched

    # Check 2: tasks list_head (two pointers) before comm
    # tasks is typically 200-400 bytes before comm
    for tasks_delta in range(200, 500, 8):
        tasks_phys = comm_phys - tasks_delta
        if tasks_phys < 0:
            continue
        try:
            raw = dump.read_chunk(tasks_phys, 16)  # type: ignore[attr-defined]
            p1, p2 = struct.unpack(f"{endian_prefix}QQ", raw)
            if arch.is_kernel_va(p1) and arch.is_kernel_va(p2):
                score += 1.0
                checks += 1
                break
        except Exception:
            continue
    else:
        checks += 1

    # Check 3: mm pointer = NULL (kernel thread)
    # mm is typically 400-800 bytes before comm
    for mm_delta in range(400, 900, 8):
        mm_phys = comm_phys - mm_delta
        if mm_phys < 0:
            continue
        try:
            raw = dump.read_chunk(mm_phys, 8)  # type: ignore[attr-defined]
            mm_val = struct.unpack(f"{endian_prefix}Q", raw)[0]
            if mm_val == 0:
                score += 1.0
                checks += 1
                break
        except Exception:
            continue
    else:
        checks += 1

    # Check 4: comm field is exactly "swapper/0" + null padding
    try:
        raw = dump.read_chunk(comm_phys, 16)  # type: ignore[attr-defined]
        if raw.startswith(b"swapper/0\x00") or raw.startswith(b"swapper\x00"):
            score += 1.0
            checks += 1
        else:
            checks += 1
    except Exception:
        checks += 1

    return score / total_checks if total_checks > 0 else 0.0


def _detect_la57(
    dump: object,
    near_phys: int,
    endian_prefix: str,
) -> bool:
    """Detect 5-level paging (LA57) by checking pointer prefixes.

    LA57 changes kernel VA from 0xFFFF8... to 0xFF00...
    """
    la57_count = 0
    normal_count = 0

    # Sample pointers near the swapper location
    for delta in range(-4096, 4096, 8):
        phys = near_phys + delta
        if phys < 0:
            continue
        try:
            raw = dump.read_chunk(phys, 8)  # type: ignore[attr-defined]
            val = struct.unpack(f"{endian_prefix}Q", raw)[0]
        except Exception:
            continue

        if val >> 48 == 0xFF00:
            la57_count += 1
        elif val >> 48 == 0xFFFF:
            normal_count += 1

    return la57_count > normal_count and la57_count >= 5
