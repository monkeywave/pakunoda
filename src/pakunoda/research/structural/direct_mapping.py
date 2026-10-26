"""DirectMappingCalibrator: V2P self-calibration."""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING, Any

from pakunoda.core.translate import (
    AARCH64_LINEAR_MAP_HI,
    AARCH64_LINEAR_MAP_LO,
    X86_64_DIRECT_MAP_HI,
    X86_64_DIRECT_MAP_LO,
    X86_64_START_KERNEL_MAP,
    translate_va_to_pa,
)
from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

__all__ = [
    "DirectMappingCalibrator",
    "translate_va_to_pa",
]

logger = logging.getLogger(__name__)


class DirectMappingCalibrator(ResearchAlgorithmBase):
    """Self-calibrate virtual-to-physical address translation.

    Finds a pointer P at physical address A where P points into the
    direct-mapped region. Then: page_offset_base = P - A.

    CRITICAL: page_offset_base (direct mapping) and phys_base (text
    mapping) are independently randomized by CONFIG_RANDOMIZE_MEMORY.
    Never conflate the two.
    """

    @property
    def name(self) -> str:
        return "direct_mapping"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "V2P self-calibration via page_offset_base discovery"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        arch = context.arch
        dump = context.dump

        # Direct mapping range depends on architecture
        # x86_64: page_offset_base default is 0xFFFF_8880_0000_0000
        # aarch64: linear map region
        direct_map_range = _get_direct_map_range(arch.name)
        if direct_map_range is None:
            return [self._empty_result(f"unsupported architecture: {arch.name}")]

        endian_prefix = "<" if arch.endianness.value == "<" else ">"
        candidates = _sample_direct_map_candidates(
            dump,
            f"{endian_prefix}Q",
            direct_map_range,
        )

        if not candidates:
            return [self._empty_result("no direct-map pointer candidates found")]
        return [self._vote_result(candidates)]

    def _empty_result(self, reason: str) -> ResearchResult:
        """Build a zero-confidence result carrying a single evidence line."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=(reason,),
        )

    def _vote_result(self, candidates: list[tuple[int, int]]) -> ResearchResult:
        """Vote on page_offset_base (most common value wins) and report it."""
        best_pob, best_count = _vote_page_offset_base(candidates)
        total_candidates = len(candidates)
        vote_ratio = best_count / total_candidates
        confidence = min(0.95, vote_ratio)
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"page_offset_base = {best_pob:#x}",
                f"vote: {best_count}/{total_candidates} candidates agree ({vote_ratio:.1%})",
            ),
            discovered_symbols={"page_offset_base": best_pob},
            metadata={
                "page_offset_base": best_pob,
                "vote_count": best_count,
                "total_candidates": total_candidates,
                "vote_ratio": vote_ratio,
            },
        )


def _vote_page_offset_base(candidates: list[tuple[int, int]]) -> tuple[int, int]:
    """Return the most common page_offset_base and its vote count."""
    pob_votes: dict[int, int] = {}
    for pob, _ in candidates:
        pob_votes[pob] = pob_votes.get(pob, 0) + 1

    return max(pob_votes.items(), key=lambda x: x[1])


def _sample_direct_map_candidates(
    dump: Any,
    unpack_fmt: str,
    direct_map_range: tuple[int, int],
) -> list[tuple[int, int]]:
    """Sample the dump for direct-map pointers -> (page_offset_base, physical_addr).

    ~128K samples, 8-aligned.  Clamp AFTER the alignment, not before:
    a dump under 1 MiB gives a raw step of 1..7, which `(x // 8) * 8`
    floors to 0 and makes range() raise ValueError.  A candidate
    page_offset_base is ``value - phys_addr`` and must be page-aligned.
    """
    direct_map_lo, direct_map_hi = direct_map_range
    dump_size = len(dump)
    candidates: list[tuple[int, int]] = []
    sample_step = max(8, (dump_size // (1024 * 128) // 8) * 8)

    for phys_addr in range(0, dump_size - 7, sample_step):
        try:
            raw = dump.read_chunk(phys_addr, 8)
            value = struct.unpack(unpack_fmt, raw)[0]
        except Exception:
            continue

        if direct_map_lo <= value <= direct_map_hi:
            pob = value - phys_addr
            if pob % 4096 == 0:
                candidates.append((pob, phys_addr))
    return candidates


# Architecture VA ranges and the translation itself now live in
# `pakunoda.core.translate`, which serves this module, `data_symbols` and
# `profile_probe` from one implementation instead of three that disagreed.
# The names are re-exported rather than removed: they are the public surface
# this module has had since the algorithm was written, and `_get_direct_map_range`
# is what `_execute` above calls.
_X86_64_DIRECT_MAP_LO = X86_64_DIRECT_MAP_LO
_X86_64_DIRECT_MAP_HI = X86_64_DIRECT_MAP_HI
_X86_64_START_KERNEL_MAP = X86_64_START_KERNEL_MAP
_X86_64_TEXT_MAP_HI = 0xFFFF_FFFF_FFFF_FFFF

_AARCH64_LINEAR_MAP_LO = AARCH64_LINEAR_MAP_LO
_AARCH64_LINEAR_MAP_HI = AARCH64_LINEAR_MAP_HI


def _get_direct_map_range(arch_name: str) -> tuple[int, int] | None:
    """Return the direct-map VA range for the given architecture.

    Reads the range off the `ArchDefinition` rather than branching on the
    name, so a new architecture becomes a new `ArchDefinition` and this stays
    untouched. None means the architecture does not model a linear map.

    No address width is available at this signature, so the architecture's
    default window is what comes back -- 4-level on x86_64. An LA57 dump needs
    the width, and the caller that has it builds a `VirtualTranslator`.
    """
    from pakunoda.arch.registry import get_arch

    arch = get_arch(arch_name)
    return None if arch is None else arch.linear_map_va_range()
