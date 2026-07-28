"""DirectMappingCalibrator: V2P self-calibration."""
from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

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
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=(f"unsupported architecture: {arch.name}",),
            )]

        direct_map_lo, direct_map_hi = direct_map_range
        endian_prefix = "<" if arch.endianness.value == "<" else ">"
        unpack_fmt = f"{endian_prefix}Q"
        dump_size = len(dump)

        candidates: list[tuple[int, int]] = []  # (page_offset_base, physical_addr)

        # Sample the dump for direct-map pointers
        # ~128K samples, 8-aligned.  Clamp AFTER the alignment, not before:
        # a dump under 1 MiB gives a raw step of 1..7, which `(x // 8) * 8`
        # floors to 0 and makes range() raise ValueError.
        sample_step = max(8, (dump_size // (1024 * 128) // 8) * 8)

        for phys_addr in range(0, dump_size - 7, sample_step):
            try:
                raw = dump.read_chunk(phys_addr, 8)
                value = struct.unpack(unpack_fmt, raw)[0]
            except Exception:
                continue

            if direct_map_lo <= value <= direct_map_hi:
                # Candidate: page_offset_base = value - phys_addr
                pob = value - phys_addr
                # page_offset_base should be page-aligned
                if pob % 4096 == 0:
                    candidates.append((pob, phys_addr))

        if not candidates:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no direct-map pointer candidates found",),
            )]

        # Vote on page_offset_base (most common value wins)
        pob_votes: dict[int, int] = {}
        for pob, _ in candidates:
            pob_votes[pob] = pob_votes.get(pob, 0) + 1

        best_pob, best_count = max(pob_votes.items(), key=lambda x: x[1])
        total_candidates = len(candidates)
        vote_ratio = best_count / total_candidates

        confidence = min(0.95, vote_ratio)

        return [ResearchResult(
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
        )]


# Architecture-specific VA ranges (module-level constants to avoid duplication)
# Pre-4.15 kernels used fixed PAGE_OFFSET = 0xFFFF_8800_0000_0000.
# Post-4.15 with CONFIG_RANDOMIZE_MEMORY: page_offset_base can range from
# 0xFFFF_8800... to 0xFFFF_C880... The low bound must include the pre-4.15
# constant to support CentOS 7 / RHEL 7 (kernel 3.10).
_X86_64_DIRECT_MAP_LO = 0xFFFF_8800_0000_0000
_X86_64_DIRECT_MAP_HI = 0xFFFF_C87F_FFFF_FFFF
_X86_64_START_KERNEL_MAP = 0xFFFF_FFFF_8000_0000
_X86_64_TEXT_MAP_HI = 0xFFFF_FFFF_FFFF_FFFF

_AARCH64_LINEAR_MAP_LO = 0xFFFF_0000_0000_0000
_AARCH64_LINEAR_MAP_HI = 0xFFFF_7FFF_FFFF_FFFF


def _get_direct_map_range(arch_name: str) -> tuple[int, int] | None:
    """Return the direct-map VA range for the given architecture."""
    if arch_name == "x86_64":
        return (_X86_64_DIRECT_MAP_LO, _X86_64_DIRECT_MAP_HI)
    elif arch_name == "aarch64":
        return (_AARCH64_LINEAR_MAP_LO, _AARCH64_LINEAR_MAP_HI)
    return None


def translate_va_to_pa(
    va: int,
    page_offset_base: int,
    arch_name: str = "x86_64",
    phys_base: int = 0,
) -> int | None:
    """Translate a kernel virtual address to a physical address.

    Handles two distinct mapping regions on x86_64:
    - Direct mapping: phys = va - page_offset_base
    - Kernel text/data mapping: phys = va - __START_KERNEL_map + phys_base

    init_task and other statically allocated kernel variables live in the
    text mapping (.data section), NOT the direct mapping. Using
    page_offset_base alone gives wrong results for these symbols.

    Args:
        va: Kernel virtual address to translate.
        page_offset_base: Direct mapping base (from kallsyms or calibration).
        arch_name: Architecture name ("x86_64" or "aarch64").
        phys_base: Physical base for text mapping (x86_64 only, from
            kallsyms ``phys_base`` symbol or KASLR de-shifting).

    Returns:
        Physical address, or None if the VA is outside known regions.
    """
    if arch_name == "x86_64":
        return _translate_x86_64(va, page_offset_base, phys_base)
    elif arch_name == "aarch64":
        return _translate_aarch64(va, page_offset_base)
    return None


def _translate_x86_64(
    va: int, page_offset_base: int, phys_base: int
) -> int | None:
    """x86_64 VA-to-PA with dual mapping support."""
    if _X86_64_START_KERNEL_MAP <= va <= _X86_64_TEXT_MAP_HI:
        # Kernel text/data mapping (statically linked symbols)
        pa = va - _X86_64_START_KERNEL_MAP + phys_base
        return pa if pa >= 0 else None
    if _X86_64_DIRECT_MAP_LO <= va <= _X86_64_DIRECT_MAP_HI:
        # Direct mapping (slab allocations, most runtime data)
        pa = va - page_offset_base
        return pa if pa >= 0 else None
    return None


def _translate_aarch64(va: int, page_offset_base: int) -> int | None:
    """aarch64 VA-to-PA via linear map."""
    if va >= _AARCH64_LINEAR_MAP_LO:
        pa = va - page_offset_base
        return pa if pa >= 0 else None
    return None
