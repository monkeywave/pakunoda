"""BTF blob scanner with 4-stage validation pipeline.

Finds BTF (BPF Type Format) blobs in raw memory dumps by scanning
for the magic bytes 0xEB9F, then progressively validating candidates
through increasingly expensive checks.
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Sequence

from pakunoda.arch.base import ArchDefinition, ScanRegion, ScannerWave
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import (
    BTF_HDR_MAX_SIZE,
    BTF_HDR_MIN_SIZE,
    BTF_MAGIC,
    BTF_MAX_SIZE,
    BTF_MIN_SIZE,
    BTF_VERSION,
    KERNEL_BTF_FINGERPRINTS,
    KERNEL_BTF_MIN_TOTAL_SIZE,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.scanners.base import Scanner

logger = logging.getLogger(__name__)


# Graduated radius search near banner locations.  Banner, BTF, and kallsyms
# typically live in .rodata within single-digit MB of each other on x86_64.
# The scanner widens the radius progressively; the full-dump fallback only
# triggers when no kernel-sized BTF is found at any radius (see
# _has_kernel_sized_btf).  Hoisted to module level so tests can patch it.
_BANNER_RADII: list[int] = [
    4 * 1024 * 1024,    # 4 MB — covers typical .rodata span
    32 * 1024 * 1024,   # 32 MB — generous .rodata + padding
    128 * 1024 * 1024,  # 128 MB — wide fallback before full scan
]


def _has_kernel_sized_btf(results: list[ScanResult]) -> bool:
    """Return True if any result looks like a vmlinux BTF, not a program BTF."""
    return any(
        int(r.metadata.get("total_size", 0)) >= KERNEL_BTF_MIN_TOTAL_SIZE
        for r in results
    )


class BTFScanner(Scanner):
    """Locate BTF blobs in memory dumps via magic + validation.

    Validation pipeline (each stage filters cheaply before expensive reads):
    1. Magic check: 0xEB9F on 4-byte aligned offsets
    2. Header validation: version, flags, sizes, section consistency
    3. String section probe: null-start, printable ASCII
    4. Kernel fingerprint: known type names in string section
    """

    def __init__(
        self,
        banner_phys_hints: Sequence[int] | None = None,
        narrowed_scan_regions: Sequence[tuple[int, int]] | None = None,
    ) -> None:
        self._banner_hints = banner_phys_hints or []
        self._narrowed_regions = narrowed_scan_regions or []

    @property
    def name(self) -> str:
        return "btf"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.PRIMARY

    def can_run(
        self, dump: MemoryDump, arch: ArchDefinition | None
    ) -> bool:
        return True

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> list[ScanResult]:
        # Determine magic bytes and scan regions
        if arch is not None:
            magic = arch.btf_magic_bytes()
            regions = list(arch.btf_scan_regions)
            # Add full dump fallback only if arch regions don't cover the dump
            arch_end = max((r.end for r in regions), default=0)
            if arch_end < len(dump):
                regions.append(ScanRegion(
                    start=0, end=len(dump), alignment=4,
                    description="full dump fallback",
                ))
        else:
            magic = struct.pack("<H", BTF_MAGIC)
            regions = [ScanRegion(start=0, end=len(dump), alignment=4,
                                  description="full dump (no arch)")]

        # Stage 1a: Graduated radius search near banner locations.
        # Radius list hoisted to module level (_BANNER_RADII) so tests can
        # patch it; semantics match original behaviour.

        # Use max physical address (not file size) for clamping.
        # LiME dumps have physical addresses that can exceed file size.
        phys_end = max(e for _, e in dump.format.physical_ranges())
        results: list[ScanResult] = []
        seen: set[int] = set()

        # Stage 0: Search research-narrowed regions first (Mode A)
        if self._narrowed_regions:
            for nr_start, nr_end in self._narrowed_regions:
                nr_start = max(0, nr_start)
                nr_end = min(phys_end, nr_end)
                if nr_start >= nr_end:
                    continue
                hint_region = ScanRegion(
                    start=nr_start,
                    end=nr_end,
                    alignment=4,
                    description=f"research-narrowed region [{nr_start:#x}, {nr_end:#x})",
                )
                for c in dump.scan_pattern(magic, [hint_region], max_results=256):
                    if c not in seen:
                        seen.add(c)
                        result = self._validate_candidate(dump, c, arch, config)
                        if result is not None:
                            results.append(result)
            if results:
                logger.info(
                    "Found %d BTF candidates in research-narrowed regions",
                    len(results),
                )
                results.sort(key=lambda r: r.confidence, reverse=True)
                return results

        if self._banner_hints:
            for radius in _BANNER_RADII:
                for hint in self._banner_hints:
                    region_start = max(0, hint - radius)
                    region_end = min(phys_end, hint + radius)
                    if region_start >= region_end:
                        continue
                    hint_region = ScanRegion(
                        start=region_start,
                        end=region_end,
                        alignment=4,
                        description=f"banner-adjacent BTF at {hint:#x} (r={radius // (1024*1024)}MB)",
                    )
                    for c in dump.scan_pattern(magic, [hint_region], max_results=256):
                        if c not in seen:
                            seen.add(c)
                            result = self._validate_candidate(dump, c, arch, config)
                            if result is not None:
                                results.append(result)

                # Only stop widening when a kernel-sized BTF was found. Tiny
                # program BTFs (eBPF progs) passing validation must not be
                # treated as a hit — on ARM64 the banner can be >128 MB from
                # the real vmlinux BTF, so we need the wider radii / full scan.
                if _has_kernel_sized_btf(results):
                    break

        # Full-dump scan when the banner-radius search did not find a
        # kernel-sized BTF (the real vmlinux BTF is outside every radius).
        if not _has_kernel_sized_btf(results):
            for c in dump.scan_pattern(
                magic, regions, max_results=config.max_scan_results_per_scanner
            ):
                if c not in seen:
                    seen.add(c)
                    result = self._validate_candidate(dump, c, arch, config)
                    if result is not None:
                        results.append(result)

        logger.debug("BTF magic matches: %d", len(seen))

        # Sort by confidence (highest first)
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results

    def _validate_candidate(
        self,
        dump: MemoryDump,
        offset: int,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
    ) -> ScanResult | None:
        """Run 4-stage validation on a BTF candidate."""
        endian = arch.endianness.value if arch else "<"
        evidence: list[str] = ["magic_ok"]

        # Stage 2: Header validation
        try:
            header_data = dump.read(offset, BTF_HDR_MIN_SIZE)
        except Exception:
            return None

        if len(header_data) < BTF_HDR_MIN_SIZE:
            return None

        # Parse header with unsigned hdr_len
        magic, version, flags = struct.unpack_from(f"{endian}HBB", header_data, 0)
        hdr_len = struct.unpack_from(f"{endian}I", header_data, 4)[0]

        if version != BTF_VERSION:
            return None
        if flags != 0:
            logger.debug("BTF at %#x: non-zero flags %#x (future format?)", offset, flags)

        if hdr_len < BTF_HDR_MIN_SIZE or hdr_len > BTF_HDR_MAX_SIZE:
            return None

        # Parse remaining header fields
        type_off, type_len, str_off, str_len = struct.unpack_from(
            f"{endian}IIII", header_data, 8
        )

        # Mutual consistency: str_off should equal type_off + type_len
        if str_off != type_off + type_len:
            return None

        total_size = hdr_len + max(type_off + type_len, str_off + str_len)
        if total_size < config.min_btf_size_bytes or total_size > config.max_btf_size_bytes:
            return None

        if type_len == 0 or str_len == 0:
            return None

        evidence.append("header_valid")

        # Check for split BTF (module BTF) — skip it
        if hdr_len >= 28:
            try:
                extra = dump.read(offset + 24, 4)
                type_id_off = struct.unpack_from(f"{endian}I", extra, 0)[0]
                if type_id_off != 0:
                    logger.debug("BTF at %#x: split BTF (module), skipping", offset)
                    return None
            except Exception:
                pass

        # Stage 3: String section probe
        str_section_start = offset + hdr_len + str_off
        try:
            str_sample = dump.read(str_section_start, min(4096, str_len))
        except Exception:
            return None

        if len(str_sample) == 0 or str_sample[0] != 0:
            return None

        # Check printable ASCII ratio
        printable = sum(1 for b in str_sample if 32 <= b <= 126 or b == 0)
        ratio = printable / len(str_sample)
        if ratio < 0.9:
            return None

        evidence.append("string_section_valid")

        # Stage 4: Kernel fingerprint
        fingerprints_found = 0
        for fp in KERNEL_BTF_FINGERPRINTS:
            # Search with null terminators for exact match
            if fp + b"\x00" in str_sample or b"\x00" + fp + b"\x00" in str_sample:
                fingerprints_found += 1

        if fingerprints_found >= 1:
            evidence.append("kernel_fingerprint")
        if fingerprints_found >= 5:
            evidence.append("strong_kernel_fingerprint")

        # Compute confidence
        confidence = 0.3  # base: magic + header
        if "string_section_valid" in evidence:
            confidence += 0.2
        if fingerprints_found >= 1:
            confidence += 0.1
        if fingerprints_found >= 3:
            confidence += 0.1
        if fingerprints_found >= 5:
            confidence += 0.1
        if fingerprints_found >= 8:
            confidence += 0.1
        confidence = min(confidence, 0.99)

        # Extract full BTF blob
        try:
            btf_blob = dump.read(offset, total_size)
        except Exception:
            btf_blob = None

        metadata: dict[str, object] = {
            "hdr_len": hdr_len,
            "type_off": type_off,
            "type_len": type_len,
            "str_off": str_off,
            "str_len": str_len,
            "total_size": total_size,
            "fingerprints_found": fingerprints_found,
        }

        return ScanResult(
            offset=offset,
            scanner_name=self.name,
            confidence=confidence,
            evidence=tuple(evidence),
            artifact_type="btf",
            data=btf_blob,
            metadata=dict(metadata),
        )
