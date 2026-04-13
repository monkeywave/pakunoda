"""SSLMatcher: scan dump for structure signature matches."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.structural.signatures.definitions import ALL_SIGNATURES
from pakunoda.research.structural.signatures.schema import (
    FieldConstraint,
    FieldConstraintKind,
    SSLSignature,
)

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


class SSLMatcher(ResearchAlgorithmBase):
    """Match SSL signatures against memory dump.

    Uses a cascade strategy: SYMBOL_ANCHORED first (use kallsyms),
    then STRING_ANCHORED (search for anchor string, validate surrounding
    memory against constraints), then BRUTE_FORCE for signatures without
    anchors.
    """

    @property
    def name(self) -> str:
        return "ssl_signatures"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.VALIDATE

    @property
    def description(self) -> str:
        return "Structure Signature Language matching (13 signatures)"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        dump = context.dump
        arch = context.arch
        matches: dict[str, list[int]] = {}

        for sig in ALL_SIGNATURES:
            # Strategy 1: SYMBOL_ANCHORED — use kallsyms if available
            if context.symbols and sig.name in context.symbols:
                addr = context.symbols[sig.name]
                matches[sig.name] = [addr]
                continue

            # Strategy 2: STRING_ANCHORED — search for anchor string
            if sig.anchor_string is not None:
                sig_matches = _find_anchor_matches(dump, sig.anchor_string)
                if sig_matches:
                    matches[sig.name] = sig_matches
                    continue

            # Strategy 3: BRUTE_FORCE — constraint-based scanning
            brute_matches = _find_brute_force(dump, sig, arch)
            if brute_matches:
                matches[sig.name] = brute_matches

        if not matches:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("no signature matches found across all strategies",),
            )]

        confidence = min(0.85, 0.2 + 0.1 * len(matches))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"matched {len(matches)} signatures",
                f"signatures: {', '.join(sorted(matches.keys()))}",
            ),
            metadata={"signature_matches": matches},
        )]


def _find_anchor_matches(
    dump: object,
    anchor: bytes,
    max_matches: int = 5,
) -> list[int]:
    """Search for anchor string occurrences in the dump.

    Reads the dump in 1 MB chunks and searches each chunk for the
    anchor pattern.
    """
    sig_matches: list[int] = []
    chunk_size = 1024 * 1024  # 1 MB
    dump_len: int = len(dump)  # type: ignore[arg-type]

    for chunk_start in range(0, dump_len, chunk_size):
        if len(sig_matches) >= max_matches:
            break
        try:
            chunk = dump.read_chunk(  # type: ignore[attr-defined]
                chunk_start,
                min(chunk_size + len(anchor), dump_len - chunk_start),
            )
        except Exception:
            continue
        search_offset = 0
        while len(sig_matches) < max_matches:
            pos = chunk.find(anchor, search_offset)
            if pos == -1:
                break
            sig_matches.append(chunk_start + pos)
            search_offset = pos + 1

    return sig_matches


def _find_brute_force(
    dump: object,
    sig: SSLSignature,
    arch: object,
) -> list[int]:
    """Scan dump with constraint-based filtering for signatures without anchors."""
    import struct as struct_mod

    matches: list[int] = []
    dump_len: int = len(dump)  # type: ignore[arg-type]
    chunk_size = 1024 * 1024
    stride = 8  # Check every 8-byte boundary

    required_constraints = [c for c in sig.constraints if c.required]
    if not required_constraints:
        return []

    for chunk_start in range(0, dump_len, chunk_size):
        if len(matches) >= 3:  # Limit brute force matches
            break
        try:
            chunk = dump.read_chunk(  # type: ignore[attr-defined]
                chunk_start,
                min(chunk_size + sig.max_size, dump_len - chunk_start),
            )
        except Exception:
            continue

        # Sort required constraints by entropy_bits descending (cascade)
        sorted_constraints = sorted(
            required_constraints,
            key=lambda c: c.entropy_bits,
            reverse=True,
        )

        for offset in range(0, len(chunk) - sig.min_size, stride):
            cumulative_entropy = 0.0
            match_count = 0
            failed = False

            for constraint in sorted_constraints:
                min_off, max_off = constraint.offset_range
                test_off = (min_off + max_off) // 2
                if offset + test_off + max(constraint.size, 8) > len(chunk):
                    failed = True
                    break
                field_bytes = chunk[offset + test_off:offset + test_off + max(constraint.size, 8)]
                if _check_constraint(field_bytes, constraint, arch):
                    match_count += 1
                    cumulative_entropy += constraint.entropy_bits
                else:
                    # Cascade: if a high-entropy constraint fails, skip offset
                    if constraint.entropy_bits >= 16.0:
                        failed = True
                        break

            if failed:
                continue

            ratio = match_count / len(required_constraints) if required_constraints else 0
            # Accept if ratio meets threshold AND entropy >= 40 bits
            if ratio >= sig.min_match_ratio and cumulative_entropy >= 40.0:
                matches.append(chunk_start + offset)

    return matches


def _check_constraint(
    field_bytes: bytes,
    constraint: FieldConstraint,
    arch: Any,
) -> bool:
    """Check if bytes at a field location satisfy a constraint.

    A7: KERNEL_VA constraints route through ``arch.is_kernel_va`` so
    ARM64 KASAN_SW_TAGS / MTE tagged pointers are masked before the
    range check.
    """
    import struct as struct_mod

    if len(field_bytes) < max(constraint.size, 1):
        return False

    try:
        if constraint.kind == FieldConstraintKind.KERNEL_VA:
            if len(field_bytes) >= 8:
                value = struct_mod.unpack_from("<Q", field_bytes)[0]
                if arch is not None and hasattr(arch, "is_kernel_va"):
                    return bool(arch.is_kernel_va(value))
                return False
        elif constraint.kind == FieldConstraintKind.BOUNDED_INT:
            lo = int(str(constraint.params.get("lo", 0)))
            hi = int(str(constraint.params.get("hi", 0xFFFFFFFF)))
            if constraint.size == 4:
                value = struct_mod.unpack_from("<I", field_bytes)[0]
            elif constraint.size == 2:
                value = struct_mod.unpack_from("<H", field_bytes)[0]
            else:
                value = struct_mod.unpack_from("<I", field_bytes)[0]
            return bool(lo <= value <= hi)
        elif constraint.kind == FieldConstraintKind.EXACT_VALUE:
            expected = int(str(constraint.params.get("value", 0)))
            if constraint.size == 4:
                value = struct_mod.unpack_from("<I", field_bytes)[0]
                return bool(value == expected)
        elif constraint.kind == FieldConstraintKind.NULL:
            if len(field_bytes) >= 8:
                return bool(struct_mod.unpack_from("<Q", field_bytes)[0] == 0)
        elif constraint.kind == FieldConstraintKind.NONZERO:
            if len(field_bytes) >= 4:
                return bool(struct_mod.unpack_from("<I", field_bytes)[0] != 0)
        elif constraint.kind == FieldConstraintKind.LIST_HEAD:
            if len(field_bytes) >= 16:
                p1 = struct_mod.unpack_from("<Q", field_bytes, 0)[0]
                p2 = struct_mod.unpack_from("<Q", field_bytes, 8)[0]
                if arch is not None and hasattr(arch, "is_kernel_va"):
                    return bool(arch.is_kernel_va(p1) and arch.is_kernel_va(p2))
                return False
        elif constraint.kind == FieldConstraintKind.PRINTABLE_ASCII:
            return all(32 <= b <= 126 or b == 0 for b in field_bytes[:constraint.size])
    except Exception:
        return False

    return False
