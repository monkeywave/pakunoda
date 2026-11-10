"""SSLMatcher: scan dump for structure signature matches."""

from __future__ import annotations

import logging
import struct
from collections.abc import Callable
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
        return f"Structure Signature Language matching ({len(ALL_SIGNATURES)} signatures)"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        matches = _match_all_signatures(context)
        if not matches:
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.1,
                    evidence=("no signature matches found across all strategies",),
                )
            ]

        confidence = min(0.85, 0.2 + 0.1 * len(matches))

        return [
            ResearchResult(
                algorithm_name=self.name,
                confidence=confidence,
                evidence=(
                    f"matched {len(matches)} signatures",
                    f"signatures: {', '.join(sorted(matches.keys()))}",
                ),
                metadata={"signature_matches": matches},
            )
        ]


def _match_all_signatures(context: ResearchContext) -> dict[str, list[int]]:
    """Map each matched signature name to its match addresses."""
    matches: dict[str, list[int]] = {}
    for sig in ALL_SIGNATURES:
        sig_matches = _match_signature(context, sig)
        if sig_matches:
            matches[sig.name] = sig_matches
    return matches


def _match_signature(context: ResearchContext, sig: SSLSignature) -> list[int]:
    """Run the cascade for one signature; an empty list means no match.

    Strategy 1, SYMBOL_ANCHORED, uses kallsyms if available. Strategy 2,
    STRING_ANCHORED, searches for the anchor string. Strategy 3,
    BRUTE_FORCE, falls back to constraint-based scanning.
    """
    if context.symbols and sig.name in context.symbols:
        return [context.symbols[sig.name]]

    if sig.anchor_string is not None:
        sig_matches = _find_anchor_matches(context.dump, sig.anchor_string)
        if sig_matches:
            return sig_matches

    return _find_brute_force(context.dump, sig, context.arch)


def _find_anchor_matches(
    dump: object,
    anchor: bytes,
    max_matches: int = 5,
) -> list[int]:
    """Search for anchor string occurrences in the dump.

    Reads the dump in 1 MiB chunks (overlapping by the anchor length) and
    returns up to *max_matches* match offsets.
    """
    sig_matches: list[int] = []
    chunk_size = 1024 * 1024  # 1 MB
    dump_len: int = len(dump)  # type: ignore[arg-type]

    for chunk_start in range(0, dump_len, chunk_size):
        if len(sig_matches) >= max_matches:
            break
        chunk = _read_padded_chunk(dump, chunk_start, chunk_size + len(anchor), dump_len)
        if chunk is None:
            continue
        search_offset = 0
        while len(sig_matches) < max_matches:
            pos = chunk.find(anchor, search_offset)
            if pos == -1:
                break
            sig_matches.append(chunk_start + pos)
            search_offset = pos + 1

    return sig_matches


def _read_padded_chunk(
    dump: object,
    chunk_start: int,
    padded_size: int,
    dump_len: int,
) -> bytes | None:
    """Read up to padded_size bytes at chunk_start, or None if the read fails."""
    try:
        chunk: bytes = dump.read_chunk(  # type: ignore[attr-defined]
            chunk_start,
            min(padded_size, dump_len - chunk_start),
        )
    except Exception:
        return None
    return chunk


#: A constraint's check with its parameters already bound, over the field's bytes.
ByteCheck = Callable[[bytes], bool]

#: One required constraint, prepared once per signature for the per-offset loop:
#: ``(test_off, width, entropy_bits, decisive, check)``. *decisive* marks a
#: high-entropy (>= 16 bits) constraint whose failure skips the offset.
_Probe = tuple[int, int, float, bool, ByteCheck]

# Little-endian by construction: the signatures describe x86_64 / AArch64
# layouts, and these formats are not derived from the architecture.
_U64 = struct.Struct("<Q")
_U32 = struct.Struct("<I")
_U16 = struct.Struct("<H")

#: Deletion table for `bytes.translate`: every printable ASCII byte and NUL,
#: so a field is printable exactly when nothing is left after deleting them.
_PRINTABLE_OR_NUL = bytes(b for b in range(256) if 32 <= b <= 126 or b == 0)


def _find_brute_force(
    dump: object,
    sig: SSLSignature,
    arch: object,
) -> list[int]:
    """Scan dump with constraint-based filtering for signatures without anchors."""

    matches: list[int] = []
    dump_len: int = len(dump)  # type: ignore[arg-type]
    chunk_size = 1024 * 1024

    required_constraints = [c for c in sig.constraints if c.required]
    if not required_constraints:
        return []
    plan = _signature_plan(required_constraints, arch)

    for chunk_start in range(0, dump_len, chunk_size):
        if len(matches) >= 3:  # Limit brute force matches
            break
        chunk = _read_padded_chunk(dump, chunk_start, chunk_size + sig.max_size, dump_len)
        if chunk is None:
            continue
        _scan_chunk(chunk, chunk_start, sig, plan, len(required_constraints), matches)

    return matches


def _signature_plan(required_constraints: list[FieldConstraint], arch: object) -> list[_Probe]:
    """The required constraints as probes, in descending entropy_bits order (cascade).

    Each probe tests the midpoint of the constraint's offset range, at least
    8 bytes wide. Built once per signature, outside the per-offset loop.
    """
    ordered = sorted(required_constraints, key=lambda c: c.entropy_bits, reverse=True)
    return [
        (
            (c.offset_range[0] + c.offset_range[1]) // 2,
            max(c.size, 8),
            c.entropy_bits,
            c.entropy_bits >= 16.0,
            _safe_bind(c, arch),
        )
        for c in ordered
    ]


def _scan_chunk(
    chunk: bytes,
    chunk_start: int,
    sig: SSLSignature,
    plan: list[_Probe],
    required_count: int,
    matches: list[int],
) -> None:
    """Append every 8-byte-aligned offset in chunk that satisfies sig.

    An offset is accepted when the match ratio meets the signature
    threshold AND the cumulative entropy is >= 40 bits.
    """
    stride = 8  # Check every 8-byte boundary
    min_ratio = sig.min_match_ratio
    for offset in range(0, len(chunk) - sig.min_size, stride):
        scored = _score_offset(chunk, offset, plan)
        if scored is None:
            continue
        match_count, cumulative_entropy = scored
        ratio = match_count / required_count if required_count else 0
        if ratio >= min_ratio and cumulative_entropy >= 40.0:
            matches.append(chunk_start + offset)


def _score_offset(chunk: bytes, offset: int, plan: list[_Probe]) -> tuple[int, float] | None:
    """Return (match_count, cumulative_entropy), or None when the offset fails.

    An offset fails when a constraint window runs past the chunk, or when
    a decisive (high-entropy) constraint does not hold (cascade skip).
    """
    chunk_len = len(chunk)
    cumulative_entropy = 0.0
    match_count = 0
    for test_off, width, entropy_bits, decisive, check in plan:
        start = offset + test_off
        if start + width > chunk_len:
            return None
        if _holds(check, chunk[start : start + width]):
            match_count += 1
            cumulative_entropy += entropy_bits
        elif decisive:
            return None
    return match_count, cumulative_entropy


def _holds(check: ByteCheck, field_bytes: bytes) -> bool:
    """*check* on *field_bytes*, with any exception read as "does not hold"."""
    try:
        return check(field_bytes)
    except Exception:
        return False


def _check_constraint(
    field_bytes: bytes,
    constraint: FieldConstraint,
    arch: Any,
) -> bool:
    """Check if bytes at a field location satisfy a constraint.

    KERNEL_VA and LIST_HEAD use ``arch.is_kernel_va``, which masks ARM64
    pointer tags before the range check.
    """
    if len(field_bytes) < max(constraint.size, 1):
        return False
    return _holds(_safe_bind(constraint, arch), field_bytes)


def _safe_bind(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """*constraint*'s bound check; one that cannot be bound never holds."""
    binder = _CONSTRAINT_BINDERS.get(constraint.kind)
    if binder is None:
        return _never
    try:
        return binder(constraint, arch)
    except Exception:
        return _never


def _never(field_bytes: bytes) -> bool:
    """The check of a constraint that can never hold."""
    return False


def _kernel_va_test(arch: Any) -> Callable[[int], bool] | None:
    """``arch.is_kernel_va``, or None when arch cannot classify kernel VAs."""
    if arch is not None and hasattr(arch, "is_kernel_va"):
        return arch.is_kernel_va  # type: ignore[no-any-return]
    return None


def _bind_kernel_va(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """KERNEL_VA: the first 8 bytes are a kernel virtual address."""
    is_kernel_va = _kernel_va_test(arch)
    if is_kernel_va is None:
        return _never
    unpack = _U64.unpack_from
    return lambda field_bytes: len(field_bytes) >= 8 and bool(is_kernel_va(unpack(field_bytes)[0]))


def _bind_bounded_int(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """BOUNDED_INT: a 2- or 4-byte unsigned value lies in [params["min"], params["max"]].

    `FieldConstraint` guarantees both bounds exist, so there is no default range.
    """
    lo = int(str(constraint.params["min"]))
    hi = int(str(constraint.params["max"]))
    unpack = (_U16 if constraint.size == 2 else _U32).unpack_from
    return lambda field_bytes: bool(lo <= unpack(field_bytes)[0] <= hi)


def _bind_exact_value(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """EXACT_VALUE: a 4-byte field equals params["value"] (other sizes never match)."""
    expected = int(str(constraint.params.get("value", 0)))
    if constraint.size != 4:
        return _never
    unpack = _U32.unpack_from
    return lambda field_bytes: bool(unpack(field_bytes)[0] == expected)


def _bind_null(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """NULL: the first 8 bytes are zero."""
    unpack = _U64.unpack_from
    return lambda field_bytes: len(field_bytes) >= 8 and unpack(field_bytes)[0] == 0


def _bind_nonzero(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """NONZERO: the first 4 bytes are non-zero."""
    unpack = _U32.unpack_from
    return lambda field_bytes: len(field_bytes) >= 4 and unpack(field_bytes)[0] != 0


def _bind_list_head(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """LIST_HEAD: next and prev (two 8-byte words) are both kernel VAs."""
    is_kernel_va = _kernel_va_test(arch)
    if is_kernel_va is None:
        return _never
    unpack = _U64.unpack_from

    def check(field_bytes: bytes) -> bool:
        if len(field_bytes) < 16:
            return False
        p1, p2 = unpack(field_bytes, 0)[0], unpack(field_bytes, 8)[0]
        return bool(is_kernel_va(p1) and is_kernel_va(p2))

    return check


def _bind_printable_ascii(constraint: FieldConstraint, arch: Any) -> ByteCheck:
    """PRINTABLE_ASCII: every byte of the field is printable or NUL."""
    size = constraint.size
    return lambda field_bytes: not field_bytes[:size].translate(None, _PRINTABLE_OR_NUL)


_CONSTRAINT_BINDERS: dict[FieldConstraintKind, Callable[[FieldConstraint, Any], ByteCheck]] = {
    FieldConstraintKind.KERNEL_VA: _bind_kernel_va,
    FieldConstraintKind.BOUNDED_INT: _bind_bounded_int,
    FieldConstraintKind.EXACT_VALUE: _bind_exact_value,
    FieldConstraintKind.NULL: _bind_null,
    FieldConstraintKind.NONZERO: _bind_nonzero,
    FieldConstraintKind.LIST_HEAD: _bind_list_head,
    FieldConstraintKind.PRINTABLE_ASCII: _bind_printable_ascii,
}
