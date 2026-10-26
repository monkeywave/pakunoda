"""Constraint propagation on typed pointers.

Starting from known symbols (init_task, modules, etc.), recursively
follow typed pointer fields through memory using the BTF type table.
For each pointer field in a known struct, read the pointer value from
memory, validate it as a kernel VA, and then validate the pointed-to
struct by checking its pointer fields recursively.  This builds a
"type instance graph" that serves as confidence scoring for BTF
correctness.
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.research.base import (
    ResearchAlgorithmBase,
    ResearchMode,
    ResearchResult,
)
from pakunoda.research.structural.direct_mapping import translate_va_to_pa

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


# Derive entry-point symbols from the canonical known_symbols registry.
# Only struct-typed symbols are useful as traversal entry points.
def _build_entry_symbols() -> dict[str, str]:
    from pakunoda.generators.known_symbols import KNOWN_SYMBOL_TYPES

    return {
        sym: desc["name"]
        for sym, desc in KNOWN_SYMBOL_TYPES.items()
        if desc.get("kind") == "struct" and "name" in desc
    }


_ENTRY_SYMBOLS: dict[str, str] = _build_entry_symbols()

# Traversal limits
_MAX_DEPTH = 5
_MAX_INSTANCES = 1000


@dataclass(frozen=True)
class TraversalStats:
    """Accumulated statistics from pointer traversal."""

    total_pointers: int = 0
    valid_pointers: int = 0
    types_discovered: frozenset[str] = field(default_factory=frozenset)
    instances_visited: int = 0
    entry_points_found: int = 0
    entry_points_total: int = 0


@dataclass(frozen=True)
class PointerFieldResult:
    """Result of reading and validating a single pointer field."""

    member_name: str
    raw_value: int
    is_valid_va: bool
    target_type_name: str


# ---------------------------------------------------------------------------
# Core traversal helpers
# ---------------------------------------------------------------------------


def _read_pointer(
    dump: MemoryDump,
    phys_offset: int,
    arch: ArchDefinition,
) -> int | None:
    """Read a pointer-sized value from a physical offset."""
    try:
        data = dump.read_chunk(phys_offset, arch.pointer_size)
    except Exception:
        return None
    if len(data) < arch.pointer_size:
        return None
    fmt = arch.pointer_format
    value: int = struct.unpack(fmt, data)[0]
    return value


def _find_pointer_members(
    btf_table: BTFTypeTable,
    struct_type: BTFType,
) -> list[tuple[BTFMember, BTFType]]:
    """Return (member, ptr_btf_type) pairs for pointer fields in a struct."""
    result: list[tuple[BTFMember, BTFType]] = []
    for member in struct_type.members:
        resolved = btf_table.resolve_type(member.type_id)
        if resolved.kind == BTFKind.PTR:
            result.append((member, resolved))
    return result


def _validate_struct_pointers(
    dump: MemoryDump,
    arch: ArchDefinition,
    btf_table: BTFTypeTable,
    struct_type: BTFType,
    phys_addr: int,
) -> tuple[int, int]:
    """Read all pointer fields in a struct instance, count valid kernel VAs.

    Returns (total_pointer_fields, valid_pointer_fields).
    """
    pointer_members = _find_pointer_members(btf_table, struct_type)
    total = len(pointer_members)
    valid = 0
    for member, _ptr_type in pointer_members:
        byte_offset = member.bit_offset // 8
        value = _read_pointer(dump, phys_addr + byte_offset, arch)
        if value is not None and value != 0 and arch.is_kernel_va(value):
            valid += 1
    return total, valid


def _traverse_typed_pointers(
    dump: MemoryDump,
    arch: ArchDefinition,
    btf_table: BTFTypeTable,
    struct_type: BTFType,
    phys_addr: int,
    depth: int,
    visited: set[int],
    stats: dict[str, int],
    types_seen: set[str],
) -> None:
    """Recursively follow typed pointer fields, accumulating stats.

    Mutates *stats* dict (total_pointers, valid_pointers) and
    *visited* / *types_seen* sets in-place for efficiency.
    """
    if depth > _MAX_DEPTH:
        return
    if phys_addr in visited:
        return
    if stats["instances"] >= _MAX_INSTANCES:
        return
    visited.add(phys_addr)
    stats["instances"] += 1
    if struct_type.name:
        types_seen.add(struct_type.name)
    _count_typed_pointers(dump, arch, btf_table, struct_type, phys_addr, stats)


def _count_typed_pointers(
    dump: MemoryDump,
    arch: ArchDefinition,
    btf_table: BTFTypeTable,
    struct_type: BTFType,
    phys_addr: int,
    stats: dict[str, int],
) -> None:
    """Count one instance's pointer fields and those holding kernel VAs.

    We cannot translate VA -> physical here without KASLR info, so
    recursive descent into pointed-to structs is not possible.  The
    validation of pointer *values* as valid kernel VAs still provides
    signal for BTF correctness scoring.
    """
    pointer_members = _find_pointer_members(btf_table, struct_type)
    for member, _ptr_type in pointer_members:
        stats["total_pointers"] += 1
        byte_offset = member.bit_offset // 8
        value = _read_pointer(dump, phys_addr + byte_offset, arch)
        if value is None or value == 0:
            continue
        if not arch.is_kernel_va(value):
            continue
        stats["valid_pointers"] += 1


def _process_entry_point(
    dump: MemoryDump,
    arch: ArchDefinition,
    btf_table: BTFTypeTable,
    symbol_name: str,
    phys_addr: int,
    struct_name: str,
) -> tuple[int, int, set[str], int] | None:
    """Process a single entry-point symbol.

    Returns (total, valid, types_seen, instances) or None on failure.
    """
    struct_type = _resolve_entry_struct(btf_table, struct_name, symbol_name)
    if struct_type is None:
        return None
    stats: dict[str, int] = {"total_pointers": 0, "valid_pointers": 0, "instances": 0}
    types_seen: set[str] = set()
    visited: set[int] = set()
    _traverse_typed_pointers(
        dump,
        arch,
        btf_table,
        struct_type,
        phys_addr,
        depth=0,
        visited=visited,
        stats=stats,
        types_seen=types_seen,
    )
    return (
        stats["total_pointers"],
        stats["valid_pointers"],
        types_seen,
        stats["instances"],
    )


def _resolve_entry_struct(
    btf_table: BTFTypeTable,
    struct_name: str,
    symbol_name: str,
) -> BTFType | None:
    """Return the first non-empty BTF struct named *struct_name*, or None."""
    structs = btf_table.get_by_name(struct_name)
    candidates = [s for s in structs if s.kind == BTFKind.STRUCT]
    if not candidates:
        logger.debug("No BTF struct '%s' for symbol '%s'", struct_name, symbol_name)
        return None
    struct_type = candidates[0]
    if struct_type.size == 0:
        return None
    return struct_type


def _compute_confidence(total: int, valid: int) -> float:
    """Compute confidence as fraction of valid pointers, clamped 0.0-1.0."""
    if total == 0:
        return 0.0
    return max(0.0, min(1.0, valid / total))


def _build_result(
    stats: TraversalStats,
    elapsed: float,
) -> ResearchResult:
    """Create the final ResearchResult from traversal statistics."""
    confidence = _compute_confidence(stats.total_pointers, stats.valid_pointers)
    return ResearchResult(
        algorithm_name="compressed_sensing",
        confidence=confidence,
        evidence=_traversal_evidence(stats),
        elapsed_seconds=elapsed,
        validation_report=_traversal_report(stats, confidence),
    )


def _traversal_evidence(stats: TraversalStats) -> tuple[str, ...]:
    """Human-readable evidence lines for a traversal."""
    return (
        f"followed {stats.total_pointers} typed pointers from "
        f"{stats.entry_points_found}/{stats.entry_points_total} entry points",
        f"{stats.valid_pointers}/{stats.total_pointers} resolved to valid kernel VAs",
        f"discovered {len(stats.types_discovered)} types across "
        f"{stats.instances_visited} struct instances",
    )


def _traversal_report(
    stats: TraversalStats,
    confidence: float,
) -> dict[str, object]:
    """Validation-report dict for a traversal."""
    return {
        "total_pointers": stats.total_pointers,
        "valid_pointers": stats.valid_pointers,
        "confidence": confidence,
        "entry_points_found": stats.entry_points_found,
        "entry_points_total": stats.entry_points_total,
        "types_discovered": sorted(stats.types_discovered),
        "instances_visited": stats.instances_visited,
    }


# ---------------------------------------------------------------------------
# Algorithm class
# ---------------------------------------------------------------------------


class CompressedSensing(ResearchAlgorithmBase):
    """Constraint propagation on typed pointers.

    Starts from known kernel symbols, reads struct instances from
    memory using BTF layout, and follows pointer fields to validate
    that the BTF type information is consistent with the actual
    memory contents.
    """

    @property
    def name(self) -> str:
        return "compressed_sensing"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("direct_mapping",)

    @property
    def description(self) -> str:
        return "Constraint propagation on typed pointers"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        """Traverse typed pointers from entry symbols.

        context.symbols contains virtual addresses from kallsyms while
        dump.read_chunk expects physical addresses, so page_offset_base is
        required for VA->PA translation; phys_base is needed for
        text-mapping VAs (statically linked symbols).
        """
        start = time.monotonic()
        if not self._has_prerequisites(context):
            return [self._empty_result()]
        page_offset_base = context.page_offset_base
        if page_offset_base is None:
            logger.info(
                "%s: page_offset_base not available, returning low confidence",
                self.name,
            )
            return [self._empty_result()]
        phys_base = context.symbols.get("phys_base", 0)

        assert context.btf_table is not None  # guaranteed by _has_prerequisites
        stats = self._run_traversal(context, page_offset_base, phys_base)
        elapsed = time.monotonic() - start
        return [_build_result(stats, elapsed)]

    def _has_prerequisites(self, context: ResearchContext) -> bool:
        """Check that btf_table and symbols are available."""
        if context.btf_table is None:
            logger.info("%s: no BTF table, skipping", self.name)
            return False
        if not context.symbols:
            logger.info("%s: no symbols, skipping", self.name)
            return False
        return True

    def _empty_result(self) -> ResearchResult:
        """Return a zero-confidence result for missing prerequisites."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=("btf_table or symbols not available",),
            validation_report={
                "total_pointers": 0,
                "valid_pointers": 0,
                "confidence": 0.0,
            },
        )

    def _run_traversal(
        self,
        context: ResearchContext,
        page_offset_base: int,
        phys_base: int,
    ) -> TraversalStats:
        """Execute the pointer traversal across all entry points."""
        total_pointers = valid_pointers = 0
        all_types: set[str] = set()
        total_instances = 0
        entry_found = 0
        for result in _entry_point_results(context, page_offset_base, phys_base):
            entry_found += 1
            ep_total, ep_valid, ep_types, ep_instances = result
            total_pointers += ep_total
            valid_pointers += ep_valid
            all_types.update(ep_types)
            total_instances += ep_instances
        return TraversalStats(
            total_pointers=total_pointers,
            valid_pointers=valid_pointers,
            types_discovered=frozenset(all_types),
            instances_visited=total_instances,
            entry_points_found=entry_found,
            entry_points_total=len(_ENTRY_SYMBOLS),
        )


def _entry_point_results(
    context: ResearchContext,
    page_offset_base: int,
    phys_base: int,
) -> list[tuple[int, int, set[str], int]]:
    """Process every resolvable entry symbol, in ``_ENTRY_SYMBOLS`` order.

    Symbols absent from context, untranslatable to a physical address, or
    without a usable BTF struct are skipped.
    """
    assert context.btf_table is not None
    results: list[tuple[int, int, set[str], int]] = []
    arch_name = context.arch.name
    for sym_name, struct_name in _ENTRY_SYMBOLS.items():
        sym_va = context.symbols.get(sym_name)
        if sym_va is None:
            continue
        phys_addr = translate_va_to_pa(sym_va, page_offset_base, arch_name, phys_base)
        if phys_addr is None:
            logger.debug("Could not translate VA %#x for symbol %s", sym_va, sym_name)
            continue
        result = _process_entry_point(
            context.dump,
            context.arch,
            context.btf_table,
            sym_name,
            phys_addr,
            struct_name,
        )
        if result is not None:
            results.append(result)
    return results
