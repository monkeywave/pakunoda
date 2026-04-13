"""FieldProber: probe field types at consistent offsets."""
from __future__ import annotations

import logging
import struct
from collections import Counter
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


class FieldProber(ResearchAlgorithmBase):
    """Probe field types at consistent offsets across struct instances.

    Given chains of linked structures from ChainClassifier, examine
    the bytes at each aligned offset across all instances. Fields
    with consistent type signatures (all pointers, all small ints,
    all printable strings) are classified.
    """

    @property
    def name(self) -> str:
        return "field_prober"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.COMPLEMENT

    @property
    def description(self) -> str:
        return "Probe field types at consistent offsets"

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("chain_classifier",)

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        chain_results = context.prior_research.get("chain_classifier", [])
        if not chain_results:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no chain data available",),
            )]

        chains = chain_results[0].metadata.get("chains", [])
        if not chains:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no chains to probe",),
            )]

        arch = context.arch
        dump = context.dump
        endian_prefix = "<" if arch.endianness.value == "<" else ">"

        discovered_types: dict[str, dict[str, Any]] = {}

        # Probe each chain's structures
        for chain in chains:
            if len(chain.nodes) < 3:
                continue

            # Estimate struct size from chain stride (distance between nodes)
            estimated_size = _estimate_struct_size(chain.nodes)
            if estimated_size is None:
                continue

            # Probe fields at aligned offsets
            fields = _probe_fields(
                chain.nodes,
                estimated_size,
                dump,
                endian_prefix,
                arch,
            )

            if fields:
                type_name = f"chain_{chain.offset_x:#x}_{len(chain.nodes)}nodes"
                discovered_types[type_name] = {
                    "kind": "struct",
                    "size": estimated_size,
                    "fields": fields,
                    "instance_count": len(chain.nodes),
                    "is_doubly_linked": chain.is_doubly_linked,
                    "list_offset": chain.offset_x,
                }

        if not discovered_types:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.1,
                evidence=("no field patterns identified",),
            )]

        total_fields = sum(len(t["fields"]) for t in discovered_types.values())
        confidence = min(0.8, 0.3 + 0.1 * len(discovered_types))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"identified fields in {len(discovered_types)} structure types",
                f"total fields classified: {total_fields}",
            ),
            discovered_types=discovered_types,
        )]


def _estimate_struct_size(nodes: tuple[int, ...]) -> int | None:
    """Estimate struct size from the most common stride between nodes."""
    if len(nodes) < 2:
        return None

    strides: list[int] = []
    for i in range(len(nodes) - 1):
        stride = abs(nodes[i + 1] - nodes[i])
        if 64 <= stride <= 8192:
            strides.append(stride)

    if not strides:
        return None

    return Counter(strides).most_common(1)[0][0]


def _probe_fields(
    nodes: tuple[int, ...],
    estimated_size: int,
    dump: Any,
    endian_prefix: str,
    arch: Any,
) -> dict[int, str]:
    """Probe fields at aligned offsets across struct instances."""
    fields: dict[int, str] = {}

    for offset in range(0, estimated_size, 8):
        values: list[int] = []
        for node_addr in nodes[:20]:  # Sample up to 20 instances
            try:
                raw = dump.read_chunk(node_addr + offset, 8)
                value = struct.unpack(f"{endian_prefix}Q", raw)[0]
                values.append(value)
            except Exception:
                break

        if len(values) < 3:
            continue

        field_type = _classify_field(values, arch)
        if field_type != "unknown":
            fields[offset] = field_type

    return fields


def _classify_field(values: list[int], arch: Any) -> str:
    """Classify a field based on observed values across instances.

    A7: uses arch.is_kernel_va so ARM64 KASAN_SW_TAGS / MTE tagged
    pointers (top-byte tag) are correctly recognized as kernel VAs.
    """
    n = len(values)

    # All kernel VA pointers?
    ptr_count = sum(1 for v in values if arch.is_kernel_va(v))
    if ptr_count >= n * 0.8:
        return "pointer"

    # All zero?
    if all(v == 0 for v in values):
        return "zero"

    # Mostly NULL pointers?
    null_count = sum(1 for v in values if v == 0)
    if null_count >= n * 0.8:
        return "nullable_pointer"

    # Small integer (fits in 32 bits, reasonable range)?
    small_count = sum(1 for v in values if v < 0x1_0000_0000)
    if small_count >= n * 0.8:
        max_val = max(v for v in values if v < 0x1_0000_0000)
        if max_val < 256:
            return "u8"
        elif max_val < 65536:
            return "u16"
        else:
            return "u32"

    # Printable ASCII string?
    all_bytes: list[int] = []
    for v in values:
        all_bytes.extend(v.to_bytes(8, byteorder="little"))
    printable = sum(1 for b in all_bytes if 32 <= b <= 126 or b == 0)
    if len(all_bytes) > 0 and printable / len(all_bytes) > 0.8:
        return "string"

    return "unknown"
