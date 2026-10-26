"""FieldProber: probe field types at consistent offsets."""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.structural.container_of_recovery import _compute_stride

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
        return ("container_of_recovery", "direct_mapping")

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        chains_to_probe = self._select_chains(context)
        if chains_to_probe is None:
            return [self._empty_result(0.0, "no chain data available")]
        if not chains_to_probe:
            return [self._empty_result(0.0, "no chains to probe")]

        # Chain nodes are VAs; dump.read_chunk expects physical addresses.
        page_offset_base = context.page_offset_base

        arch = context.arch
        dump = context.dump
        endian_prefix = arch.endianness.value
        discovered_types: dict[str, dict[str, Any]] = {}
        for chain in chains_to_probe:
            _probe_chain(chain, dump, endian_prefix, arch, page_offset_base, discovered_types)

        if not discovered_types:
            return [self._empty_result(0.1, "no field patterns identified")]
        return [self._types_result(discovered_types)]

    @staticmethod
    def _select_chains(context: ResearchContext) -> Any:
        """Return the chains to probe, or None when no chain data exists.

        Prefer adjusted chains from container_of_recovery (struct base VAs).
        Fall back to raw chains from chain_classifier (list_head VAs).
        """
        cof_results = context.prior_research.get("container_of_recovery", [])
        adjusted_chains = None
        if cof_results:
            adjusted_chains = cof_results[0].metadata.get("adjusted_chains")

        if adjusted_chains:
            return adjusted_chains
        chain_results = context.prior_research.get("chain_classifier", [])
        if not chain_results:
            return None
        return chain_results[0].metadata.get("chains", [])

    def _empty_result(self, confidence: float, reason: str) -> ResearchResult:
        """Build a result carrying a single evidence line and no types."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(reason,),
        )

    def _types_result(self, discovered_types: dict[str, dict[str, Any]]) -> ResearchResult:
        """Build the success result summarising the probed structure types."""
        total_fields = sum(len(t["fields"]) for t in discovered_types.values())
        confidence = min(0.8, 0.3 + 0.1 * len(discovered_types))

        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"identified fields in {len(discovered_types)} structure types",
                f"total fields classified: {total_fields}",
            ),
            discovered_types=discovered_types,
        )


def _probe_chain(
    chain: Any,
    dump: Any,
    endian_prefix: str,
    arch: Any,
    page_offset_base: int | None,
    discovered_types: dict[str, dict[str, Any]],
) -> None:
    """Probe one chain's structures and record its type in ``discovered_types``.

    Uses the stride from container_of_recovery when the chain carries one.
    """
    if len(chain.nodes) < 3:
        return

    estimated_size = chain.stride if hasattr(chain, "stride") else _compute_stride(chain.nodes)
    if estimated_size is None:
        return

    fields = _probe_fields(
        chain.nodes,
        estimated_size,
        dump,
        endian_prefix,
        arch,
        page_offset_base=page_offset_base,
    )

    if fields:
        _record_chain_type(chain, estimated_size, fields, discovered_types)


def _record_chain_type(
    chain: Any,
    estimated_size: int,
    fields: dict[int, str],
    discovered_types: dict[str, dict[str, Any]],
) -> None:
    """Store the probed type of one chain under its synthetic chain name."""
    container_of = getattr(chain, "container_of_offset", 0)
    type_name = f"chain_{chain.offset_x:#x}_{len(chain.nodes)}nodes"
    discovered_types[type_name] = {
        "kind": "struct",
        "size": estimated_size,
        "fields": fields,
        "instance_count": len(chain.nodes),
        "is_doubly_linked": chain.is_doubly_linked,
        "list_offset": chain.offset_x,
        "container_of_offset": container_of,
    }


_MAX_PROBE_INSTANCES = 20


def _probe_fields(
    nodes: tuple[int, ...],
    estimated_size: int,
    dump: Any,
    endian_prefix: str,
    arch: Any,
    page_offset_base: int | None = None,
) -> dict[int, str]:
    """Probe fields at aligned offsets across struct instances.

    Reads each struct instance as a single bulk chunk, then unpacks
    individual slots from the buffer. Node addresses may be virtual
    (after OffsetGraph VA-space fix); page_offset_base translates
    VA→PA before reading.
    """
    unpack_fmt = f"{endian_prefix}Q"

    instance_buffers = _read_instance_buffers(
        nodes,
        estimated_size,
        dump,
        page_offset_base,
    )

    if len(instance_buffers) < 3:
        return {}
    return _classify_offsets(instance_buffers, estimated_size, unpack_fmt, arch)


def _classify_offsets(
    instance_buffers: list[bytes],
    estimated_size: int,
    unpack_fmt: str,
    arch: Any,
) -> dict[int, str]:
    """Classify each aligned offset across all instances; drop ``unknown`` ones."""
    fields: dict[int, str] = {}
    for offset in range(0, estimated_size - 7, 8):
        values: list[int] = []
        for buf in instance_buffers:
            values.append(struct.unpack_from(unpack_fmt, buf, offset)[0])

        field_type = _classify_field(values, arch)
        if field_type != "unknown":
            fields[offset] = field_type

    return fields


def _read_instance_buffers(
    nodes: tuple[int, ...],
    estimated_size: int,
    dump: Any,
    page_offset_base: int | None,
) -> list[bytes]:
    """Read each (up to 20) struct instance as a bulk chunk; skip short/failed reads."""
    instance_buffers: list[bytes] = []
    for node_addr in nodes[:_MAX_PROBE_INSTANCES]:
        read_addr = node_addr
        if page_offset_base is not None:
            read_addr = read_addr - page_offset_base
        try:
            buf = dump.read_chunk(read_addr, estimated_size)
            if len(buf) >= estimated_size:
                instance_buffers.append(buf)
        except Exception:
            continue
    return instance_buffers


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

    return _classify_scalar_field(values, n)


def _classify_scalar_field(values: list[int], n: int) -> str:
    """Classify a non-pointer field as u8/u16/u32, a string, or unknown.

    A small integer fits in 32 bits for >= 80 % of the instances; a string
    has > 80 % printable-ASCII-or-NUL bytes.
    """
    small_count = sum(1 for v in values if v < 0x1_0000_0000)
    if small_count >= n * 0.8:
        max_val = max(v for v in values if v < 0x1_0000_0000)
        if max_val < 256:
            return "u8"
        elif max_val < 65536:
            return "u16"
        else:
            return "u32"

    all_bytes: list[int] = []
    for v in values:
        all_bytes.extend(v.to_bytes(8, byteorder="little"))
    printable = sum(1 for b in all_bytes if 32 <= b <= 126 or b == 0)
    if len(all_bytes) > 0 and printable / len(all_bytes) > 0.8:
        return "string"

    return "unknown"
